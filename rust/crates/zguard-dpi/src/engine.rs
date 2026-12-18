//! Blocking WinDivert engine for Stream A with live strategy execution and autohostlist learning.

use std::collections::{HashMap, HashSet};
use std::ffi::{c_void, CString};
use std::fmt;
use std::io;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use windivert_sys::address::WINDIVERT_ADDRESS;
use windivert_sys::{
    WinDivertClose, WinDivertFlags, WinDivertLayer, WinDivertOpen, WinDivertRecv, WinDivertSend,
    WinDivertShutdown, WinDivertShutdownMode,
};
use windows::Win32::Foundation::HANDLE;

use zguard_core::ai::{DpiFailureReason, DpiTelemetryEvent, DpiTelemetryLog};
use zguard_core::lists::{normalize_domain, ListStore};
use zguard_core::{is_unsafe_ip, DnsIpCache, LogBuffer, RouteSink};

use crate::assets;
use crate::checksum::fix_ipv4_checksums;
use crate::strategy::{
    AutoLearnConfig, DpiStrategy, SplitOrder, SplitPos, TcpRule, UdpFakeBlob, UdpFakeKind,
};
use crate::tls::ClientHello;

const WINDIVERT_SYS: &[u8] = include_bytes!("../../../assets/windivert/WinDivert64.sys");
const MAX_PACKET: usize = 65_575;

pub type RawFailHook = Arc<dyn Fn(u16, Ipv4Addr, u16, &str) + Send + Sync>;

#[derive(Clone)]
pub struct DpiConfig {
    pub wg_if_index: u32,
    pub vps_ip: Ipv4Addr,
    pub lists_dir: PathBuf,
    pub strategy_text: String,
    pub list_store: Option<Arc<ListStore>>,
    pub routes: Option<Arc<dyn RouteSink>>,
    pub ip_cache: Option<Arc<DnsIpCache>>,
    pub on_raw_fail: Option<RawFailHook>,
    pub telemetry: Option<Arc<DpiTelemetryLog>>,
    pub current_strategy_label: String,
}

impl Default for DpiConfig {
    fn default() -> Self {
        Self {
            wg_if_index: 65_535,
            vps_ip: Ipv4Addr::UNSPECIFIED,
            lists_dir: PathBuf::new(),
            strategy_text: String::new(),
            list_store: None,
            routes: None,
            ip_cache: None,
            on_raw_fail: None,
            telemetry: None,
            current_strategy_label: String::new(),
        }
    }
}

impl fmt::Debug for DpiConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DpiConfig")
            .field("wg_if_index", &self.wg_if_index)
            .field("vps_ip", &self.vps_ip)
            .field("lists_dir", &self.lists_dir)
            .finish_non_exhaustive()
    }
}

struct Divert {
    handle: HANDLE,
}

unsafe impl Send for Divert {}
unsafe impl Sync for Divert {}

impl Divert {
    fn open(filter: &str) -> Result<Self> {
        let filter = CString::new(filter).context("WinDivert filter contains NUL")?;
        let handle = unsafe {
            WinDivertOpen(
                filter.as_ptr(),
                WinDivertLayer::Network,
                0,
                WinDivertFlags::new(),
            )
        };
        if handle.is_invalid() {
            return Err(anyhow!(
                "WinDivert open failed (administrator required?): {}",
                io::Error::last_os_error()
            ));
        }
        Ok(Self { handle })
    }

    fn recv(&self, buffer: &mut [u8]) -> io::Result<(u32, WINDIVERT_ADDRESS)> {
        let mut length = 0u32;
        let mut address = WINDIVERT_ADDRESS::default();
        let result = unsafe {
            WinDivertRecv(
                self.handle,
                buffer.as_mut_ptr() as *mut c_void,
                buffer.len() as u32,
                &mut length,
                &mut address,
            )
        };
        if !result.as_bool() {
            return Err(io::Error::last_os_error());
        }
        Ok((length, address))
    }

    fn send(&self, data: &[u8], address: &WINDIVERT_ADDRESS) -> io::Result<()> {
        let mut sent = 0u32;
        let result = unsafe {
            WinDivertSend(
                self.handle,
                data.as_ptr() as *const c_void,
                data.len() as u32,
                &mut sent,
                address,
            )
        };
        if !result.as_bool() {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn shutdown(&self) {
        unsafe { WinDivertShutdown(self.handle, WinDivertShutdownMode::Both) };
    }
}

impl Drop for Divert {
    fn drop(&mut self) {
        unsafe { WinDivertClose(self.handle) };
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    local_port: u16,
    remote_ip: Ipv4Addr,
    remote_port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum FlowTarget {
    Domain(String),
    RawIp,
}

struct PendingFlow {
    target: FlowTarget,
    started: Instant,
    syn_seq: Option<u32>,
    hello_seq: Option<u32>,
}

struct ActiveFlow {
    target: FlowTarget,
    started: Instant,
    last_seen: Instant,
    last_outbound_seq: u32,
    last_outbound_len: usize,
    retransmit_count: u8,
    last_retransmit: Option<Instant>,
}

struct HelloFrag {
    buf: Vec<u8>,
    base_seq: u32,
    updated: Instant,
}

struct UdpFlowState {
    out_packets: u32,
    last_inject: Option<Instant>,
    last_seen: Instant,
}

struct AutoLearnState {
    pending: HashMap<FlowKey, PendingFlow>,
    active: HashMap<FlowKey, ActiveFlow>,
    excluded: HashSet<FlowKey>,
    failures: HashMap<String, Vec<Instant>>,
    telemetry_throttle: HashMap<String, Instant>,
}

struct AutoLearn {
    cfg: AutoLearnConfig,
    vps_ip: Ipv4Addr,
    lists: Arc<ListStore>,
    routes: Option<Arc<dyn RouteSink>>,
    ip_cache: Option<Arc<DnsIpCache>>,
    on_raw_fail: Option<RawFailHook>,
    telemetry: Option<Arc<DpiTelemetryLog>>,
    strategy_label: String,
    logs: Arc<LogBuffer>,
    state: Mutex<AutoLearnState>,
}

fn learn_domain_name(domain: &str) -> String {
    let d = normalize_domain(domain);
    if d == "discord.media" || d.ends_with(".discord.media") {
        return "discord.media".to_string();
    }
    if d == "discord.gg" || d.ends_with(".discord.gg") {
        return "discord.gg".to_string();
    }
    d
}

impl AutoLearn {
    #[allow(clippy::too_many_arguments)]
    fn new(
        cfg: AutoLearnConfig,
        vps_ip: Ipv4Addr,
        lists: Arc<ListStore>,
        routes: Option<Arc<dyn RouteSink>>,
        ip_cache: Option<Arc<DnsIpCache>>,
        on_raw_fail: Option<RawFailHook>,
        telemetry: Option<Arc<DpiTelemetryLog>>,
        strategy_label: String,
        logs: Arc<LogBuffer>,
    ) -> Self {
        Self {
            cfg,
            vps_ip,
            lists,
            routes,
            ip_cache,
            on_raw_fail,
            telemetry,
            strategy_label,
            logs,
            state: Mutex::new(AutoLearnState {
                pending: HashMap::new(),
                active: HashMap::new(),
                excluded: HashSet::new(),
                failures: HashMap::new(),
                telemetry_throttle: HashMap::new(),
            }),
        }
    }

    fn is_eligible(&self, domain: &str) -> bool {
        if !self.cfg.enabled {
            return false;
        }
        let domain = learn_domain_name(domain);
        zguard_core::lists::is_auto_eligible(&domain, &self.lists.snapshot(), None)
    }

    fn resolve_target(&self, remote_ip: Ipv4Addr) -> Option<FlowTarget> {
        if is_unsafe_ip(self.vps_ip, remote_ip) {
            return None;
        }
        if let Some(domain) = self.ip_cache.as_ref().and_then(|c| c.lookup(remote_ip)) {
            let domain = learn_domain_name(&domain);
            if !self.is_eligible(&domain) {
                return None;
            }
            return Some(FlowTarget::Domain(domain));
        }
        if self.lists.snapshot().has_auto_ip(remote_ip) {
            return None;
        }
        Some(FlowTarget::RawIp)
    }

    fn on_syn(&self, key: FlowKey, seq: u32) {
        if !self.cfg.enabled {
            return;
        }
        let Some(target) = self.resolve_target(key.remote_ip) else {
            return;
        };
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.excluded.remove(&key);
        if let Some(prev) = st.pending.get(&key) {
            if prev.syn_seq == Some(seq) {
                if prev.started.elapsed() >= Duration::from_millis(250) {
                    let target = prev.target.clone();
                    let delay_ms = prev.started.elapsed().as_millis();
                    st.pending.remove(&key);
                    drop(st);
                    self.record_target_failure(
                        target,
                        key,
                        &format!("SYN retransmit (+{delay_ms}ms)"),
                    );
                }
                return;
            }
        }
        if st.pending.len() > 2048 {
            st.pending.clear();
        }
        st.pending.insert(
            key,
            PendingFlow {
                target,
                started: Instant::now(),
                syn_seq: Some(seq),
                hello_seq: None,
            },
        );
    }

    fn on_client_hello(&self, key: FlowKey, domain: &str, seq: u32) {
        let domain = learn_domain_name(domain);
        if !self.is_eligible(&domain) {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.pending.remove(&key);
            st.active.remove(&key);
            if st.excluded.len() > 4096 {
                st.excluded.clear();
            }
            st.excluded.insert(key);
            return;
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.excluded.remove(&key);
        if let Some(prev) = st.pending.get_mut(&key) {
            if prev.hello_seq == Some(seq) {
                if prev.started.elapsed() >= Duration::from_millis(250) {
                    let delay_ms = prev.started.elapsed().as_millis();
                    st.pending.remove(&key);
                    drop(st);
                    self.record_failure(
                        &domain,
                        key.remote_ip,
                        &format!("TLS retransmit (+{delay_ms}ms)"),
                    );
                }
                return;
            }
            prev.target = FlowTarget::Domain(domain);
            prev.hello_seq = Some(seq);
            prev.started = Instant::now();
            return;
        }
        if st.pending.len() > 2048 {
            st.pending.clear();
        }
        st.pending.insert(
            key,
            PendingFlow {
                target: FlowTarget::Domain(domain),
                started: Instant::now(),
                syn_seq: None,
                hello_seq: Some(seq),
            },
        );
    }

    fn on_tls_retransmit(&self, key: FlowKey, seq: u32) {
        if !self.cfg.enabled {
            return;
        }
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.excluded.contains(&key) {
            return;
        }
        let Some(prev) = st.pending.get(&key) else {
            return;
        };
        if prev.hello_seq == Some(seq) && prev.started.elapsed() >= Duration::from_millis(250) {
            let target = prev.target.clone();
            let delay_ms = prev.started.elapsed().as_millis();
            drop(st);
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.pending.remove(&key);
            drop(st);
            self.record_target_failure(target, key, &format!("TLS retransmit (+{delay_ms}ms)"));
        }
    }

    fn on_non_tls_payload(&self, key: FlowKey, seq: u32) {
        if !self.cfg.enabled {
            return;
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.excluded.contains(&key) {
            return;
        }
        if let Some(prev) = st.pending.get(&key) {
            if prev.hello_seq == Some(seq) {
                if prev.started.elapsed() >= Duration::from_millis(250) {
                    let target = prev.target.clone();
                    let delay_ms = prev.started.elapsed().as_millis();
                    st.pending.remove(&key);
                    drop(st);
                    self.record_target_failure(target, key, &format!("retransmit (+{delay_ms}ms)"));
                }
                return;
            }
        }
        if let Some(target) = self.resolve_target(key.remote_ip) {
            if st.pending.len() > 2048 {
                st.pending.clear();
            }
            st.pending.insert(
                key,
                PendingFlow {
                    target,
                    started: Instant::now(),
                    syn_seq: None,
                    hello_seq: Some(seq),
                },
            );
        }
    }

    fn on_established_and_track(&self, key: FlowKey, seq: u32, payload_len: usize, is_close: bool) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let pending_target = st.pending.remove(&key).map(|p| p.target);
        if is_close {
            st.active.remove(&key);
            st.excluded.remove(&key);
            return;
        }
        if st.excluded.contains(&key) {
            return;
        }
        if let Some(flow) = st.active.get_mut(&key) {
            let now = Instant::now();
            if flow.started.elapsed() <= Duration::from_secs(15)
                && seq == flow.last_outbound_seq
                && payload_len == flow.last_outbound_len
                && payload_len >= 64
            {
                if flow.last_seen.elapsed() >= Duration::from_millis(250)
                    && flow
                        .last_retransmit
                        .is_none_or(|t| t.elapsed() >= Duration::from_millis(250))
                {
                    flow.retransmit_count = flow.retransmit_count.saturating_add(1);
                    flow.last_retransmit = Some(now);
                    if flow.retransmit_count >= 3 {
                        let target = flow.target.clone();
                        st.active.remove(&key);
                        drop(st);
                        self.record_target_failure(target, key, "обрыв передачи данных");
                    }
                }
            } else if seq != flow.last_outbound_seq {
                flow.last_outbound_seq = seq;
                flow.last_outbound_len = payload_len;
                flow.retransmit_count = 0;
                flow.last_retransmit = None;
                flow.last_seen = now;
            }
            return;
        }
        if let Some(target) = pending_target.or_else(|| self.resolve_target(key.remote_ip)) {
            if st.active.len() > 2048 {
                st.active.clear();
            }
            let now = Instant::now();
            st.active.insert(
                key,
                ActiveFlow {
                    target,
                    started: now,
                    last_seen: now,
                    last_outbound_seq: seq,
                    last_outbound_len: payload_len,
                    retransmit_count: 0,
                    last_retransmit: None,
                },
            );
        }
    }

    fn on_close(&self, key: FlowKey) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.pending.remove(&key);
        st.active.remove(&key);
        st.excluded.remove(&key);
    }

    fn on_inbound_rst(&self, key: FlowKey) {
        if !self.cfg.enabled {
            return;
        }
        let found = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.excluded.remove(&key) {
                st.pending.remove(&key);
                st.active.remove(&key);
                return;
            }
            if let Some(pending) = st
                .pending
                .remove(&key)
                .filter(|f| f.started.elapsed() <= Duration::from_secs(10))
            {
                let delay_ms = pending.started.elapsed().as_millis();
                Some((pending.target, delay_ms))
            } else if let Some(active) = st.active.remove(&key) {
                let ok = active.last_seen.elapsed() <= Duration::from_secs(4)
                    && (active.started.elapsed() <= Duration::from_secs(12)
                        || active.retransmit_count >= 1);
                ok.then(|| (active.target, active.started.elapsed().as_millis()))
            } else {
                None
            }
        };
        if let Some((target, delay_ms)) = found {
            self.record_target_failure(target, key, &format!("TCP RST (+{delay_ms}ms)"));
        }
    }

    fn sweep_stalls(&self) {
        if !self.cfg.enabled {
            return;
        }
        let stall_dur = Duration::from_secs(self.cfg.stall_timeout_secs.max(2));
        let mut stalled = Vec::new();
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let keys: Vec<FlowKey> = st
                .pending
                .iter()
                .filter_map(|(k, v)| (v.started.elapsed() >= stall_dur).then_some(*k))
                .collect();
            for k in keys {
                if let Some(v) = st.pending.remove(&k) {
                    let delay_ms = v.started.elapsed().as_millis();
                    stalled.push((v.target, k, delay_ms));
                }
            }
            st.active
                .retain(|_, flow| flow.last_seen.elapsed() <= Duration::from_secs(120));
            let window = Duration::from_secs(self.cfg.fail_time_secs.max(10));
            st.failures.retain(|_, list| {
                list.retain(|t| t.elapsed() <= window);
                !list.is_empty()
            });
        }
        for (target, key, delay_ms) in stalled {
            self.record_target_failure(target, key, &format!("таймаут соединения (+{delay_ms}ms)"));
        }
    }

    fn record_target_failure(&self, target: FlowTarget, key: FlowKey, reason: &str) {
        let window = Duration::from_secs(self.cfg.fail_time_secs.max(10));
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.pending
                .retain(|_, flow| flow.started.elapsed() <= window);
            st.failures.retain(|_, list| {
                list.retain(|t| t.elapsed() <= window);
                !list.is_empty()
            });
        }
        match target {
            FlowTarget::Domain(domain) => self.record_failure(&domain, key.remote_ip, reason),
            FlowTarget::RawIp => self.record_raw_ip(key, reason),
        }
    }

    fn record_telemetry_event(
        &self,
        domain: &str,
        transport: &str,
        failure_reason: DpiFailureReason,
        raw_reason: &str,
    ) {
        let Some(log) = &self.telemetry else {
            return;
        };
        let key = format!("{}|{}", domain, failure_reason.as_str());
        let now = Instant::now();
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.telemetry_throttle.len() > 512 {
                st.telemetry_throttle
                    .retain(|_, t| now.saturating_duration_since(*t) < Duration::from_secs(10));
            }
            if let Some(prev) = st.telemetry_throttle.get(&key) {
                if now.saturating_duration_since(*prev) < Duration::from_secs(2) {
                    return;
                }
            }
            st.telemetry_throttle.insert(key, now);
        }
        let raw: String = raw_reason.chars().take(160).collect();
        log.record(DpiTelemetryEvent::new(
            domain,
            transport,
            self.strategy_label.clone(),
            failure_reason,
            raw,
        ));
    }

    fn record_failure(&self, domain: &str, remote_ip: Ipv4Addr, reason: &str) {
        let domain = learn_domain_name(domain);
        let domain = domain.as_str();
        if !self.is_eligible(domain) {
            return;
        }
        let (failure_reason, transport) = classify_dpi_failure(reason);
        if failure_reason != DpiFailureReason::Unknown {
            self.record_telemetry_event(domain, transport, failure_reason, reason);
        }
        let window = Duration::from_secs(self.cfg.fail_time_secs.max(10));
        let threshold = self.cfg.fail_threshold.max(1) as usize;
        let now = Instant::now();
        let reached = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let list = st.failures.entry(domain.to_string()).or_default();
            list.retain(|t| now.saturating_duration_since(*t) <= window);
            list.push(now);
            let hit = list.len() >= threshold;
            if hit {
                st.failures.remove(domain);
            }
            hit
        };
        if !reached {
            return;
        }
        if self.lists.append_auto(domain).unwrap_or(false) {
            self.logs.log(format!(
                "[AUTO] +{domain} ({reason}) → autohostlist.txt (WireGuard)"
            ));
        }
        if let Some(routes) = &self.routes {
            if !is_unsafe_ip(self.vps_ip, remote_ip) {
                routes.add_route(remote_ip, 32, &format!("auto:{domain}"));
            }
        }
    }

    fn record_raw_ip(&self, flow: FlowKey, reason: &str) {
        if !self.cfg.enabled
            || is_unsafe_ip(self.vps_ip, flow.remote_ip)
            || self.lists.snapshot().has_auto_ip(flow.remote_ip)
        {
            return;
        }
        let key = format!("ip:{}", flow.remote_ip);
        let window = Duration::from_secs(self.cfg.fail_time_secs.max(10));
        let threshold = self.cfg.fail_threshold.max(1) as usize;
        let now = Instant::now();
        let reached = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let list = st.failures.entry(key.clone()).or_default();
            list.retain(|t| now.saturating_duration_since(*t) <= window);
            list.push(now);
            let hit = list.len() >= threshold;
            if hit {
                st.failures.remove(&key);
            }
            hit
        };
        if !reached {
            return;
        }
        if self.lists.append_auto_ip(flow.remote_ip).unwrap_or(false) {
            self.logs.log(format!(
                "[AUTO] +{} ({reason}) → autohostlist.txt (WireGuard)",
                flow.remote_ip
            ));
        }
        if let Some(routes) = &self.routes {
            routes.add_route(flow.remote_ip, 32, "auto-ip");
        }
        if let Some(hook) = &self.on_raw_fail {
            hook(flow.local_port, flow.remote_ip, flow.remote_port, reason);
        }
    }
}

fn classify_dpi_failure(reason: &str) -> (DpiFailureReason, &'static str) {
    let lower = reason.to_ascii_lowercase();
    if lower.contains("quic") {
        (DpiFailureReason::QuicDisconnect, "quic")
    } else if lower.contains("rst") {
        (DpiFailureReason::TcpRstFromCensor, "tcp")
    } else if lower.contains("обрыв передачи") || lower.contains("16kb") {
        (DpiFailureReason::ThrottlingAfter16kb, "tcp")
    } else if lower.contains("retransmit") || lower.contains("таймаут") {
        (DpiFailureReason::TimeoutAfterClientHello, "tcp")
    } else {
        (DpiFailureReason::Unknown, "tcp")
    }
}

pub struct DpiEngine {
    divert: Arc<Divert>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
    monitor: Option<JoinHandle<()>>,
}

struct WorkerCtx {
    divert: Arc<Divert>,
    strategy: DpiStrategy,
    list_store: Arc<ListStore>,
    ip_cache: Option<Arc<DnsIpCache>>,
    auto: Arc<AutoLearn>,
    telemetry: Option<Arc<DpiTelemetryLog>>,
    strategy_label: String,
    logs: Arc<LogBuffer>,
    seen: HashSet<String>,
    hello_frags: HashMap<FlowKey, HelloFrag>,
    udp_flows: HashMap<FlowKey, UdpFlowState>,
}

impl DpiEngine {
    pub fn start(config: DpiConfig, logs: Arc<LogBuffer>) -> Result<Self> {
        ensure_driver().context("install WinDivert driver file")?;
        let strategy = if config.strategy_text.trim().is_empty() {
            DpiStrategy::default()
        } else {
            DpiStrategy::parse(&config.strategy_text).map_err(|e| anyhow!("DPI config: {e}"))?
        };
        for w in &strategy.warnings {
            logs.log(format!("[DPI] {w}"));
        }
        let list_store = match config.list_store.clone() {
            Some(store) => store,
            None => Arc::new(ListStore::new(&config.lists_dir)?),
        };
        let snap = list_store.snapshot();
        let filter = build_filter(&config, &strategy);
        logs.log(format!("[DPI] WinDivert filter: {filter}"));
        logs.log(format!("[DPI] стратегия: {}", strategy.summary()));
        logs.log(format!(
            "[DPI] списки: direct={} vpn={} auto={}",
            snap.direct.len(),
            snap.vpn.len(),
            snap.auto.len()
        ));

        let strategy_label = if config.current_strategy_label.trim().is_empty() {
            strategy.summary()
        } else {
            config.current_strategy_label.trim().to_string()
        };
        let auto = Arc::new(AutoLearn::new(
            strategy.autohostlist.clone(),
            config.vps_ip,
            list_store.clone(),
            config.routes.clone(),
            config.ip_cache.clone(),
            config.on_raw_fail.clone(),
            config.telemetry.clone(),
            strategy_label.clone(),
            logs.clone(),
        ));
        let divert = Arc::new(Divert::open(&filter)?);
        let stop = Arc::new(AtomicBool::new(false));
        let mut ctx = WorkerCtx {
            divert: divert.clone(),
            strategy,
            list_store,
            ip_cache: config.ip_cache.clone(),
            auto: auto.clone(),
            telemetry: config.telemetry.clone(),
            strategy_label,
            logs: logs.clone(),
            seen: HashSet::new(),
            hello_frags: HashMap::new(),
            udp_flows: HashMap::new(),
        };

        let worker_stop = stop.clone();
        let worker = std::thread::Builder::new()
            .name("zguard-dpi".to_string())
            .spawn(move || {
                let mut buffer = vec![0u8; MAX_PACKET];
                while !worker_stop.load(Ordering::Relaxed) {
                    match ctx.divert.recv(&mut buffer) {
                        Ok((length, address)) => {
                            if let Err(error) =
                                handle_packet(&mut ctx, &buffer[..length as usize], &address)
                            {
                                ctx.logs.log(format!("[DPI] packet error: {error:#}"));
                            }
                        }
                        Err(error) => {
                            if !worker_stop.load(Ordering::Relaxed) {
                                ctx.logs.log(format!("[DPI] recv stopped: {error}"));
                            }
                            break;
                        }
                    }
                }
            })
            .context("spawn DPI thread")?;

        let mon_stop = stop.clone();
        let monitor = std::thread::Builder::new()
            .name("zguard-dpi-auto".to_string())
            .spawn(move || {
                while !mon_stop.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_secs(1));
                    if !mon_stop.load(Ordering::Relaxed) {
                        auto.sweep_stalls();
                    }
                }
            })
            .context("spawn DPI autohostlist monitor")?;

        Ok(Self {
            divert,
            stop,
            worker: Some(worker),
            monitor: Some(monitor),
        })
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.divert.shutdown();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        if let Some(monitor) = self.monitor.take() {
            let _ = monitor.join();
        }
    }
}

impl Drop for DpiEngine {
    fn drop(&mut self) {
        self.stop();
    }
}

fn collect_tcp_port_ranges(rules: &[TcpRule]) -> Vec<(u16, u16)> {
    let mut ranges = Vec::new();
    for rule in rules {
        if rule.port_ranges.is_empty() {
            if !ranges.contains(&(443, 443)) {
                ranges.push((443, 443));
            }
        } else {
            for &r in &rule.port_ranges {
                if !ranges.contains(&r) {
                    ranges.push(r);
                }
            }
        }
    }
    if ranges.is_empty() {
        ranges.push((443, 443));
    }
    ranges
}

fn is_tracked_tcp_port(rules: &[TcpRule], port: u16) -> bool {
    collect_tcp_port_ranges(rules)
        .into_iter()
        .any(|(a, b)| port >= a && port <= b)
}

fn build_filter(config: &DpiConfig, strategy: &DpiStrategy) -> String {
    let tcp_ranges = collect_tcp_port_ranges(&strategy.tcp_rules);
    let mut out_terms = Vec::new();
    let mut in_tcp_terms = Vec::new();
    for (start, end) in tcp_ranges {
        if start == end {
            out_terms.push(format!("tcp.DstPort == {start}"));
            in_tcp_terms.push(format!("tcp.SrcPort == {start}"));
        } else {
            out_terms.push(format!("(tcp.DstPort >= {start} and tcp.DstPort <= {end})"));
            in_tcp_terms.push(format!("(tcp.SrcPort >= {start} and tcp.SrcPort <= {end})"));
        }
    }
    for rule in &strategy.udp_rules {
        let len_guard = match rule.payload_kind {
            UdpFakeKind::QuicInitial => "ip.Length >= 1228",
            UdpFakeKind::DiscordStun => "ip.Length <= 284",
        };
        let mut range_terms = Vec::new();
        for &(start, end) in &rule.port_ranges {
            if start == end {
                range_terms.push(format!("udp.DstPort == {start}"));
            } else {
                range_terms.push(format!("(udp.DstPort >= {start} and udp.DstPort <= {end})"));
            }
        }
        if !range_terms.is_empty() {
            let ports = if range_terms.len() == 1 {
                range_terms.remove(0)
            } else {
                format!("({})", range_terms.join(" or "))
            };
            out_terms.push(format!("({ports} and {len_guard})"));
        }
    }
    if strategy.udp_rules.is_empty() {
        out_terms.push("(udp.DstPort == 443 and ip.Length >= 1228)".to_string());
        out_terms.push(
            "(((udp.DstPort >= 19294 and udp.DstPort <= 19344) or (udp.DstPort >= 50000 and udp.DstPort <= 65535)) and ip.Length <= 284)"
                .to_string(),
        );
    }
    let out_expr = out_terms.join(" or ");
    let in_tcp_expr = in_tcp_terms.join(" or ");
    format!(
        "(ifIdx != {wg} and subIfIdx = 0 and ip.DstAddr != {vps} and ip.SrcAddr != {vps} \
         and ((outbound and ({out_expr})) or (inbound and tcp.Rst and ({in_tcp_expr}))))",
        wg = config.wg_if_index,
        vps = config.vps_ip,
    )
}

fn handle_packet(ctx: &mut WorkerCtx, data: &[u8], address: &WINDIVERT_ADDRESS) -> Result<()> {
    let Some(ip) = parse_ipv4(data) else {
        return send_original(&ctx.divert, data, address);
    };
    match ip.protocol {
        6 => handle_tcp(ctx, data, address, &ip),
        17 => handle_udp(ctx, data, address, &ip),
        _ => send_original(&ctx.divert, data, address),
    }
}

fn handle_tcp(
    ctx: &mut WorkerCtx,
    data: &[u8],
    address: &WINDIVERT_ADDRESS,
    ip: &Ipv4View,
) -> Result<()> {
    let Some(tcp) = parse_tcp(data, ip.header_len) else {
        return send_original(&ctx.divert, data, address);
    };
    if !address.outbound()
        && is_tracked_tcp_port(&ctx.strategy.tcp_rules, ip.src_port)
        && tcp.is_rst()
    {
        let key = FlowKey {
            local_port: ip.dst_port,
            remote_ip: ip.src_ip,
            remote_port: ip.src_port,
        };
        ctx.auto.on_inbound_rst(key);
        ctx.hello_frags.remove(&key);
        return send_original(&ctx.divert, data, address);
    }
    if !address.outbound() || !is_tracked_tcp_port(&ctx.strategy.tcp_rules, ip.dst_port) {
        return send_original(&ctx.divert, data, address);
    }

    let key = FlowKey {
        local_port: ip.src_port,
        remote_ip: ip.dst_ip,
        remote_port: ip.dst_port,
    };
    if tcp.payload.is_empty() {
        if tcp.is_syn_only() {
            ctx.auto.on_syn(key, tcp.seq);
        } else if tcp.is_fin_or_rst() {
            ctx.auto.on_close(key);
            ctx.hello_frags.remove(&key);
        }
        return send_original(&ctx.divert, data, address);
    }

    let Some(hello) = ClientHello::parse(tcp.payload) else {
        if let Some((full, prev_len)) =
            try_reassemble_hello(&mut ctx.hello_frags, key, tcp.seq, tcp.payload)
        {
            ctx.auto.on_client_hello(key, &full.sni, tcp.seq);
            let Some(ref rule) = log_sni_once(ctx, ip.dst_port, &full.sni, true) else {
                return send_original(&ctx.divert, data, address);
            };
            if rule.use_fake {
                let fake_seq = tcp.seq.wrapping_add_signed(rule.fake_seq_offset);
                let fake_payload = rule
                    .custom_fake_blob
                    .as_deref()
                    .unwrap_or(assets::TLS_CLIENT_HELLO);
                for _ in 0..rule.fake_repeats.max(1) {
                    if let Some(mut fake) = build_tcp_packet(
                        data,
                        ip.header_len,
                        &tcp,
                        fake_payload,
                        fake_seq,
                        TcpFooling::from_rule(rule),
                    ) {
                        if rule.fake_badsum {
                            fake[ip.header_len + 16] ^= 0xff;
                            fake[ip.header_len + 17] ^= 0xff;
                        }
                        send_injected(&ctx.divert, address, fake)?;
                    }
                }
            }
            if let Some(order) = rule.split_order {
                let segments =
                    split_segments_at(tcp.payload, &full, prev_len, &rule.split_positions, order);
                if !segments.is_empty() {
                    for (offset, chunk) in segments {
                        if let Some(segment) = build_tcp_packet(
                            data,
                            ip.header_len,
                            &tcp,
                            chunk,
                            tcp.seq.wrapping_add(offset as u32),
                            TcpFooling::default(),
                        ) {
                            send_injected(&ctx.divert, address, segment)?;
                        }
                    }
                    return Ok(());
                }
            }
            return send_original(&ctx.divert, data, address);
        }
        if tcp.payload.first() == Some(&0x16) {
            ctx.auto.on_tls_retransmit(key, tcp.seq);
        } else if tcp.payload.first() == Some(&0x17) {
            ctx.hello_frags.remove(&key);
            ctx.auto
                .on_established_and_track(key, tcp.seq, tcp.payload.len(), tcp.is_fin_or_rst());
        } else {
            ctx.auto.on_non_tls_payload(key, tcp.seq);
        }
        return send_original(&ctx.divert, data, address);
    };

    ctx.hello_frags.remove(&key);
    ctx.auto.on_client_hello(key, &hello.sni, tcp.seq);
    let matched = log_sni_once(ctx, ip.dst_port, &hello.sni, false);
    let Some(ref rule) = matched else {
        return send_original(&ctx.divert, data, address);
    };

    if rule.use_fake {
        let fake_seq = tcp.seq.wrapping_add_signed(rule.fake_seq_offset);
        let fake_payload = rule
            .custom_fake_blob
            .as_deref()
            .unwrap_or(assets::TLS_CLIENT_HELLO);
        for _ in 0..rule.fake_repeats.max(1) {
            if let Some(mut fake) = build_tcp_packet(
                data,
                ip.header_len,
                &tcp,
                fake_payload,
                fake_seq,
                TcpFooling::from_rule(rule),
            ) {
                if rule.fake_badsum {
                    fake[ip.header_len + 16] ^= 0xff;
                    fake[ip.header_len + 17] ^= 0xff;
                }
                send_injected(&ctx.divert, address, fake)?;
            }
        }
    }

    let Some(order) = rule.split_order else {
        return send_original(&ctx.divert, data, address);
    };
    let segments = split_segments(tcp.payload, &hello, &rule.split_positions, order);
    if segments.is_empty() {
        return send_original(&ctx.divert, data, address);
    }
    for (offset, chunk) in segments {
        if let Some(segment) = build_tcp_packet(
            data,
            ip.header_len,
            &tcp,
            chunk,
            tcp.seq.wrapping_add(offset as u32),
            TcpFooling::default(),
        ) {
            send_injected(&ctx.divert, address, segment)?;
        }
    }
    Ok(())
}

fn log_sni_once(ctx: &mut WorkerCtx, dst_port: u16, sni: &str, frag: bool) -> Option<TcpRule> {
    let snap = ctx.list_store.snapshot();
    let matched = select_tcp_rule(
        &ctx.strategy.tcp_rules,
        dst_port,
        sni,
        snap.direct.matches(sni),
        snap.vpn.matches(sni),
        snap.auto.matches(sni),
    );
    if ctx.seen.insert(sni.to_string()) {
        if ctx.seen.len() > 2048 {
            ctx.seen.clear();
        }
        let tag = match (matched, frag) {
            (Some(r), true) if r.use_fake => "fake+split (frag)",
            (Some(_), true) => "split (frag)",
            (None, true) => "pass (frag)",
            (Some(r), false) if r.use_fake => "fake+split",
            (Some(_), false) => "split",
            (None, false) => "pass",
        };
        ctx.logs.log(format!("[DPI] tls {sni} -> {tag}"));
    }
    matched.cloned()
}

fn try_reassemble_hello(
    frags: &mut HashMap<FlowKey, HelloFrag>,
    key: FlowKey,
    seq: u32,
    payload: &[u8],
) -> Option<(ClientHello, usize)> {
    let now = Instant::now();
    if payload.starts_with(&[0x16, 0x03]) {
        if frags.len() > 512 {
            frags.retain(|_, f| f.updated.elapsed() < Duration::from_secs(5));
        }
        frags.insert(
            key,
            HelloFrag {
                buf: payload.to_vec(),
                base_seq: seq,
                updated: now,
            },
        );
        return None;
    }
    let frag = frags.get_mut(&key)?;
    if seq == frag.base_seq.wrapping_add(frag.buf.len() as u32)
        && frag.buf.len() + payload.len() <= 4096
    {
        let prev_len = frag.buf.len();
        frag.buf.extend_from_slice(payload);
        frag.updated = now;
        if let Some(parsed) = ClientHello::parse(&frag.buf) {
            frags.remove(&key);
            return Some((parsed, prev_len));
        }
    }
    None
}

fn select_tcp_rule<'a>(
    rules: &'a [TcpRule],
    dst_port: u16,
    sni: &str,
    is_direct: bool,
    is_vpn: bool,
    is_auto: bool,
) -> Option<&'a TcpRule> {
    if is_vpn {
        return None;
    }
    let sni_lower = sni.to_ascii_lowercase();
    for rule in rules {
        if !rule.port_ranges.is_empty()
            && !rule
                .port_ranges
                .iter()
                .any(|&(a, b)| dst_port >= a && dst_port <= b)
        {
            continue;
        }
        if rule.exclude_direct && is_direct {
            continue;
        }
        if rule.exclude_vpn && is_vpn {
            continue;
        }
        if !rule.exclude_domains.is_empty()
            && rule.exclude_domains.iter().any(|d| sni_lower.contains(d))
        {
            continue;
        }
        if !rule.include_domains.is_empty()
            && !rule.include_domains.iter().any(|d| sni_lower.contains(d))
        {
            continue;
        }
        if rule.match_direct && is_direct {
            return Some(rule);
        }
        if rule.match_auto && is_auto {
            return Some(rule);
        }
        if !rule.match_direct && !rule.match_auto {
            return Some(rule);
        }
    }
    None
}

fn is_quic_initial(p: &[u8]) -> bool {
    p.len() >= 1200 && (p[0] & 0x80) != 0 && p[1..5] != [0, 0, 0, 0]
}

fn is_discord_or_stun(p: &[u8]) -> bool {
    let is_disc = p.len() == 74 && p[0] == 0x00 && p[1] == 0x01 && p[2] == 0x00 && p[3] == 0x46;
    let is_stun = p.len() >= 20
        && p.len() <= 256
        && p[4..8] == [0x21, 0x12, 0xa4, 0x42]
        && (p[0] & 0xc0) == 0;
    is_disc || is_stun
}

fn handle_udp(
    ctx: &mut WorkerCtx,
    data: &[u8],
    address: &WINDIVERT_ADDRESS,
    ip: &Ipv4View,
) -> Result<()> {
    if !address.outbound() || data.len() < ip.header_len + 8 {
        return send_original(&ctx.divert, data, address);
    }

    let udp_payload = &data[ip.header_len + 8..];
    let mut matched_rule = None;
    for rule in &ctx.strategy.udp_rules {
        if !rule
            .port_ranges
            .iter()
            .any(|&(a, b)| ip.dst_port >= a && ip.dst_port <= b)
        {
            continue;
        }
        if !rule.exclude_domains.is_empty() {
            if let Some(dom) = ctx.ip_cache.as_ref().and_then(|c| c.lookup(ip.dst_ip)) {
                let dom_lower = dom.to_ascii_lowercase();
                if rule.exclude_domains.iter().any(|d| dom_lower.contains(d)) {
                    continue;
                }
            }
        }
        if !rule.include_domains.is_empty() {
            let Some(dom) = ctx.ip_cache.as_ref().and_then(|c| c.lookup(ip.dst_ip)) else {
                continue;
            };
            let dom_lower = dom.to_ascii_lowercase();
            if !rule.include_domains.iter().any(|d| dom_lower.contains(d)) {
                continue;
            }
        }
        matched_rule = Some(rule);
        break;
    }
    let Some(rule) = matched_rule else {
        return send_original(&ctx.divert, data, address);
    };

    let should_inject = match rule.payload_kind {
        UdpFakeKind::QuicInitial => {
            if !is_quic_initial(udp_payload) {
                false
            } else if let Some(dom) = ctx.ip_cache.as_ref().and_then(|c| c.lookup(ip.dst_ip)) {
                let snap = ctx.list_store.snapshot();
                !snap.vpn.matches(&dom) && !snap.auto.matches(&dom)
            } else {
                true
            }
        }
        UdpFakeKind::DiscordStun => is_discord_or_stun(udp_payload),
    };
    if !should_inject {
        return send_original(&ctx.divert, data, address);
    }

    if let Some(limit) = rule.out_limit {
        let key = FlowKey {
            local_port: ip.src_port,
            remote_ip: ip.dst_ip,
            remote_port: ip.dst_port,
        };
        if ctx.udp_flows.len() > 2048 {
            ctx.udp_flows
                .retain(|_, f| f.last_seen.elapsed() < Duration::from_secs(60));
        }
        let now = Instant::now();
        let flow = ctx.udp_flows.entry(key).or_insert(UdpFlowState {
            out_packets: 0,
            last_inject: None,
            last_seen: now,
        });
        if flow
            .last_inject
            .is_some_and(|t| t.elapsed() >= Duration::from_secs(15))
        {
            flow.out_packets = 0;
        }
        flow.out_packets = flow.out_packets.saturating_add(1);
        flow.last_seen = now;
        if flow.out_packets > u32::from(limit) {
            if flow.out_packets == u32::from(limit).saturating_add(1) {
                if let Some(log) = &ctx.telemetry {
                    let domain = ctx
                        .ip_cache
                        .as_ref()
                        .and_then(|c| c.lookup(ip.dst_ip))
                        .unwrap_or_else(|| ip.dst_ip.to_string());
                    let raw = format!("QUIC retries > {limit} (udp :{})", ip.dst_port);
                    log.record(DpiTelemetryEvent::new(
                        domain,
                        "quic",
                        ctx.strategy_label.clone(),
                        DpiFailureReason::QuicDisconnect,
                        raw,
                    ));
                }
            }
            return send_original(&ctx.divert, data, address);
        }
        flow.last_inject = Some(now);
    }

    let fake_payload = rule.custom_fake_blob.as_deref().unwrap_or({
        match rule.fake_blob {
            UdpFakeBlob::QuicInitial => assets::QUIC_INITIAL,
            UdpFakeBlob::DiscordDiscovery => assets::DISCORD_DISCOVERY,
            UdpFakeBlob::Stun => assets::STUN,
        }
    });
    for _ in 0..rule.repeats.max(1) {
        if let Some(mut fake) = build_udp_packet(data, ip, fake_payload) {
            if rule.badsum {
                fake[ip.header_len + 6] ^= 0xff;
                fake[ip.header_len + 7] ^= 0xff;
            }
            send_injected(&ctx.divert, address, fake)?;
        }
    }
    send_original(&ctx.divert, data, address)
}

fn send_original(divert: &Divert, data: &[u8], address: &WINDIVERT_ADDRESS) -> Result<()> {
    let mut injected = *address;
    injected.set_impostor(true);
    divert.send(data, &injected).map_err(Into::into)
}

fn send_injected(divert: &Divert, address: &WINDIVERT_ADDRESS, data: Vec<u8>) -> Result<()> {
    let mut injected = *address;
    injected.set_impostor(true);
    divert.send(&data, &injected).map_err(Into::into)
}

#[derive(Clone, Copy, Default)]
struct TcpFooling {
    md5: bool,
    ttl: Option<u8>,
    ts_offset: Option<i32>,
}

impl TcpFooling {
    fn from_rule(rule: &TcpRule) -> Self {
        Self {
            md5: rule.fake_md5,
            ttl: rule.fake_ttl,
            ts_offset: rule.fake_ts_offset,
        }
    }
}

fn build_tcp_packet(
    original: &[u8],
    ip_header_len: usize,
    tcp: &TcpView<'_>,
    payload: &[u8],
    seq: u32,
    fooling: TcpFooling,
) -> Option<Vec<u8>> {
    if original.len() < ip_header_len + 20 {
        return None;
    }
    let mut options = original[ip_header_len + 20..ip_header_len + tcp.header_len].to_vec();
    let mut ts_patched = false;
    if let Some(ts_delta) = fooling.ts_offset {
        let mut i = 0usize;
        while i < options.len() {
            match options[i] {
                0 => break,
                1 => i += 1,
                8 if i + 10 <= options.len() && options[i + 1] == 10 => {
                    let ts_val = u32::from_be_bytes([
                        options[i + 2],
                        options[i + 3],
                        options[i + 4],
                        options[i + 5],
                    ]);
                    let patched = ts_val.wrapping_add_signed(ts_delta);
                    options[i + 2..i + 6].copy_from_slice(&patched.to_be_bytes());
                    ts_patched = true;
                    break;
                }
                _ => {
                    if i + 1 >= options.len() {
                        break;
                    }
                    let opt_len = usize::from(options[i + 1]);
                    if opt_len < 2 || i + opt_len > options.len() {
                        break;
                    }
                    i += opt_len;
                }
            }
        }
    }
    let effective_seq = if fooling.ts_offset.is_some()
        && !ts_patched
        && !fooling.md5
        && fooling.ttl.is_none()
        && seq == tcp.seq
    {
        seq.wrapping_add_signed(-10_000)
    } else {
        seq
    };
    if fooling.md5 {
        options.extend_from_slice(&[19, 18]);
        options.extend_from_slice(&random_bytes());
        while !(20 + options.len()).is_multiple_of(4) {
            options.push(1);
        }
    }
    let tcp_header_len = 20 + options.len();
    if tcp_header_len > 60 {
        return None;
    }
    let total_len = ip_header_len + tcp_header_len + payload.len();
    if total_len > u16::MAX as usize {
        return None;
    }
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&original[..ip_header_len]);
    out.extend_from_slice(&original[ip_header_len..ip_header_len + 20]);
    out.extend_from_slice(&options);
    out.extend_from_slice(payload);
    if let Some(ttl) = fooling.ttl {
        out[8] = ttl;
    }
    out[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    out[ip_header_len + 4..ip_header_len + 8].copy_from_slice(&effective_seq.to_be_bytes());
    out[ip_header_len + 12] = ((tcp_header_len / 4) as u8) << 4 | (out[ip_header_len + 12] & 0x0f);
    out[ip_header_len + 16..ip_header_len + 18].copy_from_slice(&[0, 0]);
    fix_ipv4_checksums(&mut out);
    Some(out)
}

fn build_udp_packet(original: &[u8], ip: &Ipv4View, payload: &[u8]) -> Option<Vec<u8>> {
    let udp_offset = ip.header_len;
    if original.len() < udp_offset + 8 {
        return None;
    }
    let total_len = udp_offset + 8 + payload.len();
    if total_len > u16::MAX as usize {
        return None;
    }
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&original[..udp_offset]);
    out.extend_from_slice(&original[udp_offset..udp_offset + 8]);
    out.extend_from_slice(payload);
    out[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    out[udp_offset + 4..udp_offset + 6]
        .copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    out[udp_offset + 6..udp_offset + 8].copy_from_slice(&[0, 0]);
    fix_ipv4_checksums(&mut out);
    Some(out)
}

fn split_segments<'a>(
    payload: &'a [u8],
    hello: &ClientHello,
    positions: &[SplitPos],
    order: SplitOrder,
) -> Vec<(usize, &'a [u8])> {
    split_segments_at(payload, hello, 0, positions, order)
}

fn split_segments_at<'a>(
    payload: &'a [u8],
    hello: &ClientHello,
    base_offset: usize,
    positions: &[SplitPos],
    order: SplitOrder,
) -> Vec<(usize, &'a [u8])> {
    let mut boundaries = vec![0usize];
    for pos in positions {
        let abs_offset = match *pos {
            SplitPos::Byte(n) => n,
            SplitPos::Sni => hello.sni_offset.saturating_add(1),
            SplitPos::SniEnd => hello.sni_offset.saturating_add(hello.sni.len()),
            SplitPos::Midsld => hello.midsld,
        };
        if let Some(offset) = abs_offset.checked_sub(base_offset) {
            if offset > 0 && offset < payload.len() {
                boundaries.push(offset);
            }
        }
    }
    boundaries.push(payload.len());
    boundaries.sort_unstable();
    boundaries.dedup();
    if boundaries.len() <= 2 {
        return Vec::new();
    }
    let mut segments = Vec::with_capacity(boundaries.len() - 1);
    for window in boundaries.windows(2) {
        if window[1] > window[0] {
            segments.push((window[0], &payload[window[0]..window[1]]));
        }
    }
    if order == SplitOrder::Disorder {
        segments.reverse();
    }
    segments
}

struct Ipv4View {
    header_len: usize,
    protocol: u8,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
}

fn parse_ipv4(data: &[u8]) -> Option<Ipv4View> {
    if data.len() < 20 || data[0] >> 4 != 4 {
        return None;
    }
    let header_len = usize::from(data[0] & 0x0f) * 4;
    if header_len < 20 || data.len() < header_len {
        return None;
    }
    let src_ip = Ipv4Addr::new(data[12], data[13], data[14], data[15]);
    let dst_ip = Ipv4Addr::new(data[16], data[17], data[18], data[19]);
    let (src_port, dst_port) = if data[9] == 6 || data[9] == 17 {
        if data.len() < header_len + 4 {
            return None;
        }
        (
            u16::from_be_bytes([data[header_len], data[header_len + 1]]),
            u16::from_be_bytes([data[header_len + 2], data[header_len + 3]]),
        )
    } else {
        (0, 0)
    };
    Some(Ipv4View {
        header_len,
        protocol: data[9],
        src_ip,
        dst_ip,
        src_port,
        dst_port,
    })
}

struct TcpView<'a> {
    header_len: usize,
    seq: u32,
    flags: u8,
    payload: &'a [u8],
}

impl TcpView<'_> {
    fn is_syn_only(&self) -> bool {
        (self.flags & 0x12) == 0x02
    }
    fn is_rst(&self) -> bool {
        (self.flags & 0x04) != 0
    }
    fn is_fin_or_rst(&self) -> bool {
        (self.flags & 0x05) != 0
    }
}

fn parse_tcp(data: &[u8], ip_header_len: usize) -> Option<TcpView<'_>> {
    if data.len() < ip_header_len + 20 {
        return None;
    }
    let tcp = &data[ip_header_len..];
    let header_len = usize::from(tcp[12] >> 4) * 4;
    if header_len < 20 || tcp.len() < header_len {
        return None;
    }
    Some(TcpView {
        header_len,
        seq: u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
        flags: tcp[13],
        payload: &tcp[header_len..],
    })
}

fn random_bytes() -> [u8; 16] {
    let mut out = [0u8; 16];
    getrandom::getrandom(&mut out).expect("getrandom failed");
    out
}

fn ensure_driver() -> Result<()> {
    let exe = std::env::current_exe().context("current exe path")?;
    let dir = exe.parent().ok_or_else(|| anyhow!("no exe parent dir"))?;
    let target = dir.join("WinDivert64.sys");
    let same = std::fs::metadata(&target).is_ok_and(|m| m.len() == WINDIVERT_SYS.len() as u64)
        && std::fs::read(&target).is_ok_and(|b| b == WINDIVERT_SYS);
    if !same {
        std::fs::write(&target, WINDIVERT_SYS)
            .with_context(|| format!("write {}", target.display()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assets::TLS_CLIENT_HELLO;

    #[test]
    fn split_segments_are_reversed_for_disorder() {
        let hello = ClientHello::parse(TLS_CLIENT_HELLO).unwrap();
        let segments = split_segments(
            TLS_CLIENT_HELLO,
            &hello,
            &[SplitPos::Byte(1), SplitPos::Midsld],
            SplitOrder::Disorder,
        );
        assert_eq!(segments.len(), 3);
        assert_eq!(segments[0].0, hello.midsld);
        assert_eq!(segments[2].0, 0);
    }

    #[test]
    fn autohostlist_records_after_threshold_and_skips_cis() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("vpn-domains.txt"), "yt.example\n").unwrap();
        std::fs::write(dir.path().join("direct-dpi.txt"), "discord.media\n").unwrap();
        let store = Arc::new(ListStore::new(dir.path()).unwrap());
        let logs = Arc::new(LogBuffer::default());
        let learn = AutoLearn::new(
            AutoLearnConfig {
                enabled: true,
                fail_threshold: 2,
                fail_time_secs: 60,
                stall_timeout_secs: 5,
            },
            Ipv4Addr::new(1, 1, 1, 1),
            store.clone(),
            None,
            None,
            None,
            None,
            String::new(),
            logs,
        );
        let remote = Ipv4Addr::new(203, 0, 113, 34);
        learn.record_failure("blocked.org", remote, "RST");
        assert!(!store.snapshot().auto.matches("blocked.org"));
        learn.record_failure("blocked.org", remote, "RST");
        assert!(store.snapshot().auto.matches("blocked.org"));

        learn.record_failure("finland123.discord.media", remote, "TLS retransmit");
        learn.record_failure("finland123.discord.media", remote, "TLS retransmit");
        assert!(!store.snapshot().auto.matches("discord.media"));

        learn.record_failure("mail.ru", remote, "RST");
        learn.record_failure("mail.ru", remote, "RST");
        assert!(!store.snapshot().auto.matches("mail.ru"));
    }

    #[test]
    fn auto_learn_records_compact_telemetry_event() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("vpn-domains.txt"), "yt.example\n").unwrap();
        let store = Arc::new(ListStore::new(dir.path()).unwrap());
        let logs = Arc::new(LogBuffer::default());
        let telemetry = Arc::new(DpiTelemetryLog::new());
        let learn = AutoLearn::new(
            AutoLearnConfig {
                enabled: true,
                fail_threshold: 2,
                fail_time_secs: 60,
                stall_timeout_secs: 5,
            },
            Ipv4Addr::new(1, 1, 1, 1),
            store,
            None,
            None,
            None,
            Some(telemetry.clone()),
            "split:test".to_string(),
            logs,
        );
        learn.record_failure(
            "blocked.org",
            Ipv4Addr::new(203, 0, 113, 34),
            "TCP RST (+321ms)",
        );
        let events = telemetry.snapshot();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].failure_reason, DpiFailureReason::TcpRstFromCensor);
        assert_eq!(events[0].domain, "blocked.org");
        assert_eq!(events[0].strategy, "split:test");
        assert!(events[0].raw_reason.contains("321"));
    }
}
