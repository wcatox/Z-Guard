use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use zguard_core::ai::{DpiFailureReason, DpiTelemetryEvent, DpiTelemetryLog};
use zguard_core::lists::{normalize_domain, ListStore};
use zguard_core::{is_unsafe_ip, DnsIpCache, LogBuffer, RouteSink};

use super::packet::FlowKey;
use super::RawFailHook;
use crate::strategy::AutoLearnConfig;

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

pub(super) struct HelloFrag {
    pub(super) buf: Vec<u8>,
    pub(super) base_seq: u32,
    pub(super) updated: Instant,
}

pub(super) struct UdpFlowState {
    pub(super) out_packets: u32,
    pub(super) last_inject: Option<Instant>,
    pub(super) last_seen: Instant,
}

struct AutoLearnState {
    pending: HashMap<FlowKey, PendingFlow>,
    active: HashMap<FlowKey, ActiveFlow>,
    excluded: HashSet<FlowKey>,
    failures: HashMap<String, Vec<Instant>>,
    telemetry_throttle: HashMap<String, Instant>,
}

pub(super) struct AutoLearn {
    cfg: AutoLearnConfig,
    vps_ip: Ipv4Addr,
    lists: Arc<ListStore>,
    routes: Option<Arc<dyn RouteSink>>,
    ip_cache: Option<Arc<DnsIpCache>>,
    on_raw_fail: Option<RawFailHook>,
    telemetry: Option<Arc<DpiTelemetryLog>>,
    strategy_label: String,
    logs: Arc<LogBuffer>,
    paused: AtomicBool,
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
    pub(super) fn new(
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
            paused: AtomicBool::new(false),
            state: Mutex::new(AutoLearnState {
                pending: HashMap::new(),
                active: HashMap::new(),
                excluded: HashSet::new(),
                failures: HashMap::new(),
                telemetry_throttle: HashMap::new(),
            }),
        }
    }

    fn is_active(&self) -> bool {
        self.cfg.enabled && !self.paused.load(Ordering::Acquire)
    }

    pub(super) fn set_paused(&self, paused: bool) {
        self.paused.store(paused, Ordering::Release);
        if paused {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.pending.clear();
            st.active.clear();
            st.failures.clear();
        }
    }

    fn is_eligible(&self, domain: &str) -> bool {
        if !self.is_active() {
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

    pub(super) fn on_syn(&self, key: FlowKey, seq: u32) {
        if !self.is_active() {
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

    pub(super) fn on_client_hello(&self, key: FlowKey, domain: &str, seq: u32) {
        if !self.is_active() {
            return;
        }
        if is_unsafe_ip(self.vps_ip, key.remote_ip) {
            return;
        }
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

    pub(super) fn on_tls_retransmit(&self, key: FlowKey, seq: u32) {
        if !self.is_active() {
            return;
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.excluded.contains(&key) {
            return;
        }
        let Some(prev) = st.pending.get(&key) else {
            return;
        };
        if prev.hello_seq == Some(seq) && prev.started.elapsed() >= Duration::from_millis(250) {
            let target = prev.target.clone();
            let delay_ms = prev.started.elapsed().as_millis();
            st.pending.remove(&key);
            drop(st);
            self.record_target_failure(target, key, &format!("TLS retransmit (+{delay_ms}ms)"));
        }
    }

    pub(super) fn on_non_tls_payload(&self, key: FlowKey, seq: u32) {
        if !self.is_active() {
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

    pub(super) fn on_established_and_track(
        &self,
        key: FlowKey,
        seq: u32,
        payload_len: usize,
        is_close: bool,
    ) {
        if !self.is_active() {
            return;
        }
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

    pub(super) fn on_close(&self, key: FlowKey) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.pending.remove(&key);
        st.active.remove(&key);
        st.excluded.remove(&key);
    }

    pub(super) fn on_inbound_rst(&self, key: FlowKey) {
        if !self.is_active() {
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

    pub(super) fn sweep_stalls(&self) {
        if !self.is_active() {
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
        if is_unsafe_ip(self.vps_ip, remote_ip) {
            return;
        }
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
        if !self.is_active()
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

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn paused_autolearn_skips_recording() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(ListStore::new(dir.path()).unwrap());
        let logs = Arc::new(LogBuffer::default());
        let learn = AutoLearn::new(
            AutoLearnConfig {
                enabled: true,
                fail_threshold: 1,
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
        learn.set_paused(true);
        learn.record_failure("blocked.example", Ipv4Addr::new(203, 0, 113, 34), "TCP RST");
        assert!(!store.snapshot().auto.matches("blocked.example"));

        learn.set_paused(false);
        learn.record_failure("blocked.example", Ipv4Addr::new(203, 0, 113, 34), "TCP RST");
        assert!(store.snapshot().auto.matches("blocked.example"));
    }
}
