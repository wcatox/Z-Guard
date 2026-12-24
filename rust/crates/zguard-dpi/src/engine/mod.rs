mod autolearn;
mod divert;
mod packet;
mod tcp;
mod udp;

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use windivert_sys::address::WINDIVERT_ADDRESS;
use zguard_core::ai::DpiTelemetryLog;
use zguard_core::lists::ListStore;
use zguard_core::{DnsIpCache, LogBuffer, RouteSink};

use crate::strategy::{DpiStrategy, UdpFakeKind};
use autolearn::{AutoLearn, HelloFrag, UdpFlowState};
use divert::{ensure_driver, send_original, Divert};
use packet::{parse_ipv4, FlowKey};
use tcp::{collect_tcp_port_ranges, handle_tcp};
use udp::handle_udp;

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
    pub autolearn_paused: bool,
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
            autolearn_paused: false,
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

pub struct DpiEngine {
    divert: Arc<Divert>,
    auto: Arc<AutoLearn>,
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
        auto.set_paused(config.autolearn_paused);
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
        let mon_auto = auto.clone();
        let monitor = match std::thread::Builder::new()
            .name("zguard-dpi-auto".to_string())
            .spawn(move || {
                while !mon_stop.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_secs(1));
                    if !mon_stop.load(Ordering::Relaxed) {
                        mon_auto.sweep_stalls();
                    }
                }
            }) {
            Ok(m) => m,
            Err(err) => {
                stop.store(true, Ordering::Relaxed);
                divert.shutdown();
                let _ = worker.join();
                return Err(err).context("spawn DPI autohostlist monitor");
            }
        };

        Ok(Self {
            divert,
            auto,
            stop,
            worker: Some(worker),
            monitor: Some(monitor),
        })
    }

    pub fn set_autolearn_paused(&self, paused: bool) {
        self.auto.set_paused(paused);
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
            UdpFakeKind::QuicInitial => "(ip.Length >= 1228 and udp.Payload[0] >= 0xC0)",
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
    let out_expr = if out_terms.is_empty() {
        "false".to_string()
    } else {
        out_terms.join(" or ")
    };
    let in_tcp_expr = if in_tcp_terms.is_empty() {
        "false".to_string()
    } else {
        in_tcp_terms.join(" or ")
    };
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::strategy::{AutoLearnConfig, DpiConfigFormat, UdpFakeBlob, UdpFakeKind, UdpRule};

    #[test]
    fn build_filter_quic_excludes_1rtt_data() {
        let config = DpiConfig::default();
        let strategy = DpiStrategy {
            raw_zapret2: String::new(),
            format: DpiConfigFormat::Zapret2Lua,
            autohostlist: AutoLearnConfig::default(),
            tcp_rules: vec![],
            udp_rules: vec![UdpRule {
                port_ranges: vec![(443, 443)],
                repeats: 1,
                out_limit: None,
                payload_kind: UdpFakeKind::QuicInitial,
                fake_blob: UdpFakeBlob::QuicInitial,
                badsum: false,
                match_direct: true,
                match_auto: false,
                exclude_direct: false,
                exclude_vpn: false,
                include_domains: vec![],
                exclude_domains: vec![],
                custom_fake_blob: None,
            }],
            warnings: vec![],
        };
        let filter = build_filter(&config, &strategy);
        assert!(
            filter.contains("udp.Payload[0] >= 0xC0"),
            "filter must carry the QUIC long-header payload guard: {filter}"
        );
        assert!(
            filter.contains("ip.Length >= 1228"),
            "filter must keep the length guard: {filter}"
        );
    }
}
