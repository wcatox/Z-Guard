use std::collections::{HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::sync::{mpsc as tokio_mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use zguard_core::ai::DpiTelemetryLog;
use zguard_core::sync::CloudSync;
use zguard_core::{
    is_unsafe_ip, parse_cidr, DnsConfig, DnsMetrics, DnsProxy, ListStore, LogBuffer, RoutingMode,
    SmartMode, TransportMode,
};
use zguard_dpi::{DpiConfig, DpiEngine, DpiStrategy, DEFAULT_DPI_CONFIG_LUA, DPI_CONFIG_FILE};
use zguard_proto::{AppConfig, Profile, Transport};
use zguard_windows::tun::{detect_lan, start_tunnel_cancellable};
use zguard_windows::{flush_dns, restore_dns_or_static, set_dns, WindowsTunnel};

use super::ai_ops::ensure_dpi_config_file;
use super::probes::{ping, system32_exe};
use super::{
    extract_panel_port, lists_state_fingerprint, raw_fail_hook, safe_route_cidr, BackendEvent,
    Command, EngineState, PendingInterrupt, Status,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct TransportAttempt {
    pub(super) port: u16,
    pub(super) mode: TransportMode,
    pub(super) label: &'static str,
    pub(super) timeout: Duration,
}

pub(super) fn build_transport_attempts(profile: &Profile) -> Vec<TransportAttempt> {
    let primary_port = profile.port;
    let alt_port = profile.alt_port;
    let failover = profile.failover;
    let mut attempts = Vec::new();
    match profile.transport_kind() {
        Transport::UdpWgobfs => {
            attempts.push(TransportAttempt {
                port: primary_port,
                mode: TransportMode::UdpWgobfs,
                label: "primary UDP",
                timeout: Duration::from_millis(4_500),
            });
            if alt_port > 0 && alt_port != primary_port {
                attempts.push(TransportAttempt {
                    port: alt_port,
                    mode: TransportMode::UdpWgobfs,
                    label: "alt_port UDP",
                    timeout: Duration::from_millis(4_500),
                });
            }
            if failover {
                attempts.push(TransportAttempt {
                    port: 0,
                    mode: TransportMode::IcmpCgnat,
                    label: "ICMP/CGNAT fallback",
                    timeout: Duration::from_secs(5),
                });
            }
        }
        Transport::IcmpCgnat => {
            attempts.push(TransportAttempt {
                port: 0,
                mode: TransportMode::IcmpCgnat,
                label: "primary ICMP/CGNAT",
                timeout: if failover {
                    Duration::from_secs(8)
                } else {
                    Duration::from_secs(12)
                },
            });
            if failover {
                if primary_port > 0 {
                    attempts.push(TransportAttempt {
                        port: primary_port,
                        mode: TransportMode::UdpWgobfs,
                        label: "UDP fallback",
                        timeout: Duration::from_millis(4_500),
                    });
                }
                if alt_port > 0 && alt_port != primary_port {
                    attempts.push(TransportAttempt {
                        port: alt_port,
                        mode: TransportMode::UdpWgobfs,
                        label: "alt_port UDP fallback",
                        timeout: Duration::from_millis(4_500),
                    });
                }
            }
        }
    }
    attempts
}

pub(super) fn output_has_loopback_dns(stdout: &str) -> bool {
    stdout
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | ':'))
        .any(|tok| tok == "127.0.0.1")
}

fn is_lan_dns_loopback(lan_name: &str) -> bool {
    let mut cmd = std::process::Command::new(system32_exe("netsh.exe"));
    cmd.args([
        "interface",
        "ip",
        "show",
        "dns",
        &format!("name={lan_name}"),
    ]);
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let Ok(out) = cmd.output() else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    output_has_loopback_dns(&stdout)
}

const DNS_BACKUP_FILE: &str = "dns-backup.json";

#[derive(serde::Serialize, serde::Deserialize)]
struct DnsBackup {
    lan_name: String,
    static_dns: Vec<String>,
}

fn save_dns_backup(lists_dir: &Path, lan_name: &str, static_dns: &[String]) {
    if lan_name.is_empty() {
        return;
    }
    let backup = DnsBackup {
        lan_name: lan_name.to_string(),
        static_dns: static_dns.to_vec(),
    };
    if let Ok(json) = serde_json::to_vec(&backup) {
        let _ = crate::prefs::write_private_atomic(&lists_dir.join(DNS_BACKUP_FILE), &json);
    }
}

fn load_dns_backup(lists_dir: &Path) -> Option<DnsBackup> {
    let raw = std::fs::read_to_string(lists_dir.join(DNS_BACKUP_FILE)).ok()?;
    serde_json::from_str(&raw).ok()
}

fn clear_dns_backup(lists_dir: &Path) {
    let _ = std::fs::remove_file(lists_dir.join(DNS_BACKUP_FILE));
}

pub(super) async fn recover_stale_dns_on_startup(
    lists_dir: &Path,
    logs: &Arc<LogBuffer>,
    events: &Sender<BackendEvent>,
) {
    let dir = lists_dir.to_path_buf();
    let recovered = tokio::task::spawn_blocking(move || -> Option<Result<String, String>> {
        let backup = load_dns_backup(&dir);
        let detected_lan = detect_lan().ok().map(|(name, _, _, _)| name);
        let (lan_name, static_dns) = match (backup, detected_lan) {
            (Some(b), _) if is_lan_dns_loopback(&b.lan_name) => (b.lan_name, b.static_dns),
            (Some(b), Some(cur)) if is_lan_dns_loopback(&cur) => {
                let dns = if cur == b.lan_name {
                    b.static_dns
                } else {
                    Vec::new()
                };
                (cur, dns)
            }
            (None, Some(cur)) if is_lan_dns_loopback(&cur) => (cur, Vec::new()),
            (Some(_), _) => {
                // Keep dns-backup.json until the saved adapter is enumerated so a transient
                // startup state does not discard the user's static DNS backup.
                return None;
            }
            _ => return None,
        };
        // Leave 127.0.0.1 untouched if another local DNS service is actively listening on :53.
        if std::net::UdpSocket::bind(("127.0.0.1", 53)).is_err() {
            return None;
        }
        match restore_dns_or_static(&lan_name, &static_dns) {
            Ok(()) => {
                clear_dns_backup(&dir);
                Some(Ok(lan_name))
            }
            Err(error) => Some(Err(format!("{lan_name}: {error:#}"))),
        }
    })
    .await
    .ok()
    .flatten();

    match recovered {
        Some(Ok(lan_name)) => {
            logs.log(format!(
                "[DNS] обнаружен залипший системный DNS 127.0.0.1 на «{lan_name}» — восстановлен исходный DNS"
            ));
            let _ = events.send(BackendEvent::Notice(format!(
                "Восстановлен системный DNS ({lan_name}) после аварийного завершения"
            )));
        }
        Some(Err(error)) => {
            logs.log(format!(
                "[DNS] не удалось восстановить залипший DNS 127.0.0.1 ({error})"
            ));
        }
        None => {}
    }
}

pub(super) fn spawn_initial_ping(s: &Session, cmd_tx: &tokio_mpsc::UnboundedSender<Command>) {
    if let Some(srv) = s.ping_server {
        let pport = s.ping_port;
        let tx = cmd_tx.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(350)).await;
            let _ = tx.send(Command::PingSample(ping(Some(srv), pport).await));
        });
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn start_session_with_cancel(
    profile: Profile,
    config: AppConfig,
    lists_dir: PathBuf,
    use_vps_ai_sync: bool,
    cmd_tx: tokio_mpsc::UnboundedSender<Command>,
    logs: Arc<LogBuffer>,
    commands: &mut tokio_mpsc::UnboundedReceiver<Command>,
    deferred: &mut VecDeque<Command>,
) -> (Result<Session>, Option<PendingInterrupt>) {
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let fut = Session::start(
        profile,
        config,
        lists_dir,
        use_vps_ai_sync,
        cmd_tx,
        logs,
        cancel_rx,
    );
    tokio::pin!(fut);
    let mut interrupt: Option<PendingInterrupt> = None;
    let res = loop {
        tokio::select! {
            r = &mut fut => break r,
            maybe_cmd = commands.recv(), if interrupt.is_none() => {
                match maybe_cmd {
                    Some(Command::Disconnect) => {
                        let _ = cancel_tx.send(true);
                        interrupt = Some(PendingInterrupt::Disconnect);
                    }
                    Some(Command::Shutdown(done)) => {
                        let _ = cancel_tx.send(true);
                        interrupt = Some(PendingInterrupt::Shutdown(done));
                    }
                    Some(other) => {
                        push_deferred_cmd(deferred, other);
                    }
                    None => {
                        let _ = cancel_tx.send(true);
                        interrupt = Some(PendingInterrupt::Disconnect);
                    }
                }
            }
        }
    };
    (res, interrupt)
}

pub(super) fn push_deferred_cmd(deferred: &mut VecDeque<Command>, cmd: Command) {
    if deferred.len() < 32 {
        deferred.push_back(cmd);
        return;
    }
    if matches!(cmd, Command::PingSample(_)) {
        return;
    }
    // Preserve critical state-changing commands by evicting stale PingSample entries first.
    if let Some(pos) = deferred
        .iter()
        .position(|c| matches!(c, Command::PingSample(_)))
    {
        deferred.remove(pos);
        deferred.push_back(cmd);
    } else if deferred.len() < 128 {
        deferred.push_back(cmd);
    }
}

pub(super) fn restart_dpi(
    s: &mut Session,
    strategy_text: &str,
    lists_dir: &Path,
    cmd_tx: &tokio_mpsc::UnboundedSender<Command>,
    logs: &Arc<LogBuffer>,
    label: String,
) -> Result<()> {
    restart_dpi_with_pause(s, strategy_text, lists_dir, cmd_tx, logs, label, false)
}

pub(super) fn restart_dpi_with_pause(
    s: &mut Session,
    strategy_text: &str,
    lists_dir: &Path,
    cmd_tx: &tokio_mpsc::UnboundedSender<Command>,
    logs: &Arc<LogBuffer>,
    label: String,
    autolearn_paused: bool,
) -> Result<()> {
    if let Some(mut old) = s.dpi.take() {
        old.stop();
    }
    let engine = DpiEngine::start(
        DpiConfig {
            wg_if_index: s.tunnel.if_index,
            vps_ip: s.vps_ip,
            lists_dir: lists_dir.to_path_buf(),
            strategy_text: strategy_text.to_string(),
            list_store: Some(s.lists.clone()),
            routes: Some(s.tunnel.routes()),
            ip_cache: Some(s.ip_cache.clone()),
            on_raw_fail: Some(raw_fail_hook(cmd_tx)),
            telemetry: Some(s.telemetry.clone()),
            current_strategy_label: label,
            autolearn_paused,
        },
        logs.clone(),
    )?;
    s.dpi = Some(engine);
    Ok(())
}

pub(super) async fn detect_lan_with_retry() -> Option<(String, Ipv4Addr, u32, Option<Ipv4Addr>)> {
    for _ in 0..4 {
        if let Ok(Ok(info)) = tokio::task::spawn_blocking(detect_lan).await {
            return Some(info);
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    None
}

pub(super) struct Session {
    pub(super) tunnel: WindowsTunnel,
    pub(super) dpi: Option<DpiEngine>,
    pub(super) lists: Arc<ListStore>,
    pub(super) dns: Arc<DnsProxy>,
    pub(super) dns_config: DnsConfig,
    pub(super) ip_cache: Arc<zguard_core::DnsIpCache>,
    pub(super) telemetry: Arc<DpiTelemetryLog>,
    pub(super) dns_tasks: Vec<JoinHandle<()>>,
    pub(super) cloud: Option<JoinHandle<()>>,
    pub(super) cloud_stop: Option<watch::Sender<bool>>,
    pub(super) stop: watch::Sender<bool>,
    pub(super) routing: RoutingMode,
    pub(super) config: AppConfig,
    pub(super) lists_dir: PathBuf,
    pub(super) use_vps_ai_sync: bool,
    pub(super) lists_url: String,
    pub(super) vps_ip: Ipv4Addr,
    pub(super) app_ips_seen: HashSet<Ipv4Addr>,
    pub(super) last_auto_gen: u64,
    pub(super) last_sync_gen: u64,
    pub(super) last_lists_fingerprint: u64,
    pub(super) lan_name: String,
    pub(super) lan_gateway: Ipv4Addr,
    pub(super) lan_if_index: u32,
    pub(super) original_static_dns: Vec<String>,
    pub(super) ping_server: Option<Ipv4Addr>,
    pub(super) ping_port: Option<u16>,
    pub(super) ping_ms: Option<u64>,
    pub(super) last_ping_ok_ms: Option<u64>,
    pub(super) ping_jitter_ms: Option<u64>,
    pub(super) fail_streak: u32,
    pub(super) endpoint: String,
    pub(super) tun_ip: String,
}

impl Session {
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn start(
        profile: Profile,
        config: AppConfig,
        lists_dir: PathBuf,
        use_vps_ai_sync: bool,
        cmd_tx: tokio_mpsc::UnboundedSender<Command>,
        logs: Arc<LogBuffer>,
        cancel: watch::Receiver<bool>,
    ) -> Result<Self> {
        let routing = RoutingMode::from_config(&config.routing_mode);
        let endpoint_host = profile.endpoint.clone();

        let (tunnel, connected_port, transport_mode) =
            Self::try_connect_with_failover(&profile, routing, logs.clone(), cancel.clone())
                .await?;

        let lan_if_index = tunnel.lan_if_index;
        let original_static_dns = tunnel.original_static_dns.clone();
        let lists = match ListStore::new(&lists_dir) {
            Ok(store) => Arc::new(store),
            Err(error) => {
                tunnel.stop().await;
                return Err(error.into());
            }
        };
        let (stop, stop_rx) = watch::channel(false);

        let vps_ip = tunnel.vps_ip;

        if routing == RoutingMode::Split {
            for entry in &config.subnets {
                if let Some(net) = parse_cidr(entry) {
                    if let Some((network, prefix)) =
                        safe_route_cidr(vps_ip, net.addr(), net.prefix_len())
                    {
                        tunnel.routes().add_tun(network, prefix, "subnet");
                    }
                }
            }
            for &ip in &lists.snapshot().auto_ips {
                if !is_unsafe_ip(vps_ip, ip) {
                    tunnel.routes().add_tun(ip, 32, "auto-ip");
                }
            }
        }

        let vpn_dns = parse_dns(&profile.routing.vpn_dns)
            .unwrap_or_else(|| SocketAddr::from(([1, 1, 1, 1], 53)));
        let direct_ip = tunnel.lan_dns.unwrap_or(tunnel.lan_gateway);
        let direct_dns = SocketAddr::new(IpAddr::V4(direct_ip), 53);
        logs.log(format!("[DNS] direct={direct_dns} vpn={vpn_dns}"));

        let mut dns_config = DnsConfig::new(vpn_dns, direct_dns, vps_ip);
        dns_config.routing_mode = routing;
        dns_config.smart_dns_mode = SmartMode::from_config(&config.smart_dns_mode);
        dns_config.smart_dns =
            (!config.smart_dns.trim().is_empty()).then(|| config.smart_dns.trim().to_string());
        dns_config.tun_dns = profile
            .wg
            .server_ip
            .parse::<Ipv4Addr>()
            .ok()
            .map(|ip| SocketAddr::new(IpAddr::V4(ip), 53));

        let dns = match DnsProxy::new(
            dns_config.clone(),
            lists.clone(),
            tunnel.routes(),
            logs.clone(),
            Arc::new(DnsMetrics::default()),
        ) {
            Ok(proxy) => Arc::new(proxy),
            Err(error) => {
                tunnel.stop().await;
                return Err(error);
            }
        };
        let ip_cache = dns.ip_cache();

        let dns_addr = SocketAddr::from(([127, 0, 0, 1], 53));
        let udp_socket = match DnsProxy::bind_udp(dns_addr).await {
            Ok(socket) => socket,
            Err(error) => {
                tunnel.stop().await;
                return Err(error).context("bind local DNS UDP 127.0.0.1:53");
            }
        };
        let tcp_listener = match DnsProxy::bind_tcp(dns_addr).await {
            Ok(listener) => listener,
            Err(error) => {
                drop(udp_socket);
                tunnel.stop().await;
                return Err(error).context("bind local DNS TCP 127.0.0.1:53");
            }
        };

        let mut dns_tasks = Vec::new();
        let udp_stop = stop_rx.clone();
        let tcp_stop = stop_rx.clone();
        dns_tasks.push(tokio::spawn({
            let dns = dns.clone();
            let logs = logs.clone();
            async move {
                if let Err(error) = dns.serve_udp_socket(udp_socket, udp_stop).await {
                    logs.log(format!("[DNS] UDP stopped: {error}"));
                }
            }
        }));
        dns_tasks.push(tokio::spawn({
            let dns = dns.clone();
            let logs = logs.clone();
            async move {
                if let Err(error) = dns.serve_tcp_listener(tcp_listener, tcp_stop).await {
                    logs.log(format!("[DNS] TCP stopped: {error}"));
                }
            }
        }));

        save_dns_backup(&lists_dir, &tunnel.lan_name, &original_static_dns);
        let lan_for_dns = tunnel.lan_name.clone();
        match tokio::task::spawn_blocking(move || set_dns(&lan_for_dns, "127.0.0.1")).await {
            Ok(Ok(())) => flush_dns(),
            Ok(Err(error)) => logs.log(format!("[DNS] set system DNS failed: {error:#}")),
            Err(error) => logs.log(format!("[DNS] set system DNS task failed: {error}")),
        }

        let (cloud, cloud_stop) =
            if config.cloud_sync && !profile.routing.lists_url.trim().is_empty() {
                let (tx, rx) = watch::channel(false);
                let sync = Arc::new(
                    CloudSync::new(
                        profile.routing.lists_url.clone(),
                        lists_dir.clone(),
                        lists.clone(),
                        logs.clone(),
                    )
                    .with_dpi_default(DEFAULT_DPI_CONFIG_LUA)
                    .with_ai_sync(use_vps_ai_sync),
                );
                (
                    Some(tokio::spawn(async move { sync.run(rx).await })),
                    Some(tx),
                )
            } else {
                (None, None)
            };

        let dpi_path = lists_dir.join(DPI_CONFIG_FILE);
        let strategy_text = if dpi_path.exists() {
            std::fs::read_to_string(&dpi_path)
                .ok()
                .filter(|t| !t.trim().is_empty())
                .or_else(|| {
                    (!config.stream_a_args.trim().is_empty()).then(|| config.stream_a_args.clone())
                })
                .unwrap_or_else(|| ensure_dpi_config_file(&lists_dir))
        } else if !config.stream_a_args.trim().is_empty()
            && DpiStrategy::parse(&config.stream_a_args).is_ok()
        {
            let _ = crate::prefs::write_private_atomic(&dpi_path, config.stream_a_args.as_bytes());
            config.stream_a_args.clone()
        } else {
            ensure_dpi_config_file(&lists_dir)
        };

        let telemetry = Arc::new(DpiTelemetryLog::new());
        let strategy_label = DpiStrategy::parse(&strategy_text)
            .map(|strategy| strategy.summary())
            .unwrap_or_default();

        let dpi = if routing == RoutingMode::Split {
            match DpiEngine::start(
                DpiConfig {
                    wg_if_index: tunnel.if_index,
                    vps_ip,
                    lists_dir: lists_dir.clone(),
                    strategy_text,
                    list_store: Some(lists.clone()),
                    routes: Some(tunnel.routes()),
                    ip_cache: Some(ip_cache.clone()),
                    on_raw_fail: Some(raw_fail_hook(&cmd_tx)),
                    telemetry: Some(telemetry.clone()),
                    current_strategy_label: strategy_label,
                    autolearn_paused: false,
                },
                logs.clone(),
            ) {
                Ok(engine) => Some(engine),
                Err(error) => {
                    logs.log(format!("[DPI] Stream A disabled: {error:#}"));
                    None
                }
            }
        } else {
            None
        };

        let ping_server = profile.wg.server_ip.parse().ok();
        let ping_port = extract_panel_port(&profile.routing.lists_url);
        let ping_ms = None;
        logs.log("[ENGINE] connected");
        let lan_name = tunnel.lan_name.clone();
        let lan_gateway = tunnel.lan_gateway;
        let last_auto_gen = lists.auto_generation();
        let last_sync_gen = lists.sync_generation();
        let last_lists_fingerprint = lists_state_fingerprint(lists.dir());

        let actual_endpoint = match transport_mode {
            TransportMode::IcmpCgnat => format!("{endpoint_host} (ICMP)"),
            TransportMode::UdpWgobfs => {
                let actual_port = if connected_port == 0 {
                    profile.port
                } else {
                    connected_port
                };
                format!("{endpoint_host}:{actual_port}")
            }
        };

        Ok(Self {
            tunnel,
            dpi,
            lists,
            dns,
            dns_config,
            ip_cache,
            telemetry,
            dns_tasks,
            cloud,
            cloud_stop,
            stop,
            routing,
            lists_url: profile.routing.lists_url.clone(),
            config,
            lists_dir,
            use_vps_ai_sync,
            vps_ip,
            app_ips_seen: HashSet::new(),
            last_auto_gen,
            last_sync_gen,
            last_lists_fingerprint,
            lan_name,
            lan_gateway,
            lan_if_index,
            original_static_dns,
            ping_server,
            ping_port,
            ping_ms,
            last_ping_ok_ms: None,
            ping_jitter_ms: None,
            fail_streak: 0,
            endpoint: actual_endpoint,
            tun_ip: profile.wg.address,
        })
    }

    pub(super) fn restart_cloud(&mut self, lists_dir: &Path, logs: &Arc<LogBuffer>) {
        if let Some(stop_tx) = self.cloud_stop.take() {
            let _ = stop_tx.send(true);
        }
        if let Some(handle) = self.cloud.take() {
            handle.abort();
        }
        if self.config.cloud_sync && !self.lists_url.trim().is_empty() {
            let (tx, rx) = watch::channel(false);
            let sync = Arc::new(
                CloudSync::new(
                    self.lists_url.clone(),
                    lists_dir.to_path_buf(),
                    self.lists.clone(),
                    logs.clone(),
                )
                .with_dpi_default(DEFAULT_DPI_CONFIG_LUA)
                .with_ai_sync(self.use_vps_ai_sync),
            );
            self.cloud_stop = Some(tx);
            self.cloud = Some(tokio::spawn(async move { sync.run(rx).await }));
        }
    }

    async fn try_connect_with_failover(
        profile: &Profile,
        routing: RoutingMode,
        logs: Arc<LogBuffer>,
        cancel: watch::Receiver<bool>,
    ) -> Result<(WindowsTunnel, u16, TransportMode)> {
        let failover = profile.failover;
        let ports_to_try = build_transport_attempts(profile);

        let mut last_error = None;
        for attempt in &ports_to_try {
            if *cancel.borrow() {
                anyhow::bail!("подключение отменено");
            }
            let attempt_log = match attempt.mode {
                TransportMode::IcmpCgnat => format!("[ENGINE] trying {}", attempt.label),
                TransportMode::UdpWgobfs => {
                    format!("[ENGINE] trying {} port {}", attempt.label, attempt.port)
                }
            };
            logs.log(attempt_log);

            let port_override = match attempt.mode {
                TransportMode::IcmpCgnat => None,
                TransportMode::UdpWgobfs => Some(attempt.port),
            };
            match start_tunnel_cancellable(
                profile,
                attempt.mode,
                routing,
                logs.clone(),
                port_override,
                attempt.timeout,
                cancel.clone(),
            )
            .await
            {
                Ok(tunnel) => {
                    let connected_port = match attempt.mode {
                        TransportMode::IcmpCgnat => 0,
                        TransportMode::UdpWgobfs => attempt.port,
                    };
                    let success_msg = match attempt.mode {
                        TransportMode::IcmpCgnat => {
                            format!("[ENGINE] connected via {}", attempt.label)
                        }
                        TransportMode::UdpWgobfs => {
                            format!(
                                "[ENGINE] connected via {} port {}",
                                attempt.label, attempt.port
                            )
                        }
                    };
                    logs.log(success_msg);
                    return Ok((tunnel, connected_port, attempt.mode));
                }
                Err(error) => {
                    if *cancel.borrow() {
                        return Err(error);
                    }
                    logs.log(format!("[ENGINE] {} failed: {error:#}", attempt.label));
                    last_error = Some(error);
                }
            }
        }

        let tried = ports_to_try
            .iter()
            .map(|attempt| match attempt.mode {
                TransportMode::IcmpCgnat => attempt.label.to_string(),
                TransportMode::UdpWgobfs => format!("{} port {}", attempt.label, attempt.port),
            })
            .collect::<Vec<_>>()
            .join(", ");
        let diagnostic = if failover {
            format!(
                "Не удалось подключиться через UDP/ICMP failover. Попробовано: {tried}. Проверьте UDP-порты на VPS, поддержку UDP+ICMP/CGNAT на сервере, секрет и firewall."
            )
        } else {
            format!(
                "Не удалось подключиться. Попробовано: {tried}. Проверьте транспорт/порт на VPS, секрет и firewall."
            )
        };
        let error = last_error.unwrap_or_else(|| anyhow::anyhow!("all transport attempts failed"));
        Err(error.context(diagnostic))
    }

    pub(super) fn status(&self) -> Status {
        let auto_count = self.lists.snapshot().auto_count();
        Status {
            state: EngineState::Connected,
            ping_ms: self.ping_ms,
            stream_a: self.dpi.is_some(),
            stream_b: true,
            routes: self.tunnel.routes().count(),
            endpoint: self.endpoint.clone(),
            tun_ip: self.tun_ip.clone(),
            auto_count,
        }
    }

    pub(super) async fn stop(self) {
        let _ = self.stop.send(true);
        if let Some(cloud_stop) = self.cloud_stop {
            let _ = cloud_stop.send(true);
        }
        for mut task in self.dns_tasks {
            if timeout(Duration::from_millis(300), &mut task)
                .await
                .is_err()
            {
                task.abort();
            }
        }
        if let Some(mut task) = self.cloud {
            if timeout(Duration::from_millis(300), &mut task)
                .await
                .is_err()
            {
                task.abort();
            }
        }
        if let Some(mut dpi) = self.dpi {
            dpi.stop();
        }
        if !self.lan_name.is_empty() {
            let lan_name = self.lan_name;
            let static_dns = self.original_static_dns;
            let lists_dir = self.lists_dir;
            let _ = tokio::task::spawn_blocking(move || {
                if restore_dns_or_static(&lan_name, &static_dns).is_ok() {
                    clear_dns_backup(&lists_dir);
                }
            })
            .await;
        }
        self.tunnel.stop().await;
    }
}

fn parse_dns(value: &str) -> Option<SocketAddr> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    let addr = value.parse::<SocketAddr>().ok().or_else(|| {
        value
            .parse::<IpAddr>()
            .ok()
            .map(|ip| SocketAddr::new(ip, 53))
    })?;
    (addr.port() > 0 && !addr.ip().is_unspecified()).then_some(addr)
}
