//! WARP backend session helpers.
//!
//! Mirrors `backend/session.rs` but connects through the WARP tunnel
//! (`zguard_windows::tun::warp::start_warp_tunnel_cancellable`) instead of
//! a regular WireGuard profile. No CloudSync is used for WARP sessions.

use std::collections::{HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use serde_json::json;
use tokio::sync::{mpsc as tokio_mpsc, watch};
use zguard_core::ai::DpiTelemetryLog;
use zguard_core::warp::{candidate_endpoints, parse_warp_endpoint, WarpProfile};
use zguard_core::{
    is_unsafe_ip, parse_cidr, DnsConfig, DnsMetrics, DnsProxy, ListStore, LogBuffer, RoutingMode,
    SmartMode,
};
use zguard_dpi::{DpiConfig, DpiEngine, DpiStrategy, DPI_CONFIG_FILE};
use zguard_proto::AppConfig;
use zguard_windows::tun::warp::start_warp_tunnel_cancellable;
use zguard_windows::{flush_dns, set_dns, WindowsTunnel};

use super::ai_ops::ensure_dpi_config_file;
use super::session::Session;
use super::{
    lists_state_fingerprint, raw_fail_hook, safe_route_cidr, BackendEvent, Command,
    PendingInterrupt,
};
use crate::prefs::write_private_atomic;

const MAX_WARP_FAILOVER_ATTEMPTS: usize = 7;
const WARP_HANDSHAKE_TIMEOUT: Duration = Duration::from_millis(3_500);

const DNS_BACKUP_FILE: &str = "dns-backup.json";

pub(crate) struct WarpConnectParams {
    pub(crate) profile: WarpProfile,
    pub(crate) endpoint_override: Option<String>,
    pub(crate) routing_mode: String,
    pub(crate) vpn_dns: String,
    pub(crate) smart_dns_enabled: bool,
    pub(crate) smart_dns: String,
    pub(crate) mtu: u16,
    pub(crate) use_reserved: bool,
    pub(crate) config: AppConfig,
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn connect_warp_with_failover(
    profile: &WarpProfile,
    endpoint_override: Option<&str>,
    routing: RoutingMode,
    vpn_dns: Ipv4Addr,
    mtu: u16,
    use_reserved: bool,
    logs: Arc<LogBuffer>,
    cancel: watch::Receiver<bool>,
) -> Result<(WindowsTunnel, String)> {
    let candidates = candidate_endpoints(profile, endpoint_override);
    let candidates: Vec<String> = candidates
        .into_iter()
        .take(MAX_WARP_FAILOVER_ATTEMPTS)
        .collect();

    let mut last_error = None;
    for endpoint in &candidates {
        if *cancel.borrow() {
            return Err(anyhow!("подключение отменено"));
        }
        let (host, port) = match parse_warp_endpoint(endpoint) {
            Ok(parsed) => parsed,
            Err(err) => {
                last_error = Some(anyhow!("{err}"));
                continue;
            }
        };
        logs.log(format!(
            "[WARP] trying {host}:{port} (reserved={use_reserved})"
        ));
        match start_warp_tunnel_cancellable(
            profile,
            &host,
            port,
            routing,
            vpn_dns,
            mtu,
            use_reserved,
            logs.clone(),
            WARP_HANDSHAKE_TIMEOUT,
            cancel.clone(),
        )
        .await
        {
            Ok(tunnel) => {
                return Ok((tunnel, format!("{host}:{port}")));
            }
            Err(error) => {
                if *cancel.borrow() {
                    return Err(error);
                }
                logs.log(format!("[WARP] {host}:{port} failed: {error:#}"));
                last_error = Some(error);
            }
        }
    }

    let tried = candidates.join(", ");
    let diagnostic = format!(
        "Не удалось подключиться к WARP. Попробовано: {tried}. Проверьте endpoints, ключи и firewall."
    );
    let error = last_error.unwrap_or_else(|| anyhow!("all WARP endpoints failed"));
    Err(error.context(diagnostic))
}

pub(super) async fn start_warp_session(
    params: WarpConnectParams,
    lists_dir: PathBuf,
    cmd_tx: tokio_mpsc::UnboundedSender<Command>,
    logs: Arc<LogBuffer>,
    cancel: watch::Receiver<bool>,
) -> Result<Session> {
    let routing = RoutingMode::from_config(&params.routing_mode);
    let vpn_dns: Ipv4Addr = params
        .vpn_dns
        .trim()
        .parse()
        .unwrap_or(Ipv4Addr::new(1, 1, 1, 1));

    let (tunnel, connected_ep) = connect_warp_with_failover(
        &params.profile,
        params.endpoint_override.as_deref(),
        routing,
        vpn_dns,
        params.mtu,
        params.use_reserved,
        logs.clone(),
        cancel.clone(),
    )
    .await?;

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
        for entry in &params.config.subnets {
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

    let direct_ip = tunnel.lan_dns.unwrap_or(tunnel.lan_gateway);
    let direct_dns = SocketAddr::new(IpAddr::V4(direct_ip), 53);
    let vpn_dns_addr = SocketAddr::new(IpAddr::V4(vpn_dns), 53);

    let mut dns_config = DnsConfig::new(vpn_dns_addr, direct_dns, vps_ip);
    dns_config.routing_mode = routing;
    dns_config.smart_dns_mode = SmartMode::from_config(&params.config.smart_dns_mode);
    dns_config.smart_dns = if params.smart_dns_enabled {
        let target = params.smart_dns.trim();
        if !target.is_empty() {
            Some(target.to_string())
        } else {
            (!params.config.smart_dns.trim().is_empty())
                .then(|| params.config.smart_dns.trim().to_string())
        }
    } else {
        None
    };
    dns_config.allow_smart_in_full = params.smart_dns_enabled && dns_config.smart_dns.is_some();
    dns_config.tun_dns = None;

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

    save_warp_dns_backup(&lists_dir, &tunnel.lan_name, &tunnel.original_static_dns);
    let lan_for_dns = tunnel.lan_name.clone();
    match tokio::task::spawn_blocking(move || set_dns(&lan_for_dns, "127.0.0.1")).await {
        Ok(Ok(())) => flush_dns(),
        Ok(Err(error)) => logs.log(format!("[DNS] set system DNS failed: {error:#}")),
        Err(error) => logs.log(format!("[DNS] set system DNS task failed: {error}")),
    }

    let telemetry = Arc::new(DpiTelemetryLog::new());

    let dpi = if routing == RoutingMode::Split {
        let dpi_path = lists_dir.join(DPI_CONFIG_FILE);
        let strategy_text = if dpi_path.exists() {
            std::fs::read_to_string(&dpi_path)
                .ok()
                .filter(|t| !t.trim().is_empty())
                .or_else(|| {
                    (!params.config.stream_a_args.trim().is_empty())
                        .then(|| params.config.stream_a_args.clone())
                })
                .unwrap_or_else(|| ensure_dpi_config_file(&lists_dir))
        } else if !params.config.stream_a_args.trim().is_empty()
            && DpiStrategy::parse(&params.config.stream_a_args).is_ok()
        {
            let _ = write_private_atomic(&dpi_path, params.config.stream_a_args.as_bytes());
            params.config.stream_a_args.clone()
        } else {
            ensure_dpi_config_file(&lists_dir)
        };

        let strategy_label = DpiStrategy::parse(&strategy_text)
            .map(|strategy| strategy.summary())
            .unwrap_or_default();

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

    let ping_server = Some(vpn_dns);
    let ping_port = Some(443);
    let ping_ms = None;
    logs.log("[ENGINE] connected");
    let lan_name = tunnel.lan_name.clone();
    let lan_gateway = tunnel.lan_gateway;
    let lan_if_index = tunnel.lan_if_index;
    let original_static_dns = tunnel.original_static_dns.clone();
    let last_auto_gen = lists.auto_generation();
    let last_sync_gen = lists.sync_generation();
    let last_lists_fingerprint = lists_state_fingerprint(lists.dir());

    let endpoint = format!("WARP {connected_ep}");

    Ok(Session {
        tunnel,
        dpi,
        lists,
        dns,
        dns_config,
        ip_cache,
        telemetry,
        dns_tasks,
        cloud: None,
        cloud_stop: None,
        stop,
        routing,
        lists_url: String::new(),
        config: params.config,
        lists_dir,
        use_vps_ai_sync: false,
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
        endpoint,
        tun_ip: params.profile.address_v4.clone(),
    })
}

pub(super) async fn start_warp_session_with_cancel(
    params: WarpConnectParams,
    lists_dir: PathBuf,
    cmd_tx: tokio_mpsc::UnboundedSender<Command>,
    logs: Arc<LogBuffer>,
    commands: &mut tokio_mpsc::UnboundedReceiver<Command>,
    deferred: &mut VecDeque<Command>,
) -> (Result<Session>, Option<PendingInterrupt>) {
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let fut = start_warp_session(params, lists_dir, cmd_tx, logs, cancel_rx);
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
                        super::session::push_deferred_cmd(deferred, other);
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

pub(super) fn spawn_warp_register(
    events: std::sync::mpsc::Sender<BackendEvent>,
    dir: PathBuf,
    logs: Arc<LogBuffer>,
    connect_after: Option<WarpConnectParams>,
    cmd_tx: tokio_mpsc::UnboundedSender<Command>,
) {
    tokio::spawn(async move {
        match zguard_core::warp::register_warp().await {
            Ok(profile) => {
                if let Err(err) = crate::warp_store::save_warp_profile(&dir, &profile) {
                    logs.log(format!("[WARP] ошибка сохранения профиля: {err:#}"));
                }
                let _ = events.send(BackendEvent::WarpProfileUpdated(Box::new(profile.clone())));
                logs.log("[WARP] устройство зарегистрировано");
                if let Some(mut p) = connect_after {
                    p.profile = profile;
                    let _ = cmd_tx.send(Command::ConnectWarp(Box::new(p)));
                }
            }
            Err(err) => {
                logs.log(format!("[WARP] ошибка регистрации: {err:#}"));
                let _ = events.send(BackendEvent::WarpError(format!(
                    "Не удалось зарегистрировать WARP: {err}"
                )));
            }
        }
    });
}

pub(super) fn spawn_warp_scan(
    events: std::sync::mpsc::Sender<BackendEvent>,
    profile: WarpProfile,
    use_reserved: bool,
    logs: Arc<LogBuffer>,
) {
    tokio::spawn(async move {
        logs.log("[WARP] запуск проверки эндпоинтов Cloudflare…");
        match zguard_core::warp::scan_warp_endpoints(&profile, use_reserved, 8).await {
            Ok(results) => {
                if let Some(best) = results.first() {
                    logs.log(format!(
                        "[WARP] найдено {} эндпоинтов, лучший: {} ({} мс)",
                        results.len(),
                        best.endpoint,
                        best.rtt_ms
                    ));
                } else {
                    logs.log("[WARP] ни один эндпоинт Cloudflare не ответил");
                }
                let _ = events.send(BackendEvent::WarpScanResults(Ok(results)));
            }
            Err(err) => {
                logs.log(format!("[WARP] ошибка проверки эндпоинтов: {err:#}"));
                let _ = events.send(BackendEvent::WarpScanResults(Err(err.to_string())));
            }
        }
    });
}

pub(super) fn spawn_warp_trace(
    events: std::sync::mpsc::Sender<BackendEvent>,
    logs: Arc<LogBuffer>,
) {
    tokio::spawn(async move {
        match zguard_core::warp::fetch_warp_trace().await {
            Ok(info) => {
                logs.log(format!(
                    "[WARP] trace: {} ({}, {}, warp={}) {} мс",
                    info.ip, info.loc, info.colo, info.warp_status, info.rtt_ms
                ));
                let _ = events.send(BackendEvent::WarpTraceUpdated(Ok(info)));
            }
            Err(err) => {
                logs.log(format!("[WARP] ошибка trace: {err:#}"));
                let _ = events.send(BackendEvent::WarpTraceUpdated(Err(err.to_string())));
            }
        }
    });
}

pub(super) fn spawn_warp_speed(
    events: std::sync::mpsc::Sender<BackendEvent>,
    logs: Arc<LogBuffer>,
) {
    tokio::spawn(async move {
        logs.log("[WARP] тест скорости (5 МБ Cloudflare)…");
        match zguard_core::warp::probe_warp_download_mbps().await {
            Ok((mbps, ttfb_ms)) => {
                logs.log(format!(
                    "[WARP] скорость: {mbps:.1} Мбит/с (TTFB {ttfb_ms} мс)"
                ));
                let _ = events.send(BackendEvent::WarpSpeedUpdated(Ok((mbps, ttfb_ms))));
            }
            Err(err) => {
                logs.log(format!("[WARP] ошибка теста скорости: {err:#}"));
                let _ = events.send(BackendEvent::WarpSpeedUpdated(Err(err.to_string())));
            }
        }
    });
}

fn save_warp_dns_backup(lists_dir: &Path, lan_name: &str, static_dns: &[String]) {
    if lan_name.is_empty() {
        return;
    }
    let backup = json!({
        "lan_name": lan_name,
        "static_dns": static_dns,
    });
    if let Ok(json) = serde_json::to_vec(&backup) {
        let _ = write_private_atomic(&lists_dir.join(DNS_BACKUP_FILE), &json);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn max_warp_failover_attempts_is_seven() {
        assert_eq!(MAX_WARP_FAILOVER_ATTEMPTS, 7);
    }

    #[test]
    fn warp_handshake_timeout_is_3500_ms() {
        assert_eq!(WARP_HANDSHAKE_TIMEOUT, Duration::from_millis(3_500));
    }
}
