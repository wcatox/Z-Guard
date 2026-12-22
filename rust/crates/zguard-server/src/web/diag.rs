use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;
use zguard_core::ai::DpiTelemetryLog;

use super::auth::{is_authed, unauth};
use super::AppState;
use crate::store::{mask_api_key, unix_now};
use crate::updater::CURRENT_VERSION;

pub(super) async fn status_handler(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if !is_authed(&headers, &st.store) {
        return unauth();
    }
    let stats = st.wg.get_stats().await;
    let (up_sec, mem_used, mem_tot) = get_host_metrics();
    let cfg = st.store.snapshot();
    let mut online = 0usize;
    let mut total_rx = 0u64;
    let mut total_tx = 0u64;
    let mut total_rx_bps = 0u64;
    let mut total_tx_bps = 0u64;
    let mut views = Vec::with_capacity(cfg.clients.len());

    for c in &cfg.clients {
        let peer_stat = stats.get(&c.pub_key).cloned().unwrap_or_default();
        if peer_stat.online {
            online += 1;
        }
        total_rx = total_rx.saturating_add(c.total_rx);
        total_tx = total_tx.saturating_add(c.total_tx);
        total_rx_bps = total_rx_bps.saturating_add(peer_stat.rx_bps);
        total_tx_bps = total_tx_bps.saturating_add(peer_stat.tx_bps);

        let used_bytes = c.total_rx.saturating_add(c.total_tx);
        let limit_bytes = c.traffic_limit_gb.saturating_mul(1_073_741_824);
        let quota_exceeded = c.traffic_limit_gb > 0 && used_bytes >= limit_bytes;
        let expired = c.expires_at > 0 && unix_now() > c.expires_at;

        views.push(json!({
            "id": c.id,
            "name": c.name,
            "ip": c.ip,
            "pub_key": c.pub_key,
            "enabled": c.enabled,
            "created_at": c.created_at,
            "transport": c.transport,
            "stat": peer_stat,
            "total_rx": c.total_rx,
            "total_tx": c.total_tx,
            "rx_bps": peer_stat.rx_bps,
            "tx_bps": peer_stat.tx_bps,
            "traffic_limit_gb": c.traffic_limit_gb,
            "expires_at": c.expires_at,
            "note": c.note,
            "quota_exceeded": quota_exceeded,
            "expired": expired,
        }));
    }

    let ai_cfg = &cfg.ai_config;
    let api_key_masked = mask_api_key(&ai_cfg.api_key);
    let ai_status = json!({
        "enabled": ai_cfg.enabled,
        "provider": ai_cfg.provider.as_str(),
        "has_api_key": !ai_cfg.api_key.is_empty(),
        "api_key_masked": api_key_masked,
        "model": ai_cfg.model,
        "sync_with_panel": ai_cfg.sync_with_panel,
    });

    Json(json!({
        "wg_active": true,
        "obfs_active": true,
        "engine": "rust-gotatun",
        "version": CURRENT_VERSION,
        "uptime_sec": up_sec,
        "mem_used_mb": mem_used,
        "mem_total_mb": mem_tot,
        "online_count": online,
        "total_rx": total_rx,
        "total_tx": total_tx,
        "total_rx_bps": total_rx_bps,
        "total_tx_bps": total_tx_bps,
        "discord_voice_vpn": cfg.lists.vpn.iter().any(|d| d == "discord.media")
            && !cfg.lists.direct.iter().any(|d| d == "discord.media"),
        "server": {
            "public_ip": cfg.server.public_ip,
            "port": cfg.server.port,
            "alt_port": cfg.server.alt_port,
            "obfs_data": cfg.server.obfs_data,
            "wan_iface": cfg.server.wan_iface,
            "transport": cfg.server.transport,
            "mtu": cfg.server.mtu,
            "keepalive": cfg.server.keepalive,
            "dns_upstreams": cfg.server.dns_upstreams,
            "allow_sub_push": cfg.server.allow_sub_push,
            "share_ai_key_in_sub": cfg.server.share_ai_key_in_sub,
        },
        "ai": ai_status,
        "clients": views,
    }))
    .into_response()
}

pub(super) async fn logs_handler(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if !is_authed(&headers, &st.store) {
        return unauth();
    }
    let lines = st.logs.snapshot();
    let redacted: Vec<String> = lines
        .into_iter()
        .map(|l| DpiTelemetryLog::redact_secrets(&l))
        .collect();
    Json(json!({ "lines": redacted })).into_response()
}

pub(super) async fn diag_handler(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if !is_authed(&headers, &st.store) {
        return unauth();
    }

    let cfg = st.store.snapshot();
    let (udp_primary_bound, udp_alt_bound, icmp_bound) = st.wg.bound_status();
    let mut checks = Vec::new();

    // UDP primary bound
    checks.push(json!({
        "id": "udp_primary_bound",
        "name": "UDP Primary Port",
        "status": if udp_primary_bound { "ok" } else { "fail" },
        "detail": format!("Port {}", cfg.server.port)
    }));

    // UDP alt bound
    let alt_ok =
        cfg.server.alt_port == 0 || cfg.server.alt_port == cfg.server.port || udp_alt_bound;
    checks.push(json!({
        "id": "udp_alt_bound",
        "name": "UDP Alt Port",
        "status": if alt_ok { "ok" } else { "fail" },
        "detail": if cfg.server.alt_port > 0 { format!("Port {}", cfg.server.alt_port) } else { "disabled".to_string() }
    }));

    // ICMP raw socket
    let icmp_raw_ok = icmp_bound || {
        #[cfg(target_os = "linux")]
        {
            use socket2::{Domain, Protocol, Socket, Type};
            Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::ICMPV4)).is_ok()
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    };
    checks.push(json!({
        "id": "icmp_raw_ok",
        "name": "ICMP Raw Socket",
        "status": if icmp_raw_ok { "ok" } else { "fail" },
        "detail": "Requires CAP_NET_RAW or root"
    }));

    // IP forward
    let ip_forward = std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward")
        .ok()
        .and_then(|s| s.trim().parse::<u8>().ok())
        .map(|v| v == 1)
        .unwrap_or(false);
    checks.push(json!({
        "id": "ip_forward",
        "name": "IP Forwarding",
        "status": if ip_forward { "ok" } else { "fail" },
        "detail": "/proc/sys/net/ipv4/ip_forward"
    }));

    // ICMP ratelimit
    let icmp_ratelimit = std::fs::read_to_string("/proc/sys/net/ipv4/icmp_ratelimit")
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .map(|v| v == 0)
        .unwrap_or(false);
    checks.push(json!({
        "id": "icmp_ratelimit",
        "name": "ICMP Ratelimit",
        "status": if icmp_ratelimit { "ok" } else { "warn" },
        "detail": "/proc/sys/net/ipv4/icmp_ratelimit"
    }));

    // ICMP echo ignore all
    let icmp_echo_ignore_all = std::fs::read_to_string("/proc/sys/net/ipv4/icmp_echo_ignore_all")
        .ok()
        .and_then(|s| s.trim().parse::<u8>().ok())
        .map(|v| v == 1)
        .unwrap_or(false);
    checks.push(json!({
        "id": "icmp_echo_ignore_all",
        "name": "ICMP Echo Ignore All",
        "status": if icmp_echo_ignore_all { "ok" } else { "warn" },
        "detail": "Set by zguard-server on start"
    }));

    // BBR
    let bbr = std::fs::read_to_string("/proc/sys/net/ipv4/tcp_congestion_control")
        .ok()
        .map(|s| s.trim() == "bbr")
        .unwrap_or(false);
    checks.push(json!({
        "id": "bbr",
        "name": "BBR Congestion Control",
        "status": if bbr { "ok" } else { "warn" },
        "detail": "/proc/sys/net/ipv4/tcp_congestion_control"
    }));

    // qdisc
    let qdisc = std::fs::read_to_string("/proc/sys/net/core/default_qdisc")
        .ok()
        .map(|s| s.trim() == "fq" || s.trim() == "fq_codel")
        .unwrap_or(false);
    checks.push(json!({
        "id": "qdisc",
        "name": "Default Qdisc",
        "status": if qdisc { "ok" } else { "warn" },
        "detail": "/proc/sys/net/core/default_qdisc"
    }));

    // nftables active (offload subprocess to blocking pool)
    let nft_active = tokio::task::spawn_blocking(|| {
        std::process::Command::new("nft")
            .args(["list", "table", "ip", "zguard_nat"])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    })
    .await
    .unwrap_or(false);
    checks.push(json!({
        "id": "nft_active",
        "name": "nftables zguard_nat",
        "status": if nft_active { "ok" } else { "warn" },
        "detail": "Table ip zguard_nat"
    }));

    // Sessions count
    let stats = st.wg.get_stats().await;
    let sessions_count = stats.len();
    checks.push(json!({
        "id": "sessions_count",
        "name": "Active Sessions",
        "status": "info",
        "detail": format!("{}", sessions_count)
    }));

    Json(json!({ "checks": checks })).into_response()
}

pub(super) fn get_host_metrics() -> (u64, u64, u64) {
    let up = std::fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok())
        .map(|f| f as u64)
        .unwrap_or(0);

    let mut tot = 0u64;
    let mut avail = 0u64;
    if let Ok(mem) = std::fs::read_to_string("/proc/meminfo") {
        for line in mem.lines() {
            let mut it = line.split_whitespace();
            let k = it.next().unwrap_or("");
            let v: u64 = it.next().and_then(|s| s.parse().ok()).unwrap_or(0);
            if k == "MemTotal:" {
                tot = v;
            } else if k == "MemAvailable:" {
                avail = v;
            }
        }
    }
    (up, tot.saturating_sub(avail) / 1024, tot / 1024)
}
