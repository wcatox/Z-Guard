use std::net::{Ipv4Addr, SocketAddr};

use axum::extract::{ConnectInfo, Extension, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::json;
use zguard_core::is_unsafe_ip;
use zguard_dpi::DpiStrategy;

use super::ai::{is_valid_app_entry, is_valid_domain_entry};
use super::auth::{is_authed, same_host_check, unauth};
use super::{
    json_err, ApiRateLimiter, AppState, MAX_APPS_ENTRIES, MAX_ENTRY_LEN, MAX_LIST_ENTRIES,
    MAX_SUBNETS_ENTRIES,
};
use crate::store::{clean_lines, clean_lines_preserve_case, DomainLists};

pub(super) fn validate_cidr_entry(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let (ip, prefix) = if let Some((ip_s, p_s)) = trimmed.split_once('/') {
        let ip = ip_s
            .parse::<Ipv4Addr>()
            .map_err(|_| format!("Некорректный IPv4 в CIDR: {trimmed}"))?;
        let prefix = p_s
            .parse::<u8>()
            .map_err(|_| format!("Некорректная маска CIDR: {trimmed}"))?;
        if prefix > 32 {
            return Err(format!("Маска CIDR вне 0..=32: {trimmed}"));
        }
        (ip, prefix)
    } else {
        let ip = trimmed
            .parse::<Ipv4Addr>()
            .map_err(|_| format!("Некорректный IPv4/CIDR: {trimmed}"))?;
        (ip, 32)
    };
    if prefix < 8 {
        return Err(format!("Слишком широкая подсеть (минимум /8): {trimmed}"));
    }
    let mask: u32 = if prefix == 0 {
        0
    } else {
        u32::MAX.checked_shl(u32::from(32 - prefix)).unwrap_or(0)
    };
    let start = u32::from(ip) & mask;
    let end = start | !mask;
    let net = Ipv4Addr::from(start);
    const RESERVED_IPV4_RANGES: &[(u32, u32)] = &[
        (0x0000_0000, 0x00FF_FFFF), // 0.0.0.0/8
        (0x0A00_0000, 0x0AFF_FFFF), // 10.0.0.0/8 (RFC1918)
        (0x6440_0000, 0x647F_FFFF), // 100.64.0.0/10 (CGNAT)
        (0x7F00_0000, 0x7FFF_FFFF), // 127.0.0.0/8 (loopback)
        (0xA9FE_0000, 0xA9FE_FFFF), // 169.254.0.0/16 (link-local)
        (0xAC10_0000, 0xAC1F_FFFF), // 172.16.0.0/12 (RFC1918)
        (0xC000_0000, 0xC000_00FF), // 192.0.0.0/24
        (0xC000_0200, 0xC000_02FF), // 192.0.2.0/24
        (0xC0A8_0000, 0xC0A8_FFFF), // 192.168.0.0/16 (RFC1918)
        (0xC612_0000, 0xC613_FFFF), // 198.18.0.0/15
        (0xC633_6400, 0xC633_64FF), // 198.51.100.0/24
        (0xCB00_7100, 0xCB00_71FF), // 203.0.113.0/24
        (0xE000_0000, 0xFFFF_FFFF), // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved
    ];
    if RESERVED_IPV4_RANGES
        .iter()
        .any(|&(r_start, r_end)| start <= r_end && r_start <= end)
    {
        return Err(format!(
            "Приватная или служебная подсеть запрещена в списке VPN: {net}/{prefix}"
        ));
    }
    Ok(format!("{net}/{prefix}"))
}

pub(super) fn validate_and_clean_lists(req: &DomainLists) -> Result<(DomainLists, String), String> {
    let dpi_trimmed = req.dpi_config.trim().to_string();
    if dpi_trimmed.len() > 64 * 1024 {
        return Err("dpi_config too large (max 64 KB)".to_string());
    }
    let mut dpi_summary = String::new();
    if !dpi_trimmed.is_empty() {
        match DpiStrategy::parse(&dpi_trimmed) {
            Ok(parsed) => dpi_summary = parsed.summary(),
            Err(err) => return Err(format!("DPI конфиг: {err}")),
        }
    }

    let check_entries = |name: &str, items: &[String], cap: usize| -> Result<(), String> {
        if items.len() > cap {
            return Err(format!("Список {name} превышает лимит ({cap} записей)"));
        }
        if items.iter().any(|s| s.len() > MAX_ENTRY_LEN) {
            return Err(format!(
                "В списке {name} есть строка длиннее {MAX_ENTRY_LEN} символов"
            ));
        }
        Ok(())
    };

    let vpn = clean_lines(&req.vpn);
    let direct = clean_lines(&req.direct);
    let smart = clean_lines(&req.smart);
    let auto = clean_lines(&req.auto);
    let raw_subnets = clean_lines(&req.subnets);
    let apps = clean_lines_preserve_case(&req.apps);

    check_entries("vpn", &vpn, MAX_LIST_ENTRIES)?;
    check_entries("direct", &direct, MAX_LIST_ENTRIES)?;
    check_entries("smart", &smart, MAX_LIST_ENTRIES)?;
    check_entries("auto", &auto, MAX_LIST_ENTRIES)?;
    check_entries("subnets", &raw_subnets, MAX_SUBNETS_ENTRIES)?;
    check_entries("apps", &apps, MAX_APPS_ENTRIES)?;

    for (list_name, entries) in [
        ("vpn", &vpn),
        ("direct", &direct),
        ("smart", &smart),
        ("auto", &auto),
    ] {
        for entry in entries {
            let normalized = entry.strip_prefix('.').unwrap_or(entry);
            if list_name == "auto" {
                if let Ok(ip) = normalized.parse::<std::net::Ipv4Addr>() {
                    if !is_unsafe_ip(std::net::Ipv4Addr::UNSPECIFIED, ip) {
                        continue;
                    }
                }
            }
            if !is_valid_domain_entry(normalized) {
                return Err(format!("Некорректный домен в списке {list_name}: {entry}"));
            }
        }
    }
    for app in &apps {
        if !is_valid_app_entry(app) {
            return Err(format!("Некорректное имя приложения в списке apps: {app}"));
        }
    }

    let mut subnets = Vec::with_capacity(raw_subnets.len());
    for entry in &raw_subnets {
        let normalized = validate_cidr_entry(entry)?;
        if !subnets.contains(&normalized) {
            subnets.push(normalized);
        }
    }

    Ok((
        DomainLists {
            vpn,
            direct,
            smart,
            auto,
            subnets,
            apps,
            dpi_config: dpi_trimmed,
        },
        dpi_summary,
    ))
}

pub(super) async fn get_lists_handler(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if !is_authed(&headers, &st.store) {
        return unauth();
    }
    let cfg = st.store.snapshot();
    Json(&cfg.lists).into_response()
}

pub(super) async fn save_lists_handler(
    State(st): State<AppState>,
    Extension(rate_limiter): Extension<ApiRateLimiter>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<DomainLists>,
) -> Response {
    if !is_authed(&headers, &st.store) {
        return unauth();
    }
    if !same_host_check(&headers) {
        return json_err(StatusCode::FORBIDDEN, "Origin/Referer mismatch");
    }
    if !rate_limiter.check(peer.ip()) {
        return json_err(StatusCode::TOO_MANY_REQUESTS, "Rate limit exceeded");
    }
    let (cleaned, dpi_summary) = match validate_and_clean_lists(&req) {
        Ok(pair) => pair,
        Err(msg) => return json_err(StatusCode::BAD_REQUEST, msg),
    };

    let saved = st.store.write(|cfg| {
        cfg.lists = cleaned;
        Ok(cfg.lists.clone())
    });
    match saved {
        Ok(lists) => {
            st.logs
                .log("[PANEL] списки маршрутизации и dpi-config сохранены");
            Json(json!({ "lists": lists, "dpi_summary": dpi_summary })).into_response()
        }
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize)]
pub(super) struct DiscordVoiceReq {
    via_vpn: bool,
}

pub(super) async fn toggle_discord_voice_handler(
    State(st): State<AppState>,
    Extension(rate_limiter): Extension<ApiRateLimiter>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<DiscordVoiceReq>,
) -> Response {
    if !is_authed(&headers, &st.store) {
        return unauth();
    }
    if !same_host_check(&headers) {
        return json_err(StatusCode::FORBIDDEN, "Origin/Referer mismatch");
    }
    if !rate_limiter.check(peer.ip()) {
        return json_err(StatusCode::TOO_MANY_REQUESTS, "Rate limit exceeded");
    }
    let res = st.store.write(|cfg| {
        if req.via_vpn {
            cfg.lists
                .direct
                .retain(|d| !d.eq_ignore_ascii_case("discord.media"));
            if !cfg
                .lists
                .vpn
                .iter()
                .any(|d| d.eq_ignore_ascii_case("discord.media"))
            {
                if cfg.lists.vpn.len() >= MAX_LIST_ENTRIES {
                    anyhow::bail!("LIMIT:Список vpn превышает лимит ({MAX_LIST_ENTRIES} записей)");
                }
                cfg.lists.vpn.push("discord.media".to_string());
            }
        } else {
            cfg.lists
                .vpn
                .retain(|d| !d.eq_ignore_ascii_case("discord.media"));
            if !cfg
                .lists
                .direct
                .iter()
                .any(|d| d.eq_ignore_ascii_case("discord.media"))
            {
                if cfg.lists.direct.len() >= MAX_LIST_ENTRIES {
                    anyhow::bail!(
                        "LIMIT:Список direct превышает лимит ({MAX_LIST_ENTRIES} записей)"
                    );
                }
                cfg.lists.direct.push("discord.media".to_string());
            }
        }
        Ok(cfg.lists.clone())
    });
    match res {
        Ok(lists) => {
            st.logs.log(format!(
                "[PANEL] голос Discord (discord.media) -> {}",
                if req.via_vpn {
                    "WireGuard VPN"
                } else {
                    "Direct + DPI"
                }
            ));
            Json(json!({ "ok": true, "via_vpn": req.via_vpn, "lists": lists })).into_response()
        }
        Err(e) => {
            let msg = e.to_string();
            if let Some(limit_msg) = msg.strip_prefix("LIMIT:") {
                json_err(StatusCode::BAD_REQUEST, limit_msg)
            } else {
                json_err(StatusCode::INTERNAL_SERVER_ERROR, msg)
            }
        }
    }
}
