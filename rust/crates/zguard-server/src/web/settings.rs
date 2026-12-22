use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use axum::extract::{ConnectInfo, Extension, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::json;

use super::auth::{is_authed, same_host_check, unauth};
use super::{json_err, ApiRateLimiter, AppState};
use crate::store::ServerTransportMode;
use crate::updater::{apply_update, check_github, is_update_in_progress};

pub(crate) fn validate_dns_upstream_addr(
    addr: SocketAddr,
    server_subnet: &str,
) -> Result<(), String> {
    if addr.port() == 0 {
        return Err(format!("Порт DNS апстрима должен быть > 0: {addr}"));
    }
    let self_dns: Option<Ipv4Addr> = format!("{server_subnet}.1").parse().ok();
    match addr.ip() {
        IpAddr::V4(v4) => {
            if v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_link_local()
                || self_dns == Some(v4)
            {
                return Err(format!(
                    "Недопустимый адрес DNS апстрима (loopback/служебный/собственный): {addr}"
                ));
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_unspecified() || v6.is_loopback() || v6.is_multicast() {
                return Err(format!(
                    "Недопустимый IPv6 адрес DNS апстрима (loopback/служебный): {addr}"
                ));
            }
        }
    }
    Ok(())
}

#[derive(Deserialize)]
pub(super) struct TransportReq {
    transport: String,
}

pub(super) async fn set_transport_handler(
    State(st): State<AppState>,
    Extension(rate_limiter): Extension<ApiRateLimiter>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<TransportReq>,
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
    let Some(mode) = ServerTransportMode::parse(&req.transport) else {
        return json_err(
            StatusCode::BAD_REQUEST,
            "Допустимые режимы: hybrid, icmp_cgnat, udp_wgobfs",
        );
    };
    if let Err(e) = st.store.write(|cfg| {
        cfg.server.transport = mode.as_str().to_string();
        Ok(())
    }) {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    st.wg.set_transport_mode(mode);
    Json(json!({ "transport": mode.as_str() })).into_response()
}

pub(super) async fn update_check_handler(
    State(st): State<AppState>,
    headers: HeaderMap,
) -> Response {
    if !is_authed(&headers, &st.store) {
        return unauth();
    }
    let repo = st.repo.clone();
    match tokio::task::spawn_blocking(move || check_github(&repo)).await {
        Ok(Ok(info)) => Json(info).into_response(),
        Ok(Err(e)) => json_err(StatusCode::BAD_GATEWAY, e.to_string()),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

pub(super) async fn update_apply_handler(
    State(st): State<AppState>,
    Extension(rate_limiter): Extension<ApiRateLimiter>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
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
    if is_update_in_progress() {
        return json_err(StatusCode::CONFLICT, "Обновление уже выполняется");
    }
    st.logs.log("[UPDATE] запущено обновление узла с GitHub…");
    let logs = st.logs.clone();
    let repo = st.repo.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        match tokio::task::spawn_blocking(move || apply_update(&repo, false)).await {
            Ok(Ok(msg)) => logs.log(format!("[UPDATE] завершено: {msg}")),
            Ok(Err(err)) => logs.log(format!("[UPDATE] ошибка обновления: {err:#}")),
            Err(err) => logs.log(format!("[UPDATE] задача обновления прервана: {err}")),
        }
    });
    Json(json!({ "ok": true, "message": "Обновление запущено, панель перезапустится через 5–10 сек" })).into_response()
}

#[derive(Deserialize)]
pub(super) struct ServerSettingsReq {
    #[serde(default)]
    transport: Option<String>,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    alt_port: Option<u16>,
    #[serde(default)]
    obfs_data: Option<bool>,
    #[serde(default)]
    mtu: Option<u16>,
    #[serde(default)]
    keepalive: Option<u16>,
    #[serde(default)]
    dns_upstreams: Option<Vec<String>>,
    #[serde(default)]
    allow_sub_push: Option<bool>,
    #[serde(default)]
    share_ai_key_in_sub: Option<bool>,
}

pub(super) async fn server_settings_handler(
    State(st): State<AppState>,
    Extension(rate_limiter): Extension<ApiRateLimiter>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<ServerSettingsReq>,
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

    let snap = st.store.snapshot();
    let parsed_mode = match &req.transport {
        Some(tr) => match ServerTransportMode::parse(tr) {
            Some(mode) => Some(mode),
            None => return json_err(StatusCode::BAD_REQUEST, "invalid transport"),
        },
        None => None,
    };

    if let Some(port) = req.port {
        if port == 0 {
            return json_err(StatusCode::BAD_REQUEST, "port must be > 0");
        }
    }
    let effective_port = req.port.unwrap_or(snap.server.port);
    let effective_alt = req.alt_port.unwrap_or(snap.server.alt_port);
    if effective_alt != 0 && effective_alt == effective_port {
        return json_err(
            StatusCode::BAD_REQUEST,
            "Дополнительный UDP порт должен отличаться от основного",
        );
    }

    if let Some(mtu) = req.mtu {
        if !(576..=4000).contains(&mtu) {
            return json_err(StatusCode::BAD_REQUEST, "mtu must be between 576 and 4000");
        }
    }

    let parsed_dns = if let Some(dns_upstreams) = &req.dns_upstreams {
        if dns_upstreams.len() > 16 {
            return json_err(StatusCode::BAD_REQUEST, "максимум 16 DNS-апстримов");
        }
        let mut valid = Vec::with_capacity(dns_upstreams.len());
        for raw in dns_upstreams {
            let s = raw.trim();
            if s.is_empty() {
                continue;
            }
            let addr = match s
                .parse::<SocketAddr>()
                .or_else(|_| s.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, 53)))
            {
                Ok(a) => a,
                Err(_) => {
                    return json_err(
                        StatusCode::BAD_REQUEST,
                        format!("некорректный DNS апстрим: {s}"),
                    )
                }
            };
            if let Err(msg) = validate_dns_upstream_addr(addr, &snap.server.subnet) {
                return json_err(StatusCode::BAD_REQUEST, msg);
            }
            if !valid.contains(&addr) {
                valid.push(addr);
            }
        }
        if valid.is_empty() {
            return json_err(
                StatusCode::BAD_REQUEST,
                "укажите хотя бы один валидный DNS (ip:port)",
            );
        }
        Some(valid)
    } else {
        None
    };

    let dns_strings: Option<Vec<String>> = parsed_dns
        .as_ref()
        .map(|list| list.iter().map(ToString::to_string).collect());

    let res = st.store.write(|cfg| {
        let mut new_mode = None;
        let mut restart_needed = false;

        if let Some(mode) = parsed_mode {
            if cfg.server.transport != mode.as_str() {
                cfg.server.transport = mode.as_str().to_string();
                new_mode = Some(mode);
            }
        }

        if let Some(port) = req.port {
            if cfg.server.port != port {
                cfg.server.port = port;
                restart_needed = true;
            }
        }

        if let Some(alt_port) = req.alt_port {
            if cfg.server.alt_port != alt_port {
                cfg.server.alt_port = alt_port;
                restart_needed = true;
            }
        }

        if let Some(obfs_data) = req.obfs_data {
            cfg.server.obfs_data = obfs_data;
        }

        if let Some(mtu) = req.mtu {
            if cfg.server.mtu != mtu {
                cfg.server.mtu = mtu;
                restart_needed = true;
            }
        }

        if let Some(keepalive) = req.keepalive {
            if cfg.server.keepalive != keepalive {
                cfg.server.keepalive = keepalive;
                restart_needed = true;
            }
        }

        if let Some(allow_sub_push) = req.allow_sub_push {
            cfg.server.allow_sub_push = allow_sub_push;
        }

        if let Some(share_ai_key_in_sub) = req.share_ai_key_in_sub {
            cfg.server.share_ai_key_in_sub = share_ai_key_in_sub;
        }

        if let Some(list) = dns_strings {
            cfg.server.dns_upstreams = list;
        }

        Ok((new_mode, restart_needed))
    });

    match res {
        Ok((new_mode, restart_needed)) => {
            if let Some(mode) = new_mode {
                st.wg.set_transport_mode(mode);
            }
            if let Some(valid) = parsed_dns {
                *st.dns_upstreams.write().await = valid;
            }
            Json(json!({
                "ok": true,
                "restart_required": restart_needed,
                "message": if restart_needed {
                    "Настройки сохранены. Для новых UDP-портов/MTU перезапустите службу zguard-server."
                } else {
                    "Настройки сохранены"
                }
            }))
            .into_response()
        }
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}
