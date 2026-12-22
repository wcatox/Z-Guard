use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::json;

use super::auth::{is_authed, same_host_check, unauth};
use super::{json_err, ApiRateLimiter, AppState};
use crate::store::{gen_wg_keypair, iso_now, next_free_ip, rand_hex, unix_now, Client};
use crate::wg_engine::client_quota_or_expired;

fn has_control_chars(s: &str) -> bool {
    s.chars().any(char::is_control)
}

#[derive(Deserialize)]
pub(super) struct CreateClientReq {
    #[serde(default)]
    name: String,
    #[serde(default)]
    transport: String,
}

pub(super) async fn create_client_handler(
    State(st): State<AppState>,
    Extension(rate_limiter): Extension<ApiRateLimiter>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<CreateClientReq>,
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
    let name = {
        let s = req.name.trim();
        if s.is_empty() {
            format!("Device-{}", rand_hex(2))
        } else if s.chars().count() > 64 {
            return json_err(
                StatusCode::BAD_REQUEST,
                "Имя слишком длинное (макс. 64 символа)",
            );
        } else if has_control_chars(s) {
            return json_err(
                StatusCode::BAD_REQUEST,
                "Имя содержит недопустимые управляющие символы",
            );
        } else {
            s.to_string()
        }
    };
    let transport = match req.transport.trim() {
        "udp_wgobfs" => "udp_wgobfs".to_string(),
        _ => "icmp_cgnat".to_string(),
    };
    let (priv_key, pub_key) = gen_wg_keypair();
    let res = st.store.write(|cfg| {
        let ip = next_free_ip(cfg)?;
        let c = Client {
            id: rand_hex(6),
            name,
            ip,
            priv_key,
            pub_key,
            enabled: true,
            created_at: iso_now(),
            transport,
            total_rx: 0,
            total_tx: 0,
            traffic_limit_gb: 0,
            expires_at: 0,
            note: String::new(),
        };
        cfg.clients.push(c.clone());
        Ok(c)
    });

    let client = match res {
        Ok(c) => c,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, e.to_string()),
    };

    if let Err(e) = st.wg.add_peer(&client).await {
        let client_id = client.id.clone();
        let _ = st.store.write(|cfg| {
            cfg.clients.retain(|c| c.id != client_id);
            Ok(())
        });
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    let cfg = st.store.snapshot();
    let link = st.store.encode_link(&cfg, &client, None);
    Json(json!({
        "client": {
            "id": client.id,
            "name": client.name,
            "ip": client.ip,
            "pub_key": client.pub_key,
            "enabled": client.enabled,
            "created_at": client.created_at,
            "transport": client.transport,
            "traffic_limit_gb": client.traffic_limit_gb,
            "expires_at": client.expires_at,
            "note": client.note,
        },
        "link": link,
    }))
    .into_response()
}

#[derive(Deserialize)]
pub(super) struct ConfQuery {
    #[serde(default)]
    mode: String,
}

pub(super) async fn client_conf_handler(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<ConfQuery>,
) -> Response {
    if !is_authed(&headers, &st.store) {
        return unauth();
    }
    let cfg = st.store.snapshot();
    let Some(c) = cfg.clients.iter().find(|c| c.id == id) else {
        return json_err(StatusCode::NOT_FOUND, "client not found");
    };
    Json(json!({
        "conf": st.store.build_wg_conf(&cfg, c, &q.mode),
        "link": st.store.encode_link(&cfg, c, None),
        "link_icmp": st.store.encode_link(&cfg, c, Some("icmp_cgnat")),
        "link_udp": st.store.encode_link(&cfg, c, Some("udp_wgobfs")),
    }))
    .into_response()
}

pub(super) async fn client_toggle_handler(
    State(st): State<AppState>,
    Extension(rate_limiter): Extension<ApiRateLimiter>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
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
    let now = unix_now();
    let res = st.store.write(|cfg| {
        let Some(c) = cfg.clients.iter_mut().find(|c| c.id == id) else {
            return Ok(None);
        };
        if !c.enabled {
            let (quota_exceeded, expired) = client_quota_or_expired(c, now);
            if quota_exceeded || expired {
                anyhow::bail!(
                    "LIMIT:Нельзя включить устройство: лимит трафика исчерпан или срок действия истёк"
                );
            }
        }
        c.enabled = !c.enabled;
        Ok(Some(c.clone()))
    });
    let client = match res {
        Ok(Some(c)) => c,
        Ok(None) => return json_err(StatusCode::NOT_FOUND, "client not found"),
        Err(e) => {
            let msg = e.to_string();
            if let Some(limit_msg) = msg.strip_prefix("LIMIT:") {
                return json_err(StatusCode::BAD_REQUEST, limit_msg);
            }
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, msg);
        }
    };
    if client.enabled {
        if let Err(e) = st.wg.add_peer(&client).await {
            let cid = client.id.clone();
            let _ = st.store.write(|cfg| {
                if let Some(c) = cfg.clients.iter_mut().find(|c| c.id == cid) {
                    c.enabled = false;
                }
                Ok(())
            });
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
        }
    } else {
        let _ = st.wg.remove_peer(&client.pub_key).await;
    }
    Json(json!({ "enabled": client.enabled })).into_response()
}

#[derive(Deserialize)]
pub(super) struct RenameReq {
    name: String,
}

pub(super) async fn client_rename_handler(
    State(st): State<AppState>,
    Extension(rate_limiter): Extension<ApiRateLimiter>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<RenameReq>,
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
    let new_name = req.name.trim().to_string();
    if new_name.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "Пустое имя устройства");
    }
    if new_name.chars().count() > 64 {
        return json_err(
            StatusCode::BAD_REQUEST,
            "Имя слишком длинное (макс. 64 символа)",
        );
    }
    if has_control_chars(&new_name) {
        return json_err(
            StatusCode::BAD_REQUEST,
            "Имя содержит недопустимые управляющие символы",
        );
    }
    let res = st.store.write(|cfg| {
        let Some(c) = cfg.clients.iter_mut().find(|c| c.id == id) else {
            return Ok(None);
        };
        c.name = new_name.clone();
        Ok(Some(()))
    });
    match res {
        Ok(Some(())) => Json(json!({ "ok": true, "name": new_name })).into_response(),
        Ok(None) => json_err(StatusCode::NOT_FOUND, "client not found"),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize)]
pub(super) struct ClientTransportReq {
    transport: String,
}

pub(super) async fn client_transport_handler(
    State(st): State<AppState>,
    Extension(rate_limiter): Extension<ApiRateLimiter>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<ClientTransportReq>,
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
    if req.transport != "icmp_cgnat" && req.transport != "udp_wgobfs" {
        return json_err(StatusCode::BAD_REQUEST, "invalid transport");
    }
    let res = st.store.write(|cfg| {
        let Some(c) = cfg.clients.iter_mut().find(|c| c.id == id) else {
            return Ok(None);
        };
        c.transport = req.transport.clone();
        Ok(Some(c.clone()))
    });
    match res {
        Ok(Some(c)) => {
            let cfg = st.store.snapshot();
            Json(json!({ "ok": true, "link": st.store.encode_link(&cfg, &c, None) }))
                .into_response()
        }
        Ok(None) => json_err(StatusCode::NOT_FOUND, "client not found"),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

pub(super) async fn client_delete_handler(
    State(st): State<AppState>,
    Extension(rate_limiter): Extension<ApiRateLimiter>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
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
        let Some(idx) = cfg.clients.iter().position(|c| c.id == id) else {
            return Ok(None);
        };
        let removed = cfg.clients.remove(idx);
        Ok(Some(removed.pub_key))
    });
    match res {
        Ok(Some(pub_key)) => {
            let _ = st.wg.remove_peer(&pub_key).await;
            Json(json!({ "ok": true })).into_response()
        }
        Ok(None) => json_err(StatusCode::NOT_FOUND, "client not found"),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize)]
pub(super) struct ClientMetaReq {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    note: Option<String>,
    #[serde(default)]
    traffic_limit_gb: Option<u64>,
    #[serde(default)]
    expires_at: Option<i64>,
    #[serde(default)]
    transport: Option<String>,
}

pub(super) async fn client_meta_handler(
    State(st): State<AppState>,
    Extension(rate_limiter): Extension<ApiRateLimiter>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<ClientMetaReq>,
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

    let validated_name = match req.name {
        Some(raw) => {
            let trimmed = raw.trim().to_string();
            if trimmed.is_empty() {
                return json_err(StatusCode::BAD_REQUEST, "Пустое имя устройства");
            }
            if trimmed.chars().count() > 64 {
                return json_err(
                    StatusCode::BAD_REQUEST,
                    "Имя слишком длинное (макс. 64 символа)",
                );
            }
            if has_control_chars(&trimmed) {
                return json_err(
                    StatusCode::BAD_REQUEST,
                    "Имя содержит недопустимые управляющие символы",
                );
            }
            Some(trimmed)
        }
        None => None,
    };

    let validated_note = match req.note {
        Some(note) => {
            if note.chars().count() > 256 {
                return json_err(
                    StatusCode::BAD_REQUEST,
                    "Заметка слишком длинная (макс. 256 символов)",
                );
            }
            Some(note)
        }
        None => None,
    };

    if let Some(expires) = req.expires_at {
        if expires < 0 {
            return json_err(StatusCode::BAD_REQUEST, "expires_at должен быть >= 0");
        }
    }

    let validated_transport = match req.transport {
        Some(raw) => {
            let tr = raw.trim();
            if tr != "icmp_cgnat" && tr != "udp_wgobfs" {
                return json_err(StatusCode::BAD_REQUEST, "invalid transport");
            }
            Some(tr.to_string())
        }
        None => None,
    };

    let res = st.store.write(|cfg| {
        let Some(c) = cfg.clients.iter_mut().find(|c| c.id == id) else {
            return Ok(None);
        };
        if let Some(name) = validated_name {
            c.name = name;
        }
        if let Some(note) = validated_note {
            c.note = note;
        }
        if let Some(limit) = req.traffic_limit_gb {
            c.traffic_limit_gb = limit;
        }
        if let Some(expires) = req.expires_at {
            c.expires_at = expires;
        }
        if let Some(transport) = validated_transport {
            c.transport = transport;
        }
        Ok(Some(c.clone()))
    });

    match res {
        Ok(Some(c)) => Json(json!({
            "ok": true,
            "client": {
                "id": c.id,
                "name": c.name,
                "note": c.note,
                "traffic_limit_gb": c.traffic_limit_gb,
                "expires_at": c.expires_at,
                "transport": c.transport,
            }
        }))
        .into_response(),
        Ok(None) => json_err(StatusCode::NOT_FOUND, "client not found"),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

pub(super) async fn client_reset_traffic_handler(
    State(st): State<AppState>,
    Extension(rate_limiter): Extension<ApiRateLimiter>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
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
        let Some(c) = cfg.clients.iter_mut().find(|c| c.id == id) else {
            return Ok(None);
        };
        c.total_rx = 0;
        c.total_tx = 0;
        Ok(Some(c.clone()))
    });

    match res {
        Ok(Some(c)) => Json(json!({ "ok": true, "client_id": c.id })).into_response(),
        Ok(None) => json_err(StatusCode::NOT_FOUND, "client not found"),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}
