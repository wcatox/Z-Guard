use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::connect_info::ConnectInfo;
use axum::extract::{Extension, Path, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use tokio::sync::RwLock;
use zguard_core::ai::{
    diagnose_network, list_ai_models, resolve_tail, suggest_routing, test_ai_connection,
    AdapterInfo, DnsBindInfo, DpiTelemetryLog, NetworkDiagSnapshot, PingInfo,
};
use zguard_core::LogBuffer;
use zguard_dpi::DpiStrategy;

use crate::store::{
    build_cloud_bundle, clean_lines, clean_lines_preserve_case, ct_eq, gen_wg_keypair, hash_pass,
    iso_now, mask_api_key, needs_rehash, next_free_ip, rand_hex, sign_session, sub_ai_config,
    unix_now, verify_pass, verify_session, Client, DomainLists, ServerTransportMode, Store,
};
use crate::updater::{apply_update, check_github, CURRENT_VERSION, DEFAULT_REPO};
use crate::wg_engine::WgEngine;
use zguard_proto::{AiPrompts, AiProvider};

const INDEX_HTML: &str = include_str!("ui.html");

#[derive(Clone)]
pub struct AppState {
    pub store: Arc<Store>,
    pub wg: Arc<WgEngine>,
    pub logs: Arc<LogBuffer>,
    pub dns_upstreams: Arc<RwLock<Vec<SocketAddr>>>,
}

/// Per-IP login throttle state: (failed_attempts, locked_until_unix).
type LoginMap = Arc<Mutex<HashMap<IpAddr, (u32, i64)>>>;

const LOGIN_FAIL_LIMIT: u32 = 5;
const LOGIN_LOCKOUT_SECS: i64 = 60;
const LOGIN_TRACK_MAX_IPS: usize = 4096;

const API_RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);
const API_RATE_LIMIT_MAX: u32 = 30;
const API_RATE_LIMIT_MAX_IPS: usize = 8192;

#[derive(Debug, Clone)]
struct ApiRateLimiter {
    inner: Arc<Mutex<HashMap<IpAddr, (u32, Instant)>>>,
}

impl ApiRateLimiter {
    fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn check(&self, ip: IpAddr) -> bool {
        let now = Instant::now();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= API_RATE_LIMIT_MAX_IPS {
            guard.retain(|_, (_, ts)| now.duration_since(*ts) < API_RATE_LIMIT_WINDOW);
            if guard.len() >= API_RATE_LIMIT_MAX_IPS {
                guard.clear();
            }
        }
        let entry = guard.entry(ip).or_insert((0, now));
        if now.duration_since(entry.1) >= API_RATE_LIMIT_WINDOW {
            entry.0 = 1;
            entry.1 = now;
            true
        } else {
            entry.0 += 1;
            entry.0 <= API_RATE_LIMIT_MAX
        }
    }
}

fn strip_host_port(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return &rest[..end];
        }
    }
    trimmed.split(':').next().unwrap_or(trimmed)
}

fn same_host_check(headers: &HeaderMap) -> bool {
    let Some(host_raw) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let host = strip_host_port(host_raw);
    if host.is_empty() {
        return false;
    }

    let mut saw_header = false;
    for hdr_name in [header::ORIGIN, header::REFERER] {
        if let Some(val) = headers.get(hdr_name) {
            saw_header = true;
            let Ok(val_str) = val.to_str() else {
                return false;
            };
            let Ok(url) = url::Url::parse(val_str) else {
                return false;
            };
            let Some(origin_host) = url.host_str() else {
                return false;
            };
            if !strip_host_port(origin_host).eq_ignore_ascii_case(host) {
                return false;
            }
        }
    }
    saw_header
}

fn secure_cookie_attr(headers: &HeaderMap) -> &'static str {
    if let Some(proto) = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
    {
        if proto.eq_ignore_ascii_case("https") {
            return "; Secure";
        }
    }
    ""
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/", get(index_handler))
        .route("/api/login", post(login_handler))
        .route("/api/logout", post(logout_handler))
        .route("/api/me", get(me_handler))
        .route("/api/status", get(status_handler))
        .route("/api/clients", post(create_client_handler))
        .route("/api/clients/{id}/conf", get(client_conf_handler))
        .route("/api/clients/{id}/toggle", post(client_toggle_handler))
        .route("/api/clients/{id}/rename", post(client_rename_handler))
        .route(
            "/api/clients/{id}/transport",
            post(client_transport_handler),
        )
        .route("/api/clients/{id}/meta", post(client_meta_handler))
        .route(
            "/api/clients/{id}/reset-traffic",
            post(client_reset_traffic_handler),
        )
        .route("/api/clients/{id}", delete(client_delete_handler))
        .route(
            "/api/lists",
            get(get_lists_handler).post(save_lists_handler),
        )
        .route("/api/discord-voice", post(toggle_discord_voice_handler))
        .route("/api/transport", post(set_transport_handler))
        .route("/api/server/settings", post(server_settings_handler))
        .route("/api/password", post(set_password_handler))
        .route("/api/logs", get(logs_handler))
        .route("/api/update/check", get(update_check_handler))
        .route("/api/update/apply", post(update_apply_handler))
        .route("/api/diag", get(diag_handler))
        .route(
            "/api/ai/config",
            get(ai_config_get_handler).post(ai_config_post_handler),
        )
        .route("/api/ai/test", post(ai_test_handler))
        .route("/api/ai/models", post(ai_models_handler))
        .route("/api/ai/resolve", post(ai_resolve_handler))
        .route("/api/ai/route", post(ai_route_handler))
        .route("/api/ai/diagnose", post(ai_diagnose_handler))
        .route(
            "/sub/{token}/{file}",
            get(sub_get_handler).post(sub_post_handler),
        )
        .with_state(state)
        .layer(Extension(Arc::new(Mutex::new(
            HashMap::<IpAddr, (u32, i64)>::new(),
        ))))
        .layer(Extension(ApiRateLimiter::new()))
        .layer(middleware::from_fn(security_headers))
}

async fn security_headers(req: Request<Body>, next: Next) -> Response {
    let path = req.uri().path().to_string();
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:",
        ),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(
        header::HeaderName::from_static("cross-origin-opener-policy"),
        HeaderValue::from_static("same-origin"),
    );
    if path.starts_with("/api/") || path.starts_with("/sub/") {
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    res
}

fn is_authed(headers: &HeaderMap, store: &Store) -> bool {
    let Some(cookie_hdr) = headers.get(header::COOKIE).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let cfg = store.snapshot();
    for part in cookie_hdr.split(';') {
        let part = part.trim();
        if let Some(val) = part.strip_prefix("zg_sess=") {
            if verify_session(&cfg.session_secret, val) {
                return true;
            }
        }
    }
    false
}

fn unauth() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({ "error": "unauthorized" })),
    )
        .into_response()
}

fn json_err(code: StatusCode, msg: impl Into<String>) -> Response {
    (code, Json(json!({ "error": msg.into() }))).into_response()
}

async fn index_handler() -> Html<&'static str> {
    Html(INDEX_HTML)
}

#[derive(Deserialize)]
struct LoginReq {
    user: String,
    pass: String,
}

async fn login_handler(
    State(st): State<AppState>,
    Extension(guard): Extension<LoginMap>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<LoginReq>,
) -> Response {
    let ip = peer.ip();
    let now = unix_now();
    {
        let mut g = guard.lock().unwrap_or_else(|e| e.into_inner());
        if g.len() >= LOGIN_TRACK_MAX_IPS {
            g.retain(|_, entry| entry.1 > now);
            if g.len() >= LOGIN_TRACK_MAX_IPS {
                g.clear();
            }
        }
        if let Some(entry) = g.get(&ip) {
            if entry.1 > now {
                let wait = (entry.1 - now).max(1);
                return json_err(
                    StatusCode::TOO_MANY_REQUESTS,
                    format!("Слишком много попыток входа. Подождите {wait} сек."),
                );
            }
        }
    }
    let cfg = st.store.snapshot();
    let user_mismatch = !ct_eq(req.user.as_bytes(), cfg.admin_user.as_bytes());
    let pass_mismatch = !verify_pass(&req.pass, &cfg.admin_pass_hash);
    if user_mismatch || pass_mismatch {
        let mut g = guard.lock().unwrap_or_else(|e| e.into_inner());
        let entry = g.entry(ip).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(1);
        if entry.0 >= LOGIN_FAIL_LIMIT {
            entry.1 = now + LOGIN_LOCKOUT_SECS;
            entry.0 = 0;
        }
        return json_err(StatusCode::UNAUTHORIZED, "Неверный логин или пароль");
    }
    if needs_rehash(&cfg.admin_pass_hash) {
        let pass = req.pass.clone();
        let _ = st.store.write(|c| {
            c.admin_pass_hash = hash_pass(&pass);
            Ok(())
        });
    }
    {
        let mut g = guard.lock().unwrap_or_else(|e| e.into_inner());
        g.remove(&ip);
    }
    let exp = now + 7 * 86400;
    let tok = sign_session(&cfg.session_secret, &req.user, exp);
    let secure_attr = secure_cookie_attr(&headers);
    let cookie =
        format!("zg_sess={tok}; Path=/; HttpOnly; SameSite=Strict; Max-Age=604800{secure_attr}");
    (
        StatusCode::OK,
        [(header::SET_COOKIE, cookie)],
        Json(json!({ "ok": true })),
    )
        .into_response()
}

async fn logout_handler() -> Response {
    (
        StatusCode::OK,
        [(
            header::SET_COOKIE,
            "zg_sess=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0".to_string(),
        )],
        Json(json!({ "ok": true })),
    )
        .into_response()
}

async fn me_handler(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if !is_authed(&headers, &st.store) {
        return unauth();
    }
    Json(json!({ "ok": true })).into_response()
}

async fn status_handler(State(st): State<AppState>, headers: HeaderMap) -> Response {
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

        let quota_exceeded = c.traffic_limit_gb > 0
            && (c.total_rx + c.total_tx) >= c.traffic_limit_gb * 1_073_741_824;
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
            "link": st.store.encode_link(&cfg, c, None),
            "link_icmp": st.store.encode_link(&cfg, c, Some("icmp_cgnat")),
            "link_udp": st.store.encode_link(&cfg, c, Some("udp_wgobfs")),
            "wg_conf_full": st.store.build_wg_conf(&cfg, c, "full"),
            "wg_conf_split": st.store.build_wg_conf(&cfg, c, "split"),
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
            "sub_url": st.store.sub_url(&cfg),
        },
        "ai": ai_status,
        "clients": views,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct CreateClientReq {
    #[serde(default)]
    name: String,
    #[serde(default)]
    transport: String,
}

async fn create_client_handler(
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
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    let cfg = st.store.snapshot();
    let link = st.store.encode_link(&cfg, &client, None);
    Json(json!({ "client": client, "link": link })).into_response()
}

#[derive(Deserialize)]
struct ConfQuery {
    #[serde(default)]
    mode: String,
}

async fn client_conf_handler(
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

async fn client_toggle_handler(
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
        let c = cfg
            .clients
            .iter_mut()
            .find(|c| c.id == id)
            .ok_or_else(|| anyhow::anyhow!("client not found"))?;
        c.enabled = !c.enabled;
        Ok(c.clone())
    });
    let client = match res {
        Ok(c) => c,
        Err(e) => return json_err(StatusCode::NOT_FOUND, e.to_string()),
    };
    if client.enabled {
        let _ = st.wg.add_peer(&client).await;
    } else {
        let _ = st.wg.remove_peer(&client.pub_key).await;
    }
    Json(json!({ "enabled": client.enabled })).into_response()
}

#[derive(Deserialize)]
struct RenameReq {
    name: String,
}

async fn client_rename_handler(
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
    let res = st.store.write(|cfg| {
        let c = cfg
            .clients
            .iter_mut()
            .find(|c| c.id == id)
            .ok_or_else(|| anyhow::anyhow!("client not found"))?;
        c.name = new_name.clone();
        Ok(())
    });
    match res {
        Ok(()) => Json(json!({ "ok": true, "name": new_name })).into_response(),
        Err(e) => json_err(StatusCode::NOT_FOUND, e.to_string()),
    }
}

#[derive(Deserialize)]
struct ClientTransportReq {
    transport: String,
}

async fn client_transport_handler(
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
        let c = cfg
            .clients
            .iter_mut()
            .find(|c| c.id == id)
            .ok_or_else(|| anyhow::anyhow!("client not found"))?;
        c.transport = req.transport.clone();
        Ok(c.clone())
    });
    match res {
        Ok(c) => {
            let cfg = st.store.snapshot();
            Json(json!({ "ok": true, "link": st.store.encode_link(&cfg, &c, None) }))
                .into_response()
        }
        Err(e) => json_err(StatusCode::NOT_FOUND, e.to_string()),
    }
}

async fn client_delete_handler(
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
        let idx = cfg
            .clients
            .iter()
            .position(|c| c.id == id)
            .ok_or_else(|| anyhow::anyhow!("client not found"))?;
        let removed = cfg.clients.remove(idx);
        Ok(removed.pub_key)
    });
    match res {
        Ok(pub_key) => {
            let _ = st.wg.remove_peer(&pub_key).await;
            Json(json!({ "ok": true })).into_response()
        }
        Err(e) => json_err(StatusCode::NOT_FOUND, e.to_string()),
    }
}

async fn get_lists_handler(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if !is_authed(&headers, &st.store) {
        return unauth();
    }
    let cfg = st.store.snapshot();
    Json(&cfg.lists).into_response()
}

async fn save_lists_handler(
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
    let dpi_trimmed = req.dpi_config.trim().to_string();
    if dpi_trimmed.len() > 64 * 1024 {
        return json_err(StatusCode::BAD_REQUEST, "dpi_config too large (max 64 KB)");
    }
    let mut dpi_summary = String::new();
    if !dpi_trimmed.is_empty() {
        match DpiStrategy::parse(&dpi_trimmed) {
            Ok(parsed) => dpi_summary = parsed.summary(),
            Err(err) => return json_err(StatusCode::BAD_REQUEST, format!("DPI конфиг: {err}")),
        }
    }

    let saved = st.store.write(|cfg| {
        cfg.lists.vpn = clean_lines(&req.vpn);
        cfg.lists.direct = clean_lines(&req.direct);
        cfg.lists.smart = clean_lines(&req.smart);
        cfg.lists.auto = clean_lines(&req.auto);
        cfg.lists.subnets = clean_lines(&req.subnets);
        cfg.lists.apps = clean_lines_preserve_case(&req.apps);
        cfg.lists.dpi_config = dpi_trimmed;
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
struct DiscordVoiceReq {
    via_vpn: bool,
}

async fn toggle_discord_voice_handler(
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
            cfg.lists.direct.retain(|d| d != "discord.media");
            if !cfg.lists.vpn.iter().any(|d| d == "discord.media") {
                cfg.lists.vpn.push("discord.media".to_string());
            }
        } else {
            cfg.lists.vpn.retain(|d| d != "discord.media");
            if !cfg.lists.direct.iter().any(|d| d == "discord.media") {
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
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize)]
struct TransportReq {
    transport: String,
}

async fn set_transport_handler(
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

#[derive(Deserialize)]
struct PasswordReq {
    password: String,
}

async fn set_password_handler(
    State(st): State<AppState>,
    Extension(rate_limiter): Extension<ApiRateLimiter>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<PasswordReq>,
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
    if req.password.len() < 10 {
        return json_err(
            StatusCode::BAD_REQUEST,
            "Пароль должен быть не короче 10 символов",
        );
    }
    if let Err(e) = st.store.write(|cfg| {
        cfg.admin_pass_hash = hash_pass(&req.password);
        st.store.rotate_session_and_clean_creds(cfg);
        Ok(())
    }) {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    let cfg = st.store.snapshot();
    let tok = sign_session(&cfg.session_secret, &cfg.admin_user, unix_now() + 7 * 86400);
    let secure_attr = secure_cookie_attr(&headers);
    let cookie =
        format!("zg_sess={tok}; Path=/; HttpOnly; SameSite=Strict; Max-Age=604800{secure_attr}");
    (
        StatusCode::OK,
        [(header::SET_COOKIE, cookie)],
        Json(json!({ "ok": true })),
    )
        .into_response()
}

async fn logs_handler(State(st): State<AppState>, headers: HeaderMap) -> Response {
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

async fn update_check_handler(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if !is_authed(&headers, &st.store) {
        return unauth();
    }
    match tokio::task::spawn_blocking(|| check_github(DEFAULT_REPO)).await {
        Ok(Ok(info)) => Json(info).into_response(),
        Ok(Err(e)) => json_err(StatusCode::BAD_GATEWAY, e.to_string()),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn update_apply_handler(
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
    st.logs.log("[UPDATE] запущено обновление узла с GitHub…");
    tokio::spawn(async {
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        let _ = tokio::task::spawn_blocking(|| apply_update(DEFAULT_REPO, false)).await;
    });
    Json(json!({ "ok": true, "message": "Обновление запущено, панель перезапустится через 5–10 сек" })).into_response()
}

async fn sub_get_handler(
    State(st): State<AppState>,
    Path((token, file)): Path<(String, String)>,
) -> Response {
    let cfg = st.store.snapshot();
    if !ct_eq(token.as_bytes(), cfg.sub_token.as_bytes()) {
        return (StatusCode::FORBIDDEN, "forbidden").into_response();
    }
    match file.as_str() {
        "bundle.json" => Json(build_cloud_bundle(&cfg)).into_response(),
        "ai-config.json" => match sub_ai_config(&cfg) {
            Some(ai) => Json(ai).into_response(),
            None => (StatusCode::NOT_FOUND, "not found").into_response(),
        },
        "vpn-domains.txt" => plain_list(&cfg.lists.vpn),
        "direct-dpi.txt" => plain_list(&cfg.lists.direct),
        "smart-dns-domains.txt" => plain_list(&cfg.lists.smart),
        "autohostlist.txt" => plain_list(&cfg.lists.auto),
        _ => (StatusCode::NOT_FOUND, "not found").into_response(),
    }
}

async fn sub_post_handler(
    State(st): State<AppState>,
    Path((token, file)): Path<(String, String)>,
    Json(req): Json<DomainLists>,
) -> Response {
    let cfg = st.store.snapshot();
    if !ct_eq(token.as_bytes(), cfg.sub_token.as_bytes()) {
        return (StatusCode::FORBIDDEN, "forbidden").into_response();
    }
    if !cfg.server.allow_sub_push {
        return json_err(
            StatusCode::FORBIDDEN,
            "Push списков от клиентов отключён в настройках сервера",
        );
    }
    if file != "bundle.json" {
        return (StatusCode::METHOD_NOT_ALLOWED, "method not allowed").into_response();
    }
    let dpi_trimmed = req.dpi_config.trim().to_string();
    if dpi_trimmed.len() > 64 * 1024 {
        return json_err(StatusCode::BAD_REQUEST, "dpi_config too large (max 64 KB)");
    }
    if !dpi_trimmed.is_empty() {
        if let Err(err) = DpiStrategy::parse(&dpi_trimmed) {
            return json_err(StatusCode::BAD_REQUEST, format!("DPI конфиг: {err}"));
        }
    }
    let res = st.store.write(|c| {
        c.lists.vpn = clean_lines(&req.vpn);
        c.lists.direct = clean_lines(&req.direct);
        c.lists.smart = clean_lines(&req.smart);
        c.lists.auto = clean_lines(&req.auto);
        c.lists.subnets = clean_lines(&req.subnets);
        c.lists.apps = clean_lines_preserve_case(&req.apps);
        c.lists.dpi_config = dpi_trimmed;
        Ok(c.lists.clone())
    });
    match res {
        Ok(updated) => Json(updated).into_response(),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize)]
struct ClientMetaReq {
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

async fn client_meta_handler(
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

    let res = st.store.write(|cfg| {
        let c = cfg
            .clients
            .iter_mut()
            .find(|c| c.id == id)
            .ok_or_else(|| anyhow::anyhow!("client not found"))?;

        if let Some(name) = req.name {
            let name = name.trim().to_string();
            if name.is_empty() {
                return Err(anyhow::anyhow!("Пустое имя устройства"));
            }
            if name.len() > 64 {
                return Err(anyhow::anyhow!("Имя слишком длинное (макс. 64 символа)"));
            }
            c.name = name;
        }

        if let Some(note) = req.note {
            if note.len() > 256 {
                return Err(anyhow::anyhow!(
                    "Заметка слишком длинная (макс. 256 символов)"
                ));
            }
            c.note = note;
        }

        if let Some(limit) = req.traffic_limit_gb {
            c.traffic_limit_gb = limit;
        }

        if let Some(expires) = req.expires_at {
            if expires < 0 {
                return Err(anyhow::anyhow!("expires_at должен быть >= 0"));
            }
            c.expires_at = expires;
        }

        if let Some(transport) = req.transport {
            let transport = transport.trim();
            if transport != "icmp_cgnat" && transport != "udp_wgobfs" {
                return Err(anyhow::anyhow!("invalid transport"));
            }
            c.transport = transport.to_string();
        }

        Ok(c.clone())
    });

    match res {
        Ok(c) => {
            let cfg = st.store.snapshot();
            Json(json!({
                "ok": true,
                "client": {
                    "id": c.id,
                    "name": c.name,
                    "note": c.note,
                    "traffic_limit_gb": c.traffic_limit_gb,
                    "expires_at": c.expires_at,
                    "transport": c.transport,
                    "link": st.store.encode_link(&cfg, &c, None),
                }
            }))
            .into_response()
        }
        Err(e) => json_err(StatusCode::NOT_FOUND, e.to_string()),
    }
}

async fn client_reset_traffic_handler(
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
        let c = cfg
            .clients
            .iter_mut()
            .find(|c| c.id == id)
            .ok_or_else(|| anyhow::anyhow!("client not found"))?;
        c.total_rx = 0;
        c.total_tx = 0;
        Ok(c.clone())
    });

    match res {
        Ok(c) => Json(json!({ "ok": true, "client_id": c.id })).into_response(),
        Err(e) => json_err(StatusCode::NOT_FOUND, e.to_string()),
    }
}

#[derive(Deserialize)]
struct ServerSettingsReq {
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

async fn server_settings_handler(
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

    let res = st.store.write(|cfg| {
        let mut new_mode = None;
        let mut restart_needed = false;

        if let Some(transport) = &req.transport {
            let mode = ServerTransportMode::parse(transport)
                .ok_or_else(|| anyhow::anyhow!("invalid transport"))?;
            if cfg.server.transport != mode.as_str() {
                cfg.server.transport = mode.as_str().to_string();
                new_mode = Some(mode);
            }
        }

        if let Some(port) = req.port {
            if port == 0 {
                return Err(anyhow::anyhow!("port must be > 0"));
            }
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
            if mtu < 576 {
                return Err(anyhow::anyhow!("mtu must be between 576 and 65535"));
            }
            cfg.server.mtu = mtu;
        }

        if let Some(keepalive) = req.keepalive {
            cfg.server.keepalive = keepalive;
        }

        if let Some(allow_sub_push) = req.allow_sub_push {
            cfg.server.allow_sub_push = allow_sub_push;
        }

        if let Some(share_ai_key_in_sub) = req.share_ai_key_in_sub {
            cfg.server.share_ai_key_in_sub = share_ai_key_in_sub;
        }

        let mut parsed_dns = None;
        if let Some(dns_upstreams) = &req.dns_upstreams {
            let valid: Vec<SocketAddr> = dns_upstreams
                .iter()
                .filter_map(|s| s.trim().parse::<SocketAddr>().ok())
                .collect();
            if valid.is_empty() {
                return Err(anyhow::anyhow!(
                    "укажите хотя бы один валидный DNS (ip:port)"
                ));
            }
            cfg.server.dns_upstreams = valid.iter().map(ToString::to_string).collect();
            parsed_dns = Some(valid);
        }

        Ok((new_mode, restart_needed, parsed_dns))
    });

    match res {
        Ok((new_mode, restart_needed, parsed_dns)) => {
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
                    "Настройки сохранены. Для новых UDP-портов перезапустите службу zguard-server."
                } else {
                    "Настройки сохранены"
                }
            }))
            .into_response()
        }
        Err(e) => json_err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn diag_handler(State(st): State<AppState>, headers: HeaderMap) -> Response {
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

    // nftables active
    let nft_active = std::process::Command::new("nft")
        .args(["list", "table", "ip", "zguard_nat"])
        .output()
        .map(|o| o.status.success())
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

fn plain(s: String) -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        s,
    )
        .into_response()
}

fn plain_list(items: &[String]) -> Response {
    if items.is_empty() {
        plain(String::new())
    } else {
        plain(items.join("\n") + "\n")
    }
}

fn get_host_metrics() -> (u64, u64, u64) {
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

async fn ai_config_get_handler(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if !is_authed(&headers, &st.store) {
        return unauth();
    }
    let cfg = st.store.snapshot();
    let ai_cfg = &cfg.ai_config;

    let providers: Vec<serde_json::Value> = AiProvider::all()
        .iter()
        .map(|p| {
            json!({
                "id": p.as_str(),
                "name": p.display_name(),
                "default_base_url": p.default_base_url(),
                "default_model": p.default_model(),
                "preset_models": p.preset_models(),
            })
        })
        .collect();

    let default_prompts = AiPrompts::default();
    let api_key_masked = mask_api_key(&ai_cfg.api_key);

    Json(json!({
        "enabled": ai_cfg.enabled,
        "provider": ai_cfg.provider.as_str(),
        "api_key": "",
        "has_api_key": !ai_cfg.api_key.is_empty(),
        "api_key_masked": api_key_masked,
        "base_url": ai_cfg.base_url,
        "model": ai_cfg.model,
        "temperature": ai_cfg.temperature,
        "auto_resolve_tails": ai_cfg.auto_resolve_tails,
        "sync_with_panel": ai_cfg.sync_with_panel,
        "prompts": {
            "tail_resolver": ai_cfg.prompts.tail_resolver,
            "dpi_trainer": ai_cfg.prompts.dpi_trainer,
            "routing_assistant": ai_cfg.prompts.routing_assistant,
            "network_doctor": ai_cfg.prompts.network_doctor,
        },
        "providers": providers,
        "default_prompts": {
            "tail_resolver": default_prompts.tail_resolver,
            "dpi_trainer": default_prompts.dpi_trainer,
            "routing_assistant": default_prompts.routing_assistant,
            "network_doctor": default_prompts.network_doctor,
        },
    }))
    .into_response()
}

#[derive(Deserialize)]
struct AiConfigPostReq {
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    provider: Option<String>,
    #[serde(default)]
    api_key: Option<String>,
    #[serde(default)]
    clear_api_key: Option<bool>,
    #[serde(default)]
    base_url: Option<String>,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    temperature: Option<f32>,
    #[serde(default)]
    auto_resolve_tails: Option<bool>,
    #[serde(default)]
    sync_with_panel: Option<bool>,
    #[serde(default)]
    prompts: Option<AiPromptsPostReq>,
}

#[derive(Deserialize)]
struct AiPromptsPostReq {
    #[serde(default)]
    tail_resolver: Option<String>,
    #[serde(default)]
    dpi_trainer: Option<String>,
    #[serde(default)]
    routing_assistant: Option<String>,
    #[serde(default)]
    network_doctor: Option<String>,
}

async fn ai_config_post_handler(
    State(st): State<AppState>,
    Extension(rate_limiter): Extension<ApiRateLimiter>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<AiConfigPostReq>,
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
        if let Some(enabled) = req.enabled {
            cfg.ai_config.enabled = enabled;
        }
        if let Some(provider_str) = req.provider {
            if let Some(p) = AiProvider::all()
                .iter()
                .find(|p| p.as_str() == provider_str)
            {
                cfg.ai_config.provider = *p;
            } else {
                return Err(anyhow::anyhow!("unknown provider"));
            }
        }
        if let Some(api_key) = req.api_key {
            let clear = req.clear_api_key.unwrap_or(false);
            if !api_key.trim().is_empty() || clear {
                cfg.ai_config.api_key = api_key.trim().to_string();
            }
        }
        if let Some(base_url) = req.base_url {
            cfg.ai_config.base_url = base_url;
        }
        if let Some(model) = req.model {
            cfg.ai_config.model = model;
        }
        if let Some(temperature) = req.temperature {
            cfg.ai_config.temperature = temperature.clamp(0.0, 1.5);
        }
        if let Some(auto_resolve_tails) = req.auto_resolve_tails {
            cfg.ai_config.auto_resolve_tails = auto_resolve_tails;
        }
        if let Some(sync_with_panel) = req.sync_with_panel {
            cfg.ai_config.sync_with_panel = sync_with_panel;
        }
        if let Some(prompts) = req.prompts {
            if let Some(tail_resolver) = prompts.tail_resolver {
                cfg.ai_config.prompts.tail_resolver = tail_resolver;
            }
            if let Some(dpi_trainer) = prompts.dpi_trainer {
                cfg.ai_config.prompts.dpi_trainer = dpi_trainer;
            }
            if let Some(routing_assistant) = prompts.routing_assistant {
                cfg.ai_config.prompts.routing_assistant = routing_assistant;
            }
            if let Some(network_doctor) = prompts.network_doctor {
                cfg.ai_config.prompts.network_doctor = network_doctor;
            }
        }
        cfg.ai_config.normalize();
        Ok(())
    });

    match res {
        Ok(()) => {
            let cfg = st.store.snapshot();
            let ai_cfg = &cfg.ai_config;
            let api_key_masked = mask_api_key(&ai_cfg.api_key);
            Json(json!({
                "ok": true,
                "enabled": ai_cfg.enabled,
                "provider": ai_cfg.provider.as_str(),
                "api_key": "",
                "has_api_key": !ai_cfg.api_key.is_empty(),
                "api_key_masked": api_key_masked,
                "base_url": ai_cfg.base_url,
                "model": ai_cfg.model,
                "temperature": ai_cfg.temperature,
                "auto_resolve_tails": ai_cfg.auto_resolve_tails,
                "sync_with_panel": ai_cfg.sync_with_panel,
            }))
            .into_response()
        }
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize)]
struct AiTestReq {
    #[serde(default)]
    provider: Option<String>,
    #[serde(default)]
    api_key: Option<String>,
    #[serde(default)]
    base_url: Option<String>,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    temperature: Option<f32>,
}

async fn ai_test_handler(
    State(st): State<AppState>,
    Extension(rate_limiter): Extension<ApiRateLimiter>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<AiTestReq>,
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

    let cfg = st.store.snapshot();
    let mut saved_norm = cfg.ai_config.clone();
    saved_norm.normalize();
    let mut test_cfg = saved_norm.clone();

    if let Some(provider_str) = req.provider {
        if let Some(p) = AiProvider::all()
            .iter()
            .find(|p| p.as_str() == provider_str)
        {
            test_cfg.provider = *p;
        } else {
            return json_err(StatusCode::BAD_REQUEST, "unknown provider");
        }
    }
    if let Some(base_url) = req.base_url {
        test_cfg.base_url = base_url;
    }
    if let Some(model) = req.model {
        test_cfg.model = model;
    }
    if let Some(temperature) = req.temperature {
        test_cfg.temperature = temperature.clamp(0.0, 1.5);
    }
    test_cfg.normalize();

    let supplied_key = req
        .api_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(k) = supplied_key {
        test_cfg.api_key = k.to_string();
    } else {
        let same_target = test_cfg.provider == saved_norm.provider
            && test_cfg
                .base_url
                .trim_end_matches('/')
                .eq_ignore_ascii_case(saved_norm.base_url.trim_end_matches('/'));
        if !same_target {
            return json_err(
                StatusCode::BAD_REQUEST,
                "Укажите API-ключ для проверки нового провайдера или Base URL",
            );
        }
    }

    match test_ai_connection(&test_cfg).await {
        Ok(resp) => Json(json!({ "ok": true, "response": resp })).into_response(),
        Err(e) => Json(json!({ "ok": false, "error": e.to_string() })).into_response(),
    }
}

#[derive(Deserialize)]
struct AiModelsReq {
    #[serde(default)]
    provider: Option<String>,
    #[serde(default)]
    api_key: Option<String>,
    #[serde(default)]
    base_url: Option<String>,
    #[serde(default)]
    model: Option<String>,
}

async fn ai_models_handler(
    State(st): State<AppState>,
    Extension(rate_limiter): Extension<ApiRateLimiter>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<AiModelsReq>,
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

    let cfg = st.store.snapshot();
    let mut saved_norm = cfg.ai_config.clone();
    saved_norm.normalize();
    let mut models_cfg = saved_norm.clone();

    if let Some(provider_str) = req.provider {
        if let Some(p) = AiProvider::all()
            .iter()
            .find(|p| p.as_str() == provider_str)
        {
            models_cfg.provider = *p;
        } else {
            return json_err(StatusCode::BAD_REQUEST, "unknown provider");
        }
    }
    if let Some(base_url) = req.base_url {
        models_cfg.base_url = base_url;
    }
    if let Some(model) = req.model {
        models_cfg.model = model;
    }
    models_cfg.normalize();

    let supplied_key = req
        .api_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(k) = supplied_key {
        models_cfg.api_key = k.to_string();
    } else {
        let same_target = models_cfg.provider == saved_norm.provider
            && models_cfg
                .base_url
                .trim_end_matches('/')
                .eq_ignore_ascii_case(saved_norm.base_url.trim_end_matches('/'));
        if !same_target {
            return json_err(
                StatusCode::BAD_REQUEST,
                "Укажите API-ключ для загрузки моделей с нового провайдера или Base URL",
            );
        }
    }

    if models_cfg.api_key.trim().is_empty() {
        return json_err(
            StatusCode::BAD_REQUEST,
            "API key is required to list models",
        );
    }

    match list_ai_models(&models_cfg).await {
        Ok(models) => Json(json!({ "models": models })).into_response(),
        Err(e) => json_err(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}

#[derive(Deserialize)]
struct AiResolveReq {
    query: String,
    #[serde(default)]
    apply: bool,
}

async fn ai_resolve_handler(
    State(st): State<AppState>,
    Extension(rate_limiter): Extension<ApiRateLimiter>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<AiResolveReq>,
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

    let cfg = st.store.snapshot();
    if !cfg.ai_config.enabled || cfg.ai_config.api_key.trim().is_empty() {
        return json_err(
            StatusCode::BAD_REQUEST,
            "AI agent is not configured or API key is missing",
        );
    }

    match resolve_tail(
        &cfg.ai_config,
        &req.query,
        &cfg.lists.vpn,
        &cfg.lists.direct,
    )
    .await
    {
        Ok(res) => {
            let mut response = json!({
                "service": res.service,
                "verdict": res.verdict,
                "safe_dependencies": res.safe_dependencies,
                "blocked_root_cdns": res.blocked_root_cdns,
                "reason": res.reason,
            });

            if req.apply && (res.verdict == "vpn" || res.verdict == "dpi") {
                let vpn_add = if res.verdict == "vpn" {
                    res.safe_dependencies.clone()
                } else {
                    vec![]
                };
                let direct_add = if res.verdict == "dpi" {
                    res.safe_dependencies.clone()
                } else {
                    vec![]
                };

                let write_res = st.store.write(|c| {
                    for d in &vpn_add {
                        if !c.lists.vpn.iter().any(|x| x.eq_ignore_ascii_case(d)) {
                            c.lists.vpn.push(d.clone());
                        }
                    }
                    for d in &direct_add {
                        if !c.lists.direct.iter().any(|x| x.eq_ignore_ascii_case(d)) {
                            c.lists.direct.push(d.clone());
                        }
                    }
                    c.lists.vpn = clean_lines(&c.lists.vpn);
                    c.lists.direct = clean_lines(&c.lists.direct);
                    Ok((vpn_add.clone(), direct_add.clone()))
                });

                match write_res {
                    Ok((vpn_add, direct_add)) => {
                        response["applied"] =
                            json!({ "vpn_add": vpn_add, "direct_add": direct_add });
                    }
                    Err(e) => {
                        response["apply_error"] = json!(e.to_string());
                    }
                }
            }

            Json(response).into_response()
        }
        Err(e) => json_err(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}

#[derive(Deserialize)]
struct AiRouteReq {
    query: String,
    #[serde(default)]
    apply: bool,
}

async fn ai_route_handler(
    State(st): State<AppState>,
    Extension(rate_limiter): Extension<ApiRateLimiter>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<AiRouteReq>,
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

    let cfg = st.store.snapshot();
    if !cfg.ai_config.enabled || cfg.ai_config.api_key.trim().is_empty() {
        return json_err(
            StatusCode::BAD_REQUEST,
            "AI agent is not configured or API key is missing",
        );
    }

    let running_processes: Vec<String> = Vec::new();

    match suggest_routing(
        &cfg.ai_config,
        &req.query,
        &running_processes,
        &cfg.lists.vpn,
        &cfg.lists.direct,
        &cfg.lists.apps,
    )
    .await
    {
        Ok(res) => {
            let mut response = json!({
                "explanation": res.explanation,
                "vpn_add": res.vpn_add,
                "direct_add": res.direct_add,
                "smart_add": res.smart_add,
                "apps_add": res.apps_add,
                "apps_remove": res.apps_remove,
            });

            if req.apply {
                let write_res = st.store.write(|c| {
                    for d in &res.vpn_add {
                        if !c.lists.vpn.iter().any(|x| x.eq_ignore_ascii_case(d)) {
                            c.lists.vpn.push(d.clone());
                        }
                    }
                    for d in &res.direct_add {
                        if !c.lists.direct.iter().any(|x| x.eq_ignore_ascii_case(d)) {
                            c.lists.direct.push(d.clone());
                        }
                    }
                    for d in &res.smart_add {
                        if !c.lists.smart.iter().any(|x| x.eq_ignore_ascii_case(d)) {
                            c.lists.smart.push(d.clone());
                        }
                    }
                    for a in &res.apps_add {
                        if !c.lists.apps.iter().any(|x| x.eq_ignore_ascii_case(a)) {
                            c.lists.apps.push(a.clone());
                        }
                    }
                    for a in &res.apps_remove {
                        c.lists.apps.retain(|x| !x.eq_ignore_ascii_case(a));
                    }
                    c.lists.vpn = clean_lines(&c.lists.vpn);
                    c.lists.direct = clean_lines(&c.lists.direct);
                    c.lists.smart = clean_lines(&c.lists.smart);
                    c.lists.apps = clean_lines_preserve_case(&c.lists.apps);
                    Ok(())
                });

                match write_res {
                    Ok(()) => {
                        response["applied"] = json!(true);
                    }
                    Err(e) => {
                        response["apply_error"] = json!(e.to_string());
                    }
                }
            }

            Json(response).into_response()
        }
        Err(e) => json_err(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}

#[derive(Deserialize)]
struct AiDiagnoseReq {}

async fn ai_diagnose_handler(
    State(st): State<AppState>,
    Extension(rate_limiter): Extension<ApiRateLimiter>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(_req): Json<AiDiagnoseReq>,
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

    let cfg = st.store.snapshot();
    if !cfg.ai_config.enabled || cfg.ai_config.api_key.trim().is_empty() {
        return json_err(
            StatusCode::BAD_REQUEST,
            "AI agent is not configured or API key is missing",
        );
    }

    let stats = st.wg.get_stats().await;
    let (_up_sec, _mem_used, _mem_tot) = get_host_metrics();
    let (_udp_primary_bound, _udp_alt_bound, _icmp_bound) = st.wg.bound_status();

    let adapters = vec![AdapterInfo {
        name: cfg.server.wan_iface.clone(),
        ip: format!("{}.1", cfg.server.subnet),
        gateway: None,
        mtu: cfg.server.mtu,
        dns_servers: cfg.server.dns_upstreams.clone(),
    }];

    let log_lines = st.logs.snapshot();
    let start = log_lines.len().saturating_sub(40);
    let log_tail = log_lines[start..].join("\n");
    let redacted_log_tail = DpiTelemetryLog::redact_secrets(&log_tail);

    let online_peers = stats.values().filter(|s| s.online).count();
    let snapshot = NetworkDiagSnapshot {
        adapters,
        conflicting_tuns: vec![],
        dns_bind: DnsBindInfo {
            port: 53,
            success: true,
            error: None,
        },
        ping_10_66_66_1: PingInfo {
            rtt_ms: None,
            success: online_peers > 0,
        },
        transport: cfg.server.transport.clone(),
        alt_port: cfg.server.alt_port,
        log_tail: format!("online_peers={online_peers}\n{redacted_log_tail}"),
    };

    match diagnose_network(&cfg.ai_config, &snapshot).await {
        Ok(diag) => Json(json!({
            "severity": diag.severity,
            "summary": diag.summary,
            "root_cause": diag.root_cause,
            "actions": diag.actions,
        }))
        .into_response(),
        Err(e) => json_err(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}
