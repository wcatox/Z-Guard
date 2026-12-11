use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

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
use zguard_core::LogBuffer;
use zguard_dpi::DpiStrategy;

use crate::store::{
    clean_lines, clean_lines_preserve_case, ct_eq, gen_wg_keypair, hash_pass, iso_now,
    needs_rehash, next_free_ip, rand_hex, sign_session, unix_now, verify_pass, verify_session,
    Client, DomainLists, ServerTransportMode, Store,
};
use crate::updater::{apply_update, check_github, CURRENT_VERSION, DEFAULT_REPO};
use crate::wg_engine::WgEngine;

const INDEX_HTML: &str = include_str!("ui.html");

#[derive(Clone)]
pub struct AppState {
    pub store: Arc<Store>,
    pub wg: Arc<WgEngine>,
    pub logs: Arc<LogBuffer>,
}

/// Per-IP login throttle state: (failed_attempts, locked_until_unix).
type LoginMap = Arc<Mutex<HashMap<IpAddr, (u32, i64)>>>;

const LOGIN_FAIL_LIMIT: u32 = 5;
const LOGIN_LOCKOUT_SECS: i64 = 60;
const LOGIN_TRACK_MAX_IPS: usize = 4096;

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
        .route("/api/clients/{id}", delete(client_delete_handler))
        .route(
            "/api/lists",
            get(get_lists_handler).post(save_lists_handler),
        )
        .route("/api/discord-voice", post(toggle_discord_voice_handler))
        .route("/api/transport", post(set_transport_handler))
        .route("/api/password", post(set_password_handler))
        .route("/api/logs", get(logs_handler))
        .route("/api/update/check", get(update_check_handler))
        .route("/api/update/apply", post(update_apply_handler))
        .route(
            "/sub/{token}/{file}",
            get(sub_get_handler).post(sub_post_handler),
        )
        .with_state(state)
        .layer(Extension(Arc::new(Mutex::new(
            HashMap::<IpAddr, (u32, i64)>::new(),
        ))))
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
    let secret = store.snapshot().session_secret;
    for part in cookie_hdr.split(';') {
        let part = part.trim();
        if let Some(val) = part.strip_prefix("zg_sess=") {
            if verify_session(&secret, val) {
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
    Json(req): Json<LoginReq>,
) -> Response {
    // Key strictly on the peer socket address; X-Forwarded-For is intentionally
    // ignored so a client cannot spoof its way past the throttle.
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
    if req.user != cfg.admin_user || !verify_pass(&req.pass, &cfg.admin_pass_hash) {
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
    let cookie = format!("zg_sess={tok}; Path=/; HttpOnly; SameSite=Lax; Max-Age=604800");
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
            "zg_sess=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0".to_string(),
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
    let mut views = Vec::with_capacity(cfg.clients.len());

    for c in &cfg.clients {
        let peer_stat = stats.get(&c.pub_key).cloned().unwrap_or_default();
        if peer_stat.online {
            online += 1;
        }
        views.push(json!({
            "id": c.id,
            "name": c.name,
            "ip": c.ip,
            "priv_key": c.priv_key,
            "pub_key": c.pub_key,
            "enabled": c.enabled,
            "created_at": c.created_at,
            "transport": c.transport,
            "stat": peer_stat,
            "link": st.store.encode_link(&cfg, c, None),
            "link_icmp": st.store.encode_link(&cfg, c, Some("icmp_cgnat")),
            "link_udp": st.store.encode_link(&cfg, c, Some("udp_wgobfs")),
        }));
    }

    Json(json!({
        "wg_active": true,
        "obfs_active": true,
        "engine": "rust-gotatun",
        "version": CURRENT_VERSION,
        "uptime_sec": up_sec,
        "mem_used_mb": mem_used,
        "mem_total_mb": mem_tot,
        "online_count": online,
        "discord_voice_vpn": cfg.lists.vpn.iter().any(|d| d == "discord.media")
            && !cfg.lists.direct.iter().any(|d| d == "discord.media"),
        "server": {
            "public_ip": cfg.server.public_ip,
            "port": cfg.server.port,
            "wan_iface": cfg.server.wan_iface,
            "transport": cfg.server.transport,
            "mtu": cfg.server.mtu,
            "sub_url": st.store.sub_url(&cfg),
        },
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
    headers: HeaderMap,
    Json(req): Json<CreateClientReq>,
) -> Response {
    if !is_authed(&headers, &st.store) {
        return unauth();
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
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if !is_authed(&headers, &st.store) {
        return unauth();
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
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<RenameReq>,
) -> Response {
    if !is_authed(&headers, &st.store) {
        return unauth();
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
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<ClientTransportReq>,
) -> Response {
    if !is_authed(&headers, &st.store) {
        return unauth();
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
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if !is_authed(&headers, &st.store) {
        return unauth();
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
    Json(st.store.snapshot().lists).into_response()
}

async fn save_lists_handler(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<DomainLists>,
) -> Response {
    if !is_authed(&headers, &st.store) {
        return unauth();
    }
    let dpi_trimmed = req.dpi_config.trim().to_string();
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
    headers: HeaderMap,
    Json(req): Json<DiscordVoiceReq>,
) -> Response {
    if !is_authed(&headers, &st.store) {
        return unauth();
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
    headers: HeaderMap,
    Json(req): Json<TransportReq>,
) -> Response {
    if !is_authed(&headers, &st.store) {
        return unauth();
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
    headers: HeaderMap,
    Json(req): Json<PasswordReq>,
) -> Response {
    if !is_authed(&headers, &st.store) {
        return unauth();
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
    // The secret just rotated, so hand the current admin a fresh valid cookie.
    let cfg = st.store.snapshot();
    let tok = sign_session(&cfg.session_secret, &cfg.admin_user, unix_now() + 7 * 86400);
    let cookie = format!("zg_sess={tok}; Path=/; HttpOnly; SameSite=Lax; Max-Age=604800");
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
    Json(json!({ "lines": lines })).into_response()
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

async fn update_apply_handler(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if !is_authed(&headers, &st.store) {
        return unauth();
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
        "bundle.json" => Json(cfg.lists).into_response(),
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
    if file != "bundle.json" {
        return (StatusCode::METHOD_NOT_ALLOWED, "method not allowed").into_response();
    }
    let dpi_trimmed = req.dpi_config.trim().to_string();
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
