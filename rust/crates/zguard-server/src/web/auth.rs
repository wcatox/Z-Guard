use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Extension, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::json;
use zeroize::Zeroize;

use super::{
    json_err, ApiRateLimiter, AppState, LoginMap, LOGIN_FAIL_LIMIT, LOGIN_LOCKOUT_SECS,
    LOGIN_TRACK_MAX_IPS,
};
use crate::store::{
    ct_eq, hash_pass, needs_rehash, sign_session, unix_now, verify_pass, verify_session_for_user,
    Store,
};

fn parse_host_and_port(raw: &str) -> Option<(String, Option<u16>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &rest[..end];
        if host.is_empty() {
            return None;
        }
        let tail = &rest[end + 1..];
        let port = if tail.is_empty() {
            None
        } else {
            let p_str = tail.strip_prefix(':')?;
            Some(p_str.parse::<u16>().ok()?)
        };
        return Some((host.to_ascii_lowercase(), port));
    }
    if let Some((host, p_str)) = trimmed.rsplit_once(':') {
        if host.is_empty() || host.contains(':') {
            return None;
        }
        let port = p_str.parse::<u16>().ok()?;
        Some((host.to_ascii_lowercase(), Some(port)))
    } else {
        Some((trimmed.to_ascii_lowercase(), None))
    }
}

fn default_port_for_scheme(scheme: &str) -> Option<u16> {
    if scheme.eq_ignore_ascii_case("https") {
        Some(443)
    } else if scheme.eq_ignore_ascii_case("http") {
        Some(80)
    } else {
        None
    }
}

pub(super) fn same_host_check(headers: &HeaderMap) -> bool {
    let Some(host_raw) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let Some((host, host_port)) = parse_host_and_port(host_raw) else {
        return false;
    };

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
            let Some(origin_host_raw) = url.host_str() else {
                return false;
            };
            let origin_host = origin_host_raw
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_ascii_lowercase();
            if origin_host != host {
                return false;
            }
            let Some(origin_port) = url.port_or_known_default() else {
                return false;
            };
            let expected_port = host_port.or_else(|| default_port_for_scheme(url.scheme()));
            if expected_port != Some(origin_port) {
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

pub(super) fn is_authed(headers: &HeaderMap, store: &Store) -> bool {
    let Some(cookie_hdr) = headers.get(header::COOKIE).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let cfg = store.snapshot();
    for part in cookie_hdr.split(';') {
        let part = part.trim();
        if let Some(val) = part.strip_prefix("zg_sess=") {
            if verify_session_for_user(&cfg.session_secret, &cfg.admin_user, val) {
                return true;
            }
        }
    }
    false
}

pub(super) fn unauth() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({ "error": "unauthorized" })),
    )
        .into_response()
}

#[derive(Deserialize)]
pub(super) struct LoginReq {
    user: String,
    pass: String,
}

pub(super) async fn login_handler(
    State(st): State<AppState>,
    Extension(guard): Extension<LoginMap>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<LoginReq>,
) -> Response {
    if !same_host_check(&headers) {
        return json_err(StatusCode::FORBIDDEN, "Origin/Referer mismatch");
    }
    let ip = peer.ip();
    let now = unix_now();
    {
        let mut g = guard.lock().unwrap_or_else(|e| e.into_inner());
        if !g.contains_key(&ip) && g.len() >= LOGIN_TRACK_MAX_IPS {
            g.retain(|_, entry| {
                entry.1 > now || now.saturating_sub(entry.2) < LOGIN_LOCKOUT_SECS * 5
            });
            if g.len() >= LOGIN_TRACK_MAX_IPS {
                let evict_key = g
                    .iter()
                    .filter(|(_, e)| e.1 <= now)
                    .min_by_key(|(_, e)| e.2)
                    .or_else(|| g.iter().min_by_key(|(_, e)| e.1))
                    .map(|(k, _)| *k);
                if let Some(k) = evict_key {
                    g.remove(&k);
                }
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
    let mut pass_raw = req.pass;
    let mut pass_for_verify = pass_raw.clone();
    let stored_hash = cfg.admin_pass_hash.clone();
    let pass_ok = tokio::task::spawn_blocking(move || {
        let ok = verify_pass(&pass_for_verify, &stored_hash);
        pass_for_verify.zeroize();
        ok
    })
    .await
    .unwrap_or(false);
    let pass_mismatch = !pass_ok;
    if user_mismatch || pass_mismatch {
        pass_raw.zeroize();
        let mut g = guard.lock().unwrap_or_else(|e| e.into_inner());
        let entry = g.entry(ip).or_insert((0, 0, now));
        entry.0 = entry.0.saturating_add(1);
        entry.2 = now;
        if entry.0 >= LOGIN_FAIL_LIMIT {
            entry.1 = now + LOGIN_LOCKOUT_SECS;
            entry.0 = 0;
        }
        return json_err(StatusCode::UNAUTHORIZED, "Неверный логин или пароль");
    }
    if needs_rehash(&cfg.admin_pass_hash) {
        let mut pass = pass_raw;
        if let Ok(hashed) = tokio::task::spawn_blocking(move || {
            let h = hash_pass(&pass);
            pass.zeroize();
            h
        })
        .await
        {
            let _ = st.store.write(|c| {
                c.admin_pass_hash = hashed;
                Ok(())
            });
        }
    } else {
        pass_raw.zeroize();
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

pub(super) async fn logout_handler(headers: HeaderMap) -> Response {
    if !same_host_check(&headers) {
        return json_err(StatusCode::FORBIDDEN, "Origin/Referer mismatch");
    }
    let secure_attr = secure_cookie_attr(&headers);
    let cookie = format!("zg_sess=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{secure_attr}");
    (
        StatusCode::OK,
        [(header::SET_COOKIE, cookie)],
        Json(json!({ "ok": true })),
    )
        .into_response()
}

pub(super) async fn me_handler(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if !is_authed(&headers, &st.store) {
        return unauth();
    }
    Json(json!({ "ok": true })).into_response()
}

#[derive(Deserialize)]
pub(super) struct PasswordReq {
    password: String,
}

pub(super) async fn set_password_handler(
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
    if req.password.chars().count() < 10 {
        return json_err(
            StatusCode::BAD_REQUEST,
            "Пароль должен быть не короче 10 символов",
        );
    }
    let mut pass = req.password;
    let hashed = match tokio::task::spawn_blocking(move || {
        let h = hash_pass(&pass);
        pass.zeroize();
        h
    })
    .await
    {
        Ok(h) => h,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    if let Err(e) = st.store.write(|cfg| {
        cfg.admin_pass_hash = hashed;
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
