use std::net::SocketAddr;

use axum::body::{to_bytes, Body};
use axum::extract::{ConnectInfo, Extension, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

use super::auth::{is_authed, same_host_check, unauth};
use super::lists::validate_and_clean_lists;
use super::{json_err, plain_list, ApiRateLimiter, AppState, SubReadRateLimiter};
use crate::store::{build_cloud_bundle, ct_eq, rand_hex, sub_ai_config, DomainLists};

pub(super) async fn sub_url_handler(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if !is_authed(&headers, &st.store) {
        return unauth();
    }
    let cfg = st.store.snapshot();
    Json(json!({ "sub_url": st.store.sub_url(&cfg) })).into_response()
}

pub(super) async fn sub_rotate_handler(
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
    if let Err(e) = st.store.write(|cfg| {
        cfg.sub_token = rand_hex(16);
        Ok(())
    }) {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    st.logs.log("[PANEL] токен подписки /sub перевыпущен");
    let cfg = st.store.snapshot();
    Json(json!({ "ok": true, "sub_url": st.store.sub_url(&cfg) })).into_response()
}

pub(super) async fn sub_get_handler(
    State(st): State<AppState>,
    Extension(rate_limiter): Extension<SubReadRateLimiter>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path((token, file)): Path<(String, String)>,
) -> Response {
    if !rate_limiter.check(peer.ip()) {
        return json_err(StatusCode::TOO_MANY_REQUESTS, "Rate limit exceeded");
    }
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

pub(super) async fn sub_post_handler(
    State(st): State<AppState>,
    Extension(rate_limiter): Extension<ApiRateLimiter>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path((token, file)): Path<(String, String)>,
    body: Body,
) -> Response {
    if !rate_limiter.check(peer.ip()) {
        return json_err(StatusCode::TOO_MANY_REQUESTS, "Rate limit exceeded");
    }
    let cfg = st.store.snapshot();
    if !ct_eq(token.as_bytes(), cfg.sub_token.as_bytes()) {
        return (StatusCode::FORBIDDEN, "forbidden").into_response();
    }
    if file != "bundle.json" {
        return (StatusCode::METHOD_NOT_ALLOWED, "method not allowed").into_response();
    }
    if !cfg.server.allow_sub_push {
        return json_err(
            StatusCode::FORBIDDEN,
            "Push списков от клиентов отключён в настройках сервера",
        );
    }
    let body = match to_bytes(body, 512 * 1024).await {
        Ok(b) => b,
        Err(_) => return json_err(StatusCode::PAYLOAD_TOO_LARGE, "request body too large"),
    };
    let req: DomainLists = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(_) => return json_err(StatusCode::BAD_REQUEST, "invalid JSON"),
    };
    let (cleaned, _summary) = match validate_and_clean_lists(&req) {
        Ok(pair) => pair,
        Err(msg) => return json_err(StatusCode::BAD_REQUEST, msg),
    };
    let res = st.store.write(|c| {
        c.lists = cleaned;
        Ok(c.lists.clone())
    });
    match res {
        Ok(updated) => Json(updated).into_response(),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}
