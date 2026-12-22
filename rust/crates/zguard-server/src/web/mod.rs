mod ai;
mod auth;
mod clients;
mod diag;
mod lists;
mod settings;
mod sub;

pub(crate) use settings::validate_dns_upstream_addr;

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::Request;
use axum::http::{header, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Extension, Json, Router};
use serde_json::json;
use tokio::sync::RwLock;
use zguard_core::LogBuffer;

use crate::store::Store;
use crate::wg_engine::WgEngine;

const UI_INDEX_HTML: &str = include_str!("../ui/index.html");
const UI_STYLES_CSS: &str = include_str!("../ui/styles.css");
const UI_QR_JS: &str = include_str!("../ui/qr.js");
const UI_APP_JS: &str = include_str!("../ui/app.js");
const UI_AI_JS: &str = include_str!("../ui/ai.js");

const CSP_VALUE: &str = concat!(
    "default-src 'self'; ",
    "script-src 'self'; ",
    "style-src 'self'; ",
    "img-src 'self' data:; ",
    "base-uri 'self'; ",
    "object-src 'none'; ",
    "frame-ancestors 'none'",
);

#[derive(Clone)]
pub struct AppState {
    pub store: Arc<Store>,
    pub wg: Arc<WgEngine>,
    pub logs: Arc<LogBuffer>,
    pub dns_upstreams: Arc<RwLock<Vec<SocketAddr>>>,
    pub dns_bound: Arc<std::sync::atomic::AtomicBool>,
    pub repo: String,
}

/// Per-IP login throttle state: (failed_attempts, locked_until_unix, last_attempt_unix).
pub(super) type LoginMap = Arc<Mutex<HashMap<IpAddr, (u32, i64, i64)>>>;

pub(super) const LOGIN_FAIL_LIMIT: u32 = 5;
pub(super) const LOGIN_LOCKOUT_SECS: i64 = 60;
pub(super) const LOGIN_TRACK_MAX_IPS: usize = 4096;

const API_RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);
const API_RATE_LIMIT_MAX: u32 = 30;
const SUB_READ_RATE_LIMIT_MAX: u32 = 120;
const API_RATE_LIMIT_MAX_IPS: usize = 8192;

pub(super) const MAX_LIST_ENTRIES: usize = 5_000;
pub(super) const MAX_SUBNETS_ENTRIES: usize = 2_000;
pub(super) const MAX_APPS_ENTRIES: usize = 1_000;
pub(super) const MAX_ENTRY_LEN: usize = 256;

#[derive(Debug, Clone)]
pub(super) struct ApiRateLimiter {
    inner: Arc<Mutex<HashMap<IpAddr, (u32, Instant)>>>,
    max_per_window: u32,
}

impl ApiRateLimiter {
    fn new() -> Self {
        Self::with_limit(API_RATE_LIMIT_MAX)
    }

    fn with_limit(max_per_window: u32) -> Self {
        Self {
            inner: Arc::new(Mutex::new(HashMap::new())),
            max_per_window,
        }
    }

    pub(super) fn check(&self, ip: IpAddr) -> bool {
        let now = Instant::now();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.contains_key(&ip) && guard.len() >= API_RATE_LIMIT_MAX_IPS {
            guard.retain(|_, (_, ts)| now.duration_since(*ts) < API_RATE_LIMIT_WINDOW);
            if guard.len() >= API_RATE_LIMIT_MAX_IPS {
                if let Some(oldest) = guard.iter().min_by_key(|(_, (_, ts))| *ts).map(|(k, _)| *k) {
                    guard.remove(&oldest);
                }
            }
        }
        let entry = guard.entry(ip).or_insert((0, now));
        if now.duration_since(entry.1) >= API_RATE_LIMIT_WINDOW {
            entry.0 = 1;
            entry.1 = now;
            true
        } else {
            entry.0 = entry.0.saturating_add(1);
            entry.0 <= self.max_per_window
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct SubReadRateLimiter(ApiRateLimiter);

impl SubReadRateLimiter {
    fn new() -> Self {
        Self(ApiRateLimiter::with_limit(SUB_READ_RATE_LIMIT_MAX))
    }

    pub(super) fn check(&self, ip: IpAddr) -> bool {
        self.0.check(ip)
    }
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/", get(index_handler))
        .route("/ui/styles.css", get(styles_handler))
        .route("/ui/qr.js", get(qr_js_handler))
        .route("/ui/app.js", get(app_js_handler))
        .route("/ui/ai.js", get(ai_js_handler))
        .route("/api/login", post(auth::login_handler))
        .route("/api/logout", post(auth::logout_handler))
        .route("/api/me", get(auth::me_handler))
        .route("/api/status", get(diag::status_handler))
        .route("/api/clients", post(clients::create_client_handler))
        .route("/api/clients/{id}/conf", get(clients::client_conf_handler))
        .route(
            "/api/clients/{id}/toggle",
            post(clients::client_toggle_handler),
        )
        .route(
            "/api/clients/{id}/rename",
            post(clients::client_rename_handler),
        )
        .route(
            "/api/clients/{id}/transport",
            post(clients::client_transport_handler),
        )
        .route("/api/clients/{id}/meta", post(clients::client_meta_handler))
        .route(
            "/api/clients/{id}/reset-traffic",
            post(clients::client_reset_traffic_handler),
        )
        .route("/api/clients/{id}", delete(clients::client_delete_handler))
        .route(
            "/api/lists",
            get(lists::get_lists_handler).post(lists::save_lists_handler),
        )
        .route(
            "/api/discord-voice",
            post(lists::toggle_discord_voice_handler),
        )
        .route("/api/transport", post(settings::set_transport_handler))
        .route(
            "/api/server/settings",
            post(settings::server_settings_handler),
        )
        .route("/api/password", post(auth::set_password_handler))
        .route("/api/logs", get(diag::logs_handler))
        .route("/api/update/check", get(settings::update_check_handler))
        .route("/api/update/apply", post(settings::update_apply_handler))
        .route("/api/diag", get(diag::diag_handler))
        .route(
            "/api/ai/config",
            get(ai::ai_config_get_handler).post(ai::ai_config_post_handler),
        )
        .route("/api/ai/test", post(ai::ai_test_handler))
        .route("/api/ai/models", post(ai::ai_models_handler))
        .route("/api/sub/url", get(sub::sub_url_handler))
        .route("/api/sub/rotate", post(sub::sub_rotate_handler))
        .route("/api/ai/resolve", post(ai::ai_resolve_handler))
        .route("/api/ai/resolve/apply", post(ai::ai_resolve_apply_handler))
        .route("/api/ai/route", post(ai::ai_route_handler))
        .route("/api/ai/route/apply", post(ai::ai_route_apply_handler))
        .route("/api/ai/diagnose", post(ai::ai_diagnose_handler))
        .route(
            "/sub/{token}/{file}",
            get(sub::sub_get_handler)
                .post(sub::sub_post_handler)
                .layer(axum::extract::DefaultBodyLimit::max(512 * 1024)),
        )
        .with_state(state)
        .layer(Extension(Arc::new(Mutex::new(HashMap::<
            IpAddr,
            (u32, i64, i64),
        >::new()))))
        .layer(Extension(ApiRateLimiter::new()))
        .layer(Extension(SubReadRateLimiter::new()))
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
        HeaderValue::from_static(CSP_VALUE),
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

pub(super) fn json_err(code: StatusCode, msg: impl Into<String>) -> Response {
    (code, Json(json!({ "error": msg.into() }))).into_response()
}

fn static_asset(content_type: &'static str, body: &'static str) -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        body,
    )
        .into_response()
}

async fn index_handler() -> Response {
    static_asset("text/html; charset=utf-8", UI_INDEX_HTML)
}

async fn styles_handler() -> Response {
    static_asset("text/css; charset=utf-8", UI_STYLES_CSS)
}

async fn qr_js_handler() -> Response {
    static_asset("text/javascript; charset=utf-8", UI_QR_JS)
}

async fn app_js_handler() -> Response {
    static_asset("text/javascript; charset=utf-8", UI_APP_JS)
}

async fn ai_js_handler() -> Response {
    static_asset("text/javascript; charset=utf-8", UI_AI_JS)
}

fn plain(s: String) -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        s,
    )
        .into_response()
}

pub(super) fn plain_list(items: &[String]) -> Response {
    if items.is_empty() {
        plain(String::new())
    } else {
        plain(items.join("\n") + "\n")
    }
}

#[cfg(test)]
mod tests {
    use super::auth::same_host_check;
    use super::lists::validate_cidr_entry;
    use super::*;
    use axum::http::HeaderMap;

    fn mk_headers(host: &str, origin: Option<&str>, referer: Option<&str>) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(header::HOST, HeaderValue::from_str(host).unwrap());
        if let Some(o) = origin {
            h.insert(header::ORIGIN, HeaderValue::from_str(o).unwrap());
        }
        if let Some(r) = referer {
            h.insert(header::REFERER, HeaderValue::from_str(r).unwrap());
        }
        h
    }

    #[test]
    fn same_host_check_enforces_port_match() {
        assert!(same_host_check(&mk_headers(
            "10.66.66.1:8080",
            Some("http://10.66.66.1:8080"),
            None
        )));
        assert!(!same_host_check(&mk_headers(
            "10.66.66.1:8080",
            Some("http://10.66.66.1:9999"),
            None
        )));
        assert!(!same_host_check(&mk_headers(
            "10.66.66.1:8080",
            Some("http://10.66.66.1"),
            None
        )));
        assert!(same_host_check(&mk_headers(
            "panel.example.com",
            Some("https://panel.example.com"),
            None
        )));
        assert!(same_host_check(&mk_headers(
            "[::1]:8080",
            Some("http://[::1]:8080"),
            None
        )));
        assert!(!same_host_check(&mk_headers("10.66.66.1:8080", None, None)));
    }

    #[test]
    fn validate_cidr_rejects_private_loopback_and_too_wide() {
        assert_eq!(
            validate_cidr_entry("162.159.128.1/17").unwrap(),
            "162.159.128.0/17"
        );
        assert_eq!(validate_cidr_entry("1.1.1.1").unwrap(), "1.1.1.1/32");
        assert_eq!(
            validate_cidr_entry("172.32.0.0/16").unwrap(),
            "172.32.0.0/16"
        );
        assert!(validate_cidr_entry("127.0.0.1/32").is_err());
        assert!(validate_cidr_entry("10.66.66.0/24").is_err());
        assert!(validate_cidr_entry("192.168.1.0/24").is_err());
        assert!(validate_cidr_entry("100.64.0.0/10").is_err());
        assert!(validate_cidr_entry("172.0.0.0/8").is_err());
        assert!(validate_cidr_entry("100.0.0.0/8").is_err());
        assert!(validate_cidr_entry("192.0.0.0/8").is_err());
        assert!(validate_cidr_entry("169.0.0.0/8").is_err());
        assert!(validate_cidr_entry("0.0.0.0/1").is_err());
        assert!(validate_cidr_entry("128.0.0.0/1").is_err());
    }

    #[test]
    fn validate_server_ai_url_and_entries() {
        assert!(ai::validate_server_ai_url("https://openrouter.ai/api/v1", false).is_ok());
        assert!(ai::validate_server_ai_url("", true).is_ok());
        assert!(ai::validate_server_ai_url("", false).is_err());
        assert!(ai::validate_server_ai_url("http://127.0.0.1:11434/v1", true).is_err());
        assert!(ai::validate_server_ai_url("https://127.0.0.1/v1", false).is_err());
        assert!(ai::validate_server_ai_url("https://localhost/v1", false).is_err());
        assert!(ai::validate_server_ai_url("https://169.254.169.254/latest", false).is_err());
        assert!(ai::validate_server_ai_url("https://10.0.0.1/v1", false).is_err());
        assert!(ai::validate_server_ai_url("https://[::1]/v1", false).is_err());

        assert!(ai::is_valid_domain_entry("api.discord.com"));
        assert!(ai::is_valid_domain_entry("*.example.org"));
        assert!(!ai::is_valid_domain_entry("bad domain.com"));
        assert!(!ai::is_valid_domain_entry("http://evil.com/path"));
        assert!(!ai::is_valid_domain_entry(&"a".repeat(MAX_ENTRY_LEN + 1)));

        assert!(ai::is_valid_app_entry("Discord.exe"));
        assert!(ai::is_valid_app_entry("com.example.app"));
        assert!(!ai::is_valid_app_entry("../evil.exe"));
        assert!(!ai::is_valid_app_entry("bad;rm -rf /"));
    }

    #[test]
    fn csp_disallows_unsafe_inline_and_locks_down_framing() {
        assert!(!CSP_VALUE.contains("'unsafe-inline'"));
        assert!(CSP_VALUE.contains("script-src 'self'"));
        assert!(CSP_VALUE.contains("style-src 'self'"));
        assert!(CSP_VALUE.contains("object-src 'none'"));
        assert!(CSP_VALUE.contains("frame-ancestors 'none'"));
    }

    #[test]
    fn ui_assets_have_no_inline_styles_or_handlers() {
        let forbidden = [
            "onclick=",
            "onchange=",
            "oninput=",
            "onsubmit=",
            "onload=",
            "onerror=",
            "style=",
        ];
        for (name, content) in [
            ("index.html", UI_INDEX_HTML),
            ("qr.js", UI_QR_JS),
            ("app.js", UI_APP_JS),
            ("ai.js", UI_AI_JS),
        ] {
            let lower = content.to_ascii_lowercase();
            for pat in forbidden {
                assert!(!lower.contains(pat), "{name} contains forbidden {pat}");
            }
        }
        let html_lower = UI_INDEX_HTML.to_ascii_lowercase();
        assert!(!html_lower.contains("<style"));
        assert!(!html_lower.contains("<script>"));
    }

    #[test]
    fn validate_lists_rejects_invalid_domains_and_apps() {
        let mut lists = crate::store::DomainLists {
            vpn: vec![
                "youtube.com".into(),
                ".discord.media".into(),
                "*.example.org".into(),
            ],
            direct: vec!["discord.com".into()],
            smart: vec!["chat.openai.com".into()],
            auto: vec![],
            subnets: vec!["162.159.128.0/17".into()],
            apps: vec!["Discord.exe".into()],
            dpi_config: String::new(),
        };
        assert!(lists::validate_and_clean_lists(&lists).is_ok());

        lists.vpn.push("http://evil.com/path".into());
        assert!(lists::validate_and_clean_lists(&lists).is_err());

        lists.vpn.pop();
        lists.apps.push("../evil.exe".into());
        assert!(lists::validate_and_clean_lists(&lists).is_err());
    }

    #[test]
    fn validate_dns_upstream_rejects_loopback_and_self_gateway() {
        assert!(
            settings::validate_dns_upstream_addr("1.1.1.1:53".parse().unwrap(), "10.66.66").is_ok()
        );
        assert!(
            settings::validate_dns_upstream_addr("127.0.0.1:53".parse().unwrap(), "10.66.66")
                .is_err()
        );
        assert!(
            settings::validate_dns_upstream_addr("0.0.0.0:53".parse().unwrap(), "10.66.66")
                .is_err()
        );
        assert!(
            settings::validate_dns_upstream_addr("10.66.66.1:53".parse().unwrap(), "10.66.66")
                .is_err()
        );
        assert!(
            settings::validate_dns_upstream_addr("1.1.1.1:0".parse().unwrap(), "10.66.66").is_err()
        );
        assert!(
            settings::validate_dns_upstream_addr("[::1]:53".parse().unwrap(), "10.66.66").is_err()
        );
    }
}
