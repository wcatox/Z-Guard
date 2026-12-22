use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Extension, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::json;
use zguard_core::ai::{
    diagnose_network_strict, list_ai_models_strict, resolve_tail_strict, suggest_routing_strict,
    test_ai_connection_strict, validate_ai_base_url, AdapterInfo, DnsBindInfo, DpiTelemetryLog,
    NetworkDiagSnapshot, PingInfo,
};
use zguard_proto::{AiPrompts, AiProvider};

use super::auth::{is_authed, same_host_check, unauth};
use super::diag::get_host_metrics;
use super::{
    json_err, ApiRateLimiter, AppState, MAX_APPS_ENTRIES, MAX_ENTRY_LEN, MAX_LIST_ENTRIES,
};
use crate::store::{clean_lines, clean_lines_preserve_case, mask_api_key};

pub(super) fn validate_server_ai_url(base_url: &str, allow_empty: bool) -> Result<(), String> {
    let trimmed = base_url.trim();
    if trimmed.is_empty() {
        if allow_empty {
            return Ok(());
        }
        return Err("Base URL не может быть пустым".to_string());
    }
    validate_ai_base_url(trimmed, false)
        .map_err(|e| format!("Недопустимый Base URL на сервере: {e}"))
}

fn is_ip_literal(s: &str) -> bool {
    let s = s
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(s);
    s.parse::<std::net::Ipv4Addr>().is_ok() || s.parse::<std::net::Ipv6Addr>().is_ok()
}

pub(super) fn is_valid_domain_entry(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > MAX_ENTRY_LEN {
        return false;
    }
    let d = raw.strip_prefix("*.").unwrap_or(raw);
    if is_ip_literal(d) {
        return false;
    }
    if d.is_empty()
        || !d.contains('.')
        || d.starts_with('.')
        || d.ends_with('.')
        || d.contains("..")
    {
        return false;
    }
    if d.rsplit('.')
        .next()
        .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    d.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

pub(super) fn is_valid_app_entry(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= MAX_ENTRY_LEN
        && !raw.contains("..")
        && raw
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ' '))
}

pub(super) async fn ai_config_get_handler(
    State(st): State<AppState>,
    headers: HeaderMap,
) -> Response {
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
pub(super) struct AiConfigPostReq {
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
pub(super) struct AiPromptsPostReq {
    #[serde(default)]
    tail_resolver: Option<String>,
    #[serde(default)]
    dpi_trainer: Option<String>,
    #[serde(default)]
    routing_assistant: Option<String>,
    #[serde(default)]
    network_doctor: Option<String>,
}

pub(super) async fn ai_config_post_handler(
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

    let parsed_provider = match req.provider {
        Some(ref provider_str) => match AiProvider::parse_loose(provider_str) {
            Some(p) => Some(p),
            None => return json_err(StatusCode::BAD_REQUEST, "unknown provider"),
        },
        None => None,
    };

    let clear_key = req.clear_api_key.unwrap_or(false);
    let supplied_key = req
        .api_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    {
        let current = st.store.snapshot();
        let mut old_norm = current.ai_config.clone();
        old_norm.normalize();
        let mut next_norm = old_norm.clone();
        if let Some(p) = parsed_provider {
            next_norm.provider = p;
        }
        if let Some(ref base_url) = req.base_url {
            next_norm.base_url = base_url.clone();
        }
        next_norm.normalize();
        let next_enabled = req.enabled.unwrap_or(old_norm.enabled);
        if let Err(msg) = validate_server_ai_url(&next_norm.base_url, !next_enabled) {
            return json_err(StatusCode::BAD_REQUEST, msg);
        }

        let target_changed = next_norm.provider != old_norm.provider
            || !next_norm
                .base_url
                .trim_end_matches('/')
                .eq_ignore_ascii_case(old_norm.base_url.trim_end_matches('/'));
        if target_changed && !old_norm.api_key.is_empty() && supplied_key.is_none() && !clear_key {
            return json_err(
                StatusCode::BAD_REQUEST,
                "При смене провайдера или Base URL укажите новый API-ключ или отметьте «Очистить ключ»",
            );
        }
    }

    if let Some(ref prompts) = req.prompts {
        const MAX_PROMPT_BYTES: usize = 16 * 1024;
        for (label, text) in [
            ("tail_resolver", prompts.tail_resolver.as_deref()),
            ("dpi_trainer", prompts.dpi_trainer.as_deref()),
            ("routing_assistant", prompts.routing_assistant.as_deref()),
            ("network_doctor", prompts.network_doctor.as_deref()),
        ] {
            if let Some(t) = text {
                if t.len() > MAX_PROMPT_BYTES {
                    return json_err(
                        StatusCode::BAD_REQUEST,
                        format!("Промт {label} превышает лимит ({MAX_PROMPT_BYTES} байт)"),
                    );
                }
            }
        }
    }

    let res = st.store.write(|cfg| {
        if let Some(enabled) = req.enabled {
            cfg.ai_config.enabled = enabled;
        }
        if let Some(p) = parsed_provider {
            cfg.ai_config.provider = p;
        }
        if clear_key {
            cfg.ai_config.api_key.clear();
        } else if let Some(k) = supplied_key {
            cfg.ai_config.api_key = k;
        }
        if let Some(base_url) = req.base_url {
            cfg.ai_config.base_url = base_url;
        }
        if let Some(model) = req.model {
            cfg.ai_config.model = model;
        }
        if let Some(temperature) = req.temperature {
            if temperature.is_finite() {
                cfg.ai_config.temperature = temperature.clamp(0.0, 1.5);
            }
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
pub(super) struct AiTestReq {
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

pub(super) async fn ai_test_handler(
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
        if let Some(p) = AiProvider::parse_loose(&provider_str) {
            test_cfg.provider = p;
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
        if temperature.is_finite() {
            test_cfg.temperature = temperature.clamp(0.0, 1.5);
        }
    }
    test_cfg.normalize();
    if let Err(msg) = validate_server_ai_url(&test_cfg.base_url, false) {
        return json_err(StatusCode::BAD_REQUEST, msg);
    }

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

    match test_ai_connection_strict(&test_cfg).await {
        Ok(resp) => Json(json!({ "ok": true, "response": resp })).into_response(),
        Err(e) => Json(json!({ "ok": false, "error": e.to_string() })).into_response(),
    }
}

#[derive(Deserialize)]
pub(super) struct AiModelsReq {
    #[serde(default)]
    provider: Option<String>,
    #[serde(default)]
    api_key: Option<String>,
    #[serde(default)]
    base_url: Option<String>,
    #[serde(default)]
    model: Option<String>,
}

pub(super) async fn ai_models_handler(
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
        if let Some(p) = AiProvider::parse_loose(&provider_str) {
            models_cfg.provider = p;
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
    if let Err(msg) = validate_server_ai_url(&models_cfg.base_url, false) {
        return json_err(StatusCode::BAD_REQUEST, msg);
    }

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

    match list_ai_models_strict(&models_cfg).await {
        Ok(models) => Json(json!({ "models": models })).into_response(),
        Err(e) => json_err(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}

#[derive(Deserialize)]
pub(super) struct AiResolveReq {
    query: String,
    #[serde(default)]
    apply: bool,
}

pub(super) async fn ai_resolve_handler(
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

    let query = req.query.trim();
    if query.is_empty() || query.chars().count() > 512 {
        return json_err(
            StatusCode::BAD_REQUEST,
            "Запрос должен быть непустым и не длиннее 512 символов",
        );
    }

    let cfg = st.store.snapshot();
    if !cfg.ai_config.enabled || cfg.ai_config.api_key.trim().is_empty() {
        return json_err(
            StatusCode::BAD_REQUEST,
            "AI agent is not configured or API key is missing",
        );
    }
    if let Err(msg) = validate_server_ai_url(&cfg.ai_config.base_url, false) {
        return json_err(StatusCode::BAD_REQUEST, msg);
    }

    match resolve_tail_strict(&cfg.ai_config, query, &cfg.lists.vpn, &cfg.lists.direct).await {
        Ok(res) => {
            let mut response = json!({
                "service": res.service,
                "verdict": res.verdict,
                "safe_dependencies": res.safe_dependencies,
                "blocked_root_cdns": res.blocked_root_cdns,
                "reason": res.reason,
            });

            if req.apply
                && (res.verdict.eq_ignore_ascii_case("vpn")
                    || res.verdict.eq_ignore_ascii_case("dpi"))
            {
                let vpn_add = if res.verdict.eq_ignore_ascii_case("vpn") {
                    res.safe_dependencies.clone()
                } else {
                    vec![]
                };
                let direct_add = if res.verdict.eq_ignore_ascii_case("dpi") {
                    res.safe_dependencies.clone()
                } else {
                    vec![]
                };

                let write_res = st.store.write(|c| {
                    let mut next_vpn = c.lists.vpn.clone();
                    let mut next_direct = c.lists.direct.clone();
                    let mut applied_vpn = Vec::new();
                    let mut applied_direct = Vec::new();
                    for d in &vpn_add {
                        if is_valid_domain_entry(d)
                            && !next_vpn.iter().any(|x| x.eq_ignore_ascii_case(d))
                        {
                            next_vpn.push(d.clone());
                            applied_vpn.push(d.clone());
                        }
                    }
                    for d in &direct_add {
                        if is_valid_domain_entry(d)
                            && !next_direct.iter().any(|x| x.eq_ignore_ascii_case(d))
                        {
                            next_direct.push(d.clone());
                            applied_direct.push(d.clone());
                        }
                    }
                    next_vpn = clean_lines(&next_vpn);
                    next_direct = clean_lines(&next_direct);
                    if next_vpn.len() > MAX_LIST_ENTRIES || next_direct.len() > MAX_LIST_ENTRIES {
                        anyhow::bail!("Список превышает лимит ({MAX_LIST_ENTRIES} записей)");
                    }
                    c.lists.vpn = next_vpn;
                    c.lists.direct = next_direct;
                    Ok((applied_vpn, applied_direct))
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
pub(super) struct AiRouteReq {
    query: String,
    #[serde(default)]
    apply: bool,
}

pub(super) async fn ai_route_handler(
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

    let query = req.query.trim();
    if query.is_empty() || query.chars().count() > 1024 {
        return json_err(
            StatusCode::BAD_REQUEST,
            "Запрос маршрутизации должен быть непустым и не длиннее 1024 символов",
        );
    }

    let cfg = st.store.snapshot();
    if !cfg.ai_config.enabled || cfg.ai_config.api_key.trim().is_empty() {
        return json_err(
            StatusCode::BAD_REQUEST,
            "AI agent is not configured or API key is missing",
        );
    }
    if let Err(msg) = validate_server_ai_url(&cfg.ai_config.base_url, false) {
        return json_err(StatusCode::BAD_REQUEST, msg);
    }

    let running_processes: Vec<String> = Vec::new();

    match suggest_routing_strict(
        &cfg.ai_config,
        query,
        &running_processes,
        &cfg.lists.vpn,
        &cfg.lists.direct,
        &cfg.lists.smart,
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
                    let mut next_vpn = c.lists.vpn.clone();
                    let mut next_direct = c.lists.direct.clone();
                    let mut next_smart = c.lists.smart.clone();
                    let mut next_apps = c.lists.apps.clone();
                    let mut applied_vpn = Vec::new();
                    let mut applied_direct = Vec::new();
                    let mut applied_smart = Vec::new();
                    let mut applied_apps_add = Vec::new();
                    let mut applied_apps_remove = Vec::new();
                    for d in &res.vpn_add {
                        if is_valid_domain_entry(d)
                            && !next_vpn.iter().any(|x| x.eq_ignore_ascii_case(d))
                        {
                            next_vpn.push(d.clone());
                            applied_vpn.push(d.clone());
                        }
                    }
                    for d in &res.direct_add {
                        if is_valid_domain_entry(d)
                            && !next_direct.iter().any(|x| x.eq_ignore_ascii_case(d))
                        {
                            next_direct.push(d.clone());
                            applied_direct.push(d.clone());
                        }
                    }
                    for d in &res.smart_add {
                        if is_valid_domain_entry(d)
                            && !next_smart.iter().any(|x| x.eq_ignore_ascii_case(d))
                        {
                            next_smart.push(d.clone());
                            applied_smart.push(d.clone());
                        }
                    }
                    for a in &res.apps_add {
                        if is_valid_app_entry(a)
                            && !next_apps.iter().any(|x| x.eq_ignore_ascii_case(a))
                        {
                            next_apps.push(a.clone());
                            applied_apps_add.push(a.clone());
                        }
                    }
                    for a in &res.apps_remove {
                        let before = next_apps.len();
                        next_apps.retain(|x| !x.eq_ignore_ascii_case(a));
                        if next_apps.len() != before {
                            applied_apps_add.retain(|x| !x.eq_ignore_ascii_case(a));
                            applied_apps_remove.push(a.clone());
                        }
                    }
                    next_vpn = clean_lines(&next_vpn);
                    next_direct = clean_lines(&next_direct);
                    next_smart = clean_lines(&next_smart);
                    next_apps = clean_lines_preserve_case(&next_apps);
                    if next_vpn.len() > MAX_LIST_ENTRIES
                        || next_direct.len() > MAX_LIST_ENTRIES
                        || next_smart.len() > MAX_LIST_ENTRIES
                        || next_apps.len() > MAX_APPS_ENTRIES
                    {
                        anyhow::bail!("Превышен лимит записей в списке");
                    }
                    c.lists.vpn = next_vpn;
                    c.lists.direct = next_direct;
                    c.lists.smart = next_smart;
                    c.lists.apps = next_apps;
                    Ok((
                        applied_vpn,
                        applied_direct,
                        applied_smart,
                        applied_apps_add,
                        applied_apps_remove,
                    ))
                });

                match write_res {
                    Ok((vpn_add, direct_add, smart_add, apps_add, apps_remove)) => {
                        response["vpn_add"] = json!(vpn_add);
                        response["direct_add"] = json!(direct_add);
                        response["smart_add"] = json!(smart_add);
                        response["apps_add"] = json!(apps_add);
                        response["apps_remove"] = json!(apps_remove);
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
pub(super) struct AiDiagnoseReq {}

pub(super) async fn ai_diagnose_handler(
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
    if let Err(msg) = validate_server_ai_url(&cfg.ai_config.base_url, false) {
        return json_err(StatusCode::BAD_REQUEST, msg);
    }

    let stats = st.wg.get_stats().await;
    let (up_sec, mem_used, mem_tot) = get_host_metrics();
    let (udp_primary_bound, udp_alt_bound, icmp_bound) = st.wg.bound_status();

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
            success: st.dns_bound.load(std::sync::atomic::Ordering::Relaxed),
            error: None,
        },
        ping_10_66_66_1: PingInfo {
            rtt_ms: None,
            success: online_peers > 0,
        },
        transport: cfg.server.transport.clone(),
        alt_port: cfg.server.alt_port,
        log_tail: format!(
            "online_peers={online_peers} uptime_sec={up_sec} mem_mb={mem_used}/{mem_tot} udp_primary={udp_primary_bound} udp_alt={udp_alt_bound} icmp_raw={icmp_bound}\n{redacted_log_tail}"
        ),
    };

    match diagnose_network_strict(&cfg.ai_config, &snapshot).await {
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

#[derive(Deserialize)]
pub(super) struct AiResolveApplyReq {
    verdict: String,
    #[serde(default)]
    domains: Vec<String>,
}

pub(super) async fn ai_resolve_apply_handler(
    State(st): State<AppState>,
    Extension(rate_limiter): Extension<ApiRateLimiter>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<AiResolveApplyReq>,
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

    let verdict = req.verdict.trim().to_ascii_lowercase();
    if verdict != "vpn" && verdict != "dpi" {
        return json_err(
            StatusCode::BAD_REQUEST,
            "Для применения нужен вердикт vpn или dpi",
        );
    }
    let cleaned = clean_lines(&req.domains);
    if cleaned.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "Нет доменов для добавления");
    }
    if cleaned.len() > 200 {
        return json_err(StatusCode::BAD_REQUEST, "Слишком много доменов за один раз");
    }
    for d in &cleaned {
        if !is_valid_domain_entry(d) {
            return json_err(StatusCode::BAD_REQUEST, format!("Некорректный домен: {d}"));
        }
    }

    let write_res = st.store.write(|c| {
        let mut vpn_add = Vec::new();
        let mut direct_add = Vec::new();
        if verdict == "vpn" {
            let mut next = c.lists.vpn.clone();
            for d in &cleaned {
                if !next.iter().any(|x| x.eq_ignore_ascii_case(d)) {
                    next.push(d.clone());
                    vpn_add.push(d.clone());
                }
            }
            next = clean_lines(&next);
            if next.len() > MAX_LIST_ENTRIES {
                anyhow::bail!("LIMIT:Список vpn превышает лимит ({MAX_LIST_ENTRIES} записей)");
            }
            c.lists.vpn = next;
        } else {
            let mut next = c.lists.direct.clone();
            for d in &cleaned {
                if !next.iter().any(|x| x.eq_ignore_ascii_case(d)) {
                    next.push(d.clone());
                    direct_add.push(d.clone());
                }
            }
            next = clean_lines(&next);
            if next.len() > MAX_LIST_ENTRIES {
                anyhow::bail!("LIMIT:Список direct превышает лимит ({MAX_LIST_ENTRIES} записей)");
            }
            c.lists.direct = next;
        }
        Ok((vpn_add, direct_add))
    });

    match write_res {
        Ok((vpn_add, direct_add)) => Json(json!({
            "ok": true,
            "applied": { "vpn_add": vpn_add, "direct_add": direct_add }
        }))
        .into_response(),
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

#[derive(Deserialize)]
pub(super) struct AiRouteApplyReq {
    #[serde(default)]
    vpn_add: Vec<String>,
    #[serde(default)]
    direct_add: Vec<String>,
    #[serde(default)]
    smart_add: Vec<String>,
    #[serde(default)]
    apps_add: Vec<String>,
    #[serde(default)]
    apps_remove: Vec<String>,
}

pub(super) async fn ai_route_apply_handler(
    State(st): State<AppState>,
    Extension(rate_limiter): Extension<ApiRateLimiter>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<AiRouteApplyReq>,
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

    let vpn_add = clean_lines(&req.vpn_add);
    let direct_add = clean_lines(&req.direct_add);
    let smart_add = clean_lines(&req.smart_add);
    let apps_add = clean_lines_preserve_case(&req.apps_add);
    let apps_remove = clean_lines_preserve_case(&req.apps_remove);

    if vpn_add.len() > MAX_LIST_ENTRIES
        || direct_add.len() > MAX_LIST_ENTRIES
        || smart_add.len() > MAX_LIST_ENTRIES
        || apps_add.len() > MAX_APPS_ENTRIES
        || apps_remove.len() > MAX_APPS_ENTRIES
    {
        return json_err(StatusCode::BAD_REQUEST, "Слишком много записей за один раз");
    }
    for d in vpn_add
        .iter()
        .chain(direct_add.iter())
        .chain(smart_add.iter())
    {
        if !is_valid_domain_entry(d) {
            return json_err(StatusCode::BAD_REQUEST, format!("Некорректный домен: {d}"));
        }
    }
    for a in apps_add.iter().chain(apps_remove.iter()) {
        if !is_valid_app_entry(a) {
            return json_err(
                StatusCode::BAD_REQUEST,
                format!("Некорректное имя приложения: {a}"),
            );
        }
    }

    let write_res = st.store.write(|c| {
        let mut next_vpn = c.lists.vpn.clone();
        let mut next_direct = c.lists.direct.clone();
        let mut next_smart = c.lists.smart.clone();
        let mut next_apps = c.lists.apps.clone();
        for d in &vpn_add {
            if !next_vpn.iter().any(|x| x.eq_ignore_ascii_case(d)) {
                next_vpn.push(d.clone());
            }
        }
        for d in &direct_add {
            if !next_direct.iter().any(|x| x.eq_ignore_ascii_case(d)) {
                next_direct.push(d.clone());
            }
        }
        for d in &smart_add {
            if !next_smart.iter().any(|x| x.eq_ignore_ascii_case(d)) {
                next_smart.push(d.clone());
            }
        }
        for a in &apps_add {
            if !next_apps.iter().any(|x| x.eq_ignore_ascii_case(a)) {
                next_apps.push(a.clone());
            }
        }
        for a in &apps_remove {
            next_apps.retain(|x| !x.eq_ignore_ascii_case(a));
        }
        next_vpn = clean_lines(&next_vpn);
        next_direct = clean_lines(&next_direct);
        next_smart = clean_lines(&next_smart);
        next_apps = clean_lines_preserve_case(&next_apps);

        if next_vpn.len() > MAX_LIST_ENTRIES {
            anyhow::bail!("LIMIT:Список vpn превышает лимит ({MAX_LIST_ENTRIES} записей)");
        }
        if next_direct.len() > MAX_LIST_ENTRIES {
            anyhow::bail!("LIMIT:Список direct превышает лимит ({MAX_LIST_ENTRIES} записей)");
        }
        if next_smart.len() > MAX_LIST_ENTRIES {
            anyhow::bail!("LIMIT:Список smart превышает лимит ({MAX_LIST_ENTRIES} записей)");
        }
        if next_apps.len() > MAX_APPS_ENTRIES {
            anyhow::bail!("LIMIT:Список apps превышает лимит ({MAX_APPS_ENTRIES} записей)");
        }

        c.lists.vpn = next_vpn;
        c.lists.direct = next_direct;
        c.lists.smart = next_smart;
        c.lists.apps = next_apps;
        Ok(())
    });

    match write_res {
        Ok(()) => Json(json!({ "ok": true, "applied": true })).into_response(),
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
