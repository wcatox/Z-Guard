use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use zguard_proto::AiConfig;

use super::filters::{
    extract_json_payload, filter_safe_app_names, filter_safe_direct_domains,
    filter_safe_tail_domains,
};
use super::http::AiHttpClient;
use super::providers::chat_completion;
use super::telemetry::{DpiTelemetryEvent, DpiTelemetryLog};

/// Tail resolution result.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TailResolution {
    pub service: String,
    pub verdict: String, // "vpn" | "dpi" | "junk"
    pub dependencies: Vec<String>,
    pub reason: String,
    pub safe_dependencies: Vec<String>,
    pub blocked_root_cdns: Vec<String>,
}

/// DPI candidate suggestion.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DpiCandidate {
    pub label: String,
    pub explanation: String,
    pub config: String,
}

/// Routing suggestion result.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RoutingSuggestion {
    pub explanation: String,
    pub vpn_add: Vec<String>,
    pub direct_add: Vec<String>,
    pub smart_add: Vec<String>,
    pub apps_add: Vec<String>,
    pub apps_remove: Vec<String>,
}

/// Network diagnosis result.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkDiagnosis {
    pub severity: String, // "ok" | "warn" | "error"
    pub summary: String,
    pub root_cause: Option<String>,
    pub actions: Vec<String>,
}

/// Sanitized network diagnostics snapshot for AI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkDiagSnapshot {
    pub adapters: Vec<AdapterInfo>,
    pub conflicting_tuns: Vec<String>,
    pub dns_bind: DnsBindInfo,
    pub ping_10_66_66_1: PingInfo,
    pub transport: String,
    pub alt_port: u16,
    pub log_tail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdapterInfo {
    pub name: String,
    pub ip: String,
    pub gateway: Option<String>,
    pub mtu: u16,
    pub dns_servers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsBindInfo {
    pub port: u16,
    pub success: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PingInfo {
    pub rtt_ms: Option<u64>,
    pub success: bool,
}

async fn resolve_tail_inner(
    cfg: &AiConfig,
    target_or_query: &str,
    existing_vpn: &[String],
    existing_direct: &[String],
    allow_loopback_http: bool,
) -> Result<TailResolution> {
    let client = AiHttpClient::new(allow_loopback_http)?;
    let safe_query = DpiTelemetryLog::redact_secrets(target_or_query);
    let safe_vpn: Vec<String> = existing_vpn
        .iter()
        .map(|s| DpiTelemetryLog::redact_secrets(s))
        .collect();
    let safe_direct: Vec<String> = existing_direct
        .iter()
        .map(|s| DpiTelemetryLog::redact_secrets(s))
        .collect();
    let prompt = format!(
        r#"Target or query: {safe_query}
Current VPN domains: {safe_vpn:?}
Current Direct domains: {safe_direct:?}
Output strict JSON only."#
    );
    let raw = chat_completion(
        &client,
        cfg,
        &cfg.prompts.tail_resolver,
        &prompt,
        allow_loopback_http,
    )
    .await?;
    let json_str = extract_json_payload(&raw);
    let mut res: TailResolution =
        serde_json::from_str(json_str).context("parse TailResolution JSON")?;
    res.verdict = normalize_verdict(&res.verdict);
    let (safe, blocked) = filter_safe_tail_domains(&res.dependencies);
    res.safe_dependencies = safe;
    res.blocked_root_cdns = blocked;
    Ok(res)
}

/// Resolve a tail domain/query using the Tail Resolver agent (local mode).
pub async fn resolve_tail(
    cfg: &AiConfig,
    target_or_query: &str,
    existing_vpn: &[String],
    existing_direct: &[String],
) -> Result<TailResolution> {
    resolve_tail_inner(cfg, target_or_query, existing_vpn, existing_direct, true).await
}

/// Resolve a tail domain/query with strict SSRF protection (server mode).
pub async fn resolve_tail_strict(
    cfg: &AiConfig,
    target_or_query: &str,
    existing_vpn: &[String],
    existing_direct: &[String],
) -> Result<TailResolution> {
    resolve_tail_inner(cfg, target_or_query, existing_vpn, existing_direct, false).await
}

async fn suggest_dpi_candidates_inner(
    cfg: &AiConfig,
    events: &[DpiTelemetryEvent],
    current_strategy: &str,
    allow_loopback_http: bool,
) -> Result<Vec<DpiCandidate>> {
    let client = AiHttpClient::new(allow_loopback_http)?;
    let redacted_events: Vec<DpiTelemetryEvent> = events
        .iter()
        .map(|ev| {
            let mut copy = ev.clone();
            copy.domain = DpiTelemetryLog::redact_secrets(&copy.domain);
            copy.strategy = DpiTelemetryLog::redact_secrets(&copy.strategy);
            copy.raw_reason = DpiTelemetryLog::redact_secrets(&copy.raw_reason);
            copy
        })
        .collect();
    let events_json = serde_json::to_string(&redacted_events)?;
    let safe_strategy = DpiTelemetryLog::redact_secrets(current_strategy);
    let prompt = format!(
        r#"Recent DPI telemetry: {events_json}
Current strategy: {safe_strategy}
Output strict JSON only."#
    );
    let raw = chat_completion(
        &client,
        cfg,
        &cfg.prompts.dpi_trainer,
        &prompt,
        allow_loopback_http,
    )
    .await?;
    let json_str = extract_json_payload(&raw);
    let json: serde_json::Value = serde_json::from_str(json_str)?;
    let candidates = json["candidates"]
        .as_array()
        .ok_or_else(|| anyhow!("missing candidates array"))?
        .iter()
        .map(|c| DpiCandidate {
            label: c["label"].as_str().unwrap_or("").to_string(),
            explanation: c["explanation"].as_str().unwrap_or("").to_string(),
            config: c["config"].as_str().unwrap_or("").to_string(),
        })
        .filter(|c| !c.config.trim().is_empty())
        .collect();
    Ok(candidates)
}

/// Suggest DPI candidates using the DPI Trainer agent (local mode).
pub async fn suggest_dpi_candidates(
    cfg: &AiConfig,
    events: &[DpiTelemetryEvent],
    current_strategy: &str,
) -> Result<Vec<DpiCandidate>> {
    suggest_dpi_candidates_inner(cfg, events, current_strategy, true).await
}

/// Suggest DPI candidates with strict SSRF protection (server mode).
pub async fn suggest_dpi_candidates_strict(
    cfg: &AiConfig,
    events: &[DpiTelemetryEvent],
    current_strategy: &str,
) -> Result<Vec<DpiCandidate>> {
    suggest_dpi_candidates_inner(cfg, events, current_strategy, false).await
}

#[allow(clippy::too_many_arguments)]
async fn suggest_routing_inner(
    cfg: &AiConfig,
    request_text: &str,
    running_processes: &[String],
    existing_vpn: &[String],
    existing_direct: &[String],
    existing_smart: &[String],
    existing_apps: &[String],
    allow_loopback_http: bool,
) -> Result<RoutingSuggestion> {
    let client = AiHttpClient::new(allow_loopback_http)?;
    let safe_req = DpiTelemetryLog::redact_secrets(request_text);
    let safe_procs: Vec<String> = running_processes
        .iter()
        .map(|s| DpiTelemetryLog::redact_secrets(s))
        .collect();
    let safe_vpn: Vec<String> = existing_vpn
        .iter()
        .map(|s| DpiTelemetryLog::redact_secrets(s))
        .collect();
    let safe_direct: Vec<String> = existing_direct
        .iter()
        .map(|s| DpiTelemetryLog::redact_secrets(s))
        .collect();
    let safe_smart: Vec<String> = existing_smart
        .iter()
        .map(|s| DpiTelemetryLog::redact_secrets(s))
        .collect();
    let safe_apps: Vec<String> = existing_apps
        .iter()
        .map(|s| DpiTelemetryLog::redact_secrets(s))
        .collect();
    let prompt = format!(
        r#"User request: {safe_req}
Running processes: {safe_procs:?}
Current VPN domains: {safe_vpn:?}
Current Direct domains: {safe_direct:?}
Current Smart DNS domains: {safe_smart:?}
Current App rules: {safe_apps:?}
Output strict JSON only."#
    );
    let raw = chat_completion(
        &client,
        cfg,
        &cfg.prompts.routing_assistant,
        &prompt,
        allow_loopback_http,
    )
    .await?;
    let json_str = extract_json_payload(&raw);
    let mut res: RoutingSuggestion =
        serde_json::from_str(json_str).context("parse RoutingSuggestion JSON")?;
    res.vpn_add = filter_safe_tail_domains(&res.vpn_add).0;
    res.smart_add = filter_safe_tail_domains(&res.smart_add).0;
    res.direct_add = filter_safe_direct_domains(&res.direct_add);
    res.apps_add = filter_safe_app_names(&res.apps_add);
    res.apps_remove = filter_safe_app_names(&res.apps_remove);
    Ok(res)
}

/// Suggest routing changes using the Routing Assistant agent (legacy signature without `existing_smart`).
pub async fn suggest_routing(
    cfg: &AiConfig,
    request_text: &str,
    running_processes: &[String],
    existing_vpn: &[String],
    existing_direct: &[String],
    existing_apps: &[String],
) -> Result<RoutingSuggestion> {
    suggest_routing_inner(
        cfg,
        request_text,
        running_processes,
        existing_vpn,
        existing_direct,
        &[],
        existing_apps,
        true,
    )
    .await
}

/// Suggest routing changes including current Smart DNS domains (local mode).
pub async fn suggest_routing_with_smart(
    cfg: &AiConfig,
    request_text: &str,
    running_processes: &[String],
    existing_vpn: &[String],
    existing_direct: &[String],
    existing_smart: &[String],
    existing_apps: &[String],
) -> Result<RoutingSuggestion> {
    suggest_routing_inner(
        cfg,
        request_text,
        running_processes,
        existing_vpn,
        existing_direct,
        existing_smart,
        existing_apps,
        true,
    )
    .await
}

/// Suggest routing changes with strict SSRF protection (server mode).
pub async fn suggest_routing_strict(
    cfg: &AiConfig,
    request_text: &str,
    running_processes: &[String],
    existing_vpn: &[String],
    existing_direct: &[String],
    existing_smart: &[String],
    existing_apps: &[String],
) -> Result<RoutingSuggestion> {
    suggest_routing_inner(
        cfg,
        request_text,
        running_processes,
        existing_vpn,
        existing_direct,
        existing_smart,
        existing_apps,
        false,
    )
    .await
}

async fn diagnose_network_inner(
    cfg: &AiConfig,
    snapshot: &NetworkDiagSnapshot,
    allow_loopback_http: bool,
) -> Result<NetworkDiagnosis> {
    let client = AiHttpClient::new(allow_loopback_http)?;
    let mut snap = snapshot.clone();
    snap.log_tail = DpiTelemetryLog::redact_secrets(&snap.log_tail);
    snap.dns_bind.error = snap
        .dns_bind
        .error
        .as_deref()
        .map(DpiTelemetryLog::redact_secrets);
    for adapter in &mut snap.adapters {
        adapter.name = DpiTelemetryLog::redact_secrets(&adapter.name);
        adapter.ip = DpiTelemetryLog::redact_secrets(&adapter.ip);
        adapter.gateway = adapter
            .gateway
            .as_deref()
            .map(DpiTelemetryLog::redact_secrets);
        for dns in &mut adapter.dns_servers {
            *dns = DpiTelemetryLog::redact_secrets(dns);
        }
    }
    for tun in &mut snap.conflicting_tuns {
        *tun = DpiTelemetryLog::redact_secrets(tun);
    }
    let prompt = format!(
        r#"Network diagnostics: {}
Output strict JSON only."#,
        serde_json::to_string(&snap)?
    );
    let raw = chat_completion(
        &client,
        cfg,
        &cfg.prompts.network_doctor,
        &prompt,
        allow_loopback_http,
    )
    .await?;
    let json_str = extract_json_payload(&raw);
    let mut res: NetworkDiagnosis =
        serde_json::from_str(json_str).context("parse NetworkDiagnosis JSON")?;
    res.severity = normalize_severity(&res.severity);
    Ok(res)
}

/// Diagnose network using the Network Doctor agent (local mode).
pub async fn diagnose_network(
    cfg: &AiConfig,
    snapshot: &NetworkDiagSnapshot,
) -> Result<NetworkDiagnosis> {
    diagnose_network_inner(cfg, snapshot, true).await
}

/// Diagnose network with strict SSRF protection (server mode).
pub async fn diagnose_network_strict(
    cfg: &AiConfig,
    snapshot: &NetworkDiagSnapshot,
) -> Result<NetworkDiagnosis> {
    diagnose_network_inner(cfg, snapshot, false).await
}

fn normalize_verdict(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "vpn" => "vpn".to_string(),
        "dpi" => "dpi".to_string(),
        _ => "junk".to_string(),
    }
}

fn normalize_severity(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "ok" => "ok".to_string(),
        "warn" | "warning" | "medium" => "warn".to_string(),
        "error" | "critical" | "high" => "error".to_string(),
        _ => "warn".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tail_resolution_deserializes_strict_4_field_llm_json() {
        let llm_json = r#"{
            "service": "discord",
            "verdict": "vpn",
            "dependencies": ["api.discord.com", "googleapis.com", "<img src=x>.com"],
            "reason": "Blocked by ISP"
        }"#;
        let mut res: TailResolution = serde_json::from_str(llm_json).unwrap();
        res.verdict = normalize_verdict(&res.verdict);
        let (safe, blocked) = filter_safe_tail_domains(&res.dependencies);
        assert_eq!(res.verdict, "vpn");
        assert_eq!(safe, vec!["api.discord.com"]);
        assert_eq!(blocked, vec!["googleapis.com"]);
    }

    #[test]
    fn verdict_and_severity_normalize_xss_payloads() {
        assert_eq!(normalize_verdict("<img src=x onerror=alert(1)>"), "junk");
        assert_eq!(normalize_verdict("  DPI "), "dpi");
        assert_eq!(normalize_severity("<script>alert(1)</script>"), "warn");
        assert_eq!(normalize_severity("ERROR"), "error");
    }

    #[test]
    fn routing_and_diag_deserialize_with_omitted_optional_arrays() {
        let r: RoutingSuggestion =
            serde_json::from_str(r#"{"explanation":"ok","vpn_add":["discord.com"]}"#).unwrap();
        assert_eq!(r.vpn_add, vec!["discord.com"]);
        assert!(r.apps_remove.is_empty());

        let d: NetworkDiagnosis =
            serde_json::from_str(r#"{"severity":"ok","summary":"all good"}"#).unwrap();
        assert_eq!(d.severity, "ok");
        assert!(d.actions.is_empty());
    }
}
