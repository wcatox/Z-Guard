//! Multi-provider AI engine for Z-Guard: Tail Resolver, DPI Trainer, Routing Assistant, Network Doctor.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use url::Url;
use webpki_roots::TLS_SERVER_ROOTS;

use crate::dns::http::HttpResponse;
use crate::lists::normalize_domain;
use zguard_proto::{AiConfig, AiProvider};

const AI_REQUEST_TIMEOUT: Duration = Duration::from_secs(35);
const AI_MAX_RESPONSE: usize = 512 * 1024;
const AI_MAX_HEADERS: usize = 64 * 1024;
const TELEMETRY_CAP: usize = 64;

/// DPI telemetry failure reason (short, machine-readable).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DpiFailureReason {
    TcpRstFromCensor,
    TimeoutAfterClientHello,
    QuicDisconnect,
    ThrottlingAfter16kb,
    Unknown,
}

impl DpiFailureReason {
    pub fn parse(s: &str) -> Self {
        match s {
            "TCP_RST_от_ТСПУ" | "tcp_rst_from_censor" => Self::TcpRstFromCensor,
            "Таймаут_после_ClientHello" | "timeout_after_client_hello" => {
                Self::TimeoutAfterClientHello
            }
            "Обрыв_QUIC" | "quic_disconnect" => Self::QuicDisconnect,
            "Троттлинг_после_16KB" | "throttling_after_16kb" => {
                Self::ThrottlingAfter16kb
            }
            _ => Self::Unknown,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::TcpRstFromCensor => "TCP_RST_от_ТСПУ",
            Self::TimeoutAfterClientHello => "Таймаут_после_ClientHello",
            Self::QuicDisconnect => "Обрыв_QUIC",
            Self::ThrottlingAfter16kb => "Троттлинг_после_16KB",
            Self::Unknown => "Unknown",
        }
    }
}

/// Single DPI telemetry event.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DpiTelemetryEvent {
    pub timestamp: u64,
    pub domain: String,
    pub transport: String,
    pub strategy: String,
    pub failure_reason: DpiFailureReason,
    pub raw_reason: String,
}

impl DpiTelemetryEvent {
    pub fn new(
        domain: impl Into<String>,
        transport: impl Into<String>,
        strategy: impl Into<String>,
        failure_reason: DpiFailureReason,
        raw_reason: impl Into<String>,
    ) -> Self {
        Self {
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            domain: domain.into(),
            transport: transport.into(),
            strategy: strategy.into(),
            failure_reason,
            raw_reason: raw_reason.into(),
        }
    }
}

/// Bounded ring buffer for DPI telemetry.
#[derive(Debug, Default)]
pub struct DpiTelemetryLog {
    buffer: Mutex<VecDeque<DpiTelemetryEvent>>,
}

impl DpiTelemetryLog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record(&self, event: DpiTelemetryEvent) {
        let mut buf = self.buffer.lock().unwrap_or_else(|e| e.into_inner());
        if buf.len() >= TELEMETRY_CAP {
            buf.pop_front();
        }
        buf.push_back(event);
    }

    pub fn snapshot(&self) -> Vec<DpiTelemetryEvent> {
        self.buffer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .cloned()
            .collect()
    }

    pub fn compact_json(&self) -> String {
        let events = self.snapshot();
        serde_json::to_string(&events).unwrap_or_default()
    }

    /// Redact secrets and public IPs from a log string before sending to AI.
    pub fn redact_secrets(input: &str) -> String {
        let mut out = input.to_string();
        out = redact_zguard_links(&out);
        out = redact_bearer_tokens(&out);
        out = redact_api_keys(&out);
        out = redact_authorization_bearer(&out);
        out = redact_header_value(&out, "x-goog-api-key:");
        out = redact_header_value(&out, "x-api-key:");
        out = redact_known_key_prefixes(&out);
        out = redact_private_keys(&out);
        out = redact_public_ips(&out);
        out = redact_raw_public_ipv4s(&out);
        out
    }
}

fn redact_zguard_links(input: &str) -> String {
    let mut result = String::new();
    let mut remaining = input;
    while let Some(idx) = remaining.find("zguard://") {
        result.push_str(&remaining[..idx]);
        result.push_str("zguard://[REDACTED]");
        let after = &remaining[idx + "zguard://".len()..];
        if let Some(end) = after.find(|c: char| c.is_whitespace() || c == '"' || c == '\'') {
            remaining = &after[end..];
        } else {
            remaining = "";
        }
    }
    result.push_str(remaining);
    result
}

fn redact_bearer_tokens(input: &str) -> String {
    let mut result = String::new();
    let mut remaining = input;
    while let Some(idx) = remaining.to_ascii_lowercase().find("bearer ") {
        let prefix_end = idx + "bearer ".len();
        result.push_str(&remaining[..prefix_end]);
        result.push_str("[REDACTED]");
        let after = &remaining[prefix_end..];
        if let Some(end) = after.find(|c: char| c.is_whitespace() || c == '"' || c == '\'') {
            remaining = &after[end..];
        } else {
            remaining = "";
        }
    }
    result.push_str(remaining);
    result
}

fn redact_api_keys(input: &str) -> String {
    let mut result = String::new();
    let mut remaining = input;
    while let Some(idx) = remaining.to_ascii_lowercase().find("api_key") {
        let after_key = &remaining[idx + "api_key".len()..];
        let sep_offset = after_key
            .char_indices()
            .take_while(|(_, c)| matches!(c, ' ' | '\t' | '"' | '\''))
            .last()
            .map(|(i, c)| i + c.len_utf8())
            .unwrap_or(0);
        if after_key[sep_offset..].starts_with(['=', ':']) {
            let mut val_start = idx + "api_key".len() + sep_offset + 1;
            while let Some(ch) = remaining[val_start..].chars().next() {
                if ch == ' ' || ch == '\t' {
                    val_start += 1;
                } else {
                    break;
                }
            }
            if remaining[val_start..].starts_with(['"', '\'']) {
                val_start += 1;
            }
            result.push_str(&remaining[..val_start]);
            let after = &remaining[val_start..];
            let mut skip = 0;
            for c in after.chars() {
                if c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '/' | '+' | '=') {
                    skip += c.len_utf8();
                } else {
                    break;
                }
            }
            if skip >= 4 {
                result.push_str("[REDACTED]");
                remaining = &after[skip..];
            } else {
                remaining = after;
            }
        } else {
            result.push_str(&remaining[..idx + "api_key".len()]);
            remaining = after_key;
        }
    }
    result.push_str(remaining);
    result
}

fn redact_authorization_bearer(input: &str) -> String {
    let mut result = String::new();
    let mut remaining = input;
    while let Some(idx) = remaining.to_ascii_lowercase().find("authorization:") {
        let after_colon = &remaining[idx + "authorization:".len()..];
        let after_colon_lower = after_colon.to_ascii_lowercase();
        if let Some(bearer_idx) = after_colon_lower.find("bearer ") {
            let prefix_end = idx + "authorization:".len() + bearer_idx + "bearer ".len();
            result.push_str(&remaining[..prefix_end]);
            result.push_str("[REDACTED]");
            let after = &remaining[prefix_end..];
            if let Some(end) = after.find(|c: char| c.is_whitespace() || c == '"' || c == '\'') {
                remaining = &after[end..];
            } else {
                remaining = "";
            }
        } else {
            result.push_str(&remaining[..idx + "authorization:".len()]);
            remaining = after_colon;
        }
    }
    result.push_str(remaining);
    result
}

fn redact_header_value(input: &str, header: &str) -> String {
    let mut result = String::new();
    let mut remaining = input;
    let header_lower = header.to_ascii_lowercase();
    while let Some(idx) = remaining.to_ascii_lowercase().find(&header_lower) {
        let after_colon = &remaining[idx + header.len()..];
        if let Some(space_idx) = after_colon.find(|c: char| !c.is_whitespace()) {
            let value_start = idx + header.len() + space_idx;
            result.push_str(&remaining[..value_start]);
            result.push_str("[REDACTED]");
            let after = &remaining[value_start..];
            if let Some(end) =
                after.find(|c: char| c.is_whitespace() || matches!(c, '\n' | '\r' | '"' | '\''))
            {
                remaining = &after[end..];
            } else {
                remaining = "";
            }
        } else {
            result.push_str(&remaining[..idx + header.len()]);
            remaining = after_colon;
        }
    }
    result.push_str(remaining);
    result
}

fn redact_known_key_prefixes(input: &str) -> String {
    const PREFIXES: &[&str] = &[
        "sk-ant-", "sk-or-", "sk-proj-", "sk-", "AIza", "gsk_", "nvapi-",
    ];
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let prev_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
        let mut matched = None;
        if prev_ok {
            for &p in PREFIXES {
                if input[i..].starts_with(p) {
                    let mut end = i + p.len();
                    while end < bytes.len()
                        && (bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'-' | b'_'))
                    {
                        end += 1;
                    }
                    if end - (i + p.len()) >= 12 {
                        matched = Some(end);
                        break;
                    }
                }
            }
        }
        if let Some(end) = matched {
            out.push_str("[REDACTED]");
            i = end;
        } else if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn redact_private_keys(input: &str) -> String {
    let mut result = String::new();
    let mut remaining = input;
    while let Some(idx) = remaining.find("-----BEGIN ") {
        result.push_str(&remaining[..idx]);
        result.push_str("[REDACTED PRIVATE KEY]");
        if let Some(end_idx) = remaining[idx..].find("-----END ") {
            let full_end = idx + end_idx;
            let end_line_end = remaining[full_end..]
                .find('\n')
                .map(|n| full_end + n + 1)
                .unwrap_or(remaining.len());
            remaining = &remaining[end_line_end..];
        } else {
            remaining = "";
        }
    }
    result.push_str(remaining);
    result
}

fn redact_public_ips(input: &str) -> String {
    let mut result = String::new();
    let mut remaining = input;
    while let Some(idx) = remaining.to_ascii_lowercase().find("public_ip") {
        let after_key = &remaining[idx + "public_ip".len()..];
        let sep_offset = after_key
            .char_indices()
            .take_while(|(_, c)| matches!(c, ' ' | '\t' | '"' | '\''))
            .last()
            .map(|(i, c)| i + c.len_utf8())
            .unwrap_or(0);
        if after_key[sep_offset..].starts_with(['=', ':']) {
            let mut val_start = idx + "public_ip".len() + sep_offset + 1;
            while let Some(ch) = remaining[val_start..].chars().next() {
                if ch == ' ' || ch == '\t' {
                    val_start += 1;
                } else {
                    break;
                }
            }
            if remaining[val_start..].starts_with(['"', '\'']) {
                val_start += 1;
            }
            result.push_str(&remaining[..val_start]);
            let after = &remaining[val_start..];
            let mut skip = 0;
            let mut dot_count = 0;
            for c in after.chars() {
                if c.is_ascii_digit() || c == '.' {
                    if c == '.' {
                        dot_count += 1;
                    }
                    skip += c.len_utf8();
                } else {
                    break;
                }
            }
            if dot_count == 3 && skip >= 7 {
                result.push_str("[REDACTED]");
                remaining = &after[skip..];
            } else {
                remaining = after;
            }
        } else {
            result.push_str(&remaining[..idx + "public_ip".len()]);
            remaining = after_key;
        }
    }
    result.push_str(remaining);
    result
}

fn is_well_known_public_dns(ip: std::net::Ipv4Addr) -> bool {
    matches!(
        ip.octets(),
        [1, 1, 1, 1]
            | [1, 0, 0, 1]
            | [8, 8, 8, 8]
            | [8, 8, 4, 4]
            | [9, 9, 9, 9]
            | [77, 88, 8, 8]
            | [77, 88, 8, 1]
    )
}

fn redact_raw_public_ipv4s(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit()
            && (i == 0
                || !(bytes[i - 1].is_ascii_alphanumeric()
                    || matches!(bytes[i - 1], b'_' | b'-' | b'.')))
        {
            let mut end = i;
            while end < bytes.len() && (bytes[end].is_ascii_digit() || bytes[end] == b'.') {
                end += 1;
            }
            let next_ok = end == bytes.len()
                || !(bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'_' | b'-'));
            let cand = &input[i..end];
            if next_ok {
                if let Ok(ip) = cand.parse::<std::net::Ipv4Addr>() {
                    if !crate::net::is_unsafe_ip(std::net::Ipv4Addr::UNSPECIFIED, ip)
                        && !is_well_known_public_dns(ip)
                    {
                        out.push_str("[REDACTED_IP]");
                        i = end;
                        continue;
                    }
                }
            }
            out.push_str(cand);
            i = end;
        } else if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

/// Root CDN domains that must NEVER be added to routing lists (only their specific service subdomains allowed).
const BLOCKED_ROOT_CDNS: &[&str] = &[
    "googleapis.com",
    "gstatic.com",
    "googleusercontent.com",
    "gvt1.com",
    "gvt2.com",
    "cloudfront.net",
    "akamaihd.net",
    "akamaized.net",
    "akamai.net",
    "edgekey.net",
    "edgesuite.net",
    "cloudflare.com",
    "cloudflare.net",
    "fastly.net",
    "fastlylb.net",
    "amazonaws.com",
    "azureedge.net",
    "trafficmanager.net",
    "fbcdn.net",
    "cdn77.org",
    "jsdelivr.net",
    "unpkg.com",
    "bunnycdn.com",
    "b-cdn.net",
];

/// CIS TLDs that should stay in DIRECT.
const CIS_TLDS: &[&str] = &[".ru", ".рф", ".su", ".by", ".kz", ".uz", ".xn--p1ai"];

/// Local suffixes that should never be routed.
const LOCAL_SUFFIXES: &[&str] = &[
    ".local",
    ".lan",
    ".home",
    ".internal",
    ".arpa",
    ".localhost",
];

/// Filter AI-suggested tail domains: block root CDNs, CIS TLDs, local suffixes, IPs, wildcards, invalid hostnames.
/// Returns (safe_domains, blocked_root_cdns).
pub fn filter_safe_tail_domains(domains: &[String]) -> (Vec<String>, Vec<String>) {
    let mut safe = Vec::new();
    let mut blocked_root_cdns = Vec::new();
    let mut seen = std::collections::HashSet::new();

    for domain in domains {
        let normalized = normalize_domain(domain);
        if normalized.is_empty() {
            continue;
        }
        if normalized.parse::<std::net::IpAddr>().is_ok() {
            continue;
        }
        if normalized.contains('*') || normalized.contains('/') {
            continue;
        }
        if !normalized.contains('.') {
            continue;
        }
        // Check for CIS TLD
        let is_cis = CIS_TLDS.iter().any(|tld| normalized.ends_with(tld));
        if is_cis {
            continue;
        }
        // Check for local suffixes
        if LOCAL_SUFFIXES.iter().any(|suf| normalized.ends_with(suf)) {
            continue;
        }
        // Check if it's a blocked root CDN (exact match)
        let is_root_cdn = BLOCKED_ROOT_CDNS.iter().any(|cdn| normalized == *cdn);
        if is_root_cdn {
            blocked_root_cdns.push(normalized.clone());
            continue;
        }
        // Allow specific service subdomains of CDNs (e.g., clients6.google.com, d3c33hcgiwev3.cloudfront.net)
        if seen.insert(normalized.clone()) {
            safe.push(normalized);
            if safe.len() >= 24 {
                break;
            }
        }
    }
    (safe, blocked_root_cdns)
}

/// Filter direct-list domains (allows CIS domains, still blocks root CDNs, local suffixes, IPs, wildcards).
fn filter_safe_direct_domains(domains: &[String]) -> Vec<String> {
    let mut safe = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for domain in domains {
        let normalized = normalize_domain(domain);
        if normalized.is_empty()
            || !normalized.contains('.')
            || normalized.contains('*')
            || normalized.contains('/')
            || normalized.parse::<std::net::IpAddr>().is_ok()
            || LOCAL_SUFFIXES.iter().any(|suf| normalized.ends_with(suf))
            || BLOCKED_ROOT_CDNS.iter().any(|cdn| normalized == *cdn)
        {
            continue;
        }
        if seen.insert(normalized.clone()) {
            safe.push(normalized);
            if safe.len() >= 24 {
                break;
            }
        }
    }
    safe
}

/// Extract JSON payload from markdown code fences or raw text.
pub fn extract_json_payload(raw: &str) -> &str {
    let s = raw.trim();
    if let Some(start) = s.find("```") {
        let after_start = &s[start + 3..];
        if let Some(nl) = after_start.find('\n') {
            let json_start = start + 3 + nl + 1;
            if let Some(end) = s[json_start..].find("```") {
                return s[json_start..json_start + end].trim();
            }
        } else if let Some(end) = after_start.find("```") {
            let inner = after_start[..end].trim();
            if inner.starts_with('{') {
                return inner;
            }
        }
    }
    // Fallback: find outermost { ... } respecting JSON string literals
    let mut depth = 0usize;
    let mut start_idx = None;
    let mut in_string = false;
    let mut escaped = false;
    for (i, ch) in s.char_indices() {
        if in_string {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        match ch {
            '"' if depth > 0 => in_string = true,
            '{' => {
                if depth == 0 {
                    start_idx = Some(i);
                }
                depth += 1;
            }
            '}' if depth > 0 => {
                depth -= 1;
                if depth == 0 {
                    if let Some(start) = start_idx {
                        return &s[start..=i];
                    }
                }
            }
            _ => {}
        }
    }
    s
}

/// Tail resolution result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TailResolution {
    pub service: String,
    pub verdict: String, // "vpn" | "dpi" | "junk"
    pub dependencies: Vec<String>,
    pub reason: String,
    pub safe_dependencies: Vec<String>,
    pub blocked_root_cdns: Vec<String>,
}

/// DPI candidate suggestion.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DpiCandidate {
    pub label: String,
    pub explanation: String,
    pub config: String,
}

/// Routing suggestion result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutingSuggestion {
    pub explanation: String,
    pub vpn_add: Vec<String>,
    pub direct_add: Vec<String>,
    pub smart_add: Vec<String>,
    pub apps_add: Vec<String>,
    pub apps_remove: Vec<String>,
}

/// Network diagnosis result.
#[derive(Debug, Clone, Serialize, Deserialize)]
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

fn shared_tls_connector() -> &'static TlsConnector {
    static CONNECTOR: std::sync::OnceLock<TlsConnector> = std::sync::OnceLock::new();
    CONNECTOR.get_or_init(|| {
        let roots = rustls::RootCertStore {
            roots: TLS_SERVER_ROOTS.to_vec(),
        };
        let config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        TlsConnector::from(Arc::new(config))
    })
}

fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim_matches(['[', ']']);
    trimmed.eq_ignore_ascii_case("localhost")
        || trimmed
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

fn sanitize_http_error(status: u16, body: &[u8]) -> anyhow::Error {
    let raw = String::from_utf8_lossy(body);
    let redacted = DpiTelemetryLog::redact_secrets(&raw);
    let short: String = redacted.chars().take(256).collect();
    anyhow!("HTTP {}: {}", status, short.trim())
}

/// HTTP client helper for AI providers (HTTPS via rustls; plain HTTP allowed only for loopback).
struct AiHttpClient {
    connector: TlsConnector,
}

impl AiHttpClient {
    fn new() -> Result<Self> {
        Ok(Self {
            connector: shared_tls_connector().clone(),
        })
    }

    async fn send_and_read<S: AsyncRead + tokio::io::AsyncWrite + Unpin>(
        mut stream: S,
        method: &str,
        full_path: &str,
        host_header: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> Result<HttpResponse> {
        if full_path.contains(['\r', '\n']) || host_header.contains(['\r', '\n']) {
            bail!("invalid control character in AI URL");
        }
        let mut has_content_type = false;
        for (k, v) in headers {
            if k.contains(['\r', '\n']) || v.contains(['\r', '\n']) {
                bail!("invalid control character in AI header");
            }
            if k.eq_ignore_ascii_case("content-type") {
                has_content_type = true;
            }
        }

        let mut head = format!("{method} {full_path} HTTP/1.1\r\nHost: {host_header}\r\n");
        head.push_str("User-Agent: zguard/0.1\r\n");
        head.push_str("Accept: application/json\r\n");
        for (k, v) in headers {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        if let Some(body) = body {
            if !has_content_type {
                head.push_str("Content-Type: application/json\r\n");
            }
            head.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        head.push_str("Connection: close\r\n\r\n");

        timeout(AI_REQUEST_TIMEOUT, async {
            stream.write_all(head.as_bytes()).await?;
            if let Some(body) = body {
                stream.write_all(body).await?;
            }
            stream.flush().await?;

            let mut reader = tokio::io::BufReader::new(stream);
            let mut header_bytes = 0usize;
            let mut line = String::new();
            let n = reader.read_line(&mut line).await?;
            if n == 0 {
                bail!("unexpected EOF reading status line");
            }
            header_bytes = header_bytes.saturating_add(n);
            if header_bytes > AI_MAX_HEADERS {
                bail!("response headers too large");
            }
            let status = line
                .split_whitespace()
                .nth(1)
                .unwrap_or("0")
                .parse::<u16>()?;

            let mut headers_map = std::collections::HashMap::new();
            loop {
                line.clear();
                let n = reader.read_line(&mut line).await?;
                if n == 0 {
                    bail!("unexpected EOF in headers");
                }
                header_bytes = header_bytes.saturating_add(n);
                if header_bytes > AI_MAX_HEADERS {
                    bail!("response headers too large");
                }
                let trimmed = line.trim_end_matches(['\r', '\n']);
                if trimmed.is_empty() {
                    break;
                }
                if let Some((k, v)) = trimmed.split_once(':') {
                    headers_map.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                }
            }

            let chunked = headers_map
                .get("transfer-encoding")
                .map(|v| v.to_ascii_lowercase().contains("chunked"))
                .unwrap_or(false);

            let body_bytes = if chunked {
                read_chunked(&mut reader).await?
            } else if let Some(len) = headers_map.get("content-length") {
                let len: usize = len.parse().context("bad content-length")?;
                if len > AI_MAX_RESPONSE {
                    bail!("response too large");
                }
                let mut body = vec![0u8; len];
                reader.read_exact(&mut body).await?;
                body
            } else {
                read_to_end_limited(&mut reader).await?
            };

            Ok::<_, anyhow::Error>(HttpResponse {
                status,
                body: body_bytes,
            })
        })
        .await
        .map_err(|_| anyhow!("request timeout"))?
    }

    async fn request(
        &self,
        url: &str,
        method: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> Result<HttpResponse> {
        let parsed = Url::parse(url).context("parse AI URL")?;
        let scheme = parsed.scheme();
        if scheme != "https" && scheme != "http" {
            bail!("unsupported URL scheme: {}", scheme);
        }
        let host = parsed.host_str().ok_or_else(|| anyhow!("no host in URL"))?;
        if scheme == "http" && !is_loopback_host(host) {
            bail!("plain HTTP is only allowed for localhost/loopback AI endpoints");
        }
        let port = parsed
            .port_or_known_default()
            .unwrap_or(if scheme == "https" { 443 } else { 80 });
        let host_header = match parsed.port() {
            Some(p) => format!("{host}:{p}"),
            None => host.to_string(),
        };
        let path = if parsed.path().is_empty() {
            "/"
        } else {
            parsed.path()
        };
        let query = parsed.query().map(|q| format!("?{q}")).unwrap_or_default();
        let full_path = format!("{path}{query}");

        let addr = format!("{host}:{port}");
        let tcp = timeout(AI_REQUEST_TIMEOUT, TcpStream::connect(&addr))
            .await
            .map_err(|_| anyhow!("connect timeout to {addr}"))?
            .with_context(|| format!("connect to {addr}"))?;

        if scheme == "https" {
            let clean_host = host.trim_matches(['[', ']']);
            let server_name = rustls::pki_types::ServerName::try_from(clean_host.to_string())
                .map_err(|_| anyhow!("invalid TLS server name {host}"))?;
            let tls = timeout(AI_REQUEST_TIMEOUT, self.connector.connect(server_name, tcp))
                .await
                .map_err(|_| anyhow!("TLS handshake timeout with {host}"))?
                .with_context(|| format!("TLS handshake with {host}"))?;
            Self::send_and_read(tls, method, &full_path, &host_header, headers, body).await
        } else {
            Self::send_and_read(tcp, method, &full_path, &host_header, headers, body).await
        }
    }
}

async fn read_chunked<R: AsyncRead + Unpin>(
    reader: &mut tokio::io::BufReader<R>,
) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).await?;
        let size_text = line.trim().split(';').next().unwrap_or("");
        let size = usize::from_str_radix(size_text, 16).context("bad chunk size")?;
        if size == 0 {
            // Consume trailers
            loop {
                let mut trailer = String::new();
                let n = reader.read_line(&mut trailer).await?;
                if n == 0 || trailer.trim().is_empty() {
                    break;
                }
            }
            break;
        }
        if body.len().saturating_add(size) > AI_MAX_RESPONSE {
            bail!("response too large");
        }
        let mut chunk = vec![0u8; size];
        reader.read_exact(&mut chunk).await?;
        body.extend_from_slice(&chunk);
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf).await?;
        if &crlf != b"\r\n" {
            bail!("bad chunk terminator");
        }
    }
    Ok(body)
}

async fn read_to_end_limited<R: AsyncRead + Unpin>(
    reader: &mut tokio::io::BufReader<R>,
) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        if body.len().saturating_add(n) > AI_MAX_RESPONSE {
            bail!("response too large");
        }
        body.extend_from_slice(&buf[..n]);
    }
    Ok(body)
}

/// Build common headers for OpenAI-compatible providers.
fn openai_headers(api_key: &str, provider: AiProvider) -> Vec<(&'static str, String)> {
    let mut headers = vec![
        ("Authorization", format!("Bearer {}", api_key)),
        ("Content-Type", "application/json".to_string()),
    ];
    if matches!(provider, AiProvider::OpenRouter) {
        headers.push((
            "HTTP-Referer",
            "https://github.com/wcatox/Z-Guard".to_string(),
        ));
        headers.push(("X-Title", "Z-Guard".to_string()));
    }
    headers
}

/// Build headers for Gemini.
fn gemini_headers(api_key: &str) -> Vec<(&'static str, String)> {
    vec![
        ("x-goog-api-key", api_key.to_string()),
        ("Content-Type", "application/json".to_string()),
    ]
}

/// Build headers for Anthropic.
fn anthropic_headers(api_key: &str) -> Vec<(&'static str, String)> {
    vec![
        ("x-api-key", api_key.to_string()),
        ("anthropic-version", "2023-06-01".to_string()),
        ("Content-Type", "application/json".to_string()),
    ]
}

/// Send a chat completion request to the configured provider.
async fn chat_completion(
    client: &AiHttpClient,
    cfg: &AiConfig,
    system_prompt: &str,
    user_prompt: &str,
) -> Result<String> {
    let base_url = cfg.base_url.trim_end_matches('/');
    let model = &cfg.model;
    let temperature = cfg.temperature;

    match cfg.provider {
        AiProvider::OpenRouter
        | AiProvider::Nvidia
        | AiProvider::OpenAi
        | AiProvider::Groq
        | AiProvider::DeepSeek
        | AiProvider::Custom => {
            let url = format!("{}/chat/completions", base_url);
            let headers = openai_headers(&cfg.api_key, cfg.provider);
            let body = serde_json::json!({
                "model": model,
                "messages": [
                    { "role": "system", "content": system_prompt },
                    { "role": "user", "content": user_prompt }
                ],
                "temperature": temperature,
                "max_tokens": 1400
            });
            let resp = client
                .request(
                    &url,
                    "POST",
                    &headers
                        .iter()
                        .map(|(k, v)| (*k, v.as_str()))
                        .collect::<Vec<_>>(),
                    Some(&serde_json::to_vec(&body)?),
                )
                .await?;
            if resp.status != 200 {
                return Err(sanitize_http_error(resp.status, &resp.body));
            }
            let json: serde_json::Value = serde_json::from_slice(&resp.body)?;
            let content = json["choices"][0]["message"]["content"]
                .as_str()
                .ok_or_else(|| anyhow!("missing content in response"))?;
            Ok(content.to_string())
        }
        AiProvider::Gemini => {
            let clean_model = model.trim().trim_start_matches("models/");
            if clean_model.contains(['/', '?', '#', '\r', '\n']) {
                bail!("invalid Gemini model name");
            }
            let url = format!("{}/models/{}:generateContent", base_url, clean_model);
            let headers = gemini_headers(&cfg.api_key);
            let body = serde_json::json!({
                "systemInstruction": { "parts": [{ "text": system_prompt }] },
                "contents": [{ "role": "user", "parts": [{ "text": user_prompt }] }],
                "generationConfig": { "temperature": temperature, "maxOutputTokens": 1400 }
            });
            let resp = client
                .request(
                    &url,
                    "POST",
                    &headers
                        .iter()
                        .map(|(k, v)| (*k, v.as_str()))
                        .collect::<Vec<_>>(),
                    Some(&serde_json::to_vec(&body)?),
                )
                .await?;
            if resp.status != 200 {
                return Err(sanitize_http_error(resp.status, &resp.body));
            }
            let json: serde_json::Value = serde_json::from_slice(&resp.body)?;
            let content = json["candidates"][0]["content"]["parts"][0]["text"]
                .as_str()
                .ok_or_else(|| anyhow!("missing content in Gemini response"))?;
            Ok(content.to_string())
        }
        AiProvider::Anthropic => {
            let url = if base_url.is_empty() {
                "https://api.anthropic.com/v1/messages".to_string()
            } else {
                format!("{}/messages", base_url)
            };
            let headers = anthropic_headers(&cfg.api_key);
            let body = serde_json::json!({
                "model": model,
                "max_tokens": 1400,
                "system": system_prompt,
                "messages": [{ "role": "user", "content": user_prompt }]
            });
            let resp = client
                .request(
                    &url,
                    "POST",
                    &headers
                        .iter()
                        .map(|(k, v)| (*k, v.as_str()))
                        .collect::<Vec<_>>(),
                    Some(&serde_json::to_vec(&body)?),
                )
                .await?;
            if resp.status != 200 {
                return Err(sanitize_http_error(resp.status, &resp.body));
            }
            let json: serde_json::Value = serde_json::from_slice(&resp.body)?;
            let content = json["content"][0]["text"]
                .as_str()
                .ok_or_else(|| anyhow!("missing content in Anthropic response"))?;
            Ok(content.to_string())
        }
    }
}

/// List available models from the configured provider.
pub async fn list_ai_models(cfg: &AiConfig) -> Result<Vec<String>> {
    if cfg.api_key.trim().is_empty() {
        bail!("API key is empty");
    }
    let client = AiHttpClient::new()?;
    let base_url = cfg.base_url.trim_end_matches('/');

    match cfg.provider {
        AiProvider::OpenRouter
        | AiProvider::Nvidia
        | AiProvider::OpenAi
        | AiProvider::Groq
        | AiProvider::DeepSeek
        | AiProvider::Custom => {
            let url = format!("{}/models", base_url);
            let headers = openai_headers(&cfg.api_key, cfg.provider);
            let resp = client
                .request(
                    &url,
                    "GET",
                    &headers
                        .iter()
                        .map(|(k, v)| (*k, v.as_str()))
                        .collect::<Vec<_>>(),
                    None,
                )
                .await?;
            if resp.status != 200 {
                return Err(sanitize_http_error(resp.status, &resp.body));
            }
            let json: serde_json::Value = serde_json::from_slice(&resp.body)?;
            let mut models = Vec::new();
            if let Some(data) = json["data"].as_array() {
                for item in data {
                    if let Some(id) = item["id"].as_str() {
                        models.push(id.to_string());
                    }
                }
            }
            Ok(models)
        }
        AiProvider::Gemini => {
            let url = format!("{}/models", base_url);
            let headers = gemini_headers(&cfg.api_key);
            let resp = client
                .request(
                    &url,
                    "GET",
                    &headers
                        .iter()
                        .map(|(k, v)| (*k, v.as_str()))
                        .collect::<Vec<_>>(),
                    None,
                )
                .await?;
            if resp.status != 200 {
                return Err(sanitize_http_error(resp.status, &resp.body));
            }
            let json: serde_json::Value = serde_json::from_slice(&resp.body)?;
            let mut models = Vec::new();
            if let Some(data) = json["models"].as_array() {
                for item in data {
                    if let Some(name) = item["name"].as_str() {
                        models.push(name.strip_prefix("models/").unwrap_or(name).to_string());
                    }
                }
            }
            Ok(models)
        }
        AiProvider::Anthropic => {
            // Anthropic doesn't have a public models list endpoint
            Ok(cfg
                .provider
                .preset_models()
                .iter()
                .map(|s| s.to_string())
                .collect())
        }
    }
}

/// Test AI connection with a simple prompt.
pub async fn test_ai_connection(cfg: &AiConfig) -> Result<String> {
    if cfg.api_key.trim().is_empty() {
        bail!("API key is empty");
    }
    let client = AiHttpClient::new()?;
    let resp = chat_completion(&client, cfg, "Reply with exactly: OK", "ping").await?;
    Ok(resp.trim().to_string())
}

/// Resolve a tail domain/query using the Tail Resolver agent.
pub async fn resolve_tail(
    cfg: &AiConfig,
    target_or_query: &str,
    existing_vpn: &[String],
    existing_direct: &[String],
) -> Result<TailResolution> {
    let client = AiHttpClient::new()?;
    let prompt = format!(
        r#"Target or query: {target_or_query}
Current VPN domains: {existing_vpn:?}
Current Direct domains: {existing_direct:?}
Output strict JSON only."#
    );
    let raw = chat_completion(&client, cfg, &cfg.prompts.tail_resolver, &prompt).await?;
    let json_str = extract_json_payload(&raw);
    let mut res: TailResolution =
        serde_json::from_str(json_str).context("parse TailResolution JSON")?;
    let (safe, blocked) = filter_safe_tail_domains(&res.dependencies);
    res.safe_dependencies = safe;
    res.blocked_root_cdns = blocked;
    Ok(res)
}

/// Suggest DPI candidates using the DPI Trainer agent.
pub async fn suggest_dpi_candidates(
    cfg: &AiConfig,
    events: &[DpiTelemetryEvent],
    current_strategy: &str,
) -> Result<Vec<DpiCandidate>> {
    let client = AiHttpClient::new()?;
    let events_json = serde_json::to_string(events)?;
    let prompt = format!(
        r#"Recent DPI telemetry: {events_json}
Current strategy: {current_strategy}
Output strict JSON only."#
    );
    let raw = chat_completion(&client, cfg, &cfg.prompts.dpi_trainer, &prompt).await?;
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
        .collect();
    Ok(candidates)
}

/// Suggest routing changes using the Routing Assistant agent.
pub async fn suggest_routing(
    cfg: &AiConfig,
    request_text: &str,
    running_processes: &[String],
    existing_vpn: &[String],
    existing_direct: &[String],
    existing_apps: &[String],
) -> Result<RoutingSuggestion> {
    let client = AiHttpClient::new()?;
    let prompt = format!(
        r#"User request: {request_text}
Running processes: {running_processes:?}
Current VPN domains: {existing_vpn:?}
Current Direct domains: {existing_direct:?}
Current App rules: {existing_apps:?}
Output strict JSON only."#
    );
    let raw = chat_completion(&client, cfg, &cfg.prompts.routing_assistant, &prompt).await?;
    let json_str = extract_json_payload(&raw);
    let mut res: RoutingSuggestion =
        serde_json::from_str(json_str).context("parse RoutingSuggestion JSON")?;
    res.vpn_add = filter_safe_tail_domains(&res.vpn_add).0;
    res.smart_add = filter_safe_tail_domains(&res.smart_add).0;
    res.direct_add = filter_safe_direct_domains(&res.direct_add);
    Ok(res)
}

/// Diagnose network using the Network Doctor agent.
pub async fn diagnose_network(
    cfg: &AiConfig,
    snapshot: &NetworkDiagSnapshot,
) -> Result<NetworkDiagnosis> {
    let client = AiHttpClient::new()?;
    let mut snap = snapshot.clone();
    snap.log_tail = DpiTelemetryLog::redact_secrets(&snap.log_tail);
    snap.dns_bind.error = snap
        .dns_bind
        .error
        .as_deref()
        .map(DpiTelemetryLog::redact_secrets);
    for adapter in &mut snap.adapters {
        adapter.ip = DpiTelemetryLog::redact_secrets(&adapter.ip);
        adapter.gateway = adapter
            .gateway
            .as_deref()
            .map(DpiTelemetryLog::redact_secrets);
    }
    for tun in &mut snap.conflicting_tuns {
        *tun = DpiTelemetryLog::redact_secrets(tun);
    }
    let prompt = format!(
        r#"Network diagnostics: {}
Output strict JSON only."#,
        serde_json::to_string(&snap)?
    );
    let raw = chat_completion(&client, cfg, &cfg.prompts.network_doctor, &prompt).await?;
    let json_str = extract_json_payload(&raw);
    let res: NetworkDiagnosis =
        serde_json::from_str(json_str).context("parse NetworkDiagnosis JSON")?;
    Ok(res)
}

#[cfg(test)]
mod tests {
    use super::*;
    use zguard_proto::{AiConfig, AiPrompts, AiProvider};

    fn test_cfg() -> AiConfig {
        AiConfig {
            enabled: true,
            provider: AiProvider::OpenRouter,
            api_key: "test-key".into(),
            base_url: "https://openrouter.ai/api/v1".into(),
            model: "test-model".into(),
            temperature: 0.2,
            auto_resolve_tails: false,
            sync_with_panel: true,
            prompts: AiPrompts::default(),
        }
    }

    #[test]
    fn ai_provider_methods() {
        assert_eq!(AiProvider::OpenRouter.as_str(), "openrouter");
        assert_eq!(AiProvider::OpenRouter.display_name(), "OpenRouter");
        assert_eq!(
            AiProvider::OpenRouter.default_base_url(),
            "https://openrouter.ai/api/v1"
        );
        assert_eq!(
            AiProvider::OpenRouter.default_model(),
            "anthropic/claude-3.5-sonnet"
        );
        assert!(!AiProvider::OpenRouter.preset_models().is_empty());
        assert_eq!(AiProvider::all().len(), 8);
    }

    #[test]
    fn ai_config_normalize_fills_defaults() {
        let mut cfg = AiConfig {
            enabled: true,
            provider: AiProvider::Gemini,
            api_key: "key".into(),
            base_url: "".into(),
            model: "".into(),
            temperature: 2.0,
            auto_resolve_tails: false,
            sync_with_panel: true,
            prompts: AiPrompts {
                tail_resolver: "".into(),
                dpi_trainer: "".into(),
                routing_assistant: "".into(),
                network_doctor: "".into(),
            },
        };
        cfg.normalize();
        assert_eq!(
            cfg.base_url,
            "https://generativelanguage.googleapis.com/v1beta"
        );
        assert_eq!(cfg.model, "gemini-1.5-pro");
        assert!(cfg.temperature <= 1.5);
        assert!(!cfg.prompts.tail_resolver.is_empty());
        assert!(!cfg.prompts.dpi_trainer.is_empty());
        assert!(!cfg.prompts.routing_assistant.is_empty());
        assert!(!cfg.prompts.network_doctor.is_empty());
    }

    #[test]
    fn ai_config_redacted_masks_key() {
        let cfg = AiConfig {
            api_key: "sk-1234567890abcdef".into(),
            ..test_cfg()
        };
        let redacted = cfg.redacted();
        assert_eq!(redacted.api_key, "sk-1****");
    }

    #[test]
    fn filter_safe_tail_domains_blocks_root_cdns() {
        let domains = vec![
            "clients6.google.com".to_string(),
            "googleapis.com".to_string(),
            "d3c33hcgiwev3.cloudfront.net".to_string(),
            "cloudfront.net".to_string(),
            "yandex.ru".to_string(),
            "1.1.1.1".to_string(),
            "*.example.com".to_string(),
            "example.com/path".to_string(),
            "localhost".to_string(),
            "valid.example.com".to_string(),
        ];
        let (safe, blocked) = filter_safe_tail_domains(&domains);
        assert!(safe.contains(&"clients6.google.com".to_string()));
        assert!(safe.contains(&"d3c33hcgiwev3.cloudfront.net".to_string()));
        assert!(safe.contains(&"valid.example.com".to_string()));
        assert!(blocked.contains(&"googleapis.com".to_string()));
        assert!(blocked.contains(&"cloudfront.net".to_string()));
        assert!(!safe.iter().any(|d| d.ends_with(".ru")));
    }

    #[test]
    fn extract_json_payload_handles_code_fences() {
        let input = r#"```json
{
  "service": "discord",
  "verdict": "vpn",
  "dependencies": ["api.discord.com"],
  "reason": "test"
}
```"#;
        let extracted = extract_json_payload(input);
        assert!(extracted.starts_with('{'));
        assert!(extracted.ends_with('}'));
        let parsed: serde_json::Value = serde_json::from_str(extracted).unwrap();
        assert_eq!(parsed["service"], "discord");
    }

    #[test]
    fn extract_json_payload_handles_raw_json() {
        let input =
            r#"{"service": "test", "verdict": "vpn", "dependencies": [], "reason": "test"}"#;
        let extracted = extract_json_payload(input);
        assert_eq!(extracted, input);
    }

    #[test]
    fn dpi_telemetry_log_cap() {
        let log = DpiTelemetryLog::new();
        for i in 0..70 {
            log.record(DpiTelemetryEvent::new(
                format!("domain{i}.example"),
                "icmp_cgnat",
                "strategy",
                DpiFailureReason::TcpRstFromCensor,
                "reason",
            ));
        }
        let snap = log.snapshot();
        assert_eq!(snap.len(), TELEMETRY_CAP);
        assert_eq!(snap[0].domain, "domain6.example"); // oldest evicted
    }

    #[test]
    fn redact_secrets_basic() {
        let input = "zguard://abc123 bearer token123 api_key=secret123";
        let redacted = DpiTelemetryLog::redact_secrets(input);
        assert!(redacted.contains("[REDACTED]"));
        assert!(!redacted.contains("abc123"));
        assert!(!redacted.contains("token123"));
        assert!(!redacted.contains("secret123"));
    }

    #[test]
    fn dpi_failure_reason_parsing() {
        assert_eq!(
            DpiFailureReason::parse("TCP_RST_от_ТСПУ"),
            DpiFailureReason::TcpRstFromCensor
        );
        assert_eq!(
            DpiFailureReason::parse("Таймаут_после_ClientHello"),
            DpiFailureReason::TimeoutAfterClientHello
        );
        assert_eq!(
            DpiFailureReason::parse("Обрыв_QUIC"),
            DpiFailureReason::QuicDisconnect
        );
        assert_eq!(
            DpiFailureReason::parse("Троттлинг_после_16KB"),
            DpiFailureReason::ThrottlingAfter16kb
        );
        assert_eq!(
            DpiFailureReason::parse("unknown"),
            DpiFailureReason::Unknown
        );
    }
}
