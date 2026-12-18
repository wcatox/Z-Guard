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

    /// Redact secrets from a log string before sending to AI.
    pub fn redact_secrets(input: &str) -> String {
        let mut out = input.to_string();
        // zguard:// links
        out = redact_zguard_links(&out);
        // Bearer tokens - simple case-insensitive search
        out = redact_bearer_tokens(&out);
        // api_key=...
        out = redact_api_keys(&out);
        // Authorization: Bearer ...
        out = redact_authorization_bearer(&out);
        // x-goog-api-key: ...
        out = redact_header_value(&out, "x-goog-api-key:");
        // x-api-key: ...
        out = redact_header_value(&out, "x-api-key:");
        // Private keys (BEGIN PRIVATE KEY)
        out = redact_private_keys(&out);
        // Public IPs (rough heuristic for tagged IPs in logs)
        out = redact_public_ips(&out);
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
        // Skip until whitespace or end
        let after = &remaining[prefix_end..];
        if let Some(end) = after.find(|c: char| c.is_whitespace()) {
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
        // Find the = or : after api_key
        let after_key = &remaining[idx + "api_key".len()..];
        if let Some(sep_idx) = after_key.find(['=', ':']) {
            let prefix_end = idx + "api_key".len() + sep_idx + 1;
            result.push_str(&remaining[..prefix_end]);
            result.push_str("[REDACTED]");
            // Skip the value (alphanumeric, dash, dot, underscore, at least 8 chars)
            let after = &remaining[prefix_end..];
            let mut skip = 0;
            for c in after.chars() {
                if c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_' {
                    skip += c.len_utf8();
                } else {
                    break;
                }
            }
            if skip >= 8 {
                remaining = &after[skip..];
            } else {
                remaining = after;
            }
        } else {
            // No separator found, just move past this occurrence
            result.push_str(&remaining[..idx + 1]);
            remaining = &remaining[idx + 1..];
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
            if let Some(end) = after.find(|c: char| c.is_whitespace()) {
                remaining = &after[end..];
            } else {
                remaining = "";
            }
        } else {
            result.push_str(&remaining[..idx + 1]);
            remaining = &remaining[idx + 1..];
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
            if let Some(end) = after.find(|c: char| c.is_whitespace() || c == '\n' || c == '\r') {
                remaining = &after[end..];
            } else {
                remaining = "";
            }
        } else {
            result.push_str(&remaining[..idx + 1]);
            remaining = &remaining[idx + 1..];
        }
    }
    result.push_str(remaining);
    result
}

fn redact_private_keys(input: &str) -> String {
    let mut result = String::new();
    let mut remaining = input;
    while let Some(idx) = remaining.find("-----BEGIN ") {
        if let Some(end_idx) = remaining[idx..].find("-----END ") {
            let full_end = idx + end_idx;
            // Find the end of the END line
            let end_line_end = remaining[full_end..]
                .find('\n')
                .map(|n| full_end + n + 1)
                .unwrap_or(remaining.len());
            result.push_str(&remaining[..idx]);
            result.push_str("[REDACTED PRIVATE KEY]");
            remaining = &remaining[end_line_end..];
        } else {
            result.push_str(&remaining[..idx + 1]);
            remaining = &remaining[idx + 1..];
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
        if let Some(sep_idx) = after_key.find(['=', ':']) {
            let prefix_end = idx + "public_ip".len() + sep_idx + 1;
            result.push_str(&remaining[..prefix_end]);
            result.push_str("[REDACTED]");
            // Skip IPv4-like pattern
            let after = &remaining[prefix_end..];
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
                remaining = &after[skip..];
            } else {
                remaining = after;
            }
        } else {
            result.push_str(&remaining[..idx + 1]);
            remaining = &remaining[idx + 1..];
        }
    }
    result.push_str(remaining);
    result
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

/// Extract JSON payload from markdown code fences or raw text.
pub fn extract_json_payload(raw: &str) -> &str {
    let s = raw.trim();
    // Strip ```json ... ``` or ``` ... ```
    if let Some(start) = s.find("```") {
        let after_start = &s[start + 3..];
        let lang_end = after_start.find('\n').unwrap_or(0);
        let json_start = start + 3 + lang_end + 1;
        if let Some(end) = s[json_start..].find("```") {
            return s[json_start..json_start + end].trim();
        }
    }
    // Fallback: find outermost { ... }
    let mut depth = 0;
    let mut start_idx = None;
    for (i, ch) in s.char_indices() {
        if ch == '{' {
            if depth == 0 {
                start_idx = Some(i);
            }
            depth += 1;
        } else if ch == '}' && depth > 0 {
            depth -= 1;
            if depth == 0 {
                if let Some(start) = start_idx {
                    return &s[start..=i];
                }
            }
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

/// HTTP client helper for AI providers (supports HTTPS via rustls).
struct AiHttpClient {
    connector: TlsConnector,
}

impl AiHttpClient {
    fn new() -> Result<Self> {
        let roots = rustls::RootCertStore {
            roots: TLS_SERVER_ROOTS.to_vec(),
        };
        let config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self {
            connector: TlsConnector::from(Arc::new(config)),
        })
    }

    async fn request_https(
        &self,
        url: &str,
        method: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> Result<HttpResponse> {
        let parsed = Url::parse(url).context("parse AI URL")?;
        let host = parsed.host_str().ok_or_else(|| anyhow!("no host in URL"))?;
        let port = parsed.port_or_known_default().unwrap_or(443);
        let path = parsed.path();
        let query = parsed
            .query()
            .map(|q| format!("?{}", q))
            .unwrap_or_default();
        let full_path = format!("{}{}", path, query);

        let addr = format!("{}:{}", host, port);
        let tcp = timeout(AI_REQUEST_TIMEOUT, TcpStream::connect(&addr))
            .await
            .map_err(|_| anyhow!("connect timeout to {}", addr))?
            .context(format!("connect to {}", addr))?;

        let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
            .map_err(|_| anyhow!("invalid TLS server name {}", host))?;
        let mut tls = timeout(AI_REQUEST_TIMEOUT, self.connector.connect(server_name, tcp))
            .await
            .map_err(|_| anyhow!("TLS handshake timeout with {}", host))?
            .context(format!("TLS handshake with {}", host))?;

        let mut head = format!("{} {} HTTP/1.1\r\nHost: {}\r\n", method, full_path, host);
        head.push_str("User-Agent: zguard/0.1\r\n");
        head.push_str("Accept: application/json\r\n");
        for (k, v) in headers {
            head.push_str(&format!("{}: {}\r\n", k, v));
        }
        if let Some(body) = body {
            head.push_str("Content-Type: application/json\r\n");
            head.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        head.push_str("Connection: close\r\n\r\n");

        timeout(AI_REQUEST_TIMEOUT, async {
            tls.write_all(head.as_bytes()).await?;
            if let Some(body) = body {
                tls.write_all(body).await?;
            }
            tls.flush().await?;

            let mut reader = tokio::io::BufReader::new(tls);
            let mut line = String::new();
            reader.read_line(&mut line).await?;
            let status = line
                .split_whitespace()
                .nth(1)
                .unwrap_or("0")
                .parse::<u16>()?;

            let mut headers_map = std::collections::HashMap::new();
            loop {
                line.clear();
                reader.read_line(&mut line).await?;
                let line = line.trim_end_matches(['\r', '\n']);
                if line.is_empty() {
                    break;
                }
                if let Some((k, v)) = line.split_once(':') {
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

    async fn request_http(
        &self,
        url: &str,
        method: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> Result<HttpResponse> {
        let parsed = Url::parse(url).context("parse AI URL")?;
        let host = parsed.host_str().ok_or_else(|| anyhow!("no host in URL"))?;
        let port = parsed.port_or_known_default().unwrap_or(80);
        let path = parsed.path();
        let query = parsed
            .query()
            .map(|q| format!("?{}", q))
            .unwrap_or_default();
        let full_path = format!("{}{}", path, query);

        let addr = format!("{}:{}", host, port);
        let mut tcp = timeout(AI_REQUEST_TIMEOUT, TcpStream::connect(&addr))
            .await
            .map_err(|_| anyhow!("connect timeout to {}", addr))?
            .context(format!("connect to {}", addr))?;

        let mut head = format!("{} {} HTTP/1.1\r\nHost: {}\r\n", method, full_path, host);
        head.push_str("User-Agent: zguard/0.1\r\n");
        head.push_str("Accept: application/json\r\n");
        for (k, v) in headers {
            head.push_str(&format!("{}: {}\r\n", k, v));
        }
        if let Some(body) = body {
            head.push_str("Content-Type: application/json\r\n");
            head.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        head.push_str("Connection: close\r\n\r\n");

        timeout(AI_REQUEST_TIMEOUT, async {
            tcp.write_all(head.as_bytes()).await?;
            if let Some(body) = body {
                tcp.write_all(body).await?;
            }
            tcp.flush().await?;

            let mut reader = tokio::io::BufReader::new(tcp);
            let mut line = String::new();
            reader.read_line(&mut line).await?;
            let status = line
                .split_whitespace()
                .nth(1)
                .unwrap_or("0")
                .parse::<u16>()?;

            let mut headers_map = std::collections::HashMap::new();
            loop {
                line.clear();
                reader.read_line(&mut line).await?;
                let line = line.trim_end_matches(['\r', '\n']);
                if line.is_empty() {
                    break;
                }
                if let Some((k, v)) = line.split_once(':') {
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
        if url.starts_with("https://") {
            self.request_https(url, method, headers, body).await
        } else if url.starts_with("http://") {
            self.request_http(url, method, headers, body).await
        } else {
            bail!("unsupported URL scheme: {}", url);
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
                bail!(
                    "HTTP {}: {}",
                    resp.status,
                    String::from_utf8_lossy(&resp.body)
                );
            }
            let json: serde_json::Value = serde_json::from_slice(&resp.body)?;
            let content = json["choices"][0]["message"]["content"]
                .as_str()
                .ok_or_else(|| anyhow!("missing content in response"))?;
            Ok(content.to_string())
        }
        AiProvider::Gemini => {
            let url = format!("{}/models/{}:generateContent", base_url, model);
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
                bail!(
                    "HTTP {}: {}",
                    resp.status,
                    String::from_utf8_lossy(&resp.body)
                );
            }
            let json: serde_json::Value = serde_json::from_slice(&resp.body)?;
            let content = json["candidates"][0]["content"]["parts"][0]["text"]
                .as_str()
                .ok_or_else(|| anyhow!("missing content in Gemini response"))?;
            Ok(content.to_string())
        }
        AiProvider::Anthropic => {
            let url = "https://api.anthropic.com/v1/messages";
            let headers = anthropic_headers(&cfg.api_key);
            let body = serde_json::json!({
                "model": model,
                "max_tokens": 1400,
                "system": system_prompt,
                "messages": [{ "role": "user", "content": user_prompt }]
            });
            let resp = client
                .request(
                    url,
                    "POST",
                    &headers
                        .iter()
                        .map(|(k, v)| (*k, v.as_str()))
                        .collect::<Vec<_>>(),
                    Some(&serde_json::to_vec(&body)?),
                )
                .await?;
            if resp.status != 200 {
                bail!(
                    "HTTP {}: {}",
                    resp.status,
                    String::from_utf8_lossy(&resp.body)
                );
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
                bail!(
                    "HTTP {}: {}",
                    resp.status,
                    String::from_utf8_lossy(&resp.body)
                );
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
                bail!(
                    "HTTP {}: {}",
                    resp.status,
                    String::from_utf8_lossy(&resp.body)
                );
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
    let res: RoutingSuggestion =
        serde_json::from_str(json_str).context("parse RoutingSuggestion JSON")?;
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
