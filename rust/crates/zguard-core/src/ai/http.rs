use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use url::Url;
use webpki_roots::TLS_SERVER_ROOTS;

use crate::dns::http::{request_with_headers, HttpResponse};

use super::redact::is_public_ipv6;
use super::telemetry::DpiTelemetryLog;

const AI_REQUEST_TIMEOUT: Duration = Duration::from_secs(35);
const AI_CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
const AI_MAX_RESPONSE: usize = 512 * 1024;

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
        || trimmed.to_ascii_lowercase().ends_with(".localhost")
        || trimmed
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

pub(super) fn is_loopback_url(url: &str) -> bool {
    Url::parse(url.trim())
        .ok()
        .and_then(|u| u.host_str().map(is_loopback_host))
        .unwrap_or(false)
}

fn validate_public_ip(ip: std::net::IpAddr) -> Result<()> {
    match ip {
        std::net::IpAddr::V4(v4) => {
            if v4.is_loopback() || crate::net::is_unsafe_ip(std::net::Ipv4Addr::UNSPECIFIED, v4) {
                bail!("private/loopback/link-local AI IP is not allowed on the server");
            }
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                if v4.is_loopback() || crate::net::is_unsafe_ip(std::net::Ipv4Addr::UNSPECIFIED, v4)
                {
                    bail!("private/loopback/link-local AI IP is not allowed on the server");
                }
            } else if !is_public_ipv6(v6) {
                bail!("non-public IPv6 AI endpoint is not allowed on the server");
            }
        }
    }
    Ok(())
}

pub(super) fn sanitize_http_error(status: u16, body: &[u8]) -> anyhow::Error {
    let raw = String::from_utf8_lossy(body);
    let redacted = DpiTelemetryLog::redact_secrets(&raw);
    let short: String = redacted.chars().take(256).collect();
    anyhow!("HTTP {}: {}", status, short.trim())
}

/// Validate an AI endpoint URL. When `allow_loopback_http` is false (e.g. VPS server),
/// only HTTPS endpoints on non-private/non-loopback hosts are permitted.
pub fn validate_ai_base_url(url: &str, allow_loopback_http: bool) -> Result<()> {
    let parsed = Url::parse(url).context("parse AI URL")?;
    let scheme = parsed.scheme();
    if scheme != "https" && scheme != "http" {
        bail!("unsupported URL scheme: {scheme}");
    }
    let host = parsed.host_str().ok_or_else(|| anyhow!("no host in URL"))?;
    let is_loopback = is_loopback_host(host);
    if scheme == "http" {
        if !allow_loopback_http || !is_loopback {
            bail!("plain HTTP is not allowed for this AI endpoint");
        }
    } else if !allow_loopback_http {
        if is_loopback {
            bail!("loopback AI endpoints are disabled on the server");
        }
        let clean = host.trim_matches(['[', ']']);
        if let Ok(ip) = clean.parse::<std::net::IpAddr>() {
            validate_public_ip(ip)?;
        }
    }
    Ok(())
}

/// HTTP client helper for AI providers (uses the shared bounded HTTP/1.1 client + rustls).
pub(super) struct AiHttpClient {
    connector: TlsConnector,
    allow_loopback_http: bool,
}

impl AiHttpClient {
    pub(super) fn new(allow_loopback_http: bool) -> Result<Self> {
        Ok(Self {
            connector: shared_tls_connector().clone(),
            allow_loopback_http,
        })
    }

    pub(super) async fn request(
        &self,
        url: &str,
        method: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> Result<HttpResponse> {
        validate_ai_base_url(url, self.allow_loopback_http)?;
        let parsed = Url::parse(url).context("parse AI URL")?;
        let scheme = parsed.scheme();
        let host = parsed.host_str().ok_or_else(|| anyhow!("no host in URL"))?;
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

        let mut all_headers: Vec<(&str, &str)> = Vec::with_capacity(headers.len() + 2);
        let mut has_accept = false;
        let mut has_ct = false;
        for &(k, v) in headers {
            if k.eq_ignore_ascii_case("accept") {
                has_accept = true;
            } else if k.eq_ignore_ascii_case("content-type") {
                has_ct = true;
            }
            all_headers.push((k, v));
        }
        if !has_accept {
            all_headers.push(("Accept", "application/json"));
        }
        if body.is_some() && !has_ct {
            all_headers.push(("Content-Type", "application/json"));
        }

        let clean_host = host.trim_matches(['[', ']']);
        let tcp = if !self.allow_loopback_http {
            let resolved: Vec<std::net::SocketAddr> = timeout(
                AI_REQUEST_TIMEOUT,
                tokio::net::lookup_host((clean_host, port)),
            )
            .await
            .map_err(|_| anyhow!("DNS lookup timeout for {host}"))?
            .with_context(|| format!("DNS lookup for {host}"))?
            .collect();
            if resolved.is_empty() {
                bail!("DNS lookup returned no addresses for {host}");
            }
            for addr in &resolved {
                validate_public_ip(addr.ip())?;
            }
            let mut last_err = None;
            let mut connected = None;
            for addr in resolved {
                match timeout(AI_CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
                    Ok(Ok(stream)) => {
                        connected = Some(stream);
                        break;
                    }
                    Ok(Err(e)) => last_err = Some(anyhow!("connect to {host}:{port}: {e}")),
                    Err(_) => last_err = Some(anyhow!("connect timeout to {host}:{port}")),
                }
            }
            connected.ok_or_else(|| {
                last_err.unwrap_or_else(|| anyhow!("failed to connect to {host}:{port}"))
            })?
        } else {
            let addr = format!("{host}:{port}");
            timeout(AI_REQUEST_TIMEOUT, TcpStream::connect(&addr))
                .await
                .map_err(|_| anyhow!("connect timeout to {addr}"))?
                .with_context(|| format!("connect to {addr}"))?
        };

        let body_bytes = body.unwrap_or(&[]);
        if scheme == "https" {
            let clean_host = host.trim_matches(['[', ']']);
            let server_name = rustls::pki_types::ServerName::try_from(clean_host.to_string())
                .map_err(|_| anyhow!("invalid TLS server name {host}"))?;
            let mut tls = timeout(AI_REQUEST_TIMEOUT, self.connector.connect(server_name, tcp))
                .await
                .map_err(|_| anyhow!("TLS handshake timeout with {host}"))?
                .with_context(|| format!("TLS handshake with {host}"))?;
            timeout(
                AI_REQUEST_TIMEOUT,
                request_with_headers(
                    &mut tls,
                    method,
                    &full_path,
                    &host_header,
                    &all_headers,
                    body_bytes,
                    AI_MAX_RESPONSE,
                ),
            )
            .await
            .map_err(|_| anyhow!("request timeout"))?
            .map_err(|e| anyhow!("{e}"))
        } else {
            let mut tcp = tcp;
            timeout(
                AI_REQUEST_TIMEOUT,
                request_with_headers(
                    &mut tcp,
                    method,
                    &full_path,
                    &host_header,
                    &all_headers,
                    body_bytes,
                    AI_MAX_RESPONSE,
                ),
            )
            .await
            .map_err(|_| anyhow!("request timeout"))?
            .map_err(|e| anyhow!("{e}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_ai_base_url_blocks_server_ssrf() {
        assert!(validate_ai_base_url("https://openrouter.ai/api/v1", false).is_ok());
        assert!(validate_ai_base_url("http://127.0.0.1:11434/v1", true).is_ok());
        assert!(validate_ai_base_url("http://127.0.0.1:11434/v1", false).is_err());
        assert!(validate_ai_base_url("https://127.0.0.1/v1", false).is_err());
        assert!(validate_ai_base_url("https://localhost/v1", false).is_err());
        assert!(validate_ai_base_url("https://api.localhost/v1", false).is_err());
        assert!(validate_ai_base_url("https://10.0.0.1/v1", false).is_err());
        assert!(validate_ai_base_url("https://169.254.169.254/latest", false).is_err());
        assert!(validate_ai_base_url("https://[::1]/v1", false).is_err());
        assert!(validate_ai_base_url("https://[::ffff:127.0.0.1]/v1", false).is_err());
        assert!(validate_ai_base_url("https://[64:ff9b::127.0.0.1]/v1", false).is_err());
        assert!(validate_ai_base_url("https://[::127.0.0.1]/v1", false).is_err());
        assert!(validate_ai_base_url("https://[fec0::1]/v1", false).is_err());
        assert!(validate_ai_base_url("http://169.254.169.254/latest", true).is_err());
    }

    #[tokio::test]
    async fn strict_client_rejects_loopback() {
        let client = AiHttpClient::new(false).unwrap();
        assert!(client
            .request("http://127.0.0.1:11434/v1/models", "GET", &[], None)
            .await
            .is_err());
        assert!(client
            .request("https://localhost:443/v1/models", "GET", &[], None)
            .await
            .is_err());
    }
}
