//! Cloudflare WARP registration API (`https://api.cloudflareclient.com/v0a2158`).
//!
//! Minimal hardened HTTP/1.1 client over rustls: one request per connection,
//! bounded connect/request timeouts, a 256 KiB response cap, and no secrets
//! in error messages. Reuses the repo idiom from `crate::dns::http`.
//!
//! Zero `unsafe`.

use std::sync::OnceLock;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use serde::Deserialize;
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use url::Url;
use webpki_roots::TLS_SERVER_ROOTS;

use crate::dns::http::{self, HttpResponse};
use crate::warp::{
    decode_client_id_reserved, generate_keypair, WarpProfile, DEFAULT_WARP_API_BASE,
};

const REGISTER_CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
const REGISTER_REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
const REGISTER_MAX_RESPONSE: usize = 256 * 1024;

const WARP_USER_AGENT: &str = "okhttp/3.12.1";
const WARP_CF_CLIENT_VERSION: &str = "a-6.11-2223";

fn shared_tls_connector() -> &'static TlsConnector {
    static CONNECTOR: OnceLock<TlsConnector> = OnceLock::new();
    CONNECTOR.get_or_init(|| {
        let roots = rustls::RootCertStore {
            roots: TLS_SERVER_ROOTS.to_vec(),
        };
        let config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        TlsConnector::from(std::sync::Arc::new(config))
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

/// Only `https://` is allowed; `http://` only on loopback (unit tests).
fn validate_warp_api_base(api_base: &str) -> Result<()> {
    let parsed = Url::parse(api_base).context("parse WARP API base URL")?;
    let scheme = parsed.scheme();
    if scheme != "https" && scheme != "http" {
        bail!("unsupported WARP API URL scheme: {scheme}");
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow!("no host in WARP API URL"))?;
    if scheme == "http" && !is_loopback_host(host) {
        bail!("plain HTTP WARP API is only allowed on loopback");
    }
    Ok(())
}

/// Validate `device_id` before appending it to the `/reg/{id}` path.
fn validate_device_id(device_id: &str) -> Result<()> {
    if device_id.is_empty() {
        bail!("WARP device id is empty");
    }
    if device_id
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        bail!("WARP device id contains control characters or whitespace");
    }
    if device_id.contains('/') || device_id.contains('?') || device_id.contains('#') {
        bail!("WARP device id contains path/query/fragment separator");
    }
    Ok(())
}

async fn send_http_request<S>(
    stream: &mut S,
    method: &str,
    full_path: &str,
    host_header: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Result<HttpResponse>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    timeout(
        REGISTER_REQUEST_TIMEOUT,
        http::request_with_headers(
            stream,
            method,
            full_path,
            host_header,
            headers,
            body,
            REGISTER_MAX_RESPONSE,
        ),
    )
    .await
    .map_err(|_| anyhow!("WARP API request timed out"))?
    .map_err(|e| anyhow!("WARP API request failed: {e}"))
}

async fn warp_request(
    connector: &TlsConnector,
    url: &str,
    method: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> Result<HttpResponse> {
    validate_warp_api_base(url)?;
    let parsed = Url::parse(url).context("parse WARP API URL")?;
    let scheme = parsed.scheme();
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow!("no host in WARP API URL"))?;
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
    let mut tcp = timeout(REGISTER_CONNECT_TIMEOUT, TcpStream::connect(&addr))
        .await
        .map_err(|_| anyhow!("WARP API connect timeout to {addr}"))?
        .with_context(|| format!("WARP API connect to {addr}"))?;

    let body_bytes = body.unwrap_or(&[]);
    match scheme {
        "https" => {
            let clean_host = host.trim_matches(['[', ']']);
            let server_name = rustls::pki_types::ServerName::try_from(clean_host.to_string())
                .map_err(|_| anyhow!("invalid TLS server name {host}"))?;
            let mut tls = timeout(
                REGISTER_REQUEST_TIMEOUT,
                connector.connect(server_name, tcp),
            )
            .await
            .map_err(|_| anyhow!("WARP API TLS handshake timeout with {host}"))?
            .with_context(|| format!("WARP API TLS handshake with {host}"))?;
            send_http_request(
                &mut tls,
                method,
                &full_path,
                &host_header,
                headers,
                body_bytes,
            )
            .await
        }
        "http" => {
            send_http_request(
                &mut tcp,
                method,
                &full_path,
                &host_header,
                headers,
                body_bytes,
            )
            .await
        }
        _ => unreachable!("validated scheme is http or https"),
    }
}

#[derive(Deserialize, Debug)]
struct RegResponse {
    id: String,
    token: String,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    config: RegConfig,
}

#[derive(Deserialize, Debug, Default)]
struct RegConfig {
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    peers: Vec<RegPeer>,
    #[serde(default)]
    peer: Option<RegPeer>,
    #[serde(default)]
    interface: RegInterface,
}

#[derive(Deserialize, Debug, Clone)]
struct RegPeer {
    public_key: String,
    #[serde(default)]
    endpoint: RegEndpoint,
}

#[derive(Deserialize, Debug, Clone, Default)]
struct RegEndpoint {
    #[serde(default)]
    host: String,
}

#[derive(Deserialize, Debug, Clone, Default)]
struct RegInterface {
    #[serde(default)]
    addresses: RegAddresses,
}

#[derive(Deserialize, Debug, Clone, Default)]
struct RegAddresses {
    #[serde(default)]
    v4: String,
    #[serde(default)]
    v6: String,
}

pub async fn register_warp() -> Result<WarpProfile> {
    register_warp_at(DEFAULT_WARP_API_BASE).await
}

pub async fn register_warp_at(api_base: &str) -> Result<WarpProfile> {
    let (private_b64, public_b64) = generate_keypair();
    let created_at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);

    let request_body = serde_json::json!({
        "key": public_b64,
        "install_id": "",
        "fcm_token": "",
        "tos": created_at,
        "type": "Android",
        "locale": "en_US",
    });
    let request_bytes = serde_json::to_vec(&request_body)?;

    let connector = shared_tls_connector().clone();
    let register_url = format!("{api_base}/reg");
    let headers = [
        ("User-Agent", WARP_USER_AGENT),
        ("CF-Client-Version", WARP_CF_CLIENT_VERSION),
        ("Content-Type", "application/json"),
        ("Accept", "application/json"),
    ];
    let response = warp_request(
        &connector,
        &register_url,
        "POST",
        &headers,
        Some(&request_bytes),
    )
    .await?;

    if !(200..=299).contains(&response.status) {
        bail!("WARP registration failed with HTTP {}", response.status);
    }

    let parsed: RegResponse =
        serde_json::from_slice(&response.body).context("parse WARP registration response")?;

    let client_id = parsed.client_id.or(parsed.config.client_id.clone());
    let mut reserved = client_id
        .as_deref()
        .map(decode_client_id_reserved)
        .unwrap_or([0; 3]);

    if reserved == [0; 3] {
        // Best-effort fetch of the reserved bytes from an existing registration.
        validate_device_id(&parsed.id)?;
        let get_url = format!("{api_base}/reg/{}", parsed.id);
        let get_headers = [
            ("User-Agent", WARP_USER_AGENT),
            ("CF-Client-Version", WARP_CF_CLIENT_VERSION),
            ("Accept", "application/json"),
            ("Authorization", &format!("Bearer {}", parsed.token)),
        ];
        if let Ok(get_response) =
            warp_request(&connector, &get_url, "GET", &get_headers, None).await
        {
            if (200..=299).contains(&get_response.status) {
                if let Ok(get_parsed) = serde_json::from_slice::<RegResponse>(&get_response.body) {
                    let get_client_id =
                        get_parsed.client_id.or(get_parsed.config.client_id.clone());
                    if let Some(client_id) = get_client_id {
                        let candidate = decode_client_id_reserved(&client_id);
                        if candidate != [0; 3] {
                            reserved = candidate;
                        }
                    }
                }
            }
        }
    }

    let peer = parsed
        .config
        .peers
        .into_iter()
        .find(|peer| !peer.public_key.is_empty())
        .or(parsed.config.peer)
        .ok_or_else(|| anyhow!("WARP registration response missing peer"))?;
    let peer_public_key = peer.public_key;

    let mut endpoint = peer.endpoint.host;
    if endpoint.is_empty() {
        endpoint = "engage.cloudflareclient.com:2408".to_string();
    } else if let Some((host, "0")) = endpoint.rsplit_once(':') {
        if !host.is_empty() {
            endpoint = format!("{host}:2408");
        } else {
            endpoint = "engage.cloudflareclient.com:2408".to_string();
        }
    }

    Ok(WarpProfile {
        device_id: parsed.id,
        access_token: parsed.token,
        private_key: private_b64,
        peer_public_key,
        endpoint,
        address_v4: parsed.config.interface.addresses.v4,
        address_v6: parsed.config.interface.addresses.v6,
        reserved,
        created_at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn read_to_double_crlf(stream: &mut tokio::net::TcpStream) -> String {
        let mut buf = String::new();
        let mut tmp = [0u8; 1024];
        while !buf.contains("\r\n\r\n") {
            let n = stream.read(&mut tmp).await.expect("read request");
            if n == 0 {
                break;
            }
            buf.push_str(&String::from_utf8_lossy(&tmp[..n]));
        }
        buf
    }

    #[tokio::test]
    async fn reject_invalid_api_base_urls() {
        assert!(register_warp_at("ftp://example.com/v0a2158").await.is_err());
        assert!(register_warp_at("http://evil.example.com/v0a2158")
            .await
            .is_err());
        assert!(register_warp_at("https://10.0.0.1/v0a2158").await.is_err());
    }

    #[tokio::test]
    async fn register_warp_at_parses_peers_array_and_interface() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let url = format!("http://127.0.0.1:{port}");

        let public_b64 = base64::engine::general_purpose::STANDARD.encode([5u8; 32]);
        let body = serde_json::json!({
            "id": "device-1",
            "token": "token-1",
            "client_id": "AQID",
            "config": {
                "client_id": "AQID",
                "peers": [
                    {
                        "public_key": public_b64,
                        "endpoint": { "host": "162.159.192.1:2408" }
                    }
                ],
                "interface": {
                    "addresses": { "v4": "1.2.3.4/24", "v6": "2001:db8::1/64" }
                }
            }
        });
        let body = serde_json::to_vec(&body).unwrap();
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            String::from_utf8_lossy(&body)
        );

        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _request = read_to_double_crlf(&mut stream).await;
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.shutdown().await;
        });

        let profile = register_warp_at(&url).await.expect("registration");
        assert_eq!(profile.device_id, "device-1");
        assert_eq!(profile.access_token, "token-1");
        assert_eq!(profile.peer_public_key, public_b64);
        assert_eq!(profile.endpoint, "162.159.192.1:2408");
        assert_eq!(profile.address_v4, "1.2.3.4/24");
        assert_eq!(profile.address_v6, "2001:db8::1/64");
        assert_eq!(profile.reserved, [1, 2, 3]);
    }

    #[tokio::test]
    async fn register_warp_at_get_fallback_populates_reserved() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let url = format!("http://127.0.0.1:{port}");

        let public_b64 = base64::engine::general_purpose::STANDARD.encode([6u8; 32]);
        let reg_body = serde_json::json!({
            "id": "device-2",
            "token": "token-2",
            "config": {
                "peers": [{ "public_key": public_b64, "endpoint": { "host": "1.2.3.4:500" } }],
                "interface": { "addresses": { "v4": "5.6.7.8/32" } }
            }
        });
        let reg_body = serde_json::to_vec(&reg_body).unwrap();
        let reg_response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            reg_body.len(),
            String::from_utf8_lossy(&reg_body)
        );

        let get_body =
            serde_json::json!({ "id": "device-2", "token": "token-2", "client_id": "AQID" });
        let get_body = serde_json::to_vec(&get_body).unwrap();
        let get_response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            get_body.len(),
            String::from_utf8_lossy(&get_body)
        );

        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _request = read_to_double_crlf(&mut stream).await;
            let _ = stream.write_all(reg_response.as_bytes()).await;
            let _ = stream.shutdown().await;
            drop(stream);

            let (mut stream, _) = listener.accept().await.unwrap();
            let request = read_to_double_crlf(&mut stream).await;
            assert!(
                request.contains("Authorization: Bearer token-2"),
                "GET /reg/device-2 must carry the bearer token:\n{request}"
            );
            assert!(
                request.contains("GET /reg/device-2"),
                "unexpected GET path:\n{request}"
            );
            let _ = stream.write_all(get_response.as_bytes()).await;
            let _ = stream.shutdown().await;
        });

        let profile = register_warp_at(&url).await.expect("registration");
        assert_eq!(profile.reserved, [1, 2, 3]);
        assert_eq!(profile.endpoint, "1.2.3.4:500");
    }

    #[tokio::test]
    async fn register_warp_at_singular_peer_fallback() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let url = format!("http://127.0.0.1:{port}");

        let public_b64 = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
        let body = serde_json::json!({
            "id": "device-3",
            "token": "token-3",
            "client_id": "AQID",
            "config": {
                "peers": [],
                "peer": { "public_key": public_b64, "endpoint": { "host": "188.114.98.1:500" } },
                "interface": { "addresses": { "v4": "9.9.9.9/32" } }
            }
        });
        let body = serde_json::to_vec(&body).unwrap();
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            String::from_utf8_lossy(&body)
        );

        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _request = read_to_double_crlf(&mut stream).await;
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.shutdown().await;
        });

        let profile = register_warp_at(&url).await.expect("registration");
        assert_eq!(profile.peer_public_key, public_b64);
        assert_eq!(profile.endpoint, "188.114.98.1:500");
        assert_eq!(profile.reserved, [1, 2, 3]);
    }

    #[tokio::test]
    async fn register_warp_at_endpoint_colon_zero_and_empty() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let url = format!("http://127.0.0.1:{port}");

        let public_b64 = base64::engine::general_purpose::STANDARD.encode([8u8; 32]);
        let body = serde_json::json!({
            "id": "device-4",
            "token": "token-4",
            "client_id": "AQID",
            "config": {
                "peers": [{ "public_key": public_b64, "endpoint": { "host": "162.159.192.1:0" } }],
                "interface": { "addresses": {} }
            }
        });
        let body = serde_json::to_vec(&body).unwrap();
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            String::from_utf8_lossy(&body)
        );

        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _request = read_to_double_crlf(&mut stream).await;
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.shutdown().await;
        });

        let profile = register_warp_at(&url).await.expect("registration");
        assert_eq!(profile.endpoint, "162.159.192.1:2408");
    }

    #[tokio::test]
    async fn register_warp_at_non_2xx_errors_without_leaking_token() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let url = format!("http://127.0.0.1:{port}");

        let body = b"bad request";
        let response = format!(
            "HTTP/1.1 400 Bad Request\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            String::from_utf8_lossy(body)
        );

        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _request = read_to_double_crlf(&mut stream).await;
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.shutdown().await;
        });

        let err = register_warp_at(&url).await.expect_err("expected error");
        let text = err.to_string();
        assert!(text.contains("400"));
        assert!(!text.contains("token-4"));
        assert!(!text.contains("secret"));
    }
}
