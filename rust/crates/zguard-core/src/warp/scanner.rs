//! Cloudflare WARP endpoint scanning: real WireGuard handshake probes,
//! Cloudflare `cdn-cgi/trace`, and Cloudflare speed probe.
//!
//! Zero `unsafe`.

use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use gotatun::noise::{index_table::IndexTable, rate_limiter::RateLimiter, Tunn};
use gotatun::x25519::{PublicKey, StaticSecret};
use serde::{Deserialize, Serialize};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use url::Url;
use webpki_roots::TLS_SERVER_ROOTS;

use super::WarpProfile;
use crate::dns::http::{self, HttpResponse};

const SCAN_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const SCAN_TOTAL_TIMEOUT: Duration = Duration::from_secs(8);
const SCAN_MAX_BODY: usize = 16 * 1024;
const SCAN_SEMAPHORE_PERMITS: usize = 12;
const PROBES_PER_ENDPOINT: u8 = 2;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_millis(1100);

const SPEED_URL: &str = "https://speed.cloudflare.com/__down?bytes=5000000";
const SPEED_MAX_BODY: usize = 6 * 1024 * 1024;
const TRACE_URL: &str = "https://www.cloudflare.com/cdn-cgi/trace";

/// Curated Cloudflare WARP anycast IP/port candidates for scanning.
pub const SCAN_WARP_ENDPOINTS: &[&str] = &[
    "162.159.192.1:2408",
    "162.159.192.2:2408",
    "162.159.192.3:2408",
    "162.159.193.1:2408",
    "162.159.193.2:2408",
    "162.159.195.1:2408",
    "162.159.192.1:1701",
    "162.159.192.1:500",
    "162.159.192.1:4500",
    "162.159.193.1:500",
    "162.159.193.1:1701",
    "162.159.193.1:4500",
    "162.159.192.1:854",
    "162.159.192.1:859",
    "162.159.192.1:903",
    "162.159.192.1:942",
    "162.159.192.1:1002",
    "162.159.192.1:1843",
    "162.159.193.1:864",
    "162.159.193.1:928",
    "162.159.193.1:1014",
    "188.114.96.1:2408",
    "188.114.96.2:2408",
    "188.114.97.1:2408",
    "188.114.98.1:2408",
    "188.114.99.1:2408",
    "188.114.96.1:500",
    "188.114.97.1:4500",
    "188.114.98.1:500",
    "188.114.99.1:4500",
    "188.114.96.1:1701",
    "188.114.97.1:854",
    "engage.cloudflareclient.com:2408",
];

/// A single WARP endpoint scan result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WarpScanResult {
    pub endpoint: String,
    pub rtt_ms: u64,
    pub ok_count: u8,
    pub total_probes: u8,
}

/// Cloudflare `cdn-cgi/trace` output.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct WarpTraceInfo {
    pub ip: String,
    pub loc: String,
    pub colo: String,
    pub warp_status: String,
    pub rtt_ms: u64,
}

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

async fn https_request(
    connector: &TlsConnector,
    url: &str,
    method: &str,
    max_body: usize,
) -> Result<HttpResponse> {
    let parsed = Url::parse(url).with_context(|| format!("parse URL {url}"))?;
    let scheme = parsed.scheme();
    if scheme != "https" {
        return Err(anyhow!("unsupported URL scheme: {scheme}"));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow!("no host in URL {url}"))?;
    let port = parsed.port_or_known_default().unwrap_or(443);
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
    let tcp = timeout(SCAN_CONNECT_TIMEOUT, TcpStream::connect(&addr))
        .await
        .map_err(|_| anyhow!("connect timeout to {addr}"))?
        .with_context(|| format!("connect to {addr}"))?;

    let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|_| anyhow!("invalid TLS server name {host}"))?;
    let mut tls = timeout(SCAN_TOTAL_TIMEOUT, connector.connect(server_name, tcp))
        .await
        .map_err(|_| anyhow!("TLS handshake timeout with {host}"))?
        .with_context(|| format!("TLS handshake with {host}"))?;

    let headers = [("User-Agent", "zguard/0.1"), ("Connection", "close")];
    timeout(
        SCAN_TOTAL_TIMEOUT,
        http::request_with_headers(
            &mut tls,
            method,
            &full_path,
            &host_header,
            &headers,
            &[],
            max_body,
        ),
    )
    .await
    .map_err(|_| anyhow!("request to {url} timed out"))?
    .map_err(|e| anyhow!("request to {url} failed: {e}"))
}

/// Fetch `https://www.cloudflare.com/cdn-cgi/trace` to report exit IP, country, colo, WARP state.
pub async fn fetch_warp_trace() -> Result<WarpTraceInfo> {
    let connector = shared_tls_connector();
    let start = Instant::now();
    let response = https_request(connector, TRACE_URL, "GET", SCAN_MAX_BODY).await?;
    let rtt_ms = start.elapsed().as_millis() as u64;
    if !(200..=299).contains(&response.status) {
        return Err(anyhow!(
            "Cloudflare trace returned HTTP {}",
            response.status
        ));
    }
    let body = String::from_utf8_lossy(&response.body);
    let mut info = parse_trace_body(&body);
    info.rtt_ms = rtt_ms;
    Ok(info)
}

/// Parse `key=value` lines (`ip=`, `loc=`, `colo=`, `warp=`) from a trace body.
pub fn parse_trace_body(body: &str) -> WarpTraceInfo {
    let mut ip = String::new();
    let mut loc = String::new();
    let mut colo = String::new();
    let mut warp_status = String::new();
    for line in body.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            match key {
                "ip" => ip = value.to_string(),
                "loc" => loc = value.to_string(),
                "colo" => colo = value.to_string(),
                "warp" => warp_status = value.to_string(),
                _ => {}
            }
        }
    }
    WarpTraceInfo {
        ip,
        loc,
        colo,
        warp_status,
        rtt_ms: 0,
    }
}

/// Measure approximate download throughput (Mbps) via Cloudflare speed test.
pub async fn probe_warp_download_mbps() -> Result<(f64, u64)> {
    let connector = shared_tls_connector();
    let start = Instant::now();
    let response = https_request(connector, SPEED_URL, "GET", SPEED_MAX_BODY).await?;
    let elapsed = start.elapsed();
    if !(200..=299).contains(&response.status) {
        return Err(anyhow!("speed probe returned HTTP {}", response.status));
    }
    let bytes = response.body.len() as u64;
    let ttfb_ms = elapsed.as_millis() as u64;
    let elapsed_secs = elapsed.as_secs_f64();
    let mbps = if elapsed_secs > 0.0 {
        (bytes as f64 * 8.0) / elapsed_secs / 1_000_000.0
    } else {
        0.0
    };
    Ok((mbps, ttfb_ms))
}

/// Build a real 148-byte WireGuard handshake initiation packet for `profile`'s keys.
///
/// `pkt[0] == 1` (HandshakeInit) and `pkt[1..4]` carries the reserved bytes when
/// `use_reserved` is set and `reserved != [0; 3]`.
pub fn build_handshake_packet(
    private_bytes: [u8; 32],
    peer_bytes: [u8; 32],
    reserved: [u8; 3],
    use_reserved: bool,
) -> Result<Vec<u8>> {
    let secret = StaticSecret::from(private_bytes);
    let local_public = PublicKey::from(&secret);
    let peer = PublicKey::from(peer_bytes);
    let rate_limiter = Arc::new(RateLimiter::new(&local_public, 1024));
    let mut tun = Tunn::new(
        secret,
        peer,
        None,
        None,
        IndexTable::from_os_rng(),
        rate_limiter,
    );
    let init = tun
        .format_handshake_initiation(false)
        .ok_or_else(|| anyhow!("failed to format handshake initiation"))?;
    let mut pkt = init.into_bytes().as_ref().to_vec();
    if pkt.len() != 148 {
        return Err(anyhow!(
            "handshake packet is {} bytes, expected 148",
            pkt.len()
        ));
    }
    if use_reserved && reserved != [0, 0, 0] {
        pkt[1..4].copy_from_slice(&reserved);
    }
    Ok(pkt)
}

async fn resolve_endpoint(endpoint: &str) -> Result<SocketAddr> {
    let addrs = timeout(SCAN_CONNECT_TIMEOUT, tokio::net::lookup_host(endpoint))
        .await
        .map_err(|_| anyhow!("DNS resolution timeout for {endpoint}"))?
        .with_context(|| format!("DNS resolution failed for {endpoint}"))?
        .collect::<Vec<SocketAddr>>();
    addrs
        .into_iter()
        .next()
        .ok_or_else(|| anyhow!("no addresses resolved for {endpoint}"))
}

async fn one_probe(
    socket: &UdpSocket,
    addr: SocketAddr,
    private_bytes: [u8; 32],
    peer_bytes: [u8; 32],
    reserved: [u8; 3],
    use_reserved: bool,
) -> Option<u64> {
    let pkt = build_handshake_packet(private_bytes, peer_bytes, reserved, use_reserved).ok()?;
    let start = Instant::now();
    if socket.send_to(&pkt, addr).await.is_err() {
        return None;
    }
    let mut buf = [0u8; 1500];
    match timeout(HANDSHAKE_TIMEOUT, socket.recv_from(&mut buf)).await {
        Ok(Ok((n, _))) if n >= 92 && buf[0] == 2 => {
            let rtt_ms = start.elapsed().as_millis() as u64;
            Some(rtt_ms)
        }
        _ => None,
    }
}

async fn scan_one_endpoint(
    socket: &UdpSocket,
    endpoint: &str,
    private_bytes: [u8; 32],
    peer_bytes: [u8; 32],
    reserved: [u8; 3],
    use_reserved: bool,
) -> Result<Option<(u8, u64)>> {
    let addr = resolve_endpoint(endpoint).await?;
    let mut ok_count: u8 = 0;
    let mut rtt_total_ms: u64 = 0;
    for _ in 0..PROBES_PER_ENDPOINT {
        if let Some(rtt_ms) = one_probe(
            socket,
            addr,
            private_bytes,
            peer_bytes,
            reserved,
            use_reserved,
        )
        .await
        {
            ok_count = ok_count.saturating_add(1);
            rtt_total_ms = rtt_total_ms.saturating_add(rtt_ms);
        }
    }
    if ok_count == 0 {
        return Ok(None);
    }
    Ok(Some((ok_count, rtt_total_ms / ok_count as u64)))
}

/// Probe `endpoints` with real WireGuard handshake initiation packets using
/// `profile`'s keys (and optional `reserved` bytes), returning reachable endpoints
/// sorted by `ok_count` descending then `rtt_ms` ascending.
pub async fn scan_warp_endpoints(
    profile: &WarpProfile,
    use_reserved: bool,
    max_results: usize,
) -> Result<Vec<WarpScanResult>> {
    let private_bytes: [u8; 32] = STANDARD
        .decode(&profile.private_key)
        .context("decode private_key")?
        .try_into()
        .map_err(|_| anyhow!("private_key is not 32 bytes"))?;
    let peer_bytes: [u8; 32] = STANDARD
        .decode(&profile.peer_public_key)
        .context("decode peer_public_key")?
        .try_into()
        .map_err(|_| anyhow!("peer_public_key is not 32 bytes"))?;
    let reserved = profile.reserved;

    let semaphore = Arc::new(Semaphore::new(SCAN_SEMAPHORE_PERMITS));
    let mut handles = Vec::with_capacity(SCAN_WARP_ENDPOINTS.len());

    for endpoint in SCAN_WARP_ENDPOINTS {
        let permit = semaphore.clone().acquire_owned().await?;
        let endpoint = endpoint.to_string();

        handles.push(tokio::spawn(async move {
            let _permit = permit;
            let Ok(socket) = UdpSocket::bind("0.0.0.0:0").await else {
                return (endpoint, Err(anyhow!("bind scan socket")));
            };
            let result = scan_one_endpoint(
                &socket,
                &endpoint,
                private_bytes,
                peer_bytes,
                reserved,
                use_reserved,
            )
            .await;
            (endpoint, result)
        }));
    }

    let mut results = Vec::new();
    for handle in handles {
        let (endpoint, result) = handle.await.context("scan task joined")?;
        if let Ok(Some((ok_count, rtt_ms))) = result {
            results.push(WarpScanResult {
                endpoint,
                rtt_ms,
                ok_count,
                total_probes: PROBES_PER_ENDPOINT,
            });
        }
    }

    results = sort_scan_results(results);
    let limit = max_results.max(1);
    results.truncate(limit);
    Ok(results)
}

/// Sort `results` by `ok_count` descending then `rtt_ms` ascending.
pub fn sort_scan_results(mut results: Vec<WarpScanResult>) -> Vec<WarpScanResult> {
    results.sort_by(|a, b| {
        b.ok_count
            .cmp(&a.ok_count)
            .then_with(|| a.rtt_ms.cmp(&b.rtt_ms))
    });
    results
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_trace_body_extracts_fields() {
        let body = "ip=1.2.3.4\nloc=US\ncolo=EWR\nwarp=on\n---";
        let info = parse_trace_body(body);
        assert_eq!(info.ip, "1.2.3.4");
        assert_eq!(info.loc, "US");
        assert_eq!(info.colo, "EWR");
        assert_eq!(info.warp_status, "on");
        assert_eq!(info.rtt_ms, 0);
    }

    #[test]
    fn parse_trace_body_missing_fields_default_empty() {
        let info = parse_trace_body("foo=bar\nbaz=qux");
        assert_eq!(info.ip, "");
        assert_eq!(info.loc, "");
        assert_eq!(info.colo, "");
        assert_eq!(info.warp_status, "");
    }

    #[test]
    fn build_handshake_packet_is_148_bytes_with_type_one() {
        let private = [42u8; 32];
        let peer = [7u8; 32];
        let pkt = build_handshake_packet(private, peer, [0, 0, 0], false).unwrap();
        assert_eq!(pkt.len(), 148);
        assert_eq!(pkt[0], 1);
        assert_eq!(&pkt[1..4], &[0, 0, 0]);
    }

    #[test]
    fn build_handshake_packet_stamps_reserved() {
        let private = [42u8; 32];
        let peer = [7u8; 32];
        let pkt = build_handshake_packet(private, peer, [1, 2, 3], true).unwrap();
        assert_eq!(pkt.len(), 148);
        assert_eq!(pkt[0], 1);
        assert_eq!(&pkt[1..4], &[1, 2, 3]);
    }

    #[test]
    fn build_handshake_packet_reserved_not_stamped_when_disabled() {
        let private = [42u8; 32];
        let peer = [7u8; 32];
        let pkt = build_handshake_packet(private, peer, [1, 2, 3], false).unwrap();
        assert_eq!(&pkt[1..4], &[0, 0, 0]);
    }

    #[test]
    fn sort_scan_results_orders_by_ok_count_then_rtt() {
        let results = vec![
            WarpScanResult {
                endpoint: "a".into(),
                rtt_ms: 100,
                ok_count: 1,
                total_probes: 2,
            },
            WarpScanResult {
                endpoint: "b".into(),
                rtt_ms: 50,
                ok_count: 2,
                total_probes: 2,
            },
            WarpScanResult {
                endpoint: "c".into(),
                rtt_ms: 20,
                ok_count: 2,
                total_probes: 2,
            },
            WarpScanResult {
                endpoint: "d".into(),
                rtt_ms: 10,
                ok_count: 1,
                total_probes: 2,
            },
        ];
        let sorted = sort_scan_results(results);
        assert_eq!(sorted[0].endpoint, "c");
        assert_eq!(sorted[1].endpoint, "b");
        assert_eq!(sorted[2].endpoint, "d");
        assert_eq!(sorted[3].endpoint, "a");
    }
}
