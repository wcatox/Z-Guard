//! Smart DNS: DoT (853), DoH (HTTPS) and plain DNS with a separate bootstrap
//! resolver.
//!
//! The bootstrap resolver deliberately never goes through the Smart DNS
//! server itself, otherwise resolving the Smart DNS hostname would recurse.
//! It uses the LAN DNS plus public fallbacks, exactly like the Go client.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use url::Url;

use super::http;
use super::wire;
use super::{query_tcp, query_udp, TCP_CONNECT_TIMEOUT, TCP_IO_TIMEOUT};

const BOOTSTRAP_TTL: Duration = Duration::from_secs(300);
const BOOTSTRAP_CACHE_CAP: usize = 1024;
const MAX_DOH_BODY: usize = 65_536;

#[derive(Debug, Clone)]
struct CacheEntry {
    ip: IpAddr,
    expires: Instant,
}

/// Resolver for Smart DNS endpoints, with bootstrap caching.
pub struct SmartResolver {
    cache: Mutex<HashMap<String, CacheEntry>>,
    tls_dot: Arc<ClientConfig>,
    tls_doh: Arc<ClientConfig>,
}

impl std::fmt::Debug for SmartResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmartResolver").finish_non_exhaustive()
    }
}

impl SmartResolver {
    pub fn new() -> Result<Self> {
        Ok(Self {
            cache: Mutex::new(HashMap::new()),
            tls_dot: tls_config(Vec::new()),
            tls_doh: tls_config(vec![b"http/1.1".to_vec()]),
        })
    }

    pub fn clear_cache(&self) {
        self.cache.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    /// Resolve `host` to an IPv4 address using the bootstrap upstreams.
    pub async fn resolve(&self, host: &str, upstreams: &[SocketAddr]) -> Result<IpAddr> {
        let host = host.trim().trim_matches(['[', ']']).to_ascii_lowercase();
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(ip);
        }
        if host.is_empty() {
            bail!("empty bootstrap hostname");
        }

        if let Some(ip) = self.cached(&host) {
            return Ok(ip);
        }

        let query = wire::try_build_query(&host, wire::TYPE_A)
            .ok_or_else(|| anyhow!("invalid bootstrap hostname"))?;
        for upstream in upstreams {
            match query_udp(*upstream, &query).await {
                Ok(response) => {
                    if let Some(ip) = wire::extract_a_answers(&response).into_iter().next() {
                        let ip = IpAddr::V4(ip);
                        self.remember(&host, ip);
                        return Ok(ip);
                    }
                }
                Err(_) => continue,
            }
        }
        bail!("could not resolve bootstrap host {host}")
    }

    fn cached(&self, host: &str) -> Option<IpAddr> {
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        match cache.get(host) {
            Some(entry) if entry.expires > Instant::now() => Some(entry.ip),
            Some(_) => {
                cache.remove(host);
                None
            }
            None => None,
        }
    }

    fn remember(&self, host: &str, ip: IpAddr) {
        let now = Instant::now();
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if cache.len() >= BOOTSTRAP_CACHE_CAP {
            cache.retain(|_, entry| entry.expires > now);
            if cache.len() >= BOOTSTRAP_CACHE_CAP {
                cache.clear();
            }
        }
        cache.insert(
            host.to_string(),
            CacheEntry {
                ip,
                expires: now + BOOTSTRAP_TTL,
            },
        );
    }

    /// Forward a raw DNS message to a Smart DNS target.
    ///
    /// Supported targets:
    /// * `https://dns.example/dns-query` — DoH
    /// * `http://…` — plain HTTP DoH
    /// * `tls://dns.example` — forced DoT
    /// * `dns.example` / `dns.example:853` — DoT
    /// * `1.2.3.4` / `1.2.3.4:53` — plain UDP/TCP
    pub async fn forward_smart(
        &self,
        target: &str,
        request: &[u8],
        is_tcp: bool,
        upstreams: &[SocketAddr],
    ) -> Result<Vec<u8>> {
        let target = target.trim();
        if target.is_empty() {
            bail!("Smart DNS target is empty");
        }

        let is_https =
            target.len() >= 8 && target.as_bytes()[..8].eq_ignore_ascii_case(b"https://");
        let is_http = target.len() >= 7 && target.as_bytes()[..7].eq_ignore_ascii_case(b"http://");
        if is_https || is_http {
            return self.query_doh(target, request, upstreams).await;
        }

        let (target, force_tls) =
            if target.len() >= 6 && target.as_bytes()[..6].eq_ignore_ascii_case(b"tls://") {
                (&target[6..], true)
            } else {
                (target, false)
            };
        let target = target.split('/').next().unwrap_or(target);
        let (host, explicit_port) = split_host_port(target);

        if !force_tls {
            if let Ok(ip) = host.parse::<IpAddr>() {
                let addr = SocketAddr::new(ip, explicit_port.unwrap_or(53));
                return if is_tcp {
                    query_tcp(addr, request).await
                } else {
                    query_udp(addr, request).await
                };
            }
        }

        self.query_dot(&host, explicit_port.unwrap_or(853), request, upstreams)
            .await
    }

    async fn query_dot(
        &self,
        host: &str,
        port: u16,
        request: &[u8],
        upstreams: &[SocketAddr],
    ) -> Result<Vec<u8>> {
        let ip = self.resolve(host, upstreams).await?;
        let addr = SocketAddr::new(ip, port);
        let tcp = timeout(TCP_CONNECT_TIMEOUT, TcpStream::connect(addr))
            .await
            .map_err(|_| anyhow!("DoT connect timeout to {addr}"))?
            .with_context(|| format!("DoT connect to {addr}"))?;

        let connector = TlsConnector::from(self.tls_dot.clone());
        let mut tls = timeout(TCP_IO_TIMEOUT, connector.connect(server_name(host)?, tcp))
            .await
            .map_err(|_| anyhow!("DoT TLS handshake timeout with {host}"))?
            .with_context(|| format!("DoT TLS handshake with {host}"))?;

        timeout(TCP_IO_TIMEOUT, async {
            let length =
                u16::try_from(request.len()).map_err(|_| anyhow!("DoT message too large"))?;
            tls.write_all(&length.to_be_bytes()).await?;
            tls.write_all(request).await?;
            tls.flush().await?;

            let mut length = [0u8; 2];
            tls.read_exact(&mut length).await?;
            let length = u16::from_be_bytes(length) as usize;
            if length == 0 || length > 65_535 {
                bail!("invalid DoT response length");
            }
            let mut response = vec![0u8; length];
            tls.read_exact(&mut response).await?;
            Ok::<_, anyhow::Error>(response)
        })
        .await
        .map_err(|_| anyhow!("DoT I/O timeout with {host}"))?
    }

    async fn query_doh(
        &self,
        target: &str,
        request: &[u8],
        upstreams: &[SocketAddr],
    ) -> Result<Vec<u8>> {
        let safe_target = redact_smart_target(target);
        let url = Url::parse(target).with_context(|| format!("parse DoH URL {safe_target}"))?;
        let host = url
            .host_str()
            .ok_or_else(|| anyhow!("DoH URL has no host"))?
            .to_string();
        let port = url.port_or_known_default().unwrap_or(443);
        let scheme = url.scheme();
        if scheme != "https" && scheme != "http" {
            bail!("unsupported DoH scheme {scheme}");
        }

        let ip = if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
            ip
        } else {
            self.resolve(&host, upstreams).await?
        };
        let addr = SocketAddr::new(ip, port);
        let tcp = timeout(TCP_CONNECT_TIMEOUT, TcpStream::connect(addr))
            .await
            .map_err(|_| anyhow!("DoH connect timeout to {addr}"))?
            .with_context(|| format!("DoH connect to {addr}"))?;

        let mut path = url.path().to_string();
        if path.is_empty() {
            path.push('/');
        }
        if let Some(query) = url.query() {
            path.push('?');
            path.push_str(query);
        }
        let host_header = match url.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.clone(),
        };

        let response = if scheme == "https" {
            let connector = TlsConnector::from(self.tls_doh.clone());
            let mut tls = timeout(TCP_IO_TIMEOUT, connector.connect(server_name(&host)?, tcp))
                .await
                .map_err(|_| anyhow!("DoH TLS handshake timeout with {host}"))?
                .with_context(|| format!("DoH TLS handshake with {host}"))?;

            timeout(
                TCP_IO_TIMEOUT,
                http::request(
                    &mut tls,
                    "POST",
                    &path,
                    &host_header,
                    Some("application/dns-message"),
                    Some("application/dns-message"),
                    request,
                    MAX_DOH_BODY,
                ),
            )
            .await
            .map_err(|_| anyhow!("DoH I/O timeout with {host}"))??
        } else {
            let mut tcp = tcp;
            timeout(
                TCP_IO_TIMEOUT,
                http::request(
                    &mut tcp,
                    "POST",
                    &path,
                    &host_header,
                    Some("application/dns-message"),
                    Some("application/dns-message"),
                    request,
                    MAX_DOH_BODY,
                ),
            )
            .await
            .map_err(|_| anyhow!("DoH I/O timeout with {host}"))??
        };

        if response.status != 200 {
            bail!("DoH HTTP status {}", response.status);
        }
        if response.body.len() < 12 {
            bail!("short DoH response");
        }
        if request.len() >= 2 && response.body[0..2] != request[0..2] {
            bail!("DoH transaction ID mismatch");
        }
        Ok(response.body)
    }
}

/// Redact private path/query tokens from DoH URLs before writing logs or errors.
pub(crate) fn redact_smart_target(target: &str) -> String {
    let trimmed = target.trim();
    let Ok(url) = Url::parse(trimmed) else {
        if let Some(pos) = trimmed.find(['/', '?', '#']) {
            if trimmed.contains("://") {
                return format!("{}[REDACTED]", &trimmed[..pos.saturating_add(1)]);
            }
            return "<invalid-doh-url>[REDACTED]".to_string();
        }
        return trimmed.to_string();
    };
    let host = url.host_str().unwrap_or("");
    let port = url.port().map(|p| format!(":{p}")).unwrap_or_default();
    let has_secret_path = (url.path() != "" && url.path() != "/") || url.query().is_some();
    if has_secret_path {
        format!("{}://{host}{port}/[REDACTED]", url.scheme())
    } else {
        format!("{}://{host}{port}", url.scheme())
    }
}

fn tls_config(alpn_protocols: Vec<Vec<u8>>) -> Arc<ClientConfig> {
    let roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let mut config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn_protocols;
    Arc::new(config)
}

fn server_name(host: &str) -> Result<ServerName<'static>> {
    let clean = host.trim().trim_matches(['[', ']']);
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return Ok(ServerName::IpAddress(ip.into()));
    }
    ServerName::try_from(clean.to_string()).map_err(|_| anyhow!("invalid TLS server name {host}"))
}

/// Split `host`, `host:port`, `[::1]` or `[::1]:853`.
fn split_host_port(value: &str) -> (String, Option<u16>) {
    let value = value.trim();
    if let Some(rest) = value.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            let host = rest[..end].to_string();
            let port = rest[end + 1..]
                .strip_prefix(':')
                .and_then(|p| p.parse().ok());
            return (host, port);
        }
    }
    if let Some((host, port)) = value.rsplit_once(':') {
        if let Ok(port) = port.parse::<u16>() {
            return (host.to_string(), Some(port));
        }
    }
    (value.to_string(), None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_hosts_and_ports() {
        assert_eq!(split_host_port("dns.example"), ("dns.example".into(), None));
        assert_eq!(
            split_host_port("dns.example:8853"),
            ("dns.example".into(), Some(8853))
        );
        assert_eq!(split_host_port("[::1]"), ("::1".into(), None));
        assert_eq!(split_host_port("[::1]:53"), ("::1".into(), Some(53)));
        assert_eq!(split_host_port("1.1.1.1"), ("1.1.1.1".into(), None));
    }

    #[test]
    fn builds_ip_and_dns_server_names() {
        assert!(server_name("1.1.1.1").is_ok());
        assert!(server_name("[::1]").is_ok());
        assert!(server_name("[2606:4700:4700::1111]").is_ok());
        assert!(server_name("dns.google").is_ok());
        assert!(server_name("bad name").is_err());
    }

    #[tokio::test]
    async fn doh_rejects_txid_mismatch() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf).await;
                let bad_dns = [0xFFu8; 16];
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                    bad_dns.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.write_all(&bad_dns).await;
                let _ = stream.shutdown().await;
            }
        });

        let resolver = SmartResolver::new().unwrap();
        let mut query = wire::build_a_query("doh.example");
        query[0] = 0x12;
        query[1] = 0x34;
        let err = resolver
            .forward_smart(&format!("http://{addr}/dns-query"), &query, false, &[])
            .await
            .unwrap_err();
        assert!(err.to_string().contains("transaction ID"));
    }

    #[tokio::test]
    async fn plain_dns_target_uses_udp() {
        let resolver = SmartResolver::new().unwrap();

        let server = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, peer) = server.recv_from(&mut buf).await.unwrap();
            let question = wire::parse_question(&buf[..n]).unwrap();
            let mut response = buf[..question.q_end].to_vec();
            response[2] = 0x81;
            response[3] = 0x80;
            response[6..8].copy_from_slice(&1u16.to_be_bytes());
            response.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01]);
            response.extend_from_slice(&60u32.to_be_bytes());
            response.extend_from_slice(&4u16.to_be_bytes());
            response.extend_from_slice(&[203, 0, 113, 7]);
            server.send_to(&response, peer).await.unwrap();
        });

        let query = wire::build_a_query("smart.example");
        let response = resolver
            .forward_smart(&format!("127.0.0.1:{}", addr.port()), &query, false, &[])
            .await
            .unwrap();
        assert_eq!(
            wire::extract_a_answers(&response),
            vec![std::net::Ipv4Addr::new(203, 0, 113, 7)]
        );
    }

    #[test]
    fn bootstrap_cache_expiry_logic() {
        let resolver = SmartResolver::new().unwrap();
        resolver.remember("example.com", "1.2.3.4".parse().unwrap());
        assert_eq!(
            resolver.cached("example.com"),
            Some("1.2.3.4".parse().unwrap())
        );
        // Not testing the 5-minute wait; just ensure an unknown key is absent.
        assert_eq!(resolver.cached("other.example"), None);
    }
}
