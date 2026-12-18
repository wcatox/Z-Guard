//! Local DNS proxy (`127.0.0.1:53` on Windows, TUN DNS on Android).
//!
//! Routing mirrors `handleDNS` from the Go engine:
//!
//! 1. Smart DNS list domains → Smart DNS (AAAA/HTTPS suppressed);
//! 2. VPN domains → VPN DNS, adding `/32` routes in split mode;
//! 3. Smart DNS `all` mode → Smart DNS for everything else;
//! 4. direct DNS, with `77.88.8.8` as the last resort.

use std::hash::{Hash, Hasher};
use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use anyhow::Result;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{watch, Semaphore};
use tokio::time::timeout;

use crate::lists::{DnsIpCache, ListStore};
use crate::log::LogBuffer;
use crate::metrics::DnsMetrics;
use crate::net::{is_unsafe_ip, RouteSink};
use crate::{RoutingMode, SmartMode};

use super::smart::SmartResolver;
use super::wire;
use super::{query_tcp, query_udp};

const MAX_UDP_REQUEST: usize = 4096;
const MAX_TCP_REQUEST: usize = 65535;
const MAX_CONCURRENT: usize = 256;
const SMART_ERROR_INTERVAL_SECS: u64 = 15;
const DNS_CACHE_MAX_ENTRIES: usize = 1024;
const DNS_CACHE_MIN_TTL_SECS: u64 = 15;
const DNS_CACHE_MAX_TTL_SECS: u64 = 120;
const DNS_HEDGE_TIMEOUT_MS: u64 = 180;

/// Cache key for DNS responses: (lowercase qname, qtype, mode_key, list_generation)
#[derive(Debug, Clone, Eq)]
struct DnsCacheKey {
    qname_lower: String,
    qtype: u16,
    mode_key: u8,
    list_gen: u64,
}

impl PartialEq for DnsCacheKey {
    fn eq(&self, other: &Self) -> bool {
        self.qname_lower == other.qname_lower
            && self.qtype == other.qtype
            && self.mode_key == other.mode_key
            && self.list_gen == other.list_gen
    }
}

impl Hash for DnsCacheKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.qname_lower.hash(state);
        self.qtype.hash(state);
        self.mode_key.hash(state);
        self.list_gen.hash(state);
    }
}

/// Cached DNS response entry.
#[derive(Debug, Clone)]
struct DnsCacheEntry {
    response: Vec<u8>,
    expires_at: Instant,
}

struct DnsResponseCache {
    map: Mutex<lru::LruCache<DnsCacheKey, DnsCacheEntry>>,
}

impl DnsResponseCache {
    fn new() -> Self {
        Self {
            map: Mutex::new(lru::LruCache::new(
                std::num::NonZeroUsize::new(DNS_CACHE_MAX_ENTRIES).unwrap(),
            )),
        }
    }

    fn get(&self, key: &DnsCacheKey, metrics: &DnsMetrics) -> Option<Vec<u8>> {
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = map.get_mut(key) {
            if entry.expires_at > Instant::now() {
                DnsMetrics::inc(&metrics.cache_hits);
                let response = entry.response.clone();
                return Some(response);
            } else {
                map.pop(key);
            }
        }
        DnsMetrics::inc(&metrics.cache_misses);
        None
    }

    fn insert(&self, key: DnsCacheKey, response: Vec<u8>, ttl_secs: u32) {
        let ttl_secs = ttl_secs.clamp(DNS_CACHE_MIN_TTL_SECS as u32, DNS_CACHE_MAX_TTL_SECS as u32);
        let expires_at = Instant::now() + Duration::from_secs(ttl_secs as u64);
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        map.put(
            key,
            DnsCacheEntry {
                response,
                expires_at,
            },
        );
    }

    fn clear(&self) {
        self.map.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    fn extract_ttl(response: &[u8]) -> u32 {
        if response.len() < 12 {
            return DNS_CACHE_MIN_TTL_SECS as u32;
        }
        let qdcount = u16::from_be_bytes([response[4], response[5]]) as usize;
        let ancount = u16::from_be_bytes([response[6], response[7]]) as usize;
        if ancount == 0 {
            return DNS_CACHE_MIN_TTL_SECS as u32;
        }
        let mut offset = 12usize;
        for _ in 0..qdcount {
            let Some(next) = wire::skip_name(response, offset) else {
                return DNS_CACHE_MIN_TTL_SECS as u32;
            };
            let Some(after_q) = next.checked_add(4) else {
                return DNS_CACHE_MIN_TTL_SECS as u32;
            };
            if after_q > response.len() {
                return DNS_CACHE_MIN_TTL_SECS as u32;
            }
            offset = after_q;
        }
        let mut min_ttl = u32::MAX;
        for _ in 0..ancount {
            let Some(next) = wire::skip_name(response, offset) else {
                break;
            };
            let Some(rdata_start) = next.checked_add(10) else {
                break;
            };
            if rdata_start > response.len() {
                break;
            }
            let rtype = u16::from_be_bytes([response[next], response[next + 1]]);
            let ttl = u32::from_be_bytes([
                response[next + 4],
                response[next + 5],
                response[next + 6],
                response[next + 7],
            ]);
            let rdlen = u16::from_be_bytes([response[next + 8], response[next + 9]]) as usize;
            let Some(end) = rdata_start.checked_add(rdlen) else {
                break;
            };
            if end > response.len() {
                break;
            }
            if rtype == wire::TYPE_A || rtype == wire::TYPE_AAAA {
                min_ttl = min_ttl.min(ttl);
            }
            offset = end;
        }
        if min_ttl == u32::MAX {
            DNS_CACHE_MIN_TTL_SECS as u32
        } else {
            min_ttl
        }
    }
}

/// Mode key for cache: 0=direct, 1=vpn, 2=smart, 3=full
fn mode_key(config: &DnsConfig, lists: &crate::lists::DomainLists, question_name: &str) -> u8 {
    if config.routing_mode == RoutingMode::Full {
        return 3;
    }
    if config
        .smart_dns
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .is_some()
    {
        if lists.is_smart(question_name) {
            return 2;
        }
        if config.smart_dns_mode == SmartMode::All {
            return 2;
        }
    }
    if lists.is_vpn(question_name, config.routing_mode) {
        return 1;
    }
    0
}

/// Runtime DNS configuration.
#[derive(Debug, Clone)]
pub struct DnsConfig {
    pub routing_mode: RoutingMode,
    pub vpn_dns: SocketAddr,
    pub direct_dns: SocketAddr,
    pub smart_dns: Option<String>,
    pub smart_dns_mode: SmartMode,
    pub bootstrap_dns: Vec<SocketAddr>,
    pub vps_ip: Ipv4Addr,
    pub tun_dns: Option<SocketAddr>,
}

impl DnsConfig {
    /// Build a config with the same bootstrap fallbacks as the Go client:
    /// the direct DNS first, then Yandex/Cloudflare/Google.
    pub fn new(vpn_dns: SocketAddr, direct_dns: SocketAddr, vps_ip: Ipv4Addr) -> Self {
        let mut bootstrap_dns = vec![direct_dns];
        for fallback in ["77.88.8.8:53", "1.1.1.1:53", "8.8.8.8:53"] {
            if let Ok(addr) = fallback.parse() {
                if !bootstrap_dns.contains(&addr) {
                    bootstrap_dns.push(addr);
                }
            }
        }
        Self {
            routing_mode: RoutingMode::Split,
            vpn_dns,
            direct_dns,
            smart_dns: None,
            smart_dns_mode: SmartMode::List,
            bootstrap_dns,
            vps_ip,
            tun_dns: None,
        }
    }
}

/// The DNS proxy itself. Cheap to clone behind an `Arc`.
pub struct DnsProxy {
    config: RwLock<DnsConfig>,
    lists: Arc<ListStore>,
    routes: Arc<dyn RouteSink>,
    smart: SmartResolver,
    ip_cache: Arc<DnsIpCache>,
    logs: Arc<LogBuffer>,
    metrics: Arc<DnsMetrics>,
    last_smart_error: Mutex<Option<Instant>>,
    semaphore: Arc<Semaphore>,
    dns_cache: Arc<DnsResponseCache>,
}

impl std::fmt::Debug for DnsProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsProxy")
            .field("config", &self.config)
            .field("lists", &self.lists)
            .finish_non_exhaustive()
    }
}

impl DnsProxy {
    pub fn new(
        config: DnsConfig,
        lists: Arc<ListStore>,
        routes: Arc<dyn RouteSink>,
        logs: Arc<LogBuffer>,
        metrics: Arc<DnsMetrics>,
    ) -> Result<Self> {
        Ok(Self {
            config: RwLock::new(config),
            lists,
            routes,
            smart: SmartResolver::new()?,
            ip_cache: Arc::new(DnsIpCache::new()),
            logs,
            metrics,
            last_smart_error: Mutex::new(None),
            semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT)),
            dns_cache: Arc::new(DnsResponseCache::new()),
        })
    }

    pub fn config(&self) -> DnsConfig {
        self.config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn set_config(&self, config: DnsConfig) {
        *self.config.write().unwrap_or_else(|e| e.into_inner()) = config;
        self.dns_cache.clear();
    }

    pub fn smart(&self) -> &SmartResolver {
        &self.smart
    }

    pub fn metrics(&self) -> Arc<DnsMetrics> {
        self.metrics.clone()
    }

    pub fn ip_cache(&self) -> Arc<DnsIpCache> {
        self.ip_cache.clone()
    }

    /// Bind a UDP socket suitable for local DNS serving (disables
    /// `SIO_UDP_CONNRESET` on Windows so ICMP Port Unreachable cannot break
    /// `recv_from`).
    pub async fn bind_udp(addr: SocketAddr) -> std::io::Result<UdpSocket> {
        let socket = UdpSocket::bind(addr).await?;
        #[cfg(windows)]
        disable_udp_connreset(&socket);
        Ok(socket)
    }

    /// Bind a TCP listener for DNS-over-TCP.
    pub async fn bind_tcp(addr: SocketAddr) -> std::io::Result<TcpListener> {
        TcpListener::bind(addr).await
    }

    /// Handle one DNS message. Returns `None` when every upstream failed.
    pub async fn handle(&self, request: &[u8], is_tcp: bool) -> Option<Vec<u8>> {
        DnsMetrics::inc(&self.metrics.queries);
        let config = self.config();
        let lists = self.lists.snapshot();
        let list_gen = self.lists.sync_generation()
            ^ self
                .lists
                .auto_generation()
                .wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let question = wire::parse_question(request);

        let cache_key = question.as_ref().map(|q| DnsCacheKey {
            qname_lower: q.name.to_ascii_lowercase(),
            qtype: q.qtype,
            mode_key: mode_key(&config, &lists, &q.name),
            list_gen,
        });

        if let Some(question) = &question {
            let key = cache_key.as_ref().unwrap();
            // Check cache first
            if let Some(mut cached_response) = self.dns_cache.get(key, &self.metrics) {
                // Rewrite TX ID to match the incoming request
                if cached_response.len() >= 2 && request.len() >= 2 {
                    cached_response[0..2].copy_from_slice(&request[0..2]);
                }
                return Some(cached_response);
            }

            // 1. Full routing mode: suppress AAAA/HTTPS and resolve every domain
            //    through the tunnel (vpn_dns -> tun_dns), bypassing third-party
            //    Smart DNS and preventing IPv6 bypass of the IPv4-only tunnel.
            if config.routing_mode == RoutingMode::Full {
                if wire::is_suppressed_type(question.qtype) {
                    DnsMetrics::inc(&self.metrics.suppressed);
                    return wire::build_empty_no_error(request, question.q_end);
                }
                let response = self
                    .query_with_hedge(config.vpn_dns, request, is_tcp, config.tun_dns)
                    .await;
                match response {
                    Ok(response) if response.len() >= 12 => {
                        DnsMetrics::inc(&self.metrics.vpn_queries);
                        self.record_ip_cache(&question.name, &response);
                        let ttl = DnsResponseCache::extract_ttl(&response);
                        self.dns_cache.insert(key.clone(), response.clone(), ttl);
                        return Some(response);
                    }
                    Ok(_) => {
                        // Short response, treat as failure
                    }
                    Err(vpn_err) => {
                        self.logs.log(format!(
                            "[DNS] VPN upstream {} failed for {}: {vpn_err:#}",
                            config.vpn_dns, question.name
                        ));
                        DnsMetrics::inc(&self.metrics.failures);
                        return None;
                    }
                }
            }

            let smart_target = config
                .smart_dns
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty());

            // 2. Smart DNS list has priority over VPN lists in Split mode,
            //    including over the .ru/.su exclusion.
            if let Some(target) = smart_target {
                if lists.is_smart(&question.name) {
                    if wire::is_suppressed_type(question.qtype) {
                        DnsMetrics::inc(&self.metrics.suppressed);
                        return wire::build_empty_no_error(request, question.q_end);
                    }
                    let response = self
                        .smart
                        .forward_smart(target, request, is_tcp, &config.bootstrap_dns)
                        .await;
                    match response {
                        Ok(response) if response.len() >= 12 => {
                            DnsMetrics::inc(&self.metrics.smart_queries);
                            self.record_ip_cache(&question.name, &response);
                            let ttl = DnsResponseCache::extract_ttl(&response);
                            self.dns_cache.insert(key.clone(), response.clone(), ttl);
                            return Some(response);
                        }
                        Ok(_) => {}
                        Err(error) => {
                            self.log_smart_error(format!(
                                "[SMART DNS] {target} ({}): {error:#}",
                                question.name
                            ));
                        }
                    }
                }
            }

            // 3. VPN / split routing.
            if lists.is_vpn(&question.name, config.routing_mode) {
                if wire::is_suppressed_type(question.qtype) {
                    DnsMetrics::inc(&self.metrics.suppressed);
                    return wire::build_empty_no_error(request, question.q_end);
                }
                let response = self
                    .query_with_hedge(config.vpn_dns, request, is_tcp, config.tun_dns)
                    .await;
                match response {
                    Ok(response) => {
                        DnsMetrics::inc(&self.metrics.vpn_queries);
                        self.record_ip_cache(&question.name, &response);
                        self.add_routes(&config, &question.name, &response);
                        let ttl = DnsResponseCache::extract_ttl(&response);
                        self.dns_cache.insert(key.clone(), response.clone(), ttl);
                        return Some(response);
                    }
                    Err(vpn_err) => {
                        self.logs.log(format!(
                            "[DNS] VPN upstream {} failed for {}: {vpn_err:#}",
                            config.vpn_dns, question.name
                        ));
                        DnsMetrics::inc(&self.metrics.failures);
                        return None;
                    }
                }
            }

            // 4. Smart DNS "all" mode.
            if let Some(target) = smart_target {
                if config.smart_dns_mode == SmartMode::All {
                    if wire::is_suppressed_type(question.qtype) {
                        DnsMetrics::inc(&self.metrics.suppressed);
                        return wire::build_empty_no_error(request, question.q_end);
                    }
                    let response = self
                        .smart
                        .forward_smart(target, request, is_tcp, &config.bootstrap_dns)
                        .await;
                    match response {
                        Ok(response) if response.len() >= 12 => {
                            DnsMetrics::inc(&self.metrics.smart_queries);
                            self.record_ip_cache(&question.name, &response);
                            let ttl = DnsResponseCache::extract_ttl(&response);
                            self.dns_cache.insert(key.clone(), response.clone(), ttl);
                            return Some(response);
                        }
                        Ok(_) => {}
                        Err(error) => {
                            self.log_smart_error(format!("[SMART DNS] {target}: {error:#}"));
                        }
                    }
                }
            }
        }

        // 5. Direct DNS with hedged fallback to bootstrap resolvers (deduplicated).
        let mut direct_upstreams = vec![config.direct_dns];
        for &addr in &config.bootstrap_dns {
            if !direct_upstreams.contains(&addr) {
                direct_upstreams.push(addr);
            }
        }
        let response = self.query_hedged(&direct_upstreams, request, is_tcp).await;
        match response {
            Ok(mut response) => {
                DnsMetrics::inc(&self.metrics.direct_queries);
                if let Some(question) = &question {
                    self.record_ip_cache(&question.name, &response);
                    if config.routing_mode == RoutingMode::Split
                        && !lists.direct.matches(&question.name)
                    {
                        wire::clamp_ttl(&mut response, 15);
                    }
                }
                let ttl = DnsResponseCache::extract_ttl(&response);
                if let Some(key) = &cache_key {
                    self.dns_cache.insert(key.clone(), response.clone(), ttl);
                }
                Some(response)
            }
            Err(error) => {
                self.logs
                    .log(format!("[DNS] all direct upstreams failed: {error:#}"));
                DnsMetrics::inc(&self.metrics.failures);
                None
            }
        }
    }

    /// Query primary DNS with hedge to fallback after DNS_HEDGE_TIMEOUT_MS (or immediately on fast error).
    async fn query_with_hedge(
        &self,
        primary: SocketAddr,
        request: &[u8],
        is_tcp: bool,
        fallback: Option<SocketAddr>,
    ) -> Result<Vec<u8>> {
        let primary_fut = query_raw(primary, request, is_tcp);
        let Some(fallback) = fallback else {
            return primary_fut.await;
        };
        let hedge_timeout = Duration::from_millis(DNS_HEDGE_TIMEOUT_MS);
        tokio::pin!(primary_fut);

        match timeout(hedge_timeout, &mut primary_fut).await {
            Ok(Ok(resp)) if resp.len() >= 12 => return Ok(resp),
            Ok(_) => return query_raw(fallback, request, is_tcp).await,
            Err(_) => {}
        }

        let fallback_fut = query_raw(fallback, request, is_tcp);
        tokio::pin!(fallback_fut);
        tokio::select! {
            biased;
            res = &mut primary_fut => match res {
                Ok(resp) if resp.len() >= 12 => Ok(resp),
                _ => fallback_fut.await,
            },
            res = &mut fallback_fut => match res {
                Ok(resp) if resp.len() >= 12 => Ok(resp),
                _ => primary_fut.await,
            },
        }
    }

    /// Query multiple upstreams in parallel with hedging - returns first valid response.
    async fn query_hedged(
        &self,
        upstreams: &[SocketAddr],
        request: &[u8],
        is_tcp: bool,
    ) -> Result<Vec<u8>> {
        if upstreams.is_empty() {
            anyhow::bail!("no upstreams");
        }
        if upstreams.len() == 1 {
            return query_raw(upstreams[0], request, is_tcp).await;
        }

        let mut set = tokio::task::JoinSet::new();
        for (i, &upstream) in upstreams.iter().enumerate() {
            let req = request.to_vec();
            let delay = Duration::from_millis((i as u64) * DNS_HEDGE_TIMEOUT_MS);
            set.spawn(async move {
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                (i, query_raw(upstream, &req, is_tcp).await)
            });
        }

        while let Some(joined) = set.join_next().await {
            if let Ok((i, Ok(response))) = joined {
                if response.len() >= 12 {
                    if i > 0 {
                        self.logs.log(format!(
                            "[DNS] hedged fallback to upstream #{} succeeded",
                            i + 1
                        ));
                    }
                    return Ok(response);
                }
            }
        }

        anyhow::bail!("all hedged upstreams failed")
    }

    fn record_ip_cache(&self, name: &str, response: &[u8]) {
        let ips = wire::extract_a_answers(response);
        if !ips.is_empty() {
            self.ip_cache.record(name, &ips);
        }
    }

    fn add_routes(&self, config: &DnsConfig, name: &str, response: &[u8]) {
        if config.routing_mode != RoutingMode::Split {
            return;
        }
        for ip in wire::extract_a_answers(response) {
            if !is_unsafe_ip(config.vps_ip, ip) {
                self.routes.add_route(ip, 32, name);
                self.metrics.routes_added.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn log_smart_error(&self, message: String) {
        let mut last = self
            .last_smart_error
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let should_log = last
            .map(|instant| instant.elapsed().as_secs() >= SMART_ERROR_INTERVAL_SECS)
            .unwrap_or(true);
        if should_log {
            *last = Some(Instant::now());
            self.logs.log(message);
        }
    }

    /// Serve UDP DNS until `stop` becomes `true` or the sender is dropped.
    pub async fn serve_udp(
        self: Arc<Self>,
        addr: SocketAddr,
        stop: watch::Receiver<bool>,
    ) -> std::io::Result<()> {
        let socket = Self::bind_udp(addr).await?;
        self.serve_udp_socket(socket, stop).await
    }

    /// Serve UDP DNS on an already-bound socket.
    pub async fn serve_udp_socket(
        self: Arc<Self>,
        socket: UdpSocket,
        mut stop: watch::Receiver<bool>,
    ) -> std::io::Result<()> {
        let socket = Arc::new(socket);
        let mut buffer = vec![0u8; MAX_UDP_REQUEST];

        loop {
            tokio::select! {
                changed = stop.changed() => {
                    if changed.is_err() || *stop.borrow() {
                        break;
                    }
                }
                received = socket.recv_from(&mut buffer) => {
                    let (length, peer) = match received {
                        Ok(pair) => pair,
                        Err(error) => {
                            if matches!(
                                error.kind(),
                                ErrorKind::ConnectionReset
                                    | ErrorKind::ConnectionAborted
                                    | ErrorKind::ConnectionRefused
                                    | ErrorKind::Interrupted
                                    | ErrorKind::WouldBlock
                                    | ErrorKind::TimedOut
                            ) {
                                continue;
                            }
                            self.logs.log(format!("[DNS] UDP recv error: {error}"));
                            tokio::time::sleep(Duration::from_millis(20)).await;
                            continue;
                        }
                    };
                    if length == 0 {
                        continue;
                    }
                    let request = buffer[..length].to_vec();
                    let this = self.clone();
                    let socket = socket.clone();
                    let permit = match self.semaphore.clone().try_acquire_owned() {
                        Ok(permit) => permit,
                        Err(_) => continue,
                    };
                    tokio::spawn(async move {
                        let _permit = permit;
                        if let Some(response) = this.handle(&request, false).await {
                            let _ = socket.send_to(&response, peer).await;
                        }
                    });
                }
            }
        }
        Ok(())
    }

    /// Serve TCP DNS (2-byte length prefix) until stopped.
    pub async fn serve_tcp(
        self: Arc<Self>,
        addr: SocketAddr,
        stop: watch::Receiver<bool>,
    ) -> std::io::Result<()> {
        let listener = Self::bind_tcp(addr).await?;
        self.serve_tcp_listener(listener, stop).await
    }

    /// Serve TCP DNS on an already-bound listener.
    pub async fn serve_tcp_listener(
        self: Arc<Self>,
        listener: TcpListener,
        mut stop: watch::Receiver<bool>,
    ) -> std::io::Result<()> {
        loop {
            tokio::select! {
                changed = stop.changed() => {
                    if changed.is_err() || *stop.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let (mut stream, peer) = match accepted {
                        Ok(pair) => pair,
                        Err(error) => {
                            if matches!(
                                error.kind(),
                                ErrorKind::ConnectionReset
                                    | ErrorKind::ConnectionAborted
                                    | ErrorKind::Interrupted
                                    | ErrorKind::WouldBlock
                            ) {
                                continue;
                            }
                            self.logs.log(format!("[DNS] TCP accept error: {error}"));
                            tokio::time::sleep(Duration::from_millis(20)).await;
                            continue;
                        }
                    };
                    let this = self.clone();
                    let permit = match self.semaphore.clone().try_acquire_owned() {
                        Ok(permit) => permit,
                        Err(_) => continue,
                    };
                    tokio::spawn(async move {
                        let _permit = permit;
                        if let Err(error) = this.handle_tcp_connection(&mut stream).await {
                            this.logs.log(format!("[DNS] TCP {peer}: {error:#}"));
                        }
                    });
                }
            }
        }
        Ok(())
    }

    async fn handle_tcp_connection(&self, stream: &mut tokio::net::TcpStream) -> Result<()> {
        let mut length = [0u8; 2];
        timeout(Duration::from_secs(5), stream.read_exact(&mut length))
            .await
            .map_err(|_| anyhow::anyhow!("TCP DNS read timeout"))??;

        let length = u16::from_be_bytes(length) as usize;
        if length == 0 || length > MAX_TCP_REQUEST {
            anyhow::bail!("invalid TCP DNS request length {length}");
        }
        let mut request = vec![0u8; length];
        timeout(Duration::from_secs(5), stream.read_exact(&mut request))
            .await
            .map_err(|_| anyhow::anyhow!("TCP DNS body read timeout"))??;

        if let Some(response) = self.handle(&request, true).await {
            let length = u16::try_from(response.len()).unwrap_or(u16::MAX);
            timeout(Duration::from_secs(5), async {
                stream.write_all(&length.to_be_bytes()).await?;
                stream.write_all(&response[..length as usize]).await?;
                stream.flush().await
            })
            .await
            .map_err(|_| anyhow::anyhow!("TCP DNS write timeout"))??;
        }
        Ok(())
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn disable_udp_connreset(socket: &UdpSocket) {
    use std::os::windows::io::AsRawSocket;

    const SIO_UDP_CONNRESET: u32 = 0x9800_000C;

    #[link(name = "ws2_32")]
    extern "system" {
        fn WSAIoctl(
            s: usize,
            dw_io_control_code: u32,
            lpv_in_buffer: *const u32,
            cb_in_buffer: u32,
            lpv_out_buffer: *mut u8,
            cb_out_buffer: u32,
            lpcb_bytes_returned: *mut u32,
            lp_overlapped: *mut u8,
            lp_completion_routine: *const u8,
        ) -> i32;
    }

    let raw = socket.as_raw_socket() as usize;
    let enable: u32 = 0;
    let mut bytes_returned: u32 = 0;
    unsafe {
        WSAIoctl(
            raw,
            SIO_UDP_CONNRESET,
            &enable,
            std::mem::size_of::<u32>() as u32,
            std::ptr::null_mut(),
            0,
            &mut bytes_returned,
            std::ptr::null_mut(),
            std::ptr::null(),
        );
    }
}

async fn query_raw(server: SocketAddr, request: &[u8], is_tcp: bool) -> Result<Vec<u8>> {
    if is_tcp {
        query_tcp(server, request).await
    } else {
        query_udp(server, request).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lists::ListStore;
    use crate::log::LogBuffer;
    use std::net::Ipv4Addr;
    use std::sync::atomic::AtomicUsize;
    use std::sync::Mutex;

    fn response_for(query: &[u8], ip: [u8; 4]) -> Vec<u8> {
        let question = wire::parse_question(query).unwrap();
        let mut response = query[..question.q_end].to_vec();
        response[2] = 0x81;
        response[3] = 0x80;
        response[6..8].copy_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01]);
        response.extend_from_slice(&60u32.to_be_bytes());
        response.extend_from_slice(&4u16.to_be_bytes());
        response.extend_from_slice(&ip);
        response
    }

    async fn spawn_dns(ip: [u8; 4]) -> (SocketAddr, Arc<AtomicUsize>) {
        let socket = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = socket.local_addr().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let counter = count.clone();
        tokio::spawn(async move {
            let mut buffer = [0u8; 512];
            loop {
                let Ok((n, peer)) = socket.recv_from(&mut buffer).await else {
                    break;
                };
                counter.fetch_add(1, Ordering::Relaxed);
                let response = response_for(&buffer[..n], ip);
                let _ = socket.send_to(&response, peer).await;
            }
        });
        (addr, count)
    }

    #[derive(Default)]
    struct RecordingSink {
        routes: Mutex<Vec<(Ipv4Addr, u8, String)>>,
    }

    impl RouteSink for RecordingSink {
        fn add_route(&self, ip: Ipv4Addr, prefix_len: u8, label: &str) {
            self.routes
                .lock()
                .unwrap()
                .push((ip, prefix_len, label.to_string()));
        }
    }

    struct Fixture {
        proxy: Arc<DnsProxy>,
        sink: Arc<RecordingSink>,
        vpn_count: Arc<AtomicUsize>,
    }

    async fn fixture(smart: Option<SocketAddr>, mode: SmartMode) -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("vpn-domains.txt"), "vpn.example\n").unwrap();
        std::fs::write(dir.path().join("direct-dpi.txt"), "direct.example\n").unwrap();
        std::fs::write(dir.path().join("smart-dns-domains.txt"), "smart.example\n").unwrap();
        let lists = Arc::new(ListStore::new(dir.path()).unwrap());

        let (vpn_addr, vpn_count) = spawn_dns([198, 51, 100, 1]).await;
        let (direct_addr, _direct_count) = spawn_dns([198, 51, 100, 4]).await;

        let mut config = DnsConfig::new(vpn_addr, direct_addr, Ipv4Addr::new(203, 0, 113, 7));
        config.smart_dns = smart.map(|addr| addr.to_string());
        config.smart_dns_mode = mode;

        let sink = Arc::new(RecordingSink::default());
        let proxy = Arc::new(
            DnsProxy::new(
                config,
                lists,
                sink.clone(),
                Arc::new(LogBuffer::default()),
                Arc::new(DnsMetrics::default()),
            )
            .unwrap(),
        );

        Fixture {
            proxy,
            sink,
            vpn_count,
        }
    }

    #[tokio::test]
    async fn vpn_domain_goes_to_vpn_dns_and_adds_route() {
        let fx = fixture(None, SmartMode::List).await;
        let query = wire::build_a_query("www.vpn.example");
        let response = fx.proxy.handle(&query, false).await.unwrap();

        assert_eq!(
            wire::extract_a_answers(&response),
            vec![Ipv4Addr::from([198, 51, 100, 1])]
        );
        assert_eq!(fx.vpn_count.load(Ordering::Relaxed), 1);
        assert_eq!(
            *fx.sink.routes.lock().unwrap(),
            vec![(
                Ipv4Addr::from([198, 51, 100, 1]),
                32,
                "www.vpn.example".to_string()
            )]
        );
    }

    #[tokio::test]
    async fn direct_domain_skips_vpn_dns() {
        let fx = fixture(None, SmartMode::List).await;
        let query = wire::build_a_query("www.direct.example");
        let _ = fx.proxy.handle(&query, false).await.unwrap();

        assert_eq!(fx.vpn_count.load(Ordering::Relaxed), 0);
        assert!(fx.sink.routes.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn suppresses_aaaa_and_https_for_vpn_domains() {
        let fx = fixture(None, SmartMode::List).await;

        for qtype in [wire::TYPE_AAAA, wire::TYPE_HTTPS] {
            let query = wire::build_query("vpn.example", qtype);
            let response = fx.proxy.handle(&query, false).await.unwrap();
            assert_eq!(u16::from_be_bytes([response[6], response[7]]), 0);
            assert_eq!(response[3] & 0x0f, 0);
        }

        assert_eq!(fx.vpn_count.load(Ordering::Relaxed), 0);
        assert_eq!(fx.proxy.metrics().snapshot().suppressed, 2);
    }

    #[tokio::test]
    async fn smart_dns_wins_over_vpn_list() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("vpn-domains.txt"), "smart.example\n").unwrap();
        std::fs::write(dir.path().join("smart-dns-domains.txt"), "smart.example\n").unwrap();
        let lists = Arc::new(ListStore::new(dir.path()).unwrap());

        let (vpn_addr, vpn_count) = spawn_dns([198, 51, 100, 1]).await;
        let (smart_addr, smart_count) = spawn_dns([198, 51, 100, 2]).await;

        let mut config = DnsConfig::new(vpn_addr, vpn_addr, Ipv4Addr::new(203, 0, 113, 7));
        config.smart_dns = Some(smart_addr.to_string());

        let proxy = Arc::new(
            DnsProxy::new(
                config,
                lists,
                Arc::new(RecordingSink::default()),
                Arc::new(LogBuffer::default()),
                Arc::new(DnsMetrics::default()),
            )
            .unwrap(),
        );

        let query = wire::build_a_query("smart.example");
        let response = proxy.handle(&query, false).await.unwrap();
        assert_eq!(
            wire::extract_a_answers(&response),
            vec![Ipv4Addr::from([198, 51, 100, 2])]
        );
        assert_eq!(smart_count.load(Ordering::Relaxed), 1);
        assert_eq!(vpn_count.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn smart_all_covers_unlisted_domains() {
        let fx = fixture(None, SmartMode::All).await;
        let (smart_addr, smart_count) = spawn_dns([198, 51, 100, 3]).await;
        let mut config = fx.proxy.config();
        config.smart_dns = Some(smart_addr.to_string());
        fx.proxy.set_config(config);

        let query = wire::build_a_query("unlisted.example");
        let response = fx.proxy.handle(&query, false).await.unwrap();
        assert_eq!(
            wire::extract_a_answers(&response),
            vec![Ipv4Addr::from([198, 51, 100, 3])]
        );
        assert_eq!(smart_count.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn serves_udp_until_stopped() {
        let fx = fixture(None, SmartMode::List).await;
        let probe = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);

        let (stop_tx, stop_rx) = watch::channel(false);
        let task = {
            let proxy = fx.proxy.clone();
            tokio::spawn(async move { proxy.serve_udp(addr, stop_rx).await })
        };

        tokio::time::sleep(Duration::from_millis(50)).await;

        let client = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let query = wire::build_a_query("vpn.example");
        client.send_to(&query, addr).await.unwrap();
        let mut buffer = [0u8; 1024];
        let (n, _) = timeout(Duration::from_secs(2), client.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            wire::extract_a_answers(&buffer[..n]),
            vec![Ipv4Addr::from([198, 51, 100, 1])]
        );

        stop_tx.send(true).unwrap();
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn full_mode_suppresses_aaaa_and_https() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("vpn-domains.txt"), "vpn.example\n").unwrap();
        std::fs::write(dir.path().join("direct-dpi.txt"), "direct.example\n").unwrap();
        std::fs::write(dir.path().join("smart-dns-domains.txt"), "smart.example\n").unwrap();
        let lists = Arc::new(ListStore::new(dir.path()).unwrap());

        let (vpn_addr, vpn_count) = spawn_dns([198, 51, 100, 1]).await;
        let (direct_addr, _direct_count) = spawn_dns([198, 51, 100, 4]).await;

        let mut config = DnsConfig::new(vpn_addr, direct_addr, Ipv4Addr::new(203, 0, 113, 7));
        config.routing_mode = RoutingMode::Full;

        let sink = Arc::new(RecordingSink::default());
        let proxy = Arc::new(
            DnsProxy::new(
                config,
                lists,
                sink.clone(),
                Arc::new(LogBuffer::default()),
                Arc::new(DnsMetrics::default()),
            )
            .unwrap(),
        );

        for qtype in [wire::TYPE_AAAA, wire::TYPE_HTTPS] {
            let query = wire::build_query("vpn.example", qtype);
            let response = proxy.handle(&query, false).await.unwrap();
            assert_eq!(u16::from_be_bytes([response[6], response[7]]), 0);
            assert_eq!(response[3] & 0x0f, 0);
        }

        assert_eq!(vpn_count.load(Ordering::Relaxed), 0);
        assert_eq!(proxy.metrics().snapshot().suppressed, 2);
        assert!(sink.routes.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn full_mode_routes_a_via_vpn_dns_then_tun_dns_fallback() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("vpn-domains.txt"), "vpn.example\n").unwrap();
        std::fs::write(dir.path().join("direct-dpi.txt"), "direct.example\n").unwrap();
        std::fs::write(dir.path().join("smart-dns-domains.txt"), "smart.example\n").unwrap();
        let lists = Arc::new(ListStore::new(dir.path()).unwrap());

        let (vpn_addr, vpn_count) = spawn_dns([198, 51, 100, 1]).await;
        let (tun_addr, tun_count) = spawn_dns([198, 51, 100, 2]).await;
        let (direct_addr, _direct_count) = spawn_dns([198, 51, 100, 4]).await;

        let mut config = DnsConfig::new(vpn_addr, direct_addr, Ipv4Addr::new(203, 0, 113, 7));
        config.routing_mode = RoutingMode::Full;
        config.tun_dns = Some(tun_addr);

        let sink = Arc::new(RecordingSink::default());
        let proxy = Arc::new(
            DnsProxy::new(
                config,
                lists,
                sink.clone(),
                Arc::new(LogBuffer::default()),
                Arc::new(DnsMetrics::default()),
            )
            .unwrap(),
        );

        let query = wire::build_a_query("vpn.example");
        let response = proxy.handle(&query, false).await.unwrap();
        assert_eq!(
            wire::extract_a_answers(&response),
            vec![Ipv4Addr::from([198, 51, 100, 1])]
        );
        assert_eq!(vpn_count.load(Ordering::Relaxed), 1);
        assert_eq!(tun_count.load(Ordering::Relaxed), 0);
        assert!(sink.routes.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn full_mode_falls_back_to_tun_dns_when_vpn_dns_fails() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("vpn-domains.txt"), "vpn.example\n").unwrap();
        std::fs::write(dir.path().join("direct-dpi.txt"), "direct.example\n").unwrap();
        std::fs::write(dir.path().join("smart-dns-domains.txt"), "smart.example\n").unwrap();
        let lists = Arc::new(ListStore::new(dir.path()).unwrap());

        let (tun_addr, tun_count) = spawn_dns([198, 51, 100, 2]).await;
        let (direct_addr, _direct_count) = spawn_dns([198, 51, 100, 4]).await;
        let _blackhole = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let blackhole_addr = _blackhole.local_addr().unwrap();

        let mut config = DnsConfig::new(blackhole_addr, direct_addr, Ipv4Addr::new(203, 0, 113, 7));
        config.routing_mode = RoutingMode::Full;
        config.tun_dns = Some(tun_addr);

        let sink = Arc::new(RecordingSink::default());
        let proxy = Arc::new(
            DnsProxy::new(
                config,
                lists,
                sink.clone(),
                Arc::new(LogBuffer::default()),
                Arc::new(DnsMetrics::default()),
            )
            .unwrap(),
        );

        let query = wire::build_a_query("vpn.example");
        let response = proxy.handle(&query, false).await.unwrap();
        assert_eq!(
            wire::extract_a_answers(&response),
            vec![Ipv4Addr::from([198, 51, 100, 2])]
        );
        assert_eq!(tun_count.load(Ordering::Relaxed), 1);
        assert!(sink.routes.lock().unwrap().is_empty());
    }
}
