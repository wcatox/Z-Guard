mod cache;
mod hedge;
mod server;

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

use anyhow::Result;
use tokio::sync::Semaphore;

use crate::lists::{DnsIpCache, ListStore};
use crate::log::LogBuffer;
use crate::metrics::DnsMetrics;
use crate::net::{is_unsafe_ip, RouteSink};
use crate::{RoutingMode, SmartMode};

use super::smart::SmartResolver;
use super::wire;
use cache::{mode_key, should_cache_response, DnsCacheKey, DnsResponseCache};

const MAX_CONCURRENT: usize = 256;
const SMART_ERROR_INTERVAL_SECS: u64 = 15;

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
    /// When true in Full routing mode, Smart DNS is consulted for smart-listed
    /// domains before falling through to vpn_dns/tun_dns. Default false keeps
    /// VPS Full mode 100% fail-closed with zero Smart DNS bypass.
    pub allow_smart_in_full: bool,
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
            allow_smart_in_full: false,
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

        // Fail closed in Full mode even when the DNS query cannot be parsed
        // (e.g. compressed QNAME, QDCOUNT=0, or overlong name): never leak to direct/LAN DNS.
        if config.routing_mode == RoutingMode::Full && question.is_none() {
            return match hedge::query_with_hedge(config.vpn_dns, request, is_tcp, config.tun_dns)
                .await
            {
                Ok(response) if response.len() >= 12 => {
                    DnsMetrics::inc(&self.metrics.vpn_queries);
                    Some(response)
                }
                Ok(_) => {
                    DnsMetrics::inc(&self.metrics.failures);
                    None
                }
                Err(vpn_err) => {
                    self.logs.log(format!(
                        "[DNS] VPN upstream {} failed for unparsed query: {vpn_err:#}",
                        config.vpn_dns
                    ));
                    DnsMetrics::inc(&self.metrics.failures);
                    None
                }
            };
        }

        let cache_key = question.as_ref().map(|q| DnsCacheKey {
            qname_lower: q.name.to_ascii_lowercase(),
            qtype: q.qtype,
            mode_key: mode_key(&config, &lists, &q.name),
            list_gen,
            is_tcp,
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

            let smart_target = config
                .smart_dns
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty());

            // 1. Full routing mode: suppress AAAA/HTTPS and resolve every domain
            //    through the tunnel (vpn_dns -> tun_dns), bypassing third-party
            //    Smart DNS and preventing IPv6 bypass of the IPv4-only tunnel.
            //    When allow_smart_in_full is set, Smart DNS is consulted first for
            //    smart-listed domains; on Smart DNS failure we fall through to
            //    vpn_dns (fail-closed, never leaking to direct/tun DNS).
            if config.routing_mode == RoutingMode::Full {
                if config.allow_smart_in_full {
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
                                    if should_cache_response(&response) {
                                        let ttl = DnsResponseCache::extract_ttl(&response);
                                        let mut smart_key = key.clone();
                                        smart_key.mode_key = 2;
                                        self.dns_cache.insert(smart_key, response.clone(), ttl);
                                    }
                                    return Some(response);
                                }
                                Ok(_) => {}
                                Err(error) => {
                                    self.log_smart_error(format!(
                                        "[SMART DNS] {} ({}): {error:#}",
                                        crate::dns::smart::redact_smart_target(target),
                                        question.name
                                    ));
                                }
                            }
                            // Smart DNS failed or returned a short response — fall
                            // through to vpn_dns below (fail-closed, no direct leak).
                        }
                    }
                }
                if wire::is_suppressed_type(question.qtype) {
                    DnsMetrics::inc(&self.metrics.suppressed);
                    return wire::build_empty_no_error(request, question.q_end);
                }
                let response =
                    hedge::query_with_hedge(config.vpn_dns, request, is_tcp, config.tun_dns).await;
                match response {
                    Ok(response) if response.len() >= 12 => {
                        DnsMetrics::inc(&self.metrics.vpn_queries);
                        self.record_ip_cache(&question.name, &response);
                        if should_cache_response(&response) {
                            let ttl = DnsResponseCache::extract_ttl(&response);
                            self.dns_cache.insert(key.clone(), response.clone(), ttl);
                        }
                        return Some(response);
                    }
                    Ok(_) => {
                        DnsMetrics::inc(&self.metrics.failures);
                        return None;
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
                            if should_cache_response(&response) {
                                let ttl = DnsResponseCache::extract_ttl(&response);
                                let mut smart_key = key.clone();
                                smart_key.mode_key = 2;
                                self.dns_cache.insert(smart_key, response.clone(), ttl);
                            }
                            return Some(response);
                        }
                        Ok(_) => {}
                        Err(error) => {
                            self.log_smart_error(format!(
                                "[SMART DNS] {} ({}): {error:#}",
                                crate::dns::smart::redact_smart_target(target),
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
                let response =
                    hedge::query_with_hedge(config.vpn_dns, request, is_tcp, config.tun_dns).await;
                match response {
                    Ok(response) if response.len() >= 12 => {
                        DnsMetrics::inc(&self.metrics.vpn_queries);
                        self.record_ip_cache(&question.name, &response);
                        self.add_routes(&config, &question.name, &response);
                        if should_cache_response(&response) {
                            let ttl = DnsResponseCache::extract_ttl(&response);
                            let mut vpn_key = key.clone();
                            vpn_key.mode_key = 1;
                            self.dns_cache.insert(vpn_key, response.clone(), ttl);
                        }
                        return Some(response);
                    }
                    Ok(_) => {
                        DnsMetrics::inc(&self.metrics.failures);
                        return None;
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

            // 4. Smart DNS "all" mode (skip domains explicitly pinned to direct-dpi.txt).
            if let Some(target) = smart_target {
                if config.smart_dns_mode == SmartMode::All && !lists.direct.matches(&question.name)
                {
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
                            if should_cache_response(&response) {
                                let ttl = DnsResponseCache::extract_ttl(&response);
                                let mut smart_key = key.clone();
                                smart_key.mode_key = 2;
                                self.dns_cache.insert(smart_key, response.clone(), ttl);
                            }
                            return Some(response);
                        }
                        Ok(_) => {}
                        Err(error) => {
                            self.log_smart_error(format!(
                                "[SMART DNS] {}: {error:#}",
                                crate::dns::smart::redact_smart_target(target)
                            ));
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
        let response = hedge::query_hedged(&self.logs, &direct_upstreams, request, is_tcp).await;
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
                if should_cache_response(&response) {
                    let ttl = DnsResponseCache::extract_ttl(&response);
                    if let Some(key) = &cache_key {
                        // Direct fallback must be cached under mode_key=0 (direct),
                        // never under mode_key=2 (Smart) when Smart DNS transiently failed.
                        let mut direct_key = key.clone();
                        direct_key.mode_key = 0;
                        self.dns_cache.insert(direct_key, response.clone(), ttl);
                    }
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
}

#[cfg(test)]
mod tests {
    use super::cache::should_cache_response;
    use super::*;
    use crate::lists::ListStore;
    use crate::log::LogBuffer;
    use std::net::Ipv4Addr;
    use std::sync::atomic::AtomicUsize;
    use std::sync::Mutex;
    use std::time::Duration;
    use tokio::net::UdpSocket;
    use tokio::sync::watch;
    use tokio::time::timeout;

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

    #[test]
    fn should_cache_response_rejects_errors_and_truncated() {
        let q = wire::build_a_query("example.com");
        let ok = response_for(&q, [1, 2, 3, 4]);
        assert!(should_cache_response(&ok));

        let mut servfail = ok.clone();
        servfail[3] = (servfail[3] & 0xf0) | 2;
        assert!(!should_cache_response(&servfail));

        let mut nxdomain = ok.clone();
        nxdomain[3] = (nxdomain[3] & 0xf0) | 3;
        assert!(!should_cache_response(&nxdomain));

        let mut truncated = ok.clone();
        truncated[2] |= 0x02;
        assert!(!should_cache_response(&truncated));
    }

    #[tokio::test]
    async fn full_mode_short_vpn_response_does_not_leak_to_direct_dns() {
        let dir = tempfile::tempdir().unwrap();
        let lists = Arc::new(ListStore::new(dir.path()).unwrap());

        let short_sock = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let short_addr = short_sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            if let Ok((n, peer)) = short_sock.recv_from(&mut buf).await {
                let mut short = vec![0u8; 4];
                if n >= 2 {
                    short[0..2].copy_from_slice(&buf[0..2]);
                }
                let _ = short_sock.send_to(&short, peer).await;
            }
        });

        let (direct_addr, direct_count) = spawn_dns([198, 51, 100, 4]).await;
        let mut config = DnsConfig::new(short_addr, direct_addr, Ipv4Addr::new(203, 0, 113, 7));
        config.routing_mode = RoutingMode::Full;
        config.bootstrap_dns = vec![direct_addr];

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

        let query = wire::build_a_query("example.com");
        assert!(proxy.handle(&query, false).await.is_none());
        assert_eq!(direct_count.load(Ordering::Relaxed), 0);
        assert_eq!(proxy.metrics().snapshot().failures, 1);
    }
}
