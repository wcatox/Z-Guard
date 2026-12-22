use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{watch, Mutex, RwLock, Semaphore};
use tokio::time::{sleep, timeout};

use zguard_core::dns::{query_tcp, query_udp, wire};
use zguard_core::LogBuffer;

const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(5);
const HEDGE_DELAY: Duration = Duration::from_millis(90);

const MAX_UDP_REQUEST: usize = 4096;
const MAX_TCP_REQUEST: usize = 65535;
const MAX_CONCURRENT: usize = 256;
const CACHE_CAP: usize = 4096;
const MIN_CACHE_TTL: Duration = Duration::from_secs(30);
const MAX_CACHE_TTL: Duration = Duration::from_secs(300);
const EWMA_ALPHA: f64 = 0.2;
const FAILURE_EWMA_PENALTY: Duration = Duration::from_secs(3);
const HEDGE_LOSS_PENALTY: Duration = Duration::from_millis(500);

type CacheKey = (String, u16, bool);
type CacheVal = (Instant, Vec<u8>);

fn dedup_upstreams(list: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let mut out = Vec::with_capacity(list.len());
    for addr in list {
        if !out.contains(&addr) {
            out.push(addr);
        }
    }
    out
}

fn is_healthy_response(resp: &[u8]) -> bool {
    resp.len() >= 12 && (resp[3] & 0x0f) != 2
}

#[derive(Debug, Clone)]
struct UpstreamState {
    addr: SocketAddr,
    ewma_rtt: Duration,
    last_update: Instant,
}

pub struct DnsForwarder {
    upstreams: Arc<RwLock<Vec<UpstreamState>>>,
    cache: Arc<Mutex<HashMap<CacheKey, CacheVal>>>,
    semaphore: Arc<Semaphore>,
    logs: Arc<LogBuffer>,
}

impl DnsForwarder {
    pub fn new(initial_upstreams: Vec<SocketAddr>, logs: Arc<LogBuffer>) -> Self {
        let now = Instant::now();
        let upstreams: Vec<UpstreamState> = dedup_upstreams(initial_upstreams)
            .into_iter()
            .map(|addr| UpstreamState {
                addr,
                ewma_rtt: Duration::from_millis(50),
                last_update: now,
            })
            .collect();
        Self {
            upstreams: Arc::new(RwLock::new(upstreams)),
            cache: Arc::new(Mutex::new(HashMap::new())),
            semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT)),
            logs,
        }
    }

    pub async fn update_upstreams(&self, new_upstreams: Vec<SocketAddr>) {
        let deduped = dedup_upstreams(new_upstreams);
        if deduped.is_empty() {
            return;
        }
        let mut guard = self.upstreams.write().await;
        let unchanged =
            guard.len() == deduped.len() && guard.iter().all(|u| deduped.contains(&u.addr));
        if unchanged {
            return;
        }
        let now = Instant::now();
        let old = std::mem::take(&mut *guard);
        *guard = deduped
            .into_iter()
            .map(|addr| {
                let ewma = old
                    .iter()
                    .find(|u| u.addr == addr)
                    .map(|u| u.ewma_rtt)
                    .unwrap_or(Duration::from_millis(50));
                UpstreamState {
                    addr,
                    ewma_rtt: ewma,
                    last_update: now,
                }
            })
            .collect();
        self.cache.lock().await.clear();
        self.logs
            .log(format!("[DNS] апстримы обновлены: {} шт.", guard.len()));
    }

    async fn get_sorted_upstreams(&self) -> Vec<UpstreamState> {
        let now = Instant::now();
        let mut upstreams = self.upstreams.read().await.clone();
        for u in &mut upstreams {
            if now.duration_since(u.last_update) >= Duration::from_secs(60)
                && u.ewma_rtt > Duration::from_millis(50)
            {
                u.ewma_rtt = Duration::from_millis(50);
            }
        }
        upstreams.sort_by_key(|u| u.ewma_rtt);
        upstreams
    }

    async fn update_ewma(&self, addr: SocketAddr, rtt: Duration) {
        let mut guard = self.upstreams.write().await;
        if let Some(u) = guard.iter_mut().find(|u| u.addr == addr) {
            let alpha = EWMA_ALPHA;
            let new_ewma = Duration::from_nanos(
                (alpha * rtt.as_nanos() as f64 + (1.0 - alpha) * u.ewma_rtt.as_nanos() as f64)
                    as u64,
            );
            u.ewma_rtt = new_ewma;
            u.last_update = Instant::now();
        }
    }

    async fn query_upstream(
        &self,
        addr: SocketAddr,
        request: &[u8],
        use_tcp: bool,
    ) -> Result<Vec<u8>> {
        let start = Instant::now();
        let result = if use_tcp {
            query_tcp(addr, request).await
        } else {
            query_udp(addr, request).await
        };
        let elapsed = start.elapsed();
        match &result {
            Ok(resp) if is_healthy_response(resp) => {
                self.update_ewma(addr, elapsed).await;
            }
            _ => {
                self.update_ewma(addr, elapsed.max(FAILURE_EWMA_PENALTY))
                    .await;
            }
        }
        result
    }

    async fn query_with_hedge(&self, request: &[u8], is_tcp: bool) -> Option<Vec<u8>> {
        let upstreams = self.get_sorted_upstreams().await;
        if upstreams.is_empty() {
            return None;
        }

        let use_tcp = is_tcp || request.len() > MAX_UDP_REQUEST;
        let primary = upstreams[0].addr;
        let secondary = upstreams.get(1).map(|u| u.addr);

        let primary_fut = self.query_upstream(primary, request, use_tcp);

        let initial = match secondary {
            Some(sec_addr) => {
                tokio::pin!(primary_fut);
                match timeout(HEDGE_DELAY, &mut primary_fut).await {
                    Ok(Ok(resp)) if is_healthy_response(&resp) => return Some(resp),
                    Ok(first_res) => {
                        let fallback = first_res.ok().filter(|r| r.len() >= 12);
                        let sec_res = self
                            .query_upstream(sec_addr, request, use_tcp)
                            .await
                            .ok()
                            .filter(|r| r.len() >= 12);
                        sec_res.or(fallback)
                    }
                    Err(_) => {
                        let sec_start = Instant::now();
                        let sec_fut = self.query_upstream(sec_addr, request, use_tcp);
                        tokio::pin!(sec_fut);
                        tokio::select! {
                            biased;
                            res = &mut primary_fut => match res {
                                Ok(resp) if is_healthy_response(&resp) => return Some(resp),
                                other => {
                                    let fallback = other.ok().filter(|r| r.len() >= 12);
                                    sec_fut.await.ok().filter(|r| r.len() >= 12).or(fallback)
                                }
                            },
                            res = &mut sec_fut => match res {
                                Ok(resp) if is_healthy_response(&resp) => {
                                    self.update_ewma(
                                        primary,
                                        HEDGE_DELAY + sec_start.elapsed() + HEDGE_LOSS_PENALTY,
                                    )
                                    .await;
                                    return Some(resp);
                                }
                                other => {
                                    let fallback = other.ok().filter(|r| r.len() >= 12);
                                    primary_fut.await.ok().filter(|r| r.len() >= 12).or(fallback)
                                }
                            },
                        }
                    }
                }
            }
            None => primary_fut.await.ok().filter(|r| r.len() >= 12),
        };

        if let Some(ref resp) = initial {
            if is_healthy_response(resp) {
                return initial;
            }
        }

        let mut fallback = initial;
        for extra in upstreams.iter().skip(2) {
            if let Ok(resp) = self.query_upstream(extra.addr, request, use_tcp).await {
                if is_healthy_response(&resp) {
                    return Some(resp);
                }
                if resp.len() >= 12 && fallback.is_none() {
                    fallback = Some(resp);
                }
            }
        }
        fallback
    }

    async fn handle_request(&self, request: Vec<u8>, is_tcp: bool) -> Option<Vec<u8>> {
        let question = wire::parse_question(&request)?;
        let key = (question.name.to_ascii_lowercase(), question.qtype, is_tcp);

        {
            let mut cache_guard = self.cache.lock().await;
            if let Some((expires, resp)) = cache_guard.get(&key) {
                if *expires > Instant::now() {
                    let mut response = resp.clone();
                    if response.len() >= 2 && request.len() >= 2 {
                        response[0..2].copy_from_slice(&request[0..2]);
                    }
                    return Some(response);
                } else {
                    cache_guard.remove(&key);
                }
            }
        }

        let Some(response) = self.query_with_hedge(&request, is_tcp).await else {
            return Some(build_servfail(&request, question.q_end));
        };

        if should_cache(&response) {
            let ttl = extract_ttl(&response).clamp(MIN_CACHE_TTL, MAX_CACHE_TTL);
            let mut cache_guard = self.cache.lock().await;
            if cache_guard.len() >= CACHE_CAP {
                let now = Instant::now();
                cache_guard.retain(|_, (expires, _)| *expires > now);
                if cache_guard.len() >= CACHE_CAP {
                    if let Some(oldest_key) = cache_guard
                        .iter()
                        .min_by_key(|(_, (expires, _))| *expires)
                        .map(|(k, _)| k.clone())
                    {
                        cache_guard.remove(&oldest_key);
                    }
                }
            }
            cache_guard.insert(key, (Instant::now() + ttl, response.clone()));
        }

        Some(response)
    }
}

fn extract_ttl(response: &[u8]) -> Duration {
    if response.len() < 12 {
        return MIN_CACHE_TTL;
    }
    let qdcount = u16::from_be_bytes([response[4], response[5]]) as usize;
    let ancount = u16::from_be_bytes([response[6], response[7]]) as usize;
    if ancount == 0 {
        return MIN_CACHE_TTL;
    }
    let mut offset = 12usize;
    for _ in 0..qdcount {
        let Some(next) = wire::skip_name(response, offset) else {
            return MIN_CACHE_TTL;
        };
        let Some(after_q) = next.checked_add(4) else {
            return MIN_CACHE_TTL;
        };
        if after_q > response.len() {
            return MIN_CACHE_TTL;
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
        MIN_CACHE_TTL
    } else {
        Duration::from_secs(u64::from(min_ttl)).max(MIN_CACHE_TTL)
    }
}

fn should_cache(response: &[u8]) -> bool {
    if response.len() < 12 {
        return false;
    }
    let rcode = response[3] & 0x0f;
    let truncated = (response[2] & 0x02) != 0;
    rcode == 0 && !truncated
}

fn build_servfail(request: &[u8], q_end: usize) -> Vec<u8> {
    let end = q_end.min(request.len());
    let mut resp = if end >= 12 {
        request[..end].to_vec()
    } else {
        vec![0u8; 12]
    };
    if request.len() >= 2 {
        resp[0..2].copy_from_slice(&request[0..2]);
    }
    resp[2] = 0x81; // QR + RD
    resp[3] = 0x82; // RA + SERVFAIL
    if end >= 12 {
        resp[4..6].copy_from_slice(&1u16.to_be_bytes());
    } else {
        resp[4..6].copy_from_slice(&0u16.to_be_bytes());
    }
    resp[6..12].fill(0);
    resp
}

pub async fn spawn(
    subnet: String,
    logs: Arc<LogBuffer>,
    stop_rx: watch::Receiver<bool>,
    upstreams: Arc<RwLock<Vec<SocketAddr>>>,
    dns_bound: Arc<std::sync::atomic::AtomicBool>,
) {
    dns_bound.store(false, std::sync::atomic::Ordering::Relaxed);
    let listen_ip: Ipv4Addr = format!("{subnet}.1")
        .parse()
        .unwrap_or(Ipv4Addr::new(10, 66, 66, 1));
    let addr = SocketAddr::from((listen_ip, 53));

    let udp_sock = match UdpSocket::bind(addr).await {
        Ok(sock) => sock,
        Err(err) => {
            logs.log(format!(
                "[DNS] warning: не удалось запустить встроенный DNS на {addr}: {err}"
            ));
            return;
        }
    };

    let tcp_listener = match TcpListener::bind(addr).await {
        Ok(listener) => listener,
        Err(err) => {
            logs.log(format!(
                "[DNS] warning: не удалось запустить встроенный DNS на {addr}: {err}"
            ));
            return;
        }
    };

    dns_bound.store(true, std::sync::atomic::Ordering::Relaxed);

    let initial_upstreams = upstreams.read().await.clone();
    let forwarder = Arc::new(DnsForwarder::new(initial_upstreams, logs.clone()));

    logs.log(format!(
        "[DNS] встроенный DNS-форвардер активен на {addr} (hedged + EWMA)"
    ));

    let udp_sock = Arc::new(udp_sock);
    let tcp_listener = Arc::new(tcp_listener);
    let forwarder_udp = forwarder.clone();
    let forwarder_tcp = forwarder.clone();
    let upstreams_clone = upstreams.clone();

    let udp_task = {
        let sock = udp_sock.clone();
        let forwarder = forwarder_udp.clone();
        let mut stop_rx = stop_rx.clone();

        tokio::spawn(async move {
            let mut buf = vec![0u8; MAX_UDP_REQUEST];
            loop {
                tokio::select! {
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    received = sock.recv_from(&mut buf) => {
                        let (length, peer) = match received {
                            Ok(pair) => pair,
                            Err(err) => {
                                forwarder.logs.log(format!("[DNS] UDP recv error: {err}"));
                                tokio::time::sleep(Duration::from_millis(20)).await;
                                continue;
                            }
                        };
                        if length == 0 {
                            continue;
                        }
                        let request = buf[..length].to_vec();
                        let sock = sock.clone();
                        let forwarder = forwarder.clone();
                        let permit = match forwarder.semaphore.clone().try_acquire_owned() {
                            Ok(permit) => permit,
                            Err(_) => continue,
                        };
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Some(response) = forwarder.handle_request(request, false).await {
                                let _ = sock.send_to(&response, peer).await;
                            }
                        });
                    }
                }
            }
        })
    };

    let tcp_task = {
        let listener = tcp_listener.clone();
        let forwarder = forwarder_tcp.clone();
        let mut stop_rx = stop_rx.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let (mut stream, peer) = match accepted {
                            Ok(pair) => pair,
                            Err(err) => {
                                forwarder.logs.log(format!("[DNS] TCP accept error: {err}"));
                                tokio::time::sleep(Duration::from_millis(20)).await;
                                continue;
                            }
                        };
                        let forwarder = forwarder.clone();
                        let permit = match forwarder.semaphore.clone().try_acquire_owned() {
                            Ok(permit) => permit,
                            Err(_) => continue,
                        };
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Err(err) = handle_tcp_connection(&mut stream, forwarder.clone()).await {
                                forwarder.logs.log(format!("[DNS] TCP {peer}: {err:#}"));
                            }
                        });
                    }
                }
            }
        })
    };

    let upstreams_watch = {
        let forwarder = forwarder.clone();
        let mut stop_rx = stop_rx.clone();
        let upstreams = upstreams_clone;
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    _ = sleep(Duration::from_secs(5)) => {
                        let new_upstreams = upstreams.read().await.clone();
                        forwarder.update_upstreams(new_upstreams).await;
                    }
                }
            }
        })
    };

    let _ = tokio::join!(udp_task, tcp_task, upstreams_watch);
}

async fn handle_tcp_connection(
    stream: &mut tokio::net::TcpStream,
    forwarder: Arc<DnsForwarder>,
) -> Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut length = [0u8; 2];
    timeout(TCP_IDLE_TIMEOUT, stream.read_exact(&mut length)).await??;
    let length = u16::from_be_bytes(length) as usize;
    if length == 0 || length > MAX_TCP_REQUEST {
        anyhow::bail!("invalid TCP DNS request length {length}");
    }
    let mut request = vec![0u8; length];
    timeout(TCP_IDLE_TIMEOUT, stream.read_exact(&mut request)).await??;

    if let Some(response) = forwarder.handle_request(request, true).await {
        let length = u16::try_from(response.len()).unwrap_or(u16::MAX);
        timeout(TCP_IDLE_TIMEOUT, stream.write_all(&length.to_be_bytes())).await??;
        timeout(
            TCP_IDLE_TIMEOUT,
            stream.write_all(&response[..length as usize]),
        )
        .await??;
        timeout(TCP_IDLE_TIMEOUT, stream.flush()).await??;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn should_cache_rejects_tc_and_errors() {
        let mut resp = vec![0u8; 12];
        assert!(should_cache(&resp));

        // TC bit set
        resp[2] |= 0x02;
        assert!(!should_cache(&resp));

        // Clear TC, set SERVFAIL (rcode=2)
        resp[2] = 0;
        resp[3] = 2;
        assert!(!should_cache(&resp));

        // NXDOMAIN (rcode=3)
        resp[3] = 3;
        assert!(!should_cache(&resp));
    }

    #[test]
    fn update_upstreams_deduplicates_and_updates_ewma() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let logs = Arc::new(LogBuffer::new(16));
            let a: SocketAddr = "1.1.1.1:53".parse().unwrap();
            let b: SocketAddr = "8.8.8.8:53".parse().unwrap();
            let fwd = DnsForwarder::new(vec![a, a, b], logs);
            assert_eq!(fwd.get_sorted_upstreams().await.len(), 2);

            fwd.update_ewma(a, FAILURE_EWMA_PENALTY).await;
            let sorted = fwd.get_sorted_upstreams().await;
            assert_eq!(sorted[0].addr, b);
            assert_eq!(sorted[1].addr, a);

            // Duplicate list with same unique entries should not wipe EWMA.
            fwd.update_upstreams(vec![a, b, b]).await;
            let sorted_after = fwd.get_sorted_upstreams().await;
            assert_eq!(sorted_after[0].addr, b);
        });
    }

    #[test]
    fn query_with_hedge_falls_back_to_third_upstream() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            async fn spawn_mock_dns(rcode: u8) -> SocketAddr {
                let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let addr = sock.local_addr().unwrap();
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    if let Ok((len, peer)) = sock.recv_from(&mut buf).await {
                        if len >= 12 {
                            let mut resp = buf[..len].to_vec();
                            resp[2] = 0x81;
                            resp[3] = 0x80 | (rcode & 0x0f);
                            let _ = sock.send_to(&resp, peer).await;
                        }
                    }
                });
                addr
            }

            let u1 = spawn_mock_dns(2).await; // SERVFAIL
            let u2 = spawn_mock_dns(2).await; // SERVFAIL
            let u3 = spawn_mock_dns(0).await; // NOERROR

            let logs = Arc::new(LogBuffer::new(16));
            let fwd = DnsForwarder::new(vec![u1, u2, u3], logs);

            // Minimal valid DNS query header + qname "a.io" QTYPE=A QCLASS=IN
            let req = vec![
                0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, b'a',
                0x02, b'i', b'o', 0x00, 0x00, 0x01, 0x00, 0x01,
            ];
            let resp = fwd
                .query_with_hedge(&req, false)
                .await
                .expect("3rd upstream must succeed");
            assert_eq!(resp[3] & 0x0f, 0);
        });
    }
}
