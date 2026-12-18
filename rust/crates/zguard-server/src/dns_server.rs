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

type CacheKey = (String, u16);
type CacheVal = (Instant, Vec<u8>);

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
        let upstreams: Vec<UpstreamState> = initial_upstreams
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
        if new_upstreams.is_empty() {
            return;
        }
        let mut guard = self.upstreams.write().await;
        let unchanged = guard.len() == new_upstreams.len()
            && guard.iter().all(|u| new_upstreams.contains(&u.addr));
        if unchanged {
            return;
        }
        let now = Instant::now();
        let old = std::mem::take(&mut *guard);
        *guard = new_upstreams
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
        self.logs
            .log(format!("[DNS] апстримы обновлены: {} шт.", guard.len()));
    }

    async fn get_sorted_upstreams(&self) -> Vec<UpstreamState> {
        let mut upstreams = self.upstreams.read().await.clone();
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

    async fn query_with_hedge(&self, request: &[u8]) -> Option<Vec<u8>> {
        let upstreams = self.get_sorted_upstreams().await;
        if upstreams.is_empty() {
            return None;
        }

        let is_tcp = request.len() > MAX_UDP_REQUEST;
        let primary = upstreams[0].addr;
        let secondary = upstreams.get(1).map(|u| u.addr);

        let primary_fut = async {
            let start = Instant::now();
            let result = if is_tcp {
                query_tcp(primary, request).await
            } else {
                query_udp(primary, request).await
            };
            let elapsed = start.elapsed();
            if let Ok(ref resp) = result {
                if resp.len() >= 12 {
                    self.update_ewma(primary, elapsed).await;
                }
            }
            result
        };

        match secondary {
            Some(sec_addr) => {
                tokio::pin!(primary_fut);
                match timeout(HEDGE_DELAY, &mut primary_fut).await {
                    Ok(Ok(resp)) if resp.len() >= 12 => return Some(resp),
                    Ok(_) => {
                        let start = Instant::now();
                        let res = if is_tcp {
                            query_tcp(sec_addr, request).await
                        } else {
                            query_udp(sec_addr, request).await
                        };
                        if let Ok(ref resp) = res {
                            if resp.len() >= 12 {
                                self.update_ewma(sec_addr, start.elapsed()).await;
                                return Some(resp.clone());
                            }
                        }
                        return None;
                    }
                    Err(_) => {}
                }

                let sec_fut = async {
                    let start = Instant::now();
                    let result = if is_tcp {
                        query_tcp(sec_addr, request).await
                    } else {
                        query_udp(sec_addr, request).await
                    };
                    let elapsed = start.elapsed();
                    if let Ok(ref resp) = result {
                        if resp.len() >= 12 {
                            self.update_ewma(sec_addr, elapsed).await;
                        }
                    }
                    result
                };
                tokio::pin!(sec_fut);
                tokio::select! {
                    biased;
                    res = &mut primary_fut => match res {
                        Ok(resp) if resp.len() >= 12 => Some(resp),
                        _ => sec_fut.await.ok().filter(|r| r.len() >= 12),
                    },
                    res = &mut sec_fut => match res {
                        Ok(resp) if resp.len() >= 12 => Some(resp),
                        _ => primary_fut.await.ok().filter(|r| r.len() >= 12),
                    },
                }
            }
            None => primary_fut.await.ok().filter(|r| r.len() >= 12),
        }
    }

    async fn handle_request(&self, request: Vec<u8>) -> Option<Vec<u8>> {
        let question = wire::parse_question(&request)?;
        let key = (question.name.clone(), question.qtype);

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

        let response = self.query_with_hedge(&request).await?;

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
    rcode == 0
}

pub async fn spawn(
    subnet: String,
    logs: Arc<LogBuffer>,
    stop_rx: watch::Receiver<bool>,
    upstreams: Arc<RwLock<Vec<SocketAddr>>>,
) {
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
                            if let Some(response) = forwarder.handle_request(request).await {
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

    if let Some(response) = forwarder.handle_request(request).await {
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
