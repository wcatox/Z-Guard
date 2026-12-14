use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{watch, Mutex, Semaphore};

use zguard_core::dns::{query_tcp, query_udp, wire};
use zguard_core::LogBuffer;

const MAX_UDP_REQUEST: usize = 4096;
const MAX_TCP_REQUEST: usize = 65535;
const MAX_CONCURRENT: usize = 256;
const CACHE_CAP: usize = 2048;
const CACHE_TTL: Duration = Duration::from_secs(30);
const UPSTREAMS: &[&str] = &["1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53"];

type CacheKey = (String, u16);
type CacheVal = (Instant, Vec<u8>);

pub async fn spawn(subnet: String, logs: Arc<LogBuffer>, stop_rx: watch::Receiver<bool>) {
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

    logs.log(format!("[DNS] встроенный DNS-форвардер активен на {addr}"));

    let cache: Arc<Mutex<HashMap<CacheKey, CacheVal>>> = Arc::new(Mutex::new(HashMap::new()));
    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT));

    let udp_sock = Arc::new(udp_sock);
    let tcp_listener = Arc::new(tcp_listener);

    let udp_task = {
        let sock = udp_sock.clone();
        let cache = cache.clone();
        let semaphore = semaphore.clone();
        let logs = logs.clone();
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
                                logs.log(format!("[DNS] UDP recv error: {err}"));
                                tokio::time::sleep(Duration::from_millis(20)).await;
                                continue;
                            }
                        };
                        if length == 0 {
                            continue;
                        }
                        let request = buf[..length].to_vec();
                        let sock = sock.clone();
                        let cache = cache.clone();
                        let semaphore = semaphore.clone();
                        let logs = logs.clone();
                        let permit = match semaphore.clone().try_acquire_owned() {
                            Ok(permit) => permit,
                            Err(_) => continue,
                        };
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Some(response) = handle_udp_request(request, cache, logs).await {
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
        let cache = cache.clone();
        let semaphore = semaphore.clone();
        let logs = logs.clone();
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
                                logs.log(format!("[DNS] TCP accept error: {err}"));
                                tokio::time::sleep(Duration::from_millis(20)).await;
                                continue;
                            }
                        };
                        let cache = cache.clone();
                        let semaphore = semaphore.clone();
                        let logs = logs.clone();
                        let permit = match semaphore.clone().try_acquire_owned() {
                            Ok(permit) => permit,
                            Err(_) => continue,
                        };
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Err(err) = handle_tcp_connection(&mut stream, cache, logs.clone()).await {
                                logs.log(format!("[DNS] TCP {peer}: {err:#}"));
                            }
                        });
                    }
                }
            }
        })
    };

    let _ = tokio::join!(udp_task, tcp_task);
}

async fn handle_udp_request(
    request: Vec<u8>,
    cache: Arc<Mutex<HashMap<CacheKey, CacheVal>>>,
    _logs: Arc<LogBuffer>,
) -> Option<Vec<u8>> {
    let question = wire::parse_question(&request)?;
    let key = (question.name.clone(), question.qtype);

    {
        let mut cache_guard = cache.lock().await;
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

    let response = query_upstreams(&request).await?;

    if should_cache(&response) {
        let mut cache_guard = cache.lock().await;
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
        cache_guard.insert(key, (Instant::now() + CACHE_TTL, response.clone()));
    }

    Some(response)
}

async fn handle_tcp_connection(
    stream: &mut tokio::net::TcpStream,
    cache: Arc<Mutex<HashMap<CacheKey, CacheVal>>>,
    _logs: Arc<LogBuffer>,
) -> Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut length = [0u8; 2];
    stream.read_exact(&mut length).await?;
    let length = u16::from_be_bytes(length) as usize;
    if length == 0 || length > MAX_TCP_REQUEST {
        anyhow::bail!("invalid TCP DNS request length {length}");
    }
    let mut request = vec![0u8; length];
    stream.read_exact(&mut request).await?;

    if let Some(response) = handle_udp_request(request, cache, _logs).await {
        let length = u16::try_from(response.len()).unwrap_or(u16::MAX);
        stream.write_all(&length.to_be_bytes()).await?;
        stream.write_all(&response[..length as usize]).await?;
        stream.flush().await?;
    }
    Ok(())
}

fn should_cache(response: &[u8]) -> bool {
    if response.len() < 12 {
        return false;
    }
    let rcode = response[3] & 0x0f;
    rcode == 0
}

async fn query_upstreams(request: &[u8]) -> Option<Vec<u8>> {
    for upstream_str in UPSTREAMS {
        let upstream: SocketAddr = match upstream_str.parse() {
            Ok(addr) => addr,
            Err(_) => continue,
        };
        let is_tcp = request.len() > MAX_UDP_REQUEST;

        let result = if is_tcp {
            query_tcp(upstream, request).await
        } else {
            query_udp(upstream, request).await
        };

        match result {
            Ok(response) if response.len() >= 12 => return Some(response),
            Ok(_) => continue,
            Err(err) => {
                eprintln!("[DNS] upstream {upstream} failed: {err:#}");
                continue;
            }
        }
    }
    None
}
