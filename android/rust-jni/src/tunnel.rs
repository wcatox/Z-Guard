use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use gotatun::device::{Device, DeviceBuilder, Peer};
use gotatun::packet::{Ip, Packet, PacketBufPool};
use gotatun::tun::{IpRecv, IpSend, MtuWatcher};
use gotatun::x25519::{PublicKey, StaticSecret};
use serde::{Deserialize, Serialize};
use tokio::io::unix::AsyncFd;
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch, Semaphore};
use tokio::time::timeout;
use zguard_core::dns::{build_a_query, SmartResolver};
use zguard_core::lists::{DomainSet, ListStore};
use zguard_core::sync::CloudSync;
use zguard_core::{LogBuffer, RoutingMode, TransportMode};
use zguard_proto::{Profile, Transport};

use crate::dns::FakeIpNat;
use crate::dns_handler::{handle_dns_query, SMART_DNS_LISTEN_IP};
use crate::lists_jni::{fetch_bundle_subnets, write_atomic};
use crate::probe::{self, ProbeRelayHandle};
use crate::transport::{ProtectFd, ProtectedObfsFactory};
use crate::warp_jni::WarpDevice;
use crate::{
    is_attempt_cancelled, list_dir_from, subscribe_lifecycle_gen, wait_attempt_cancelled,
    TUNNEL_STORE,
};

fn extract_panel_port(lists_url: &str) -> Option<u16> {
    let trimmed = lists_url.trim();
    let rest = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))?;
    let authority = rest
        .split('/')
        .next()?
        .split('?')
        .next()?
        .split('#')
        .next()?;
    let host_port = authority.rsplit('@').next()?;
    let port_str = if let Some(after_bracket) = host_port.strip_prefix('[') {
        let (_host, tail) = after_bracket.split_once(']')?;
        tail.strip_prefix(':')?
    } else {
        host_port.rsplit_once(':')?.1
    };
    let port = port_str.parse::<u16>().ok()?;
    (port > 0).then_some(port)
}

pub(crate) async fn ping_udp_dns(server_ip: Ipv4Addr) -> Option<i64> {
    let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    let query = build_a_query("example.com");
    let target = SocketAddr::new(server_ip.into(), 53);
    let t0 = Instant::now();
    let deadline = t0 + Duration::from_millis(1200);
    sock.send_to(&query, target).await.ok()?;
    let mut buf = [0u8; 512];
    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return None;
        }
        let (n, from) = timeout(rem, sock.recv_from(&mut buf)).await.ok()?.ok()?;
        if from == target && n >= 12 && query.len() >= 2 && buf[0..2] == query[0..2] {
            return Some(t0.elapsed().as_millis() as i64);
        }
    }
}

pub(crate) fn safe_subnet_cidr(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let (ip, prefix) = if let Some((ip_s, p_s)) = trimmed.split_once('/') {
        let ip = ip_s.parse::<Ipv4Addr>().ok()?;
        let prefix = p_s.parse::<u8>().ok()?;
        if !(8..=32).contains(&prefix) {
            return None;
        }
        (ip, prefix)
    } else {
        (trimmed.parse::<Ipv4Addr>().ok()?, 32)
    };
    let mask: u32 = u32::MAX.checked_shl(u32::from(32 - prefix)).unwrap_or(0);
    let start = u32::from(ip) & mask;
    let end = start | !mask;
    const RESERVED: &[(u32, u8)] = &[
        (u32::from_be_bytes([0, 0, 0, 0]), 8),
        (u32::from_be_bytes([10, 0, 0, 0]), 8),
        (u32::from_be_bytes([100, 64, 0, 0]), 10),
        (u32::from_be_bytes([127, 0, 0, 0]), 8),
        (u32::from_be_bytes([169, 254, 0, 0]), 16),
        (u32::from_be_bytes([172, 16, 0, 0]), 12),
        (u32::from_be_bytes([192, 168, 0, 0]), 16),
        (u32::from_be_bytes([224, 0, 0, 0]), 4),
        (u32::from_be_bytes([240, 0, 0, 0]), 4),
    ];
    for &(r_base, r_pref) in RESERVED {
        let r_mask = u32::MAX.checked_shl(u32::from(32 - r_pref)).unwrap_or(0);
        let r_start = r_base & r_mask;
        let r_end = r_start | !r_mask;
        if start <= r_end && r_start <= end {
            return None;
        }
    }
    Some(format!("{}/{prefix}", Ipv4Addr::from(start)))
}

#[derive(Clone)]
pub(crate) struct AndroidTunTx {
    tx: mpsc::Sender<Vec<u8>>,
}

pub(crate) struct AndroidTunRx {
    rx: mpsc::Receiver<Vec<u8>>,
    mtu: MtuWatcher,
}

impl IpSend for AndroidTunTx {
    async fn send(&mut self, packet: Packet<Ip>) -> io::Result<()> {
        let bytes = packet.into_bytes();
        self.tx
            .send(bytes.as_ref().to_vec())
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e))
    }
}

impl IpRecv for AndroidTunRx {
    async fn recv<'a>(
        &'a mut self,
        _pool: &mut PacketBufPool,
    ) -> io::Result<impl Iterator<Item = Packet<Ip>> + Send + 'a> {
        let bytes = self
            .rx
            .recv()
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "android tun closed"))?;
        let packet = Packet::copy_from(bytes.as_slice())
            .try_into_ip()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        Ok(std::iter::once(packet))
    }

    fn mtu(&self) -> MtuWatcher {
        self.mtu.clone()
    }
}

pub(crate) fn new_tun_pair(
    mtu: u16,
) -> (
    AndroidTunTx,
    AndroidTunRx,
    mpsc::Sender<Vec<u8>>,
    mpsc::Receiver<Vec<u8>>,
) {
    let (to_dev_tx, to_dev_rx) = mpsc::channel::<Vec<u8>>(256);
    let (from_dev_tx, from_dev_rx) = mpsc::channel::<Vec<u8>>(256);
    (
        AndroidTunTx { tx: from_dev_tx },
        AndroidTunRx {
            rx: to_dev_rx,
            mtu: MtuWatcher::new(mtu),
        },
        to_dev_tx,
        from_dev_rx,
    )
}

pub(crate) type AndroidDevice = Device<(ProtectedObfsFactory, AndroidTunTx, AndroidTunRx)>;
pub(crate) enum AndroidTunnelDevice {
    Obfs(AndroidDevice),
    Warp(WarpDevice),
}

impl AndroidTunnelDevice {
    pub(crate) async fn stop(self) {
        match self {
            Self::Obfs(d) => d.stop().await,
            Self::Warp(d) => d.stop().await,
        }
    }
}

type ActiveDevicePair = (
    AndroidDevice,
    mpsc::Sender<Vec<u8>>,
    mpsc::Receiver<Vec<u8>>,
);

#[derive(Debug, Default, Deserialize)]
pub(crate) struct TunnelOptions {
    #[serde(default)]
    routing_mode: String,
    #[serde(default)]
    transport_override: String,
    #[serde(default)]
    smart_dns: String,
    #[serde(default)]
    vpn_dns: String,
    #[serde(default)]
    custom_vpn: String,
    #[serde(default)]
    custom_direct: String,
    #[serde(default = "default_true")]
    cloud_sync: bool,
    #[serde(default = "default_true")]
    use_ai_cloud_sync: bool,
    #[serde(default)]
    data_dir: String,
    #[serde(default)]
    attempt_gen: u64,
}

fn default_true() -> bool {
    true
}

pub(crate) struct TunnelHandle {
    pub(crate) runtime: Option<tokio::runtime::Runtime>,
    pub(crate) device: Option<AndroidTunnelDevice>,
    pub(crate) stop: watch::Sender<bool>,
    pub(crate) connected: Arc<AtomicBool>,
    pub(crate) ping_ms: Arc<AtomicI64>,
    pub(crate) rx_bytes: Arc<AtomicU64>,
    pub(crate) tx_bytes: Arc<AtomicU64>,
    pub(crate) logs: Arc<LogBuffer>,
    pub(crate) lists: Arc<ListStore>,
    pub(crate) nat: Arc<Mutex<FakeIpNat>>,
    pub(crate) synced_subnets: Arc<RwLock<Vec<String>>>,
    pub(crate) active_endpoint: Arc<RwLock<String>>,
    pub(crate) active_noise: Arc<RwLock<String>>,
}

pub(crate) struct TunnelStoreGuard {
    pub(crate) lists: Arc<ListStore>,
    pub(crate) armed: bool,
}

impl Drop for TunnelStoreGuard {
    fn drop(&mut self) {
        if self.armed {
            if let Ok(mut w) = TUNNEL_STORE.write() {
                if w.as_ref()
                    .is_some_and(|live| Arc::ptr_eq(live, &self.lists))
                {
                    *w = None;
                }
            }
        }
    }
}

pub(crate) struct TunLoopParams {
    pub(crate) owned_fd: OwnedFd,
    pub(crate) tun_mtu: u16,
    pub(crate) routing_mode: RoutingMode,
    pub(crate) auto_probe: bool,
    pub(crate) full_smart_only: bool,
    pub(crate) vpn_dns_ip: Ipv4Addr,
    pub(crate) ping_target: Ipv4Addr,
    pub(crate) ping_ports: Vec<u16>,
    pub(crate) to_dev_tx: mpsc::Sender<Vec<u8>>,
    pub(crate) from_dev_rx: mpsc::Receiver<Vec<u8>>,
    pub(crate) lists: Arc<ListStore>,
    pub(crate) custom_vpn: Arc<DomainSet>,
    pub(crate) custom_direct: Arc<DomainSet>,
    pub(crate) smart_dns_target: Arc<String>,
    pub(crate) smart_resolver: Option<Arc<SmartResolver>>,
    pub(crate) nat: Arc<Mutex<FakeIpNat>>,
    pub(crate) protect: ProtectFd,
    pub(crate) logs: Arc<LogBuffer>,
    pub(crate) connected: Arc<AtomicBool>,
    pub(crate) ping_ms: Arc<AtomicI64>,
    pub(crate) rx_bytes: Arc<AtomicU64>,
    pub(crate) tx_bytes: Arc<AtomicU64>,
    pub(crate) stop_rx_r: watch::Receiver<bool>,
    pub(crate) stop_rx_w: watch::Receiver<bool>,
    pub(crate) stop_rx_p: watch::Receiver<bool>,
    pub(crate) stop_rx_probe: watch::Receiver<bool>,
}

pub(crate) fn spawn_tun_loops(params: TunLoopParams) -> Result<()> {
    let TunLoopParams {
        owned_fd,
        tun_mtu,
        routing_mode,
        auto_probe,
        full_smart_only,
        vpn_dns_ip,
        ping_target,
        ping_ports,
        to_dev_tx,
        mut from_dev_rx,
        lists,
        custom_vpn,
        custom_direct,
        smart_dns_target,
        smart_resolver,
        nat,
        protect,
        logs,
        connected,
        ping_ms,
        rx_bytes,
        tx_bytes,
        mut stop_rx_r,
        mut stop_rx_w,
        mut stop_rx_p,
        stop_rx_probe,
    } = params;

    let intercept_dns = routing_mode == RoutingMode::Split || full_smart_only;
    let dns_semaphore_tun = Arc::new(Semaphore::new(256));
    let (dns_reply_tx, mut dns_reply_rx) = mpsc::channel::<Vec<u8>>(256);

    let (relay_tx, mut relay_rx) = mpsc::channel::<Vec<u8>>(256);
    let relay: Option<ProbeRelayHandle> = if auto_probe {
        let h = probe::spawn(
            tun_mtu,
            true,
            relay_tx.clone(),
            nat.clone(),
            lists.clone(),
            logs.clone(),
            protect.clone(),
            stop_rx_probe,
        );
        logs.log("[AUTO-DPI] probe-релей запущен (198.19.0.0/16)");
        Some(h)
    } else {
        None
    };
    drop(relay_tx);

    // SAFETY: owned_fd — единственный владелец TUN fd, не зарегистрирован в другом reactor.
    let tun_async = Arc::new(
        unsafe { AsyncFd::register(owned_fd) }
            .map_err(io::Error::from)
            .context("AsyncFd(tun)")?,
    );
    let tun_r = tun_async.clone();
    let tx_b = tx_bytes;
    let logs_r = logs.clone();
    let connected_r = connected.clone();
    let nat_r = nat.clone();
    let relay_initially_closed = relay.is_none();
    let relay_h = Arc::new(Mutex::new(relay));
    let relay_send = relay_h
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|h| h.tun_in.clone()));

    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            tokio::select! {
                _ = stop_rx_r.changed() => break,
                res = tun_r.readable() => {
                    let Ok(mut guard) = res else {
                        connected_r.store(false, Ordering::Relaxed);
                        break;
                    };
                    let mut drained = 0usize;
                    loop {
                        let r = guard.try_io(|inner| {
                            let fd = inner.get_ref().as_raw_fd();
                            let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
                            if n < 0 { Err(io::Error::last_os_error()) } else { Ok(n as usize) }
                        });
                        match r {
                            Ok(Ok(0)) => {
                                connected_r.store(false, Ordering::Relaxed);
                                return;
                            }
                            Ok(Ok(n)) => {
                                if n == 0 || n > buf.len() {
                                    if drained >= 128 { break; }
                                    continue;
                                }
                                drained += 1;
                                if n >= 20 && (buf[0] >> 4) == 4 {
                                    let ihl = ((buf[0] & 0x0F) as usize) * 4;
                                    let dst = Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19]);
                                    if intercept_dns
                                        && dst == SMART_DNS_LISTEN_IP
                                        && buf[9] == 17
                                        && ihl >= 20
                                        && n >= ihl + 8
                                    {
                                        let dport = u16::from_be_bytes([buf[ihl + 2], buf[ihl + 3]]);
                                        if dport == 53 {
                                            let src = Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15]);
                                            let sport = u16::from_be_bytes([buf[ihl], buf[ihl + 1]]);
                                            let dns_req = buf[ihl + 8..n].to_vec();
                                            let reply_tx = dns_reply_tx.clone();
                                            let nat_d = nat_r.clone();
                                            let lists_d = lists.clone();
                                            let cv = custom_vpn.clone();
                                            let cd = custom_direct.clone();
                                            let protect_d = protect.clone();
                                            let smart_t = smart_dns_target.clone();
                                            let smart_res = smart_resolver.clone();
                                            let logs_d = logs_r.clone();
                                            let relay_d = relay_h.clone();
                                            if let Ok(permit) =
                                                dns_semaphore_tun.clone().try_acquire_owned()
                                            {
                                                tokio::spawn(async move {
                                                    let _permit = permit;
                                                    if let Some(reply) = handle_dns_query(
                                                        &dns_req,
                                                        src,
                                                        sport,
                                                        vpn_dns_ip,
                                                        &lists_d,
                                                        &cv,
                                                        &cd,
                                                        &smart_t,
                                                        smart_res.as_deref(),
                                                        &nat_d,
                                                        &protect_d,
                                                        &logs_d,
                                                        &relay_d,
                                                        auto_probe,
                                                        full_smart_only,
                                                    )
                                                    .await
                                                    {
                                                        let _ = reply_tx.try_send(reply);
                                                    }
                                                });
                                            }
                                            if drained >= 128 { break; }
                                            continue;
                                        }
                                    }

                                    let is_active_probe = routing_mode == RoutingMode::Split
                                        && nat_r
                                            .lock()
                                            .map(|m| m.is_active_probe(dst))
                                            .unwrap_or(false);
                                    if is_active_probe {
                                        if let Some(ref tx) = relay_send {
                                            let _ = tx.try_send(buf[..n].to_vec());
                                        }
                                        if drained >= 128 {
                                            break;
                                        }
                                        continue;
                                    }

                                    let mut pkt = buf[..n].to_vec();
                                    if routing_mode == RoutingMode::Split {
                                        let ok = nat_r
                                            .lock()
                                            .map(|mut m| m.rewrite_outbound(&mut pkt))
                                            .unwrap_or(true);
                                        if !ok {
                                            if drained >= 128 { break; }
                                            continue;
                                        }
                                    }
                                    tx_b.fetch_add(n as u64, Ordering::Relaxed);
                                    let _ = to_dev_tx.try_send(pkt);
                                }
                                if drained >= 128 {
                                    break;
                                }
                            }
                            Ok(Err(e)) if e.kind() == io::ErrorKind::WouldBlock => break,
                            Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
                            Ok(Err(e)) => {
                                logs_r.log(format!("[TUN] read err: {e}"));
                                connected_r.store(false, Ordering::Relaxed);
                                return;
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        }
    });

    let rx_b = rx_bytes;
    let logs_w = logs;
    let connected_w = connected;
    let nat_w = nat;
    tokio::spawn(async move {
        let mut dns_closed = false;
        let mut relay_closed = relay_initially_closed;
        loop {
            let (mut pkt, from_tun_wg) = tokio::select! {
                _ = stop_rx_w.changed() => break,
                p = from_dev_rx.recv() => match p {
                    Some(p) => (p, true),
                    None => break,
                },
                d = dns_reply_rx.recv(), if !dns_closed => match d {
                    Some(d) => (d, false),
                    None => {
                        dns_closed = true;
                        continue;
                    }
                },
                r = relay_rx.recv(), if !relay_closed => match r {
                    Some(p) => (p, false),
                    None => {
                        relay_closed = true;
                        continue;
                    }
                }
            };
            if from_tun_wg {
                rx_b.fetch_add(pkt.len() as u64, Ordering::Relaxed);
                if routing_mode == RoutingMode::Split {
                    if let Ok(mut m) = nat_w.lock() {
                        m.rewrite_inbound(&mut pkt);
                    }
                }
            }
            loop {
                let Ok(mut guard) = tun_async.writable().await else {
                    connected_w.store(false, Ordering::Relaxed);
                    return;
                };
                let r = guard.try_io(|inner| {
                    let fd = inner.get_ref().as_raw_fd();
                    let n = unsafe { libc::write(fd, pkt.as_ptr().cast(), pkt.len()) };
                    if n < 0 {
                        Err(io::Error::last_os_error())
                    } else {
                        Ok(n as usize)
                    }
                });
                match r {
                    Ok(Ok(_)) => break,
                    Ok(Err(e)) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Ok(Err(e)) => {
                        logs_w.log(format!("[TUN] write err: {e}"));
                        connected_w.store(false, Ordering::Relaxed);
                        return;
                    }
                    Err(_) => {}
                }
            }
        }
    });

    tokio::spawn(async move {
        let mut ticker = tokio::time::interval_at(
            tokio::time::Instant::now() + Duration::from_secs(5),
            Duration::from_secs(5),
        );
        loop {
            tokio::select! {
                _ = stop_rx_p.changed() => break,
                _ = ticker.tick() => {
                    let mut sample: Option<i64> = ping_udp_dns(ping_target).await;
                    if sample.is_none() {
                        for &port in &ping_ports {
                            let target = SocketAddr::new(ping_target.into(), port);
                            let t0 = Instant::now();
                            if matches!(
                                timeout(Duration::from_millis(1200), TcpStream::connect(target)).await,
                                Ok(Ok(_))
                            ) {
                                sample = Some(t0.elapsed().as_millis() as i64);
                                break;
                            }
                        }
                    }
                    ping_ms.store(sample.unwrap_or(-1), Ordering::Relaxed);
                }
            }
        }
    });

    Ok(())
}

#[derive(Serialize)]
pub(crate) struct StatusSnapshot {
    pub(crate) connected: bool,
    pub(crate) ping_ms: i64,
    pub(crate) rx_bytes: u64,
    pub(crate) tx_bytes: u64,
    pub(crate) fake_ips: usize,
    pub(crate) vpn_domains: usize,
    pub(crate) direct_domains: usize,
    pub(crate) smart_domains: usize,
    pub(crate) auto_domains: usize,
    pub(crate) sync_gen: u64,
    pub(crate) synced_subnets: Vec<String>,
    pub(crate) logs: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub(crate) endpoint: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub(crate) noise_mode: String,
}

pub(crate) fn start_inner(
    tun_fd: i32,
    raw_link: &str,
    ip_hint: &str,
    opts: TunnelOptions,
    autohostlist_enabled: bool,
    protect: ProtectFd,
) -> Result<TunnelHandle> {
    if tun_fd < 0 {
        return Err(anyhow!("invalid tun fd"));
    }
    let fd_valid = unsafe { libc::fcntl(tun_fd, libc::F_GETFD) } != -1;
    if !fd_valid {
        return Err(anyhow!("invalid tun fd: fcntl(F_GETFD) failed"));
    }
    let owned_fd = unsafe { OwnedFd::from_raw_fd(tun_fd) };
    let flags = unsafe { libc::fcntl(owned_fd.as_raw_fd(), libc::F_GETFL) };
    if flags >= 0 {
        unsafe {
            libc::fcntl(
                owned_fd.as_raw_fd(),
                libc::F_SETFL,
                flags | libc::O_NONBLOCK,
            )
        };
    }

    let profile = Profile::decode_link(raw_link).context("decode zguard:// link")?;
    let mode = match opts.transport_override.as_str() {
        "udp_wgobfs" => TransportMode::UdpWgobfs,
        "icmp_cgnat" => TransportMode::IcmpCgnat,
        _ => match profile.transport_kind() {
            Transport::UdpWgobfs => TransportMode::UdpWgobfs,
            Transport::IcmpCgnat => TransportMode::IcmpCgnat,
        },
    };
    let routing_mode = if opts.routing_mode == "full"
        || (opts.routing_mode.is_empty() && profile.routing.mode == "full")
    {
        RoutingMode::Full
    } else {
        RoutingMode::Split
    };
    // Прямой probe-релей имеет смысл только в Split-режиме с включённым автообучением.
    let auto_probe = autohostlist_enabled && routing_mode == RoutingMode::Split;

    let peer_ip: Ipv4Addr = ip_hint
        .trim()
        .parse()
        .ok()
        .or_else(|| profile.endpoint.parse().ok())
        .ok_or_else(|| anyhow!("cannot resolve endpoint '{}'", profile.endpoint))?;
    let peer_addr = SocketAddr::new(peer_ip.into(), profile.port);

    let client_secret = StaticSecret::from(decode_key(&profile.wg.client_priv)?);
    let server_pub = PublicKey::from(decode_key(&profile.wg.server_pub)?);
    let server_ip: Ipv4Addr = profile
        .wg
        .server_ip
        .parse()
        .unwrap_or(Ipv4Addr::new(10, 66, 66, 1));
    let vpn_dns_ip: Ipv4Addr = if !opts.vpn_dns.trim().is_empty() {
        opts.vpn_dns
            .trim()
            .parse()
            .unwrap_or(Ipv4Addr::new(1, 1, 1, 1))
    } else {
        profile
            .routing
            .vpn_dns
            .trim()
            .parse()
            .unwrap_or(Ipv4Addr::new(1, 1, 1, 1))
    };

    let attempt_gen = opts.attempt_gen;
    if is_attempt_cancelled(attempt_gen) {
        return Err(anyhow!("подключение отменено"));
    }

    let list_dir = list_dir_from(&opts.data_dir);
    let lists = Arc::new(ListStore::new(&list_dir).context("init ListStore")?);
    if is_attempt_cancelled(attempt_gen) {
        return Err(anyhow!("подключение отменено"));
    }
    if let Ok(mut w) = TUNNEL_STORE.write() {
        *w = Some(lists.clone());
    }
    let mut store_guard = TunnelStoreGuard {
        lists: lists.clone(),
        armed: true,
    };
    let custom_vpn = Arc::new(DomainSet::from_text(&opts.custom_vpn));
    let custom_direct = Arc::new(DomainSet::from_text(&opts.custom_direct));
    let smart_dns_target = Arc::new(opts.smart_dns.trim().to_string());
    let smart_resolver = SmartResolver::new().ok().map(Arc::new);

    let cached_subnets: Vec<String> = std::fs::read(list_dir.join("bundle-subnets.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let synced_subnets = Arc::new(RwLock::new(cached_subnets));

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .context("tokio runtime")?;

    let tun_mtu = profile.wg.mtu.clamp(1280, 1420);
    let logs = Arc::new(LogBuffer::new(300));
    logs.log(format!(
        "[Z-GUARD] старт {peer_addr} ({}) • режим={} • mtu={}",
        if mode == TransportMode::UdpWgobfs {
            "udp_wgobfs"
        } else {
            "icmp_cgnat"
        },
        if routing_mode == RoutingMode::Full {
            "Весь трафик"
        } else {
            "Умная"
        },
        tun_mtu
    ));

    let (stop, stop_rx_r) = watch::channel(false);
    let stop_rx_w = stop.subscribe();
    let stop_rx_p = stop.subscribe();
    let stop_rx_s = stop.subscribe();
    let mut stop_rx_sub = stop.subscribe();
    let stop_rx_probe = stop.subscribe();

    let connected = Arc::new(AtomicBool::new(false));
    let ping_ms = Arc::new(AtomicI64::new(-1));
    let rx_bytes = Arc::new(AtomicU64::new(0));
    let tx_bytes = Arc::new(AtomicU64::new(0));
    let nat = Arc::new(Mutex::new(FakeIpNat::new()));

    let connected_c = connected.clone();
    let ping_c = ping_ms.clone();
    let rx_c = rx_bytes.clone();
    let tx_c = tx_bytes.clone();
    let logs_c = logs.clone();
    let nat_l = nat.clone();
    let lists_l = lists.clone();
    let lists_s = lists.clone();
    let subnets_sub = synced_subnets.clone();
    let lists_url = profile.routing.lists_url.clone();
    let panel_port = extract_panel_port(&lists_url);
    let cloud_sync_enabled = opts.cloud_sync;
    let use_ai_cloud_sync = opts.use_ai_cloud_sync;

    let mut cancel_rx = subscribe_lifecycle_gen();
    let device = runtime.block_on(async move {
        let current_mode = mode;
        let mut active_pair: Option<ActiveDevicePair> = None;
        let failover_enabled = profile.failover;
        let alt_port = profile.alt_port;
        let primary_port = profile.port;

        let mut attempts: Vec<(TransportMode, u16)> = Vec::with_capacity(3);
        attempts.push((current_mode, primary_port));
        if failover_enabled {
            match current_mode {
                TransportMode::UdpWgobfs => {
                    if alt_port > 0 && alt_port != primary_port {
                        attempts.push((TransportMode::UdpWgobfs, alt_port));
                    }
                    attempts.push((TransportMode::IcmpCgnat, primary_port));
                }
                TransportMode::IcmpCgnat => {
                    attempts.push((TransportMode::UdpWgobfs, primary_port));
                    if alt_port > 0 && alt_port != primary_port {
                        attempts.push((TransportMode::UdpWgobfs, alt_port));
                    }
                }
            }
        }
        let attempt_count = attempts.len();

        for (attempt_idx, (try_mode, try_port)) in attempts.into_iter().enumerate() {
            if is_attempt_cancelled(attempt_gen) {
                logs_c.log("[WG] подключение отменено");
                return Err(anyhow!("подключение отменено"));
            }
            if attempt_idx > 0 {
                logs_c.log(format!(
                    "[WG] failover attempt {}: mode={:?} port={}",
                    attempt_idx + 1,
                    try_mode,
                    try_port
                ));
            }

            let try_peer = SocketAddr::new(peer_ip.into(), try_port);
            let try_factory = match ProtectedObfsFactory::new(
                try_mode,
                &profile.secret,
                try_peer,
                protect.clone(),
                profile.obfs_data,
            ) {
                Ok(f) => f,
                Err(e) => {
                    logs_c.log(format!(
                        "[WG] transport init error on {:?}:{} — {}",
                        try_mode, try_port, e
                    ));
                    continue;
                }
            };

            let (tun_tx, tun_rx, to_dev_tx, from_dev_rx) = new_tun_pair(tun_mtu);

            let mut attempt_peer = Peer::new(server_pub)
                .with_endpoint(try_peer)
                .with_allowed_ip("0.0.0.0/0".parse()?);
            attempt_peer.keepalive = Some(profile.wg.keepalive.max(1));

            let d = match DeviceBuilder::new()
                .with_udp(try_factory)
                .with_private_key(client_secret.clone())
                .with_peer(attempt_peer)
                .with_ip_pair(tun_tx, tun_rx)
                .build()
                .await
            {
                Ok(d) => d,
                Err(e) => {
                    logs_c.log(format!(
                        "[WG] gotatun build error on {:?}:{} — {}",
                        try_mode, try_port, e
                    ));
                    continue;
                }
            };

            let started = Instant::now();
            let hs = tokio::select! {
                biased;
                _ = wait_attempt_cancelled(&mut cancel_rx, attempt_gen) => {
                    let _ = timeout(Duration::from_millis(450), d.stop()).await;
                    logs_c.log("[WG] подключение отменено");
                    return Err(anyhow!("подключение отменено"));
                }
                r = timeout(Duration::from_secs(5), d.force_handshake(&server_pub)) => r,
            };
            match hs {
                Ok(Ok(())) => {
                    let rtt = started.elapsed().as_millis() as i64;
                    ping_c.store(rtt, Ordering::Relaxed);
                    logs_c.log(format!(
                        "[WG] handshake OK on {:?}:{} ({rtt} мс)",
                        try_mode, try_port
                    ));
                    active_pair = Some((d, to_dev_tx, from_dev_rx));
                    break;
                }
                Ok(Err(e)) => {
                    let _ = timeout(Duration::from_millis(450), d.stop()).await;
                    logs_c.log(format!(
                        "[WG] handshake error on {:?}:{} — {}",
                        try_mode, try_port, e
                    ));
                }
                Err(_) => {
                    let _ = timeout(Duration::from_millis(450), d.stop()).await;
                    logs_c.log(format!(
                        "[WG] handshake timeout on {:?}:{}",
                        try_mode, try_port
                    ));
                }
            }
        }

        let Some((dev, to_dev_tx, from_dev_rx)) = active_pair else {
            let err_msg = if attempt_count > 1 {
                format!(
                    "Тайм-аут handshake ({peer_addr}) после {attempt_count} попыток (UDP/ICMP) — проверьте сервер и сеть"
                )
            } else if mode == TransportMode::UdpWgobfs {
                format!(
                    "Тайм-аут UDP handshake ({peer_addr}) — проверьте UDP-порт или переключитесь на ICMP"
                )
            } else {
                format!("Тайм-аут ICMP handshake ({peer_addr}) — проверьте ICMP-доступность")
            };
            return Err(anyhow!(err_msg));
        };

        if is_attempt_cancelled(attempt_gen) {
            let _ = timeout(Duration::from_millis(450), dev.stop()).await;
            return Err(anyhow!("подключение отменено"));
        }

        if cloud_sync_enabled && !lists_url.trim().is_empty() {
            let sync = Arc::new(
                CloudSync::new(
                    lists_url.clone(),
                    list_dir.clone(),
                    lists_s.clone(),
                    logs_c.clone(),
                )
                .with_ai_sync(use_ai_cloud_sync),
            );
            tokio::spawn(sync.run(stop_rx_s));

            let list_dir_b = list_dir.clone();
            let logs_b = logs_c.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(3)).await;
                loop {
                    if let Ok(Some(sn)) = fetch_bundle_subnets(&lists_url).await {
                        let changed = subnets_sub
                            .read()
                            .map(|cur| *cur != sn)
                            .unwrap_or(true);
                        if changed
                            && write_atomic(
                                &list_dir_b.join("bundle-subnets.json"),
                                &serde_json::to_vec(&sn).unwrap_or_default(),
                            )
                            .is_ok()
                        {
                            if let Ok(mut w) = subnets_sub.write() {
                                *w = sn.clone();
                            }
                            logs_b.log(format!(
                                "[CLOUD SYNC] Подгружено подсетей с панели: {}",
                                sn.len()
                            ));
                        }
                    }
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_secs(45)) => {}
                        _ = stop_rx_sub.changed() => break,
                    }
                }
            });
        }

        let mut ping_ports = Vec::with_capacity(3);
        if let Some(p) = panel_port {
            ping_ports.push(p);
        }
        ping_ports.push(53);
        if panel_port.is_none() {
            ping_ports.push(8080);
        }
        ping_ports.dedup();
        spawn_tun_loops(TunLoopParams {
            owned_fd,
            tun_mtu,
            routing_mode,
            auto_probe,
            full_smart_only: false,
            vpn_dns_ip,
            ping_target: server_ip,
            ping_ports,
            to_dev_tx,
            from_dev_rx,
            lists: lists_l,
            custom_vpn,
            custom_direct,
            smart_dns_target,
            smart_resolver,
            nat: nat_l,
            protect,
            logs: logs_c,
            connected: connected_c.clone(),
            ping_ms: ping_c,
            rx_bytes: rx_c,
            tx_bytes: tx_c,
            stop_rx_r,
            stop_rx_w,
            stop_rx_p,
            stop_rx_probe,
        })?;

        connected_c.store(true, Ordering::Relaxed);
        Ok::<AndroidTunnelDevice, anyhow::Error>(AndroidTunnelDevice::Obfs(dev))
    })?;

    store_guard.armed = false;
    Ok(TunnelHandle {
        runtime: Some(runtime),
        device: Some(device),
        stop,
        connected,
        ping_ms,
        rx_bytes,
        tx_bytes,
        logs,
        lists,
        nat,
        synced_subnets,
        active_endpoint: Arc::new(RwLock::new(String::new())),
        active_noise: Arc::new(RwLock::new(String::new())),
    })
}

pub(crate) fn decode_key(b64: &str) -> Result<[u8; 32]> {
    let bytes = STANDARD.decode(b64.trim()).context("base64 key")?;
    bytes
        .try_into()
        .map_err(|_| anyhow!("key must be 32 bytes"))
}
