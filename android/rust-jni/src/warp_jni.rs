//! Android JNI bridge for autonomous Cloudflare WARP (`Z-Guard Easy`).
//!
//! Uses `zguard_core::warp` for registration, endpoint scanning, trace/speed
//! probes, and wraps the UDP socket with `VpnService.protect(fd)`.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use gotatun::device::{Device, DeviceBuilder, Peer};
use gotatun::packet::{Packet, PacketBufPool};
use gotatun::udp::{UdpRecv, UdpSend, UdpTransportFactory, UdpTransportFactoryParams};
use gotatun::x25519::{PublicKey, StaticSecret};
use jni::objects::{JClass, JObject, JString, JValue};
use jni::sys::{jboolean, jint, jlong, jstring};
use jni::JNIEnv;
use serde::Deserialize;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::{watch, Semaphore};
use tokio::time::timeout;
use zguard_core::dns::SmartResolver;
use zguard_core::lists::{DomainSet, ListStore};
use zguard_core::warp::scanner::{
    build_handshake_packet, fetch_warp_trace, probe_warp_download_mbps, sort_scan_results,
    WarpScanResult, SCAN_WARP_ENDPOINTS,
};
use zguard_core::warp::{candidate_endpoints, parse_warp_endpoint, register_warp, WarpProfile};
use zguard_core::{LogBuffer, RoutingMode};

use crate::dns::FakeIpNat;
use crate::transport::ProtectFd;
use crate::tunnel::{
    decode_key, new_tun_pair, spawn_tun_loops, AndroidTunRx, AndroidTunTx, AndroidTunnelDevice,
    TunLoopParams, TunnelHandle, TunnelStoreGuard,
};
use crate::{
    is_attempt_cancelled, jni_catch, list_dir_from, set_last_error, subscribe_lifecycle_gen,
    wait_attempt_cancelled, TUNNEL_STORE,
};

const WARP_RECV_BUF: usize = 65_535;
const WARP_SOCK_BUF_SIZES: &[usize] = &[4 * 1024 * 1024, 2 * 1024 * 1024, 1024 * 1024, 512 * 1024];
const MAX_WARP_FAILOVER_ATTEMPTS: usize = 8;
const WARP_HANDSHAKE_TIMEOUT: Duration = Duration::from_millis(3_000);
const WARP_STOP_TIMEOUT: Duration = Duration::from_millis(450);
const SCAN_SEMAPHORE_PERMITS: usize = 10;
const SCAN_PROBES_PER_ENDPOINT: u8 = 2;
const SCAN_PROBE_TIMEOUT: Duration = Duration::from_millis(1_100);

pub(crate) type WarpDevice = Device<(ProtectedWarpFactory, AndroidTunTx, AndroidTunRx)>;

#[derive(Clone)]
pub(crate) struct ProtectedWarpFactory {
    reserved: [u8; 3],
    use_reserved: bool,
    protect: ProtectFd,
}

impl ProtectedWarpFactory {
    fn new(reserved: [u8; 3], use_reserved: bool, protect: ProtectFd) -> Self {
        Self {
            reserved,
            use_reserved,
            protect,
        }
    }
}

fn configure_socket_buffers(sock: &Socket) {
    for &size in WARP_SOCK_BUF_SIZES {
        if sock.set_recv_buffer_size(size).is_ok() {
            break;
        }
    }
    for &size in WARP_SOCK_BUF_SIZES {
        if sock.set_send_buffer_size(size).is_ok() {
            break;
        }
    }
}

impl UdpTransportFactory for ProtectedWarpFactory {
    type Send = ProtectedWarpSend;
    type Recv = ProtectedWarpRecv;

    async fn bind(
        &mut self,
        params: &UdpTransportFactoryParams,
    ) -> io::Result<(Self::Send, Self::Recv)> {
        let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
        if params.port != 0 {
            let _ = sock.set_reuse_address(true);
        }
        configure_socket_buffers(&sock);
        let _ = sock.set_tos_v4(0x10);
        sock.set_nonblocking(true)?;
        sock.bind(&SocketAddr::from(([0, 0, 0, 0], params.port)).into())?;
        if !(self.protect)(sock.as_raw_fd()) {
            return Err(io::Error::other("VpnService.protect(warp_udp_fd) failed"));
        }
        let socket = Arc::new(UdpSocket::from_std(sock.into())?);
        Ok((
            ProtectedWarpSend {
                socket: socket.clone(),
                reserved: self.reserved,
                use_reserved: self.use_reserved,
            },
            ProtectedWarpRecv {
                socket,
                buf: vec![0u8; WARP_RECV_BUF],
            },
        ))
    }
}

#[derive(Clone)]
pub(crate) struct ProtectedWarpSend {
    socket: Arc<UdpSocket>,
    reserved: [u8; 3],
    use_reserved: bool,
}

impl ProtectedWarpSend {
    async fn try_or_blocking_send(&self, bytes: &[u8], destination: SocketAddr) -> io::Result<()> {
        match self.socket.try_send_to(bytes, destination) {
            Ok(_) => Ok(()),
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                self.socket.send_to(bytes, destination).await?;
                Ok(())
            }
            Err(e) => Err(e),
        }
    }
}

impl UdpSend for ProtectedWarpSend {
    type SendManyBuf = ();

    async fn send_to(&self, packet: Packet, destination: SocketAddr) -> io::Result<()> {
        let bytes = packet.as_ref();
        if self.use_reserved && self.reserved != [0, 0, 0] && bytes.len() >= 4 {
            if bytes.len() <= 2048 {
                let mut stack_buf = [0u8; 2048];
                let wire = &mut stack_buf[..bytes.len()];
                wire.copy_from_slice(bytes);
                wire[1..4].copy_from_slice(&self.reserved);
                return self.try_or_blocking_send(wire, destination).await;
            }
            let mut wire = bytes.to_vec();
            wire[1..4].copy_from_slice(&self.reserved);
            return self.try_or_blocking_send(&wire, destination).await;
        }
        self.try_or_blocking_send(bytes, destination).await
    }
}

pub(crate) struct ProtectedWarpRecv {
    socket: Arc<UdpSocket>,
    buf: Vec<u8>,
}

impl UdpRecv for ProtectedWarpRecv {
    type RecvManyBuf = ();

    async fn recv_from(&mut self, _pool: &mut PacketBufPool) -> io::Result<(Packet, SocketAddr)> {
        loop {
            let (length, source) = match self.socket.recv_from(&mut self.buf).await {
                Ok(pair) => pair,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::ConnectionReset
                            | io::ErrorKind::ConnectionAborted
                            | io::ErrorKind::ConnectionRefused
                            | io::ErrorKind::Interrupted
                            | io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                    ) =>
                {
                    continue;
                }
                Err(error) => return Err(error),
            };
            let bytes = &mut self.buf[..length];
            if length >= 4 {
                bytes[1] = 0;
                bytes[2] = 0;
                bytes[3] = 0;
            }
            return Ok((Packet::copy_from(bytes), source));
        }
    }
}

#[derive(Debug, Default, Deserialize)]
struct WarpTunnelOptions {
    #[serde(default)]
    routing_mode: String,
    #[serde(default)]
    endpoint_override: String,
    #[serde(default = "default_warp_mtu")]
    mtu: u16,
    #[serde(default = "default_true")]
    use_reserved: bool,
    #[serde(default)]
    vpn_dns: String,
    #[serde(default)]
    smart_dns: String,
    #[serde(default = "default_true")]
    smart_dns_enabled: bool,
    #[serde(default)]
    custom_vpn: String,
    #[serde(default)]
    custom_direct: String,
    #[serde(default)]
    data_dir: String,
    #[serde(default)]
    attempt_gen: u64,
    #[serde(default)]
    resolved_hosts: std::collections::HashMap<String, String>,
}

fn default_warp_mtu() -> u16 {
    1280
}

fn default_true() -> bool {
    true
}

fn make_protect_cb(env: &mut JNIEnv, vpn_service: &JObject) -> Result<Option<ProtectFd>> {
    if vpn_service.is_null() {
        return Ok(None);
    }
    let jvm = Arc::new(env.get_java_vm().context("JavaVM")?);
    let global_svc = Arc::new(env.new_global_ref(vpn_service).context("GlobalRef")?);
    Ok(Some(Arc::new(move |fd: i32| -> bool {
        if fd < 0 {
            return false;
        }
        let Ok(mut env) = jvm.attach_current_thread() else {
            return false;
        };
        match env.call_method(global_svc.as_obj(), "protect", "(I)Z", &[JValue::Int(fd)]) {
            Ok(v) => v.z().unwrap_or(false),
            Err(_) => {
                let _ = env.exception_clear();
                false
            }
        }
    })))
}

fn json_string(env: JNIEnv, value: String) -> jstring {
    env.new_string(value)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

fn err_json(msg: impl Into<String>) -> String {
    serde_json::json!({ "ok": false, "error": msg.into() }).to_string()
}

fn build_short_runtime() -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .context("tokio runtime")
}

async fn resolve_ipv4(host: &str, port: u16) -> Result<Ipv4Addr> {
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Ok(ip);
    }
    let addrs = timeout(
        Duration::from_secs(3),
        tokio::net::lookup_host((host, port)),
    )
    .await
    .map_err(|_| anyhow!("DNS timeout for {host}"))?
    .with_context(|| format!("resolve {host}:{port}"))?;
    addrs
        .into_iter()
        .find_map(|a| match a.ip() {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(_) => None,
        })
        .ok_or_else(|| anyhow!("no IPv4 address for {host}"))
}

async fn scan_warp_endpoints_protected(
    profile: &WarpProfile,
    use_reserved: bool,
    max_results: usize,
    protect: Option<ProtectFd>,
) -> Result<Vec<WarpScanResult>> {
    let private_bytes: [u8; 32] = STANDARD
        .decode(profile.private_key.trim())
        .context("decode private_key")?
        .try_into()
        .map_err(|_| anyhow!("private_key must be 32 bytes"))?;
    let peer_bytes: [u8; 32] = STANDARD
        .decode(profile.peer_public_key.trim())
        .context("decode peer_public_key")?
        .try_into()
        .map_err(|_| anyhow!("peer_public_key must be 32 bytes"))?;
    let reserved = profile.reserved;

    let semaphore = Arc::new(Semaphore::new(SCAN_SEMAPHORE_PERMITS));
    let mut handles = Vec::with_capacity(SCAN_WARP_ENDPOINTS.len());

    for &endpoint in SCAN_WARP_ENDPOINTS {
        let permit = semaphore.clone().acquire_owned().await?;
        let ep = endpoint.to_string();
        let prot = protect.clone();
        handles.push(tokio::spawn(async move {
            let _permit = permit;
            let Ok((host, port)) = parse_warp_endpoint(&ep) else {
                return None;
            };
            let Ok(ip) = resolve_ipv4(&host, port).await else {
                return None;
            };
            let target = SocketAddr::new(IpAddr::V4(ip), port);

            let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).ok()?;
            sock.set_nonblocking(true).ok()?;
            sock.bind(&SocketAddr::from(([0, 0, 0, 0], 0)).into())
                .ok()?;
            if let Some(ref p) = prot {
                if !p(sock.as_raw_fd()) {
                    return None;
                }
            }
            let udp = UdpSocket::from_std(sock.into()).ok()?;

            let mut ok_count = 0u8;
            let mut rtt_total = 0u64;
            let mut buf = [0u8; 1500];
            for _ in 0..SCAN_PROBES_PER_ENDPOINT {
                let pkt = build_handshake_packet(private_bytes, peer_bytes, reserved, use_reserved)
                    .ok()?;
                let started = Instant::now();
                if udp.send_to(&pkt, target).await.is_err() {
                    continue;
                }
                if let Ok(Ok((n, _))) = timeout(SCAN_PROBE_TIMEOUT, udp.recv_from(&mut buf)).await {
                    if n >= 92 && buf[0] == 2 {
                        ok_count = ok_count.saturating_add(1);
                        rtt_total = rtt_total.saturating_add(started.elapsed().as_millis() as u64);
                    }
                }
            }
            if ok_count == 0 {
                return None;
            }
            Some(WarpScanResult {
                endpoint: ep,
                rtt_ms: rtt_total / u64::from(ok_count),
                ok_count,
                total_probes: SCAN_PROBES_PER_ENDPOINT,
            })
        }));
    }

    let mut results = Vec::new();
    for handle in handles {
        if let Ok(Some(item)) = handle.await {
            results.push(item);
        }
    }
    let mut sorted = sort_scan_results(results);
    sorted.truncate(max_results.max(1));
    Ok(sorted)
}

fn start_warp_inner(
    tun_fd: i32,
    profile_json: &str,
    opts: WarpTunnelOptions,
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

    let profile: WarpProfile =
        serde_json::from_str(profile_json).context("parse WARP profile JSON")?;
    let routing_mode = if opts.routing_mode == "full" {
        RoutingMode::Full
    } else {
        RoutingMode::Split
    };
    let tun_mtu = if opts.mtu == 0 {
        1280
    } else {
        opts.mtu.clamp(1280, 1420)
    };
    let vpn_dns_ip: Ipv4Addr = opts
        .vpn_dns
        .trim()
        .parse()
        .unwrap_or(Ipv4Addr::new(1, 1, 1, 1));
    let smart_target_str = if opts.smart_dns_enabled {
        opts.smart_dns.trim().to_string()
    } else {
        String::new()
    };
    let full_smart_only = routing_mode == RoutingMode::Full && !smart_target_str.is_empty();
    let auto_probe = autohostlist_enabled && routing_mode == RoutingMode::Split;

    let client_secret = StaticSecret::from(decode_key(&profile.private_key)?);
    let server_pub = PublicKey::from(decode_key(&profile.peer_public_key)?);

    let attempt_gen = opts.attempt_gen;
    if is_attempt_cancelled(attempt_gen) {
        return Err(anyhow!("подключение отменено"));
    }

    let override_ep = {
        let trimmed = opts.endpoint_override.trim();
        (!trimmed.is_empty()).then_some(trimmed)
    };
    let mut all_candidates: Vec<String> = candidate_endpoints(&profile, override_ep);
    // Keep same-prefix endpoints (e.g. 188.114.*) right after a user-chosen override so
    // ISP blocks on 162.159.* do not crowd out working 188.114.* fallbacks.
    if let Some(ov) = override_ep {
        if let Some(prefix) = ov.split_once('.').and_then(|(a, rest)| {
            let (b, _) = rest.split_once('.')?;
            (a.parse::<u8>().is_ok() && b.parse::<u8>().is_ok()).then(|| format!("{a}.{b}."))
        }) {
            let mut preferred = Vec::new();
            let mut others = Vec::new();
            for ep in all_candidates {
                if ep == ov || ep.starts_with(&prefix) {
                    preferred.push(ep);
                } else {
                    others.push(ep);
                }
            }
            preferred.extend(others);
            all_candidates = preferred;
        }
    }
    let candidates: Vec<String> = all_candidates
        .into_iter()
        .take(MAX_WARP_FAILOVER_ATTEMPTS)
        .collect();
    let primary_ep = candidates.first().cloned().unwrap_or_default();
    let resolved_hosts = opts.resolved_hosts;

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
    let smart_dns_target = Arc::new(smart_target_str);
    let smart_resolver = SmartResolver::new().ok().map(Arc::new);
    let synced_subnets = Arc::new(RwLock::new(Vec::new()));

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .context("tokio runtime")?;

    let logs = Arc::new(LogBuffer::new(300));
    logs.log(format!(
        "[WARP] старт • режим={} • mtu={} • reserved={} • smart={}",
        if routing_mode == RoutingMode::Full {
            "Весь трафик"
        } else {
            "Умная"
        },
        tun_mtu,
        opts.use_reserved,
        if smart_dns_target.is_empty() {
            "off"
        } else {
            smart_dns_target.as_str()
        }
    ));

    let (stop, stop_rx_r) = watch::channel(false);
    let stop_rx_w = stop.subscribe();
    let stop_rx_p = stop.subscribe();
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
    let lists_l = lists.clone();
    let nat_l = nat.clone();
    let reserved = profile.reserved;
    let use_reserved = opts.use_reserved;

    let mut cancel_rx = subscribe_lifecycle_gen();
    let device = runtime.block_on(async move {
        let mut active = None;
        let mut first_err: Option<anyhow::Error> = None;
        for ep in &candidates {
            if is_attempt_cancelled(attempt_gen) {
                logs_c.log("[WARP] подключение отменено");
                return Err(anyhow!("подключение отменено"));
            }
            let (host, port) = match parse_warp_endpoint(ep) {
                Ok(p) => p,
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(anyhow!("{e}"));
                    }
                    continue;
                }
            };
            let peer_ip = if let Ok(ip) = host.parse::<Ipv4Addr>() {
                ip
            } else if let Some(ip) = resolved_hosts
                .get(&host)
                .and_then(|raw| raw.parse::<Ipv4Addr>().ok())
            {
                ip
            } else {
                let res = tokio::select! {
                    biased;
                    _ = wait_attempt_cancelled(&mut cancel_rx, attempt_gen) => {
                        logs_c.log("[WARP] подключение отменено");
                        return Err(anyhow!("подключение отменено"));
                    }
                    r = resolve_ipv4(&host, port) => r,
                };
                match res {
                    Ok(ip) => ip,
                    Err(e) => {
                        logs_c.log(format!("[WARP] resolve {ep} failed: {e:#}"));
                        if first_err.is_none() {
                            first_err = Some(e);
                        }
                        continue;
                    }
                }
            };
            if is_attempt_cancelled(attempt_gen) {
                logs_c.log("[WARP] подключение отменено");
                return Err(anyhow!("подключение отменено"));
            }
            let peer_addr = SocketAddr::new(IpAddr::V4(peer_ip), port);
            logs_c.log(format!("[WARP] trying {host}:{port} ({peer_addr})"));

            let factory = ProtectedWarpFactory::new(reserved, use_reserved, protect.clone());
            let (tun_tx, tun_rx, to_dev_tx, from_dev_rx) = new_tun_pair(tun_mtu);
            let mut peer = Peer::new(server_pub)
                .with_endpoint(peer_addr)
                .with_allowed_ip("0.0.0.0/0".parse()?);
            peer.keepalive = Some(25);

            let d = match DeviceBuilder::new()
                .with_udp(factory)
                .with_private_key(client_secret.clone())
                .with_peer(peer)
                .with_ip_pair(tun_tx, tun_rx)
                .build()
                .await
            {
                Ok(dev) => dev,
                Err(e) => {
                    logs_c.log(format!("[WARP] build error {ep}: {e}"));
                    if first_err.is_none() {
                        first_err = Some(anyhow!("{e}"));
                    }
                    continue;
                }
            };

            let started = Instant::now();
            let hs = tokio::select! {
                biased;
                _ = wait_attempt_cancelled(&mut cancel_rx, attempt_gen) => {
                    let _ = timeout(WARP_STOP_TIMEOUT, d.stop()).await;
                    logs_c.log("[WARP] подключение отменено");
                    return Err(anyhow!("подключение отменено"));
                }
                r = timeout(WARP_HANDSHAKE_TIMEOUT, d.force_handshake(&server_pub)) => r,
            };
            match hs {
                Ok(Ok(())) => {
                    let rtt = started.elapsed().as_millis() as i64;
                    ping_c.store(rtt, Ordering::Relaxed);
                    logs_c.log(format!("[WARP] handshake OK {ep} ({rtt} мс)"));
                    active = Some((d, to_dev_tx, from_dev_rx));
                    break;
                }
                Ok(Err(e)) => {
                    let _ = timeout(WARP_STOP_TIMEOUT, d.stop()).await;
                    logs_c.log(format!("[WARP] handshake error {ep}: {e}"));
                    if first_err.is_none() {
                        first_err = Some(anyhow!("{e}"));
                    }
                }
                Err(_) => {
                    let _ = timeout(WARP_STOP_TIMEOUT, d.stop()).await;
                    logs_c.log(format!("[WARP] handshake timeout {ep}"));
                    if first_err.is_none() {
                        first_err = Some(anyhow!("handshake timeout on {ep}"));
                    }
                }
            }
        }

        let Some((dev, to_dev_tx, from_dev_rx)) = active else {
            let msg = if !primary_ep.is_empty() && first_err.is_some() {
                format!("WARP timeout: {primary_ep}")
            } else {
                first_err.map(|e| format!("{e:#}")).unwrap_or_else(|| {
                    "Не удалось подключиться к Cloudflare WARP — попробуйте «Проверка WARP»"
                        .to_string()
                })
            };
            return Err(anyhow!(msg));
        };

        if is_attempt_cancelled(attempt_gen) {
            let _ = timeout(WARP_STOP_TIMEOUT, dev.stop()).await;
            return Err(anyhow!("подключение отменено"));
        }

        spawn_tun_loops(TunLoopParams {
            owned_fd,
            tun_mtu,
            routing_mode,
            auto_probe,
            full_smart_only,
            vpn_dns_ip,
            ping_target: vpn_dns_ip,
            ping_ports: vec![443, 53],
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
        Ok::<AndroidTunnelDevice, anyhow::Error>(AndroidTunnelDevice::Warp(dev))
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
    })
}

#[no_mangle]
pub extern "system" fn Java_ru_zguard_app_ZGuardNative_warpRegister(
    env: JNIEnv,
    _class: JClass,
) -> jstring {
    jni_catch(std::ptr::null_mut(), move || {
        let out = match build_short_runtime() {
            Ok(rt) => match rt.block_on(register_warp()) {
                Ok(profile) => serde_json::json!({ "ok": true, "profile": profile }).to_string(),
                Err(e) => err_json(format!("{e:#}")),
            },
            Err(e) => err_json(format!("{e:#}")),
        };
        json_string(env, out)
    })
}

#[no_mangle]
pub extern "system" fn Java_ru_zguard_app_ZGuardNative_validateWarpProfile(
    mut env: JNIEnv,
    _class: JClass,
    profile_json: JString,
) -> jstring {
    jni_catch(std::ptr::null_mut(), move || {
        let raw: String = match env.get_string(&profile_json) {
            Ok(s) => s.into(),
            Err(e) => return json_string(env, err_json(e.to_string())),
        };
        let out = match serde_json::from_str::<WarpProfile>(&raw) {
            Ok(p) => {
                if decode_key(&p.private_key).is_err() || decode_key(&p.peer_public_key).is_err() {
                    err_json("Некорректные X25519 ключи в WARP профиле")
                } else {
                    serde_json::json!({ "ok": true, "profile": p }).to_string()
                }
            }
            Err(e) => err_json(format!("Некорректный JSON WARP профиля: {e}")),
        };
        json_string(env, out)
    })
}

#[no_mangle]
pub extern "system" fn Java_ru_zguard_app_ZGuardNative_warpScan(
    mut env: JNIEnv,
    _class: JClass,
    vpn_service: JObject,
    profile_json: JString,
    use_reserved: jboolean,
) -> jstring {
    jni_catch(std::ptr::null_mut(), move || {
        let raw: String = match env.get_string(&profile_json) {
            Ok(s) => s.into(),
            Err(e) => return json_string(env, err_json(e.to_string())),
        };
        let protect = match make_protect_cb(&mut env, &vpn_service) {
            Ok(p) => p,
            Err(e) => return json_string(env, err_json(format!("{e:#}"))),
        };
        let profile: WarpProfile = match serde_json::from_str(&raw) {
            Ok(p) => p,
            Err(e) => return json_string(env, err_json(format!("bad profile JSON: {e}"))),
        };
        let out = match build_short_runtime() {
            Ok(rt) => match rt.block_on(scan_warp_endpoints_protected(
                &profile,
                use_reserved != 0,
                8,
                protect,
            )) {
                Ok(results) => serde_json::json!({ "ok": true, "results": results }).to_string(),
                Err(e) => err_json(format!("{e:#}")),
            },
            Err(e) => err_json(format!("{e:#}")),
        };
        json_string(env, out)
    })
}

#[no_mangle]
pub extern "system" fn Java_ru_zguard_app_ZGuardNative_warpTrace(
    env: JNIEnv,
    _class: JClass,
) -> jstring {
    jni_catch(std::ptr::null_mut(), move || {
        let out = match build_short_runtime() {
            Ok(rt) => match rt.block_on(fetch_warp_trace()) {
                Ok(info) => serde_json::json!({
                    "ok": true,
                    "ip": info.ip,
                    "loc": info.loc,
                    "colo": info.colo,
                    "warp_status": info.warp_status,
                    "rtt_ms": info.rtt_ms,
                })
                .to_string(),
                Err(e) => err_json(format!("{e:#}")),
            },
            Err(e) => err_json(format!("{e:#}")),
        };
        json_string(env, out)
    })
}

#[no_mangle]
pub extern "system" fn Java_ru_zguard_app_ZGuardNative_warpSpeed(
    env: JNIEnv,
    _class: JClass,
) -> jstring {
    jni_catch(std::ptr::null_mut(), move || {
        let out = match build_short_runtime() {
            Ok(rt) => match rt.block_on(probe_warp_download_mbps()) {
                Ok((mbps, ttfb_ms)) => serde_json::json!({
                    "ok": true,
                    "mbps": mbps,
                    "ttfb_ms": ttfb_ms,
                })
                .to_string(),
                Err(e) => err_json(format!("{e:#}")),
            },
            Err(e) => err_json(format!("{e:#}")),
        };
        json_string(env, out)
    })
}

#[no_mangle]
pub extern "system" fn Java_ru_zguard_app_ZGuardNative_startWarpTunnel(
    mut env: JNIEnv,
    _class: JClass,
    vpn_service: JObject,
    tun_fd: jint,
    profile_json: JString,
    options_json: JString,
    autohostlist_enabled: jboolean,
) -> jlong {
    jni_catch(0, move || {
        set_last_error("");
        let close_raw = |fd: jint| {
            if fd >= 0 {
                unsafe {
                    libc::close(fd);
                }
            }
        };
        let profile_raw: String = match env.get_string(&profile_json) {
            Ok(s) => s.into(),
            Err(e) => {
                close_raw(tun_fd);
                set_last_error(format!("bad profile_json: {e}"));
                return 0;
            }
        };
        let opts_raw: String = env
            .get_string(&options_json)
            .map(Into::into)
            .unwrap_or_default();
        let opts: WarpTunnelOptions = serde_json::from_str(&opts_raw).unwrap_or_default();

        let protect = match make_protect_cb(&mut env, &vpn_service) {
            Ok(Some(p)) => p,
            Ok(None) => {
                close_raw(tun_fd);
                set_last_error("vpnService is null");
                return 0;
            }
            Err(e) => {
                close_raw(tun_fd);
                set_last_error(format!("{e:#}"));
                return 0;
            }
        };

        match start_warp_inner(
            tun_fd,
            &profile_raw,
            opts,
            autohostlist_enabled != 0,
            protect,
        ) {
            Ok(handle) => Box::into_raw(Box::new(handle)) as jlong,
            Err(e) => {
                set_last_error(format!("{e:#}"));
                0
            }
        }
    })
}
