//! Android JNI bridge for autonomous Cloudflare WARP (`Z-Guard Easy`).
//!
//! Uses `zguard_core::warp` for registration, endpoint scanning, trace/speed
//! probes, and wraps the UDP socket with `VpnService.protect(fd)`.

use std::collections::HashSet;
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
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinSet;
use tokio::time::timeout;
use zguard_core::dns::SmartResolver;
use zguard_core::lists::{DomainSet, ListStore};
use zguard_core::warp::scanner::{
    build_handshake_packet, fetch_warp_trace, probe_warp_download_mbps,
};
use zguard_core::warp::{parse_warp_endpoint, register_warp, WarpProfile};
use zguard_core::{LogBuffer, RoutingMode};

use crate::dns::FakeIpNat;
use crate::transport::ProtectFd;
use crate::tunnel::{
    decode_key, new_tun_pair, spawn_tun_loops, AndroidTunRx, AndroidTunTx, AndroidTunnelDevice,
    TunLoopParams, TunnelHandle, TunnelStoreGuard,
};
use crate::warp_noise::{
    build_scan_endpoint_pool, sample_extra_endpoints, send_noise_burst, WarpNoiseMode,
    EXTENDED_WARP_ENDPOINTS,
};
use crate::{
    is_attempt_cancelled, jni_catch, list_dir_from, set_last_error, subscribe_lifecycle_gen,
    wait_attempt_cancelled, TUNNEL_STORE,
};

const WARP_RECV_BUF: usize = 65_535;
const WARP_SOCK_BUF_SIZES: &[usize] = &[4 * 1024 * 1024, 2 * 1024 * 1024, 1024 * 1024, 512 * 1024];
const WARP_PREPROBE_BATCH: usize = 6;
const WARP_PREPROBE_TIMEOUT: Duration = Duration::from_millis(1_600);
const WARP_MAX_DEVICE_ATTEMPTS: usize = 4;
const WARP_HANDSHAKE_TIMEOUT: Duration = Duration::from_millis(3_800);
const WARP_FALLBACK_HS_TIMEOUT: Duration = Duration::from_millis(2_800);
const WARP_STOP_TIMEOUT: Duration = Duration::from_millis(450);
const NOISE_BURST_COOLDOWN_MS: u64 = 900;
const SCAN_SEMAPHORE_PERMITS: usize = 12;
const SCAN_PROBES_PER_ENDPOINT: u8 = 2;
const SCAN_PROBE_TIMEOUT: Duration = Duration::from_millis(1_150);
const SCAN_DETECT_TIMEOUT: Duration = Duration::from_millis(1_250);
const SCAN_MAX_POOL: usize = 42;

pub(crate) type WarpDevice = Device<(ProtectedWarpFactory, AndroidTunTx, AndroidTunRx)>;

#[derive(Debug, Clone, Serialize)]
struct WarpScanItem {
    endpoint: String,
    rtt_ms: u64,
    ok_count: u8,
    total_probes: u8,
    noise_mode: String,
}

#[derive(Clone)]
pub(crate) struct ProtectedWarpFactory {
    reserved: [u8; 3],
    use_reserved: bool,
    noise_mode: WarpNoiseMode,
    origin: Instant,
    last_noise_ms: Arc<AtomicU64>,
    protect: ProtectFd,
}

impl ProtectedWarpFactory {
    fn new(
        reserved: [u8; 3],
        use_reserved: bool,
        noise_mode: WarpNoiseMode,
        protect: ProtectFd,
    ) -> Self {
        Self {
            reserved,
            use_reserved,
            noise_mode,
            origin: Instant::now(),
            last_noise_ms: Arc::new(AtomicU64::new(0)),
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
                noise_mode: self.noise_mode,
                origin: self.origin,
                last_noise_ms: self.last_noise_ms.clone(),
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
    noise_mode: WarpNoiseMode,
    origin: Instant,
    last_noise_ms: Arc<AtomicU64>,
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

    async fn maybe_send_noise_before_handshake(&self, bytes: &[u8], destination: SocketAddr) {
        if self.noise_mode == WarpNoiseMode::Off || bytes.len() != 148 || bytes[0] != 1 {
            return;
        }
        let now_ms = self.origin.elapsed().as_millis() as u64 + 1;
        let prev = self.last_noise_ms.load(Ordering::Acquire);
        if prev != 0 && now_ms.saturating_sub(prev) < NOISE_BURST_COOLDOWN_MS {
            return;
        }
        if self
            .last_noise_ms
            .compare_exchange(prev, now_ms, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            send_noise_burst(&self.socket, destination, self.noise_mode).await;
        }
    }
}

impl UdpSend for ProtectedWarpSend {
    type SendManyBuf = ();

    async fn send_to(&self, packet: Packet, destination: SocketAddr) -> io::Result<()> {
        let bytes = packet.as_ref();
        // Camouflage every WireGuard HandshakeInit (initial connect AND 2-3 min rekeys).
        self.maybe_send_noise_before_handshake(bytes, destination)
            .await;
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
    noise_mode: String,
    #[serde(default)]
    preferred_noise: String,
    #[serde(default)]
    saved_endpoints: Vec<String>,
    #[serde(default)]
    exclude_endpoints: Vec<String>,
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

fn endpoint_prefix16(ep: &str) -> Option<String> {
    let (a, rest) = ep.split_once('.')?;
    let (b, _) = rest.split_once('.')?;
    (a.parse::<u8>().is_ok() && b.parse::<u8>().is_ok()).then(|| format!("{a}.{b}."))
}

fn interleave_extended_endpoints(prefer_162_first: bool) -> Vec<String> {
    let mut a = Vec::new();
    let mut b = Vec::new();
    for &ep in EXTENDED_WARP_ENDPOINTS {
        if ep.starts_with("188.114.") {
            a.push(ep.to_string());
        } else {
            b.push(ep.to_string());
        }
    }
    let (first, second) = if prefer_162_first { (b, a) } else { (a, b) };
    let mut out = Vec::with_capacity(first.len() + second.len());
    let max_len = first.len().max(second.len());
    for i in 0..max_len {
        if let Some(ep) = first.get(i) {
            out.push(ep.clone());
        }
        if let Some(ep) = second.get(i) {
            out.push(ep.clone());
        }
    }
    out
}

fn build_warp_connect_candidates(
    profile: &WarpProfile,
    override_ep: Option<&str>,
    saved_endpoints: &[String],
    exclude_endpoints: &[String],
) -> Vec<String> {
    let excluded: HashSet<String> = exclude_endpoints
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let prefer_162_first = exclude_endpoints
        .first()
        .is_some_and(|ep| ep.trim().starts_with("188.114."));

    let mut seen = HashSet::new();
    let mut primary = Vec::new();
    let mut tail_excluded = Vec::new();

    let mut push = |raw: &str| {
        let ep = raw.trim();
        if ep.is_empty() || parse_warp_endpoint(ep).is_err() {
            return;
        }
        if !seen.insert(ep.to_string()) {
            return;
        }
        if excluded.contains(ep) {
            tail_excluded.push(ep.to_string());
        } else {
            primary.push(ep.to_string());
        }
    };

    if let Some(ov) = override_ep {
        push(ov);
    }
    for ep in saved_endpoints {
        push(ep);
    }
    push(&profile.endpoint);

    let interleaved = interleave_extended_endpoints(prefer_162_first);
    for ep in &interleaved {
        push(ep);
    }
    drop(push);
    for ep in sample_extra_endpoints(&seen, 6) {
        if excluded.contains(&ep) {
            tail_excluded.push(ep);
        } else {
            primary.push(ep);
        }
    }

    // If user explicitly picked an override (and we are not rotating away from a dead endpoint),
    // keep one alternate from the same /16 close while preserving subnet diversity right behind it.
    if excluded.is_empty() {
        if let Some(ov) = override_ep.map(str::trim).filter(|s| !s.is_empty()) {
            if let Some(prefix) = endpoint_prefix16(ov) {
                let mut reordered = Vec::with_capacity(primary.len());
                let mut same_pref = Vec::new();
                let mut other_pref = Vec::new();
                for ep in primary {
                    if ep == ov {
                        reordered.push(ep);
                    } else if ep.starts_with(&prefix) {
                        same_pref.push(ep);
                    } else {
                        other_pref.push(ep);
                    }
                }
                if let Some(one_same) = same_pref.first().cloned() {
                    reordered.push(one_same);
                    for ep in other_pref.into_iter().take(4) {
                        reordered.push(ep);
                    }
                    reordered.extend(same_pref.into_iter().skip(1));
                } else {
                    reordered.extend(other_pref);
                }
                primary = reordered;
            }
        }
    }

    primary.extend(tail_excluded);
    primary
}

fn bind_protected_udp(protect: &Option<ProtectFd>) -> Option<UdpSocket> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).ok()?;
    sock.set_nonblocking(true).ok()?;
    sock.bind(&SocketAddr::from(([0, 0, 0, 0], 0)).into())
        .ok()?;
    if let Some(ref p) = protect {
        if !p(sock.as_raw_fd()) {
            return None;
        }
    }
    UdpSocket::from_std(sock.into()).ok()
}

#[derive(Clone, Copy)]
struct WarpProbeKeys {
    private_bytes: [u8; 32],
    peer_bytes: [u8; 32],
    reserved: [u8; 3],
    use_reserved: bool,
}

async fn probe_endpoint_once(
    udp: &UdpSocket,
    target: SocketAddr,
    keys: WarpProbeKeys,
    noise_mode: WarpNoiseMode,
    probe_timeout: Duration,
) -> Option<u64> {
    if noise_mode != WarpNoiseMode::Off {
        send_noise_burst(udp, target, noise_mode).await;
    }
    let pkt = build_handshake_packet(
        keys.private_bytes,
        keys.peer_bytes,
        keys.reserved,
        keys.use_reserved,
    )
    .ok()?;
    let started = Instant::now();
    if udp.send_to(&pkt, target).await.is_err() {
        return None;
    }
    let mut buf = [0u8; 1500];
    match timeout(probe_timeout, udp.recv_from(&mut buf)).await {
        Ok(Ok((n, _))) if n >= 92 && buf[0] == 2 => Some(started.elapsed().as_millis() as u64),
        _ => None,
    }
}

async fn resolve_endpoint_cached(
    ep: &str,
    resolved_hosts: &std::collections::HashMap<String, String>,
) -> Option<SocketAddr> {
    let (host, port) = parse_warp_endpoint(ep).ok()?;
    let ip = if let Ok(ip) = host.parse::<Ipv4Addr>() {
        ip
    } else if let Some(ip) = resolved_hosts
        .get(&host)
        .and_then(|raw| raw.parse::<Ipv4Addr>().ok())
    {
        ip
    } else {
        resolve_ipv4(&host, port).await.ok()?
    };
    Some(SocketAddr::new(IpAddr::V4(ip), port))
}

struct PreProbeHit {
    endpoint: String,
    noise_mode: WarpNoiseMode,
    rtt_ms: u64,
}

struct PreProbeArgs<'a> {
    candidates: &'a [String],
    noise_order: &'a [WarpNoiseMode],
    keys: WarpProbeKeys,
    resolved_hosts: &'a std::collections::HashMap<String, String>,
    protect: &'a ProtectFd,
    attempt_gen: u64,
    logs: &'a LogBuffer,
}

async fn pre_probe_best_warp(
    args: PreProbeArgs<'_>,
    cancel_rx: &mut watch::Receiver<u64>,
) -> Result<Option<PreProbeHit>> {
    if args.candidates.is_empty() {
        return Ok(None);
    }
    for (round_idx, &mode) in args.noise_order.iter().enumerate() {
        if is_attempt_cancelled(args.attempt_gen) {
            return Err(anyhow!("подключение отменено"));
        }
        // Keep the top candidates in every round, rotating in 2 fresh endpoints on fallback rounds.
        let mut batch: Vec<String> = args
            .candidates
            .iter()
            .take(WARP_PREPROBE_BATCH)
            .cloned()
            .collect();
        if round_idx > 0 && args.candidates.len() > WARP_PREPROBE_BATCH {
            let offset = WARP_PREPROBE_BATCH + ((round_idx - 1) * 2);
            for slot in 0..2 {
                if let Some(extra) = args.candidates.get(offset + slot) {
                    if let Some(dst) = batch.get_mut(WARP_PREPROBE_BATCH - 1 - slot) {
                        *dst = extra.clone();
                    }
                }
            }
        }
        args.logs.log(format!(
            "[WARP] pre-probe noise={} ({} endpoints)",
            mode.as_str(),
            batch.len()
        ));

        let mut join_set = JoinSet::new();
        for ep in batch {
            let prot = Some(args.protect.clone());
            let cached = args.resolved_hosts.clone();
            let keys = args.keys;
            join_set.spawn(async move {
                let target = resolve_endpoint_cached(&ep, &cached).await?;
                let udp = bind_protected_udp(&prot)?;
                let rtt =
                    probe_endpoint_once(&udp, target, keys, mode, WARP_PREPROBE_TIMEOUT).await?;
                Some(PreProbeHit {
                    endpoint: ep,
                    noise_mode: mode,
                    rtt_ms: rtt,
                })
            });
        }

        loop {
            tokio::select! {
                biased;
                _ = wait_attempt_cancelled(cancel_rx, args.attempt_gen) => {
                    join_set.abort_all();
                    return Err(anyhow!("подключение отменено"));
                }
                next = join_set.join_next() => match next {
                    Some(Ok(Some(hit))) => {
                        join_set.abort_all();
                        return Ok(Some(hit));
                    }
                    Some(_) => continue,
                    None => break,
                }
            }
        }
    }
    Ok(None)
}

async fn detect_scan_noise_mode(
    pool: &[String],
    requested: WarpNoiseMode,
    keys: WarpProbeKeys,
    protect: &Option<ProtectFd>,
) -> Option<WarpNoiseMode> {
    if requested != WarpNoiseMode::Auto {
        return Some(requested);
    }
    let sample: Vec<String> = pool.iter().take(6).cloned().collect();
    for mode in WarpNoiseMode::Auto.probe_order(None) {
        let mut join_set = JoinSet::new();
        for ep in &sample {
            let ep = ep.clone();
            let prot = protect.clone();
            join_set.spawn(async move {
                let (host, port) = parse_warp_endpoint(&ep).ok()?;
                let ip = resolve_ipv4(&host, port).await.ok()?;
                let target = SocketAddr::new(IpAddr::V4(ip), port);
                let udp = bind_protected_udp(&prot)?;
                probe_endpoint_once(&udp, target, keys, mode, SCAN_DETECT_TIMEOUT).await
            });
        }
        while let Some(res) = join_set.join_next().await {
            if matches!(res, Ok(Some(_))) {
                join_set.abort_all();
                return Some(mode);
            }
        }
    }
    None
}

fn sort_warp_scan_items(mut items: Vec<WarpScanItem>) -> Vec<WarpScanItem> {
    items.sort_by(|a, b| {
        b.ok_count
            .cmp(&a.ok_count)
            .then_with(|| a.rtt_ms.cmp(&b.rtt_ms))
    });
    items
}

async fn scan_warp_endpoints_protected(
    profile: &WarpProfile,
    use_reserved: bool,
    noise_mode_raw: &str,
    max_results: usize,
    protect: Option<ProtectFd>,
) -> Result<(WarpNoiseMode, Vec<WarpScanItem>)> {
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
    let keys = WarpProbeKeys {
        private_bytes,
        peer_bytes,
        reserved: profile.reserved,
        use_reserved,
    };
    let requested = WarpNoiseMode::parse(noise_mode_raw);

    let mut pool = build_scan_endpoint_pool(&[], 6);
    pool.truncate(SCAN_MAX_POOL);

    let Some(effective_mode) = detect_scan_noise_mode(&pool, requested, keys, &protect).await
    else {
        return Ok((WarpNoiseMode::Auto, Vec::new()));
    };

    let semaphore = Arc::new(Semaphore::new(SCAN_SEMAPHORE_PERMITS));
    let mut handles = Vec::with_capacity(pool.len());

    for ep in pool {
        let permit = semaphore.clone().acquire_owned().await?;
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
            let udp = bind_protected_udp(&prot)?;

            let mut ok_count = 0u8;
            let mut rtt_total = 0u64;
            for _ in 0..SCAN_PROBES_PER_ENDPOINT {
                if let Some(rtt) =
                    probe_endpoint_once(&udp, target, keys, effective_mode, SCAN_PROBE_TIMEOUT)
                        .await
                {
                    ok_count = ok_count.saturating_add(1);
                    rtt_total = rtt_total.saturating_add(rtt);
                }
            }
            if ok_count == 0 {
                return None;
            }
            Some(WarpScanItem {
                endpoint: ep,
                rtt_ms: rtt_total / u64::from(ok_count),
                ok_count,
                total_probes: SCAN_PROBES_PER_ENDPOINT,
                noise_mode: effective_mode.as_str().to_string(),
            })
        }));
    }

    let mut results = Vec::new();
    for handle in handles {
        if let Ok(Some(item)) = handle.await {
            results.push(item);
        }
    }
    let mut sorted = sort_warp_scan_items(results);
    sorted.truncate(max_results.max(1));
    Ok((effective_mode, sorted))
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

    let private_bytes = decode_key(&profile.private_key)?;
    let peer_bytes = decode_key(&profile.peer_public_key)?;
    let client_secret = StaticSecret::from(private_bytes);
    let server_pub = PublicKey::from(peer_bytes);

    let attempt_gen = opts.attempt_gen;
    if is_attempt_cancelled(attempt_gen) {
        return Err(anyhow!("подключение отменено"));
    }

    let override_ep = {
        let trimmed = opts.endpoint_override.trim();
        (!trimmed.is_empty()).then_some(trimmed)
    };
    let requested_noise = WarpNoiseMode::parse(&opts.noise_mode);
    let preferred_noise = {
        let p = opts.preferred_noise.trim();
        (!p.is_empty()).then(|| WarpNoiseMode::parse(p))
    };
    let noise_order = requested_noise.probe_order(preferred_noise);
    let candidates = build_warp_connect_candidates(
        &profile,
        override_ep,
        &opts.saved_endpoints,
        &opts.exclude_endpoints,
    );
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
    let active_endpoint = Arc::new(RwLock::new(String::new()));
    let active_noise = Arc::new(RwLock::new(String::new()));

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .context("tokio runtime")?;

    let logs = Arc::new(LogBuffer::new(300));
    logs.log(format!(
        "[WARP] старт • режим={} • mtu={} • noise={} • reserved={} • smart={}",
        if routing_mode == RoutingMode::Full {
            "Весь трафик"
        } else {
            "Умная"
        },
        tun_mtu,
        requested_noise.as_str(),
        opts.use_reserved,
        if smart_dns_target.is_empty() {
            "off"
        } else {
            smart_dns_target.as_str()
        }
    ));
    if !opts.exclude_endpoints.is_empty() {
        logs.log(format!(
            "[WARP] ротация (исключены: {})",
            opts.exclude_endpoints.join(", ")
        ));
    }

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
    let active_ep_c = active_endpoint.clone();
    let active_noise_c = active_noise.clone();
    let reserved = profile.reserved;
    let use_reserved = opts.use_reserved;

    let mut cancel_rx = subscribe_lifecycle_gen();
    let device = runtime.block_on(async move {
        let pre_hit = pre_probe_best_warp(
            PreProbeArgs {
                candidates: &candidates,
                noise_order: &noise_order,
                keys: WarpProbeKeys {
                    private_bytes,
                    peer_bytes,
                    reserved,
                    use_reserved,
                },
                resolved_hosts: &resolved_hosts,
                protect: &protect,
                attempt_gen,
                logs: &logs_c,
            },
            &mut cancel_rx,
        )
        .await?;

        let selected_noise = pre_hit
            .as_ref()
            .map(|h| h.noise_mode)
            .unwrap_or_else(|| noise_order.first().copied().unwrap_or(WarpNoiseMode::Quic));

        let mut connect_plan: Vec<String> = Vec::with_capacity(WARP_MAX_DEVICE_ATTEMPTS);
        if let Some(ref hit) = pre_hit {
            logs_c.log(format!(
                "[WARP] pre-probe OK {} ({} мс) • noise={}",
                hit.endpoint,
                hit.rtt_ms,
                hit.noise_mode.as_str()
            ));
            connect_plan.push(hit.endpoint.clone());
        }
        for ep in &candidates {
            if connect_plan.len() >= WARP_MAX_DEVICE_ATTEMPTS {
                break;
            }
            if !connect_plan.contains(ep) {
                connect_plan.push(ep.clone());
            }
        }

        let mut active = None;
        let mut first_err: Option<anyhow::Error> = None;
        for (attempt_idx, ep) in connect_plan.iter().enumerate() {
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
            logs_c.log(format!(
                "[WARP] trying {host}:{port} ({peer_addr}) • noise={}",
                selected_noise.as_str()
            ));

            let factory =
                ProtectedWarpFactory::new(reserved, use_reserved, selected_noise, protect.clone());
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

            let hs_timeout = if attempt_idx == 0 {
                WARP_HANDSHAKE_TIMEOUT
            } else {
                WARP_FALLBACK_HS_TIMEOUT
            };
            let started = Instant::now();
            let hs = tokio::select! {
                biased;
                _ = wait_attempt_cancelled(&mut cancel_rx, attempt_gen) => {
                    let _ = timeout(WARP_STOP_TIMEOUT, d.stop()).await;
                    logs_c.log("[WARP] подключение отменено");
                    return Err(anyhow!("подключение отменено"));
                }
                r = timeout(hs_timeout, d.force_handshake(&server_pub)) => r,
            };
            match hs {
                Ok(Ok(())) => {
                    let rtt = started.elapsed().as_millis() as i64;
                    ping_c.store(rtt, Ordering::Relaxed);
                    if let Ok(mut w) = active_ep_c.write() {
                        *w = ep.clone();
                    }
                    if let Ok(mut w) = active_noise_c.write() {
                        *w = selected_noise.as_str().to_string();
                    }
                    logs_c.log(format!(
                        "[WARP] handshake OK {ep} ({rtt} мс) • noise={}",
                        selected_noise.as_str()
                    ));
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
        active_endpoint,
        active_noise,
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
    noise_mode: JString,
) -> jstring {
    jni_catch(std::ptr::null_mut(), move || {
        let raw: String = match env.get_string(&profile_json) {
            Ok(s) => s.into(),
            Err(e) => return json_string(env, err_json(e.to_string())),
        };
        let noise_raw: String = env
            .get_string(&noise_mode)
            .map(Into::into)
            .unwrap_or_else(|_| "auto".to_string());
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
                &noise_raw,
                8,
                protect,
            )) {
                Ok((best_noise, results)) => serde_json::json!({
                    "ok": true,
                    "best_noise": best_noise.as_str(),
                    "results": results,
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

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_profile() -> WarpProfile {
        WarpProfile {
            device_id: "d".into(),
            access_token: "t".into(),
            private_key: "k".into(),
            peer_public_key: "p".into(),
            endpoint: "162.159.192.1:2408".into(),
            address_v4: "172.16.0.2/32".into(),
            address_v6: "::1/128".into(),
            reserved: [1, 2, 3],
            created_at: "now".into(),
        }
    }

    #[test]
    fn connect_candidates_interleave_and_exclude_dead_endpoint() {
        let profile = sample_profile();
        let saved = vec!["162.159.192.1:2408".to_string()];
        let excluded = vec!["162.159.192.1:2408".to_string()];
        let cands = build_warp_connect_candidates(&profile, None, &saved, &excluded);
        assert!(cands.len() >= 20);
        // Dead endpoint is pushed to the tail as last resort.
        assert_ne!(cands[0], "162.159.192.1:2408");
        assert_eq!(cands.last().map(String::as_str), Some("162.159.192.1:2408"));
        // Front batch spans both 188.114.* and 162.159.*.
        let front = &cands[..WARP_PREPROBE_BATCH];
        assert!(front.iter().any(|e| e.starts_with("188.114.")));
        assert!(front.iter().any(|e| e.starts_with("162.159.")));
    }

    #[test]
    fn connect_candidates_prioritize_override_with_diversity() {
        let profile = sample_profile();
        let cands = build_warp_connect_candidates(&profile, Some("162.159.193.1:500"), &[], &[]);
        assert_eq!(cands[0], "162.159.193.1:500");
        assert!(cands[..WARP_PREPROBE_BATCH]
            .iter()
            .any(|e| e.starts_with("188.114.")));
        let unique: HashSet<_> = cands.iter().collect();
        assert_eq!(unique.len(), cands.len());
    }
}
