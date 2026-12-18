use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use gotatun::packet::{Packet, PacketBufPool};
use gotatun::udp::{UdpRecv, UdpSend, UdpTransportFactory, UdpTransportFactoryParams};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use zguard_core::LogBuffer;
use zguard_proto::udp2icmp::decap_server_slice;
use zguard_proto::{encode_server_icmp_into, IcmpMessage, WgObfs, ICMP_ECHO_REQUEST};

use crate::store::ServerTransportMode;

const MAX_UDP_DATAGRAM: usize = 65_535;
const ICMP_CHANNEL_CAP: usize = 4096;
const SESSION_TTL: Duration = Duration::from_secs(300);
const MAX_SESSIONS: usize = 16_384;
const MAX_SESSIONS_PER_IP: usize = 64;
const SOCKET_RECV_BUFFER: usize = 4 * 1024 * 1024;
const SOCKET_SEND_BUFFER: usize = 4 * 1024 * 1024;
const MIN_SOCKET_RECV_BUFFER: usize = 1024 * 1024;
const MIN_SOCKET_SEND_BUFFER: usize = 512 * 1024;

fn configure_socket_buffers(sock: &Socket) {
    let mut recv_set = false;
    for size in [SOCKET_RECV_BUFFER, MIN_SOCKET_RECV_BUFFER] {
        if sock.set_recv_buffer_size(size).is_ok() {
            recv_set = true;
            break;
        }
    }
    if !recv_set {
        let _ = sock.set_recv_buffer_size(MIN_SOCKET_RECV_BUFFER);
    }

    let mut send_set = false;
    for size in [SOCKET_SEND_BUFFER, MIN_SOCKET_SEND_BUFFER] {
        if sock.set_send_buffer_size(size).is_ok() {
            send_set = true;
            break;
        }
    }
    if !send_set {
        let _ = sock.set_send_buffer_size(MIN_SOCKET_SEND_BUFFER);
    }

    #[cfg(target_os = "linux")]
    {
        let _ = sock.set_tos_v4(0x10);
    }
}
const PING_REPLY_MIN_INTERVAL: Duration = Duration::from_millis(200);
const PING_REPLY_PEERS_MAX: usize = 4096;

/// Temporarily sets `net.ipv4.icmp_echo_ignore_all=1` so the kernel does not
/// answer pings before our raw-socket pipeline sees them, and restores the
/// previous value when the transport shuts down.
#[cfg(target_os = "linux")]
struct IcmpEchoSysctlGuard {
    path: &'static str,
    original: String,
    active: bool,
}

#[cfg(target_os = "linux")]
impl IcmpEchoSysctlGuard {
    const SYSCTL_PATH: &'static str = "/proc/sys/net/ipv4/icmp_echo_ignore_all";

    /// Returns `None` when the sysctl is unreadable or unwritable (container
    /// without `/proc/sys` access, non-root, ...).
    fn activate() -> Option<Self> {
        let original = std::fs::read_to_string(Self::SYSCTL_PATH).ok()?;
        let original_trimmed = original.trim().to_string();
        std::fs::write(Self::SYSCTL_PATH, "1\n").ok()?;
        Some(Self {
            path: Self::SYSCTL_PATH,
            original: original_trimmed,
            active: true,
        })
    }
}

#[cfg(target_os = "linux")]
impl Drop for IcmpEchoSysctlGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = std::fs::write(self.path, format!("{}\n", self.original).as_bytes());
        }
    }
}

#[cfg(not(target_os = "linux"))]
struct IcmpEchoSysctlGuard;

#[cfg(not(target_os = "linux"))]
impl IcmpEchoSysctlGuard {
    fn activate() -> Option<Self> {
        None
    }
}

fn is_wireguard_data(payload: &[u8]) -> bool {
    payload.len() >= 32 && payload[..4] == [4, 0, 0, 0]
}

fn decode_payload(obfs: &WgObfs, raw: &[u8], out: &mut Vec<u8>) -> Option<usize> {
    obfs.open_into(raw, out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct IcmpKey {
    ip: Ipv4Addr,
    observed_id: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SockKind {
    PrimaryUdp,
    AltUdp,
    Icmp,
}

#[derive(Debug, Clone, Copy)]
enum ClientTarget {
    Udp(SocketAddr, SockKind),
    Icmp { ip: Ipv4Addr, observed_id: u16 },
}

#[derive(Debug, Clone)]
struct SessionEntry {
    target: ClientTarget,
    last_seen: Instant,
    client_sent_masked: bool,
}

#[derive(Debug, Clone)]
pub struct EndpointView {
    pub real_endpoint: String,
    pub transport: &'static str,
}

struct SessionTable {
    next_vport: u16,
    icmp_to_vport: HashMap<IcmpKey, u16>,
    udp_to_vport: HashMap<SocketAddr, u16>,
    vport_to_entry: HashMap<u16, SessionEntry>,
    udp_ip_counts: HashMap<IpAddr, usize>,
    icmp_ip_counts: HashMap<Ipv4Addr, usize>,
    last_purge: Instant,
}

impl SessionTable {
    fn new() -> Self {
        Self {
            next_vport: 10_000,
            icmp_to_vport: HashMap::new(),
            udp_to_vport: HashMap::new(),
            vport_to_entry: HashMap::new(),
            udp_ip_counts: HashMap::new(),
            icmp_ip_counts: HashMap::new(),
            last_purge: Instant::now(),
        }
    }

    fn alloc_vport(&mut self) -> u16 {
        for _ in 0..55_000 {
            let p = self.next_vport;
            self.next_vport = if self.next_vport >= 64_999 {
                10_000
            } else {
                self.next_vport + 1
            };
            if !self.vport_to_entry.contains_key(&p) {
                return p;
            }
        }
        10_000
    }

    fn purge_if_needed(&mut self, now: Instant) {
        if now.duration_since(self.last_purge) < Duration::from_secs(15) {
            return;
        }
        self.last_purge = now;
        let expired: Vec<u16> = self
            .vport_to_entry
            .iter()
            .filter(|(_, e)| now.duration_since(e.last_seen) > SESSION_TTL)
            .map(|(p, _)| *p)
            .collect();
        for vp in expired {
            if let Some(entry) = self.vport_to_entry.remove(&vp) {
                match entry.target {
                    ClientTarget::Udp(addr, _kind) => {
                        self.udp_to_vport.remove(&addr);
                        if let Some(cnt) = self.udp_ip_counts.get_mut(&addr.ip()) {
                            *cnt = cnt.saturating_sub(1);
                            if *cnt == 0 {
                                self.udp_ip_counts.remove(&addr.ip());
                            }
                        }
                    }
                    ClientTarget::Icmp { ip, observed_id } => {
                        self.icmp_to_vport.remove(&IcmpKey { ip, observed_id });
                        if let Some(cnt) = self.icmp_ip_counts.get_mut(&ip) {
                            *cnt = cnt.saturating_sub(1);
                            if *cnt == 0 {
                                self.icmp_ip_counts.remove(&ip);
                            }
                        }
                    }
                }
            }
        }
    }

    fn map_udp(&mut self, real: SocketAddr, kind: SockKind) -> SocketAddr {
        let now = Instant::now();
        self.purge_if_needed(now);

        if self.vport_to_entry.len() >= MAX_SESSIONS {
            self.evict_oldest();
        }

        let ip = real.ip();
        if self.udp_to_vport.contains_key(&real) {
            let vp = self.udp_to_vport[&real];
            let client_sent_masked = self
                .vport_to_entry
                .get(&vp)
                .map(|entry| entry.client_sent_masked)
                .unwrap_or(false);
            self.vport_to_entry.insert(
                vp,
                SessionEntry {
                    target: ClientTarget::Udp(real, kind),
                    last_seen: now,
                    client_sent_masked,
                },
            );
            return SocketAddr::new(real.ip(), vp);
        }

        if self.udp_ip_counts.get(&ip).copied().unwrap_or(0) >= MAX_SESSIONS_PER_IP {
            return SocketAddr::new(ip, 0);
        }

        let vp = self.alloc_vport();
        self.udp_to_vport.insert(real, vp);
        *self.udp_ip_counts.entry(ip).or_insert(0) += 1;
        self.vport_to_entry.insert(
            vp,
            SessionEntry {
                target: ClientTarget::Udp(real, kind),
                last_seen: now,
                client_sent_masked: false,
            },
        );
        SocketAddr::new(real.ip(), vp)
    }

    fn map_icmp(&mut self, ip: Ipv4Addr, observed_id: u16) -> SocketAddr {
        let now = Instant::now();
        self.purge_if_needed(now);

        if self.vport_to_entry.len() >= MAX_SESSIONS {
            self.evict_oldest();
        }

        let key = IcmpKey { ip, observed_id };
        if self.icmp_to_vport.contains_key(&key) {
            let vp = self.icmp_to_vport[&key];
            let client_sent_masked = self
                .vport_to_entry
                .get(&vp)
                .map(|entry| entry.client_sent_masked)
                .unwrap_or(false);
            self.vport_to_entry.insert(
                vp,
                SessionEntry {
                    target: ClientTarget::Icmp { ip, observed_id },
                    last_seen: now,
                    client_sent_masked,
                },
            );
            return SocketAddr::new(IpAddr::V4(ip), vp);
        }

        if self.icmp_ip_counts.get(&ip).copied().unwrap_or(0) >= MAX_SESSIONS_PER_IP {
            return SocketAddr::new(IpAddr::V4(ip), 0);
        }

        let vp = self.alloc_vport();
        self.icmp_to_vport.insert(key, vp);
        *self.icmp_ip_counts.entry(ip).or_insert(0) += 1;
        self.vport_to_entry.insert(
            vp,
            SessionEntry {
                target: ClientTarget::Icmp { ip, observed_id },
                last_seen: now,
                client_sent_masked: false,
            },
        );
        SocketAddr::new(IpAddr::V4(ip), vp)
    }

    fn evict_oldest(&mut self) {
        if let Some((&oldest_vp, _)) = self.vport_to_entry.iter().min_by_key(|(_, e)| e.last_seen) {
            if let Some(entry) = self.vport_to_entry.remove(&oldest_vp) {
                match entry.target {
                    ClientTarget::Udp(addr, _kind) => {
                        self.udp_to_vport.remove(&addr);
                        if let Some(cnt) = self.udp_ip_counts.get_mut(&addr.ip()) {
                            *cnt = cnt.saturating_sub(1);
                            if *cnt == 0 {
                                self.udp_ip_counts.remove(&addr.ip());
                            }
                        }
                    }
                    ClientTarget::Icmp { ip, observed_id } => {
                        self.icmp_to_vport.remove(&IcmpKey { ip, observed_id });
                        if let Some(cnt) = self.icmp_ip_counts.get_mut(&ip) {
                            *cnt = cnt.saturating_sub(1);
                            if *cnt == 0 {
                                self.icmp_ip_counts.remove(&ip);
                            }
                        }
                    }
                }
            }
        }
    }

    fn resolve_target(&mut self, virtual_addr: SocketAddr) -> Option<(ClientTarget, SockKind)> {
        let entry = self.vport_to_entry.get_mut(&virtual_addr.port())?;
        entry.last_seen = Instant::now();
        let kind = match entry.target {
            ClientTarget::Udp(_, kind) => kind,
            ClientTarget::Icmp { .. } => SockKind::Icmp,
        };
        Some((entry.target, kind))
    }

    fn set_client_sent_masked(&mut self, virtual_addr: SocketAddr, masked: bool) {
        if let Some(entry) = self.vport_to_entry.get_mut(&virtual_addr.port()) {
            entry.client_sent_masked = masked;
        }
    }

    fn client_sent_masked(&self, virtual_addr: SocketAddr) -> bool {
        self.vport_to_entry
            .get(&virtual_addr.port())
            .map(|e| e.client_sent_masked)
            .unwrap_or(false)
    }

    fn describe_virtual(&self, virtual_addr: SocketAddr) -> Option<EndpointView> {
        let entry = self.vport_to_entry.get(&virtual_addr.port())?;
        Some(match entry.target {
            ClientTarget::Udp(real, kind) => EndpointView {
                real_endpoint: format!(
                    "{} ({})",
                    real,
                    match kind {
                        SockKind::PrimaryUdp => "udp-primary",
                        SockKind::AltUdp => "udp-alt",
                        SockKind::Icmp => "icmp",
                    }
                ),
                transport: "udp_wgobfs",
            },
            ClientTarget::Icmp { ip, observed_id } => EndpointView {
                real_endpoint: format!("{ip} (icmp:#{observed_id:04x})"),
                transport: "icmp_cgnat",
            },
        })
    }
}

#[derive(Clone)]
pub struct TransportControl {
    mode: Arc<AtomicU8>,
    table: Arc<Mutex<SessionTable>>,
    wg_port: u16,
    icmp_rx_pkts: Arc<AtomicUsize>,
    udp_rx_pkts: Arc<AtomicUsize>,
    udp_primary_bound: Arc<AtomicBool>,
    udp_alt_bound: Arc<AtomicBool>,
    icmp_bound: Arc<AtomicBool>,
}

impl TransportControl {
    pub fn set_mode(&self, mode: ServerTransportMode) {
        self.mode.store(encode_mode(mode), Ordering::Relaxed);
    }

    pub fn mode(&self) -> ServerTransportMode {
        decode_mode(self.mode.load(Ordering::Relaxed))
    }

    pub fn bound_status(&self) -> (bool, bool, bool) {
        (
            self.udp_primary_bound.load(Ordering::Relaxed),
            self.udp_alt_bound.load(Ordering::Relaxed),
            self.icmp_bound.load(Ordering::Relaxed),
        )
    }

    pub fn describe_endpoint(&self, virtual_addr: SocketAddr) -> Option<EndpointView> {
        self.table
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .describe_virtual(virtual_addr)
    }

    pub fn set_client_sent_masked(&self, virtual_addr: SocketAddr, masked: bool) {
        self.table
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .set_client_sent_masked(virtual_addr, masked)
    }

    pub fn client_sent_masked(&self, virtual_addr: SocketAddr) -> bool {
        self.table
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .client_sent_masked(virtual_addr)
    }
}

fn encode_mode(m: ServerTransportMode) -> u8 {
    match m {
        ServerTransportMode::Hybrid => 0,
        ServerTransportMode::IcmpCgnat => 1,
        ServerTransportMode::UdpWgobfs => 2,
    }
}

fn decode_mode(v: u8) -> ServerTransportMode {
    match v {
        1 => ServerTransportMode::IcmpCgnat,
        2 => ServerTransportMode::UdpWgobfs,
        _ => ServerTransportMode::Hybrid,
    }
}

pub struct ServerObfsFactory {
    obfs: Arc<WgObfs>,
    control: TransportControl,
    logs: Arc<LogBuffer>,
    alt_port: u16,
}

impl ServerObfsFactory {
    pub fn new(
        mode: ServerTransportMode,
        secret: &str,
        wg_port: u16,
        alt_port: u16,
        logs: Arc<LogBuffer>,
    ) -> anyhow::Result<(Self, TransportControl)> {
        let obfs = Arc::new(WgObfs::new(secret)?);
        let control = TransportControl {
            mode: Arc::new(AtomicU8::new(encode_mode(mode))),
            table: Arc::new(Mutex::new(SessionTable::new())),
            wg_port,
            icmp_rx_pkts: Arc::new(AtomicUsize::new(0)),
            udp_rx_pkts: Arc::new(AtomicUsize::new(0)),
            udp_primary_bound: Arc::new(AtomicBool::new(false)),
            udp_alt_bound: Arc::new(AtomicBool::new(false)),
            icmp_bound: Arc::new(AtomicBool::new(false)),
        };
        Ok((
            Self {
                obfs,
                control: control.clone(),
                logs,
                alt_port,
            },
            control,
        ))
    }
}

impl UdpTransportFactory for ServerObfsFactory {
    type Send = ServerObfsSend;
    type Recv = ServerObfsRecv;

    async fn bind(
        &mut self,
        _params: &UdpTransportFactoryParams,
    ) -> io::Result<(Self::Send, Self::Recv)> {
        let udp_primary = Arc::new(bind_udp_socket(self.control.wg_port).await?);
        self.control
            .udp_primary_bound
            .store(true, Ordering::Relaxed);
        let udp_alt = if self.alt_port > 0 && self.alt_port != self.control.wg_port {
            match bind_udp_socket(self.alt_port).await {
                Ok(sock) => {
                    self.control.udp_alt_bound.store(true, Ordering::Relaxed);
                    Some(Arc::new(sock))
                }
                Err(err) => {
                    self.control.udp_alt_bound.store(false, Ordering::Relaxed);
                    self.logs.log(format!(
                        "[TRANSPORT] alt UDP :{} недоступен ({err}), остаёмся на :{}",
                        self.alt_port, self.control.wg_port
                    ));
                    None
                }
            }
        } else {
            self.control.udp_alt_bound.store(false, Ordering::Relaxed);
            None
        };

        let (icmp_socket, icmp_rx) = match open_raw_icmp_socket() {
            Ok(sock) => {
                let sock = Arc::new(sock);
                let (tx, rx) = mpsc::channel(ICMP_CHANNEL_CAP);
                spawn_icmp_reader(sock.clone(), tx);
                self.control.icmp_bound.store(true, Ordering::Relaxed);
                (Some(sock), Some(rx))
            }
            Err(err) => {
                self.control.icmp_bound.store(false, Ordering::Relaxed);
                self.logs.log(format!(
                    "[TRANSPORT] raw ICMP недоступен ({err}), работает только UDP"
                ));
                (None, None)
            }
        };

        // ICMP режим: забираем у себя ядровые ping-ответы на время жизни
        // транспорта (restore on Drop), обычные пинги отвечаем сами.
        let icmp_guard = if icmp_socket.is_some() && self.control.mode().allows_icmp() {
            let guard = IcmpEchoSysctlGuard::activate().map(Arc::new);
            if guard.is_some() {
                self.logs
                    .log("[TRANSPORT] icmp_echo_ignore_all=1 (будет восстановлен при остановке)");
            }
            guard
        } else {
            None
        };

        if udp_alt.is_some() {
            self.logs.log(format!(
                "[TRANSPORT] Rust hybrid listener готов: UDP primary :{} + UDP alt :{} + ICMP RAW (режим={})",
                self.control.wg_port, self.alt_port, self.control.mode().as_str()
            ));
        } else {
            self.logs.log(format!(
                "[TRANSPORT] Rust hybrid listener готов: UDP :{} + ICMP RAW (режим={})",
                self.control.wg_port,
                self.control.mode().as_str()
            ));
        }

        Ok((
            ServerObfsSend {
                udp_primary: udp_primary.clone(),
                udp_alt: udp_alt.clone(),
                icmp: icmp_socket.clone(),
                obfs: self.obfs.clone(),
                control: self.control.clone(),
                tx_buf: Arc::new(Mutex::new(Vec::with_capacity(2048))),
                icmp_buf: Arc::new(Mutex::new(Vec::with_capacity(2048))),
                _icmp_guard: icmp_guard.clone(),
            },
            ServerObfsRecv {
                udp_primary,
                udp_alt,
                icmp: icmp_socket,
                icmp_rx,
                obfs: self.obfs.clone(),
                control: self.control.clone(),
                udp_primary_buf: vec![0u8; MAX_UDP_DATAGRAM],
                udp_alt_buf: vec![0u8; MAX_UDP_DATAGRAM],
                out_buf: Vec::with_capacity(2048),
                icmp_scratch: Vec::with_capacity(2048),
                ping_replies: HashMap::new(),
                _icmp_guard: icmp_guard,
            },
        ))
    }
}

#[derive(Clone)]
pub struct ServerObfsSend {
    udp_primary: Arc<UdpSocket>,
    udp_alt: Option<Arc<UdpSocket>>,
    icmp: Option<Arc<Socket>>,
    obfs: Arc<WgObfs>,
    control: TransportControl,
    tx_buf: Arc<Mutex<Vec<u8>>>,
    icmp_buf: Arc<Mutex<Vec<u8>>>,
    _icmp_guard: Option<Arc<IcmpEchoSysctlGuard>>,
}

impl UdpSend for ServerObfsSend {
    type SendManyBuf = ();

    async fn send_to(&self, packet: Packet, destination: SocketAddr) -> io::Result<()> {
        if destination.port() == 0 {
            return Ok(());
        }
        let Some((target, sock_kind)) = ({
            let mut table = self.control.table.lock().unwrap_or_else(|e| e.into_inner());
            table.resolve_target(destination)
        }) else {
            let mut owned_fallback = None;
            let fast = {
                let mut tx_buf = self.tx_buf.lock().unwrap_or_else(|e| e.into_inner());
                let len = self.obfs.encode_into(packet.as_ref(), false, &mut tx_buf);
                match self.udp_primary.try_send_to(&tx_buf[..len], destination) {
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                        owned_fallback = Some(tx_buf[..len].to_vec());
                        None
                    }
                    other => Some(other),
                }
            };
            match fast {
                Some(r) => {
                    r?;
                }
                None => {
                    if let Some(wire) = owned_fallback {
                        self.udp_primary.send_to(&wire, destination).await?;
                    }
                }
            }
            return Ok(());
        };

        let mask_data = self.control.client_sent_masked(destination);

        match target {
            ClientTarget::Udp(real_addr, _kind) => {
                let socket = match sock_kind {
                    SockKind::AltUdp => self.udp_alt.as_ref().unwrap_or(&self.udp_primary),
                    _ => &self.udp_primary,
                };
                let mut owned_fallback = None;
                let fast = {
                    let mut tx_buf = self.tx_buf.lock().unwrap_or_else(|e| e.into_inner());
                    let len = self
                        .obfs
                        .encode_into(packet.as_ref(), mask_data, &mut tx_buf);
                    match socket.try_send_to(&tx_buf[..len], real_addr) {
                        Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                            owned_fallback = Some(tx_buf[..len].to_vec());
                            None
                        }
                        other => Some(other),
                    }
                };
                match fast {
                    Some(r) => {
                        r?;
                    }
                    None => {
                        if let Some(wire) = owned_fallback {
                            socket.send_to(&wire, real_addr).await?;
                        }
                    }
                }
            }
            ClientTarget::Icmp { ip, observed_id } => {
                let Some(icmp) = &self.icmp else {
                    return Ok(());
                };
                let mut tx_buf = self.tx_buf.lock().unwrap_or_else(|e| e.into_inner());
                let len = self
                    .obfs
                    .encode_into(packet.as_ref(), mask_data, &mut tx_buf);
                let mut icmp_buf = self.icmp_buf.lock().unwrap_or_else(|e| e.into_inner());
                encode_server_icmp_into(
                    &mut icmp_buf,
                    self.control.wg_port,
                    observed_id,
                    &tx_buf[..len],
                );
                let dst = SockAddr::from(SocketAddr::new(IpAddr::V4(ip), 0));
                icmp.send_to(&icmp_buf, &dst)?;
            }
        }
        Ok(())
    }
}

pub struct ServerObfsRecv {
    udp_primary: Arc<UdpSocket>,
    udp_alt: Option<Arc<UdpSocket>>,
    icmp: Option<Arc<Socket>>,
    icmp_rx: Option<mpsc::Receiver<(Vec<u8>, SocketAddr)>>,
    obfs: Arc<WgObfs>,
    control: TransportControl,
    udp_primary_buf: Vec<u8>,
    udp_alt_buf: Vec<u8>,
    out_buf: Vec<u8>,
    icmp_scratch: Vec<u8>,
    ping_replies: HashMap<Ipv4Addr, Instant>,
    _icmp_guard: Option<Arc<IcmpEchoSysctlGuard>>,
}

fn reply_to_plain_ping_with(
    icmp: &Option<Arc<Socket>>,
    ping_replies: &mut HashMap<Ipv4Addr, Instant>,
    icmp_scratch: &mut Vec<u8>,
    src_ip: Ipv4Addr,
    id: u16,
    seq: u16,
    payload: &[u8],
) {
    let Some(socket) = icmp else {
        return;
    };
    let now = Instant::now();
    let max_age = PING_REPLY_MIN_INTERVAL * 10;

    if ping_replies.len() >= PING_REPLY_PEERS_MAX {
        ping_replies.retain(|_, &mut ts| now.duration_since(ts) < max_age);
        if ping_replies.len() >= PING_REPLY_PEERS_MAX {
            ping_replies.clear();
        }
    }

    if let Some(last) = ping_replies.get(&src_ip) {
        if now.duration_since(*last) < PING_REPLY_MIN_INTERVAL {
            return;
        }
    }
    icmp_scratch.clear();
    encode_server_icmp_into(icmp_scratch, seq, id, payload);
    let dst = SockAddr::from(SocketAddr::new(IpAddr::V4(src_ip), 0));
    if socket.send_to(icmp_scratch, &dst).is_ok() {
        ping_replies.insert(src_ip, now);
    }
}

impl UdpRecv for ServerObfsRecv {
    type RecvManyBuf = ();

    async fn recv_from(&mut self, _pool: &mut PacketBufPool) -> io::Result<(Packet, SocketAddr)> {
        let Self {
            udp_primary,
            udp_alt,
            icmp,
            icmp_rx,
            obfs,
            control,
            udp_primary_buf,
            udp_alt_buf,
            out_buf,
            icmp_scratch,
            ping_replies,
            ..
        } = self;

        loop {
            let mode = control.mode();

            if let Some(rx) = icmp_rx.as_mut() {
                let mut icmp_closed = false;
                let maybe_pkt = tokio::select! {
                    biased;
                    r = udp_primary.recv_from(udp_primary_buf) => {
                        let (len, real_src) = r?;
                        if mode.allows_udp() && len >= 4 {
                            let raw = &udp_primary_buf[..len];
                            if let Some(payload_len) = decode_payload(obfs, raw, out_buf) {
                                let payload = &out_buf[..payload_len];
                                let vaddr = {
                                    let mut table = control.table.lock().unwrap_or_else(|e| e.into_inner());
                                    table.map_udp(real_src, SockKind::PrimaryUdp)
                                };
                                if vaddr.port() != 0 {
                                    control.udp_rx_pkts.fetch_add(1, Ordering::Relaxed);
                                    if is_wireguard_data(payload) {
                                        let masked = !is_wireguard_data(raw);
                                        control.set_client_sent_masked(vaddr, masked);
                                    }
                                    Some((Packet::copy_from(payload), vaddr))
                                } else {
                                    None
                                }
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    }
                    r = async {
                        if let Some(ref sock) = udp_alt {
                            sock.recv_from(udp_alt_buf).await
                        } else {
                            std::future::pending().await
                        }
                    } => {
                        if let Ok((len, real_src)) = r {
                            if mode.allows_udp() && len >= 4 {
                                let raw = &udp_alt_buf[..len];
                                if let Some(payload_len) = decode_payload(obfs, raw, out_buf) {
                                    let payload = &out_buf[..payload_len];
                                    let vaddr = {
                                        let mut table = control.table.lock().unwrap_or_else(|e| e.into_inner());
                                        table.map_udp(real_src, SockKind::AltUdp)
                                    };
                                    if vaddr.port() != 0 {
                                        control.udp_rx_pkts.fetch_add(1, Ordering::Relaxed);
                                        if is_wireguard_data(payload) {
                                            let masked = !is_wireguard_data(raw);
                                            control.set_client_sent_masked(vaddr, masked);
                                        }
                                        Some((Packet::copy_from(payload), vaddr))
                                    } else {
                                        None
                                    }
                                } else {
                                    None
                                }
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    }
                    r = rx.recv() => {
                        match r {
                            Some((bytes, src_addr)) => {
                                if let IpAddr::V4(src_ip) = src_addr.ip() {
                                    if let Some((icmp_type, code, id, seq, payload)) =
                                        IcmpMessage::parse_icmp_echo_slice(&bytes)
                                    {
                                        if icmp_type == ICMP_ECHO_REQUEST && code == 0 {
                                            if !mode.allows_icmp() {
                                                reply_to_plain_ping_with(icmp, ping_replies, icmp_scratch, src_ip, id, seq, payload);
                                                None
                                            } else if let Some((_s, _d, udp_payload)) =
                                                decap_server_slice(id, seq, payload, true)
                                            {
                                                if let Some(payload_len) = decode_payload(obfs, udp_payload, out_buf) {
                                                    let wire_payload = &out_buf[..payload_len];
                                                    let vaddr = {
                                                        let mut table = control.table.lock().unwrap_or_else(|e| e.into_inner());
                                                        table.map_icmp(src_ip, id)
                                                    };
                                                    if vaddr.port() != 0 {
                                                        control.icmp_rx_pkts.fetch_add(1, Ordering::Relaxed);
                                                        if is_wireguard_data(wire_payload) {
                                                            let masked = !is_wireguard_data(udp_payload);
                                                            control.set_client_sent_masked(vaddr, masked);
                                                        }
                                                        Some((Packet::copy_from(wire_payload), vaddr))
                                                    } else {
                                                        None
                                                    }
                                                } else {
                                                    reply_to_plain_ping_with(icmp, ping_replies, icmp_scratch, src_ip, id, seq, payload);
                                                    None
                                                }
                                            } else {
                                                reply_to_plain_ping_with(icmp, ping_replies, icmp_scratch, src_ip, id, seq, payload);
                                                None
                                            }
                                        } else {
                                            None
                                        }
                                    } else {
                                        None
                                    }
                                } else {
                                    None
                                }
                            }
                            None => {
                                icmp_closed = true;
                                None
                            }
                        }
                    }
                };
                if icmp_closed {
                    *icmp_rx = None;
                }
                if let Some(item) = maybe_pkt {
                    return Ok(item);
                }
            } else if let Some(ref sock_alt) = udp_alt {
                let maybe_pkt = tokio::select! {
                    biased;
                    r = udp_primary.recv_from(udp_primary_buf) => {
                        let (len, real_src) = r?;
                        if mode.allows_udp() && len >= 4 {
                            let raw = &udp_primary_buf[..len];
                            if let Some(payload_len) = decode_payload(obfs, raw, out_buf) {
                                let payload = &out_buf[..payload_len];
                                let vaddr = {
                                    let mut table = control.table.lock().unwrap_or_else(|e| e.into_inner());
                                    table.map_udp(real_src, SockKind::PrimaryUdp)
                                };
                                if vaddr.port() != 0 {
                                    control.udp_rx_pkts.fetch_add(1, Ordering::Relaxed);
                                    if is_wireguard_data(payload) {
                                        let masked = !is_wireguard_data(raw);
                                        control.set_client_sent_masked(vaddr, masked);
                                    }
                                    Some((Packet::copy_from(payload), vaddr))
                                } else {
                                    None
                                }
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    }
                    r = sock_alt.recv_from(udp_alt_buf) => {
                        let (len, real_src) = r?;
                        if mode.allows_udp() && len >= 4 {
                            let raw = &udp_alt_buf[..len];
                            if let Some(payload_len) = decode_payload(obfs, raw, out_buf) {
                                let payload = &out_buf[..payload_len];
                                let vaddr = {
                                    let mut table = control.table.lock().unwrap_or_else(|e| e.into_inner());
                                    table.map_udp(real_src, SockKind::AltUdp)
                                };
                                if vaddr.port() != 0 {
                                    control.udp_rx_pkts.fetch_add(1, Ordering::Relaxed);
                                    if is_wireguard_data(payload) {
                                        let masked = !is_wireguard_data(raw);
                                        control.set_client_sent_masked(vaddr, masked);
                                    }
                                    Some((Packet::copy_from(payload), vaddr))
                                } else {
                                    None
                                }
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    }
                };
                if let Some(item) = maybe_pkt {
                    return Ok(item);
                }
            } else {
                let (len, real_src) = udp_primary.recv_from(udp_primary_buf).await?;
                if mode.allows_udp() && len >= 4 {
                    let raw = &udp_primary_buf[..len];
                    if let Some(payload_len) = decode_payload(obfs, raw, out_buf) {
                        let payload = &out_buf[..payload_len];
                        let vaddr = {
                            let mut table = control.table.lock().unwrap_or_else(|e| e.into_inner());
                            table.map_udp(real_src, SockKind::PrimaryUdp)
                        };
                        if vaddr.port() != 0 {
                            control.udp_rx_pkts.fetch_add(1, Ordering::Relaxed);
                            if is_wireguard_data(payload) {
                                let masked = !is_wireguard_data(raw);
                                control.set_client_sent_masked(vaddr, masked);
                            }
                            return Ok((Packet::copy_from(payload), vaddr));
                        }
                    }
                }
            }
        }
    }
}

async fn bind_udp_socket(port: u16) -> io::Result<UdpSocket> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    let _ = sock.set_reuse_address(true);
    configure_socket_buffers(&sock);
    sock.set_nonblocking(true)?;
    sock.bind(&SocketAddr::from(([0, 0, 0, 0], port)).into())?;
    UdpSocket::from_std(sock.into())
}

fn open_raw_icmp_socket() -> io::Result<Socket> {
    let sock = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::ICMPV4))?;
    configure_socket_buffers(&sock);
    sock.set_read_timeout(Some(Duration::from_millis(500)))?;
    Ok(sock)
}

fn spawn_icmp_reader(socket: Arc<Socket>, tx: mpsc::Sender<(Vec<u8>, SocketAddr)>) {
    std::thread::Builder::new()
        .name("zguard-srv-icmp".to_string())
        .spawn(move || {
            let mut buf = [std::mem::MaybeUninit::<u8>::uninit(); 65_536];
            loop {
                match socket.recv_from(&mut buf) {
                    Ok((len, addr)) => {
                        let Some(peer) = addr.as_socket() else {
                            continue;
                        };
                        #[allow(unsafe_code)]
                        let data = unsafe {
                            std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), len).to_vec()
                        };
                        if tx.blocking_send((data, peer)).is_err() {
                            break;
                        }
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock
                                | io::ErrorKind::TimedOut
                                | io::ErrorKind::Interrupted
                        ) =>
                    {
                        if tx.is_closed() {
                            break;
                        }
                    }
                    Err(_) => {
                        if tx.is_closed() {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                }
            }
        })
        .expect("spawn server ICMP thread");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::time::Instant;

    #[test]
    fn session_table_global_limit() {
        let mut table = SessionTable::new();
        let _base_ip = Ipv4Addr::new(10, 0, 0, 1);

        for i in 0..MAX_SESSIONS + 100 {
            let ip = Ipv4Addr::new(10, 0, (((i / 254) % 254) + 1) as u8, ((i % 254) + 1) as u8);
            let addr = SocketAddr::new(IpAddr::V4(ip), 12345 + ((i % 1000) as u16));
            let vaddr = table.map_udp(addr, SockKind::PrimaryUdp);
            assert_ne!(vaddr.port(), 0, "vport should not be 0 for valid mappings");
        }

        assert!(
            table.vport_to_entry.len() <= MAX_SESSIONS,
            "global session count should not exceed MAX_SESSIONS"
        );
    }

    #[test]
    fn session_table_per_ip_limit_udp() {
        let mut table = SessionTable::new();
        let ip = Ipv4Addr::new(192, 168, 1, 100);

        for port in 10000..10000 + MAX_SESSIONS_PER_IP + 10 {
            let addr = SocketAddr::new(IpAddr::V4(ip), port as u16);
            let vaddr = table.map_udp(addr, SockKind::PrimaryUdp);
            if port < 10000 + MAX_SESSIONS_PER_IP {
                assert_ne!(
                    vaddr.port(),
                    0,
                    "first MAX_SESSIONS_PER_IP should get valid vports"
                );
            }
        }

        let ip_count = table
            .udp_ip_counts
            .get(&IpAddr::V4(ip))
            .copied()
            .unwrap_or(0);
        assert!(
            ip_count <= MAX_SESSIONS_PER_IP,
            "per-IP UDP session count should not exceed MAX_SESSIONS_PER_IP"
        );
    }

    #[test]
    fn session_table_per_ip_limit_icmp() {
        let mut table = SessionTable::new();
        let ip = Ipv4Addr::new(192, 168, 1, 200);

        for id in 0..MAX_SESSIONS_PER_IP + 10 {
            let vaddr = table.map_icmp(ip, id as u16);
            if id < MAX_SESSIONS_PER_IP {
                assert_ne!(
                    vaddr.port(),
                    0,
                    "first MAX_SESSIONS_PER_IP should get valid vports"
                );
            }
        }

        let ip_count = table.icmp_ip_counts.get(&ip).copied().unwrap_or(0);
        assert!(
            ip_count <= MAX_SESSIONS_PER_IP,
            "per-IP ICMP session count should not exceed MAX_SESSIONS_PER_IP"
        );
    }

    #[test]
    fn session_table_purge_expired() {
        let mut table = SessionTable::new();
        let ip = Ipv4Addr::new(10, 10, 10, 10);
        let addr = SocketAddr::new(IpAddr::V4(ip), 50000);

        table.map_udp(addr, SockKind::PrimaryUdp);
        assert_eq!(table.vport_to_entry.len(), 1);

        if let Some(entry) = table.vport_to_entry.values_mut().next() {
            entry.last_seen = Instant::now() - SESSION_TTL - Duration::from_secs(10);
        }

        let future = Instant::now() + Duration::from_secs(20);
        table.purge_if_needed(future);

        assert_eq!(
            table.vport_to_entry.len(),
            0,
            "expired entries should be purged"
        );
        assert_eq!(table.udp_to_vport.len(), 0);
        assert!(table.udp_ip_counts.is_empty());
    }

    #[test]
    fn session_table_evict_oldest_on_cap() {
        let mut table = SessionTable::new();

        for i in 0..MAX_SESSIONS + 10 {
            let ip = Ipv4Addr::new(10, 0, 0, ((i % 254) + 1) as u8);
            let addr = SocketAddr::new(IpAddr::V4(ip), 12345 + (i as u16 % 1000));
            table.map_udp(addr, SockKind::PrimaryUdp);
        }

        assert!(
            table.vport_to_entry.len() <= MAX_SESSIONS,
            "evict_oldest should keep session count at or below MAX_SESSIONS"
        );
    }
}
