use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use gotatun::packet::{Packet, PacketBufPool};
use gotatun::udp::{UdpRecv, UdpSend, UdpTransportFactory, UdpTransportFactoryParams};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use zguard_core::LogBuffer;
use zguard_proto::{
    decap_server, encap_server, IcmpMessage, WgObfs, ICMP_ECHO_REPLY, ICMP_ECHO_REQUEST,
};

use crate::store::ServerTransportMode;

const MAX_UDP_DATAGRAM: usize = 65_535;
const ICMP_CHANNEL_CAP: usize = 2048;
const SESSION_TTL: Duration = Duration::from_secs(300);

fn configure_socket_buffers(sock: &Socket) {
    for size in [
        16 * 1024 * 1024,
        8 * 1024 * 1024,
        4 * 1024 * 1024,
        2 * 1024 * 1024,
    ] {
        if sock.set_recv_buffer_size(size).is_ok() {
            break;
        }
    }
    for size in [
        16 * 1024 * 1024,
        8 * 1024 * 1024,
        4 * 1024 * 1024,
        2 * 1024 * 1024,
    ] {
        if sock.set_send_buffer_size(size).is_ok() {
            break;
        }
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
}

#[cfg(target_os = "linux")]
impl IcmpEchoSysctlGuard {
    const SYSCTL_PATH: &'static str = "/proc/sys/net/ipv4/icmp_echo_ignore_all";

    /// Returns `None` when the sysctl is unreadable or unwritable (container
    /// without `/proc/sys` access, non-root, ...).
    fn activate() -> Option<Self> {
        let original = std::fs::read_to_string(Self::SYSCTL_PATH).ok()?;
        std::fs::write(Self::SYSCTL_PATH, "1\n").ok()?;
        Some(Self {
            path: Self::SYSCTL_PATH,
            original,
        })
    }
}

#[cfg(target_os = "linux")]
impl Drop for IcmpEchoSysctlGuard {
    fn drop(&mut self) {
        let _ = std::fs::write(self.path, self.original.as_bytes());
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

/// Heuristic: the inner datagram must at least reach the smallest WireGuard
/// message (key confirm = 32 bytes) and carry a valid message type (1..=4).
fn looks_like_wireguard(payload: &[u8]) -> bool {
    payload.len() >= 32 && matches!(payload.first(), Some(1..=4))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct IcmpKey {
    ip: Ipv4Addr,
    observed_id: u16,
}

#[derive(Debug, Clone, Copy)]
enum ClientTarget {
    Udp(SocketAddr),
    Icmp { ip: Ipv4Addr, observed_id: u16 },
}

#[derive(Debug, Clone)]
struct SessionEntry {
    target: ClientTarget,
    last_seen: Instant,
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
    last_purge: Instant,
}

impl SessionTable {
    fn new() -> Self {
        Self {
            next_vport: 10_000,
            icmp_to_vport: HashMap::new(),
            udp_to_vport: HashMap::new(),
            vport_to_entry: HashMap::new(),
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
                    ClientTarget::Udp(addr) => {
                        self.udp_to_vport.remove(&addr);
                    }
                    ClientTarget::Icmp { ip, observed_id } => {
                        self.icmp_to_vport.remove(&IcmpKey { ip, observed_id });
                    }
                }
            }
        }
    }

    fn map_udp(&mut self, real: SocketAddr) -> SocketAddr {
        let now = Instant::now();
        self.purge_if_needed(now);
        let vp = if let Some(&vp) = self.udp_to_vport.get(&real) {
            vp
        } else {
            let vp = self.alloc_vport();
            self.udp_to_vport.insert(real, vp);
            vp
        };
        self.vport_to_entry.insert(
            vp,
            SessionEntry {
                target: ClientTarget::Udp(real),
                last_seen: now,
            },
        );
        SocketAddr::new(real.ip(), vp)
    }

    fn map_icmp(&mut self, ip: Ipv4Addr, observed_id: u16) -> SocketAddr {
        let now = Instant::now();
        self.purge_if_needed(now);
        let key = IcmpKey { ip, observed_id };
        let vp = if let Some(&vp) = self.icmp_to_vport.get(&key) {
            vp
        } else {
            let vp = self.alloc_vport();
            self.icmp_to_vport.insert(key, vp);
            vp
        };
        self.vport_to_entry.insert(
            vp,
            SessionEntry {
                target: ClientTarget::Icmp { ip, observed_id },
                last_seen: now,
            },
        );
        SocketAddr::new(IpAddr::V4(ip), vp)
    }

    fn resolve_target(&mut self, virtual_addr: SocketAddr) -> Option<ClientTarget> {
        let entry = self.vport_to_entry.get_mut(&virtual_addr.port())?;
        entry.last_seen = Instant::now();
        Some(entry.target)
    }

    fn describe_virtual(&self, virtual_addr: SocketAddr) -> Option<EndpointView> {
        let entry = self.vport_to_entry.get(&virtual_addr.port())?;
        Some(match entry.target {
            ClientTarget::Udp(real) => EndpointView {
                real_endpoint: real.to_string(),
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
}

impl TransportControl {
    pub fn set_mode(&self, mode: ServerTransportMode) {
        self.mode.store(encode_mode(mode), Ordering::Relaxed);
    }

    pub fn mode(&self) -> ServerTransportMode {
        decode_mode(self.mode.load(Ordering::Relaxed))
    }

    pub fn describe_endpoint(&self, virtual_addr: SocketAddr) -> Option<EndpointView> {
        self.table
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .describe_virtual(virtual_addr)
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
}

impl ServerObfsFactory {
    pub fn new(
        mode: ServerTransportMode,
        secret: &str,
        wg_port: u16,
        logs: Arc<LogBuffer>,
    ) -> anyhow::Result<(Self, TransportControl)> {
        let obfs = Arc::new(WgObfs::new(secret)?);
        let control = TransportControl {
            mode: Arc::new(AtomicU8::new(encode_mode(mode))),
            table: Arc::new(Mutex::new(SessionTable::new())),
            wg_port,
            icmp_rx_pkts: Arc::new(AtomicUsize::new(0)),
            udp_rx_pkts: Arc::new(AtomicUsize::new(0)),
        };
        Ok((
            Self {
                obfs,
                control: control.clone(),
                logs,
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
        let udp_socket = Arc::new(bind_udp_socket(self.control.wg_port).await?);

        let (icmp_socket, icmp_rx) = match open_raw_icmp_socket() {
            Ok(sock) => {
                let sock = Arc::new(sock);
                let (tx, rx) = mpsc::channel(ICMP_CHANNEL_CAP);
                spawn_icmp_reader(sock.clone(), tx);
                (Some(sock), Some(rx))
            }
            Err(err) => {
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

        self.logs.log(format!(
            "[TRANSPORT] Rust hybrid listener готов: UDP :{} + ICMP RAW (режим={})",
            self.control.wg_port,
            self.control.mode().as_str()
        ));

        Ok((
            ServerObfsSend {
                udp: udp_socket.clone(),
                icmp: icmp_socket.clone(),
                obfs: self.obfs.clone(),
                control: self.control.clone(),
                _icmp_guard: icmp_guard.clone(),
            },
            ServerObfsRecv {
                udp: udp_socket,
                icmp: icmp_socket,
                icmp_rx,
                obfs: self.obfs.clone(),
                control: self.control.clone(),
                udp_buf: vec![0u8; MAX_UDP_DATAGRAM],
                ping_replies: HashMap::new(),
                _icmp_guard: icmp_guard,
            },
        ))
    }
}

#[derive(Clone)]
pub struct ServerObfsSend {
    udp: Arc<UdpSocket>,
    icmp: Option<Arc<Socket>>,
    obfs: Arc<WgObfs>,
    control: TransportControl,
    _icmp_guard: Option<Arc<IcmpEchoSysctlGuard>>,
}

impl UdpSend for ServerObfsSend {
    type SendManyBuf = ();

    async fn send_to(&self, packet: Packet, destination: SocketAddr) -> io::Result<()> {
        let target = {
            let mut table = self.control.table.lock().unwrap_or_else(|e| e.into_inner());
            table.resolve_target(destination)
        };
        let Some(target) = target else {
            // Fallback если пир обратился напрямую к UDP-порту без virtual mapping
            let wire = self
                .obfs
                .encode(packet.as_ref())
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            let _ = self.udp.send_to(wire.as_ref(), destination).await?;
            return Ok(());
        };

        let wire = self
            .obfs
            .encode(packet.as_ref())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;

        match target {
            ClientTarget::Udp(real_addr) => {
                self.udp.send_to(wire.as_ref(), real_addr).await?;
            }
            ClientTarget::Icmp { ip, observed_id } => {
                let Some(icmp) = &self.icmp else {
                    return Ok(());
                };
                let msg = encap_server(
                    self.control.wg_port,
                    self.control.wg_port,
                    observed_id,
                    wire.as_ref(),
                );
                let bytes = msg.to_bytes();
                let dst = socket2::SockAddr::from(SocketAddr::new(IpAddr::V4(ip), 0));
                icmp.send_to(&bytes, &dst)?;
            }
        }
        Ok(())
    }
}

pub struct ServerObfsRecv {
    udp: Arc<UdpSocket>,
    icmp: Option<Arc<Socket>>,
    icmp_rx: Option<mpsc::Receiver<(Vec<u8>, SocketAddr)>>,
    obfs: Arc<WgObfs>,
    control: TransportControl,
    udp_buf: Vec<u8>,
    ping_replies: HashMap<Ipv4Addr, Instant>,
    _icmp_guard: Option<Arc<IcmpEchoSysctlGuard>>,
}

impl UdpRecv for ServerObfsRecv {
    type RecvManyBuf = ();

    async fn recv_from(&mut self, _pool: &mut PacketBufPool) -> io::Result<(Packet, SocketAddr)> {
        loop {
            enum Event {
                Udp(io::Result<(usize, SocketAddr)>),
                Icmp(Option<(Vec<u8>, SocketAddr)>),
            }

            let ev = if let Some(icmp_rx) = &mut self.icmp_rx {
                tokio::select! {
                    r = self.udp.recv_from(&mut self.udp_buf) => Event::Udp(r),
                    r = icmp_rx.recv() => Event::Icmp(r),
                }
            } else {
                Event::Udp(self.udp.recv_from(&mut self.udp_buf).await)
            };

            let mode = self.control.mode();
            match ev {
                Event::Udp(Ok((len, real_src))) => {
                    if !mode.allows_udp() || len < 4 {
                        continue;
                    }
                    let raw = &self.udp_buf[..len];
                    let decrypted = self.obfs.open(raw);
                    let payload = decrypted.as_deref().unwrap_or(raw);
                    self.control.udp_rx_pkts.fetch_add(1, Ordering::Relaxed);
                    let vaddr = self
                        .control
                        .table
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .map_udp(real_src);
                    return Ok((Packet::copy_from(payload), vaddr));
                }
                Event::Udp(Err(err)) => return Err(err),
                Event::Icmp(Some((bytes, src_addr))) => {
                    if !mode.allows_icmp() {
                        continue;
                    }
                    let IpAddr::V4(src_ip) = src_addr.ip() else {
                        continue;
                    };
                    let Some(msg) = IcmpMessage::parse(&bytes) else {
                        continue;
                    };
                    if msg.icmp_type != ICMP_ECHO_REQUEST || msg.code != 0 {
                        continue;
                    }
                    let payload = decap_server(&msg, true).and_then(|udp_view| {
                        match self.obfs.open(&udp_view.payload) {
                            Some(dec) => Some(dec),
                            None if looks_like_wireguard(&udp_view.payload) => {
                                Some(udp_view.payload)
                            }
                            None => None,
                        }
                    });
                    let Some(payload) = payload else {
                        // Обычный ping: ядро заглушено guard'ом, отвечаем сами.
                        self.reply_to_plain_ping(src_ip, &msg);
                        continue;
                    };
                    self.control.icmp_rx_pkts.fetch_add(1, Ordering::Relaxed);
                    let vaddr = self
                        .control
                        .table
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .map_icmp(src_ip, msg.id);
                    return Ok((Packet::copy_from(payload.as_slice()), vaddr));
                }
                Event::Icmp(None) => {
                    self.icmp_rx = None;
                }
            }
        }
    }
}

impl ServerObfsRecv {
    /// Answer a non-Z-Guard echo request ourselves (type 0, same id/seq/payload)
    /// so the VPS still responds to normal `ping` while `icmp_echo_ignore_all`
    /// is set. Rate-limited per source to avoid ICMP floods through the raw
    /// socket.
    fn reply_to_plain_ping(&mut self, src_ip: Ipv4Addr, req: &IcmpMessage) {
        let Some(socket) = &self.icmp else {
            return;
        };
        let now = Instant::now();
        if let Some(last) = self.ping_replies.get(&src_ip) {
            if now.duration_since(*last) < PING_REPLY_MIN_INTERVAL {
                return;
            }
        }
        if self.ping_replies.len() >= PING_REPLY_PEERS_MAX {
            self.ping_replies.clear();
        }
        let reply = IcmpMessage::new(ICMP_ECHO_REPLY, 0, req.id, req.seq, req.payload.clone());
        let dst = socket2::SockAddr::from(SocketAddr::new(IpAddr::V4(src_ip), 0));
        if socket.send_to(&reply.to_bytes(), &dst).is_ok() {
            self.ping_replies.insert(src_ip, now);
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
            let mut buf = vec![std::mem::MaybeUninit::<u8>::uninit(); 65_536];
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
