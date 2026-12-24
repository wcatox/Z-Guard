mod icmp;
mod session;
mod udp;

use std::cell::RefCell;
use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use gotatun::packet::{Packet, PacketBufPool};
use gotatun::udp::{UdpRecv, UdpSend, UdpTransportFactory, UdpTransportFactoryParams};
use socket2::Socket;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use zguard_core::LogBuffer;
use zguard_proto::{encode_server_icmp_into, WgObfs};

use crate::store::ServerTransportMode;
use icmp::{IcmpEchoSysctlGuard, IcmpReplyState, ICMP_CHANNEL_CAP};
pub use session::EndpointView;
use session::{ClientTarget, SessionTable, SockKind};

const MAX_UDP_DATAGRAM: usize = 65_535;
const SOCKET_RECV_BUFFER: usize = 4 * 1024 * 1024;
const SOCKET_SEND_BUFFER: usize = 4 * 1024 * 1024;
const MIN_SOCKET_RECV_BUFFER: usize = 1024 * 1024;
const MIN_SOCKET_SEND_BUFFER: usize = 512 * 1024;

pub(super) fn configure_socket_buffers(sock: &Socket) {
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

pub(super) fn is_wireguard_data(payload: &[u8]) -> bool {
    payload.len() >= 32 && payload[..4] == [4, 0, 0, 0]
}

pub(super) fn decode_payload(obfs: &WgObfs, raw: &[u8], out: &mut Vec<u8>) -> Option<usize> {
    obfs.open_into(raw, out)
}

// Per-thread stack buffer for UDP TX: zero `Arc<Mutex<Vec<u8>>>` contention
// across Tokio workers. The `RefCell` borrow is always dropped before any
// `.await` (the `Vec` is only copied on the rare `WouldBlock` fallback).
thread_local! {
    static TX_BUF: RefCell<Vec<u8>> = RefCell::new(Vec::with_capacity(2048));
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
    icmp_guard: Arc<Mutex<Option<IcmpEchoSysctlGuard>>>,
}

impl TransportControl {
    pub fn set_mode(&self, mode: ServerTransportMode) {
        self.mode.store(encode_mode(mode), Ordering::Relaxed);
        self.sync_icmp_sysctl();
    }

    pub fn mode(&self) -> ServerTransportMode {
        decode_mode(self.mode.load(Ordering::Relaxed))
    }

    fn sync_icmp_sysctl(&self) -> bool {
        let want = self.icmp_bound.load(Ordering::Relaxed) && self.mode().allows_icmp();
        let mut guard = self.icmp_guard.lock().unwrap_or_else(|e| e.into_inner());
        if want && guard.is_none() {
            if let Some(g) = IcmpEchoSysctlGuard::activate() {
                *guard = Some(g);
                return true;
            }
        } else if !want && guard.is_some() {
            *guard = None;
        }
        guard.is_some()
    }

    fn icmp_guard_active(&self) -> bool {
        self.icmp_guard
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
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

    #[allow(dead_code)]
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
            icmp_guard: Arc::new(Mutex::new(None)),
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
        let udp_primary = Arc::new(udp::bind_udp_socket(self.control.wg_port).await?);
        self.control
            .udp_primary_bound
            .store(true, Ordering::Relaxed);
        let udp_alt = if self.alt_port > 0 && self.alt_port != self.control.wg_port {
            match udp::bind_udp_socket(self.alt_port).await {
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

        let (icmp_tx, icmp_rx) = match icmp::open_raw_icmp_socket() {
            Ok(sock) => {
                let sock = Arc::new(sock);
                let (rx_tx, rx_rx) = mpsc::channel(ICMP_CHANNEL_CAP);
                let (tx_tx, tx_rx) = mpsc::channel(ICMP_CHANNEL_CAP);
                match icmp::spawn_icmp_reader(sock.clone(), rx_tx)
                    .and_then(|()| icmp::spawn_icmp_writer(sock, tx_rx))
                {
                    Ok(()) => {
                        self.control.icmp_bound.store(true, Ordering::Relaxed);
                        (Some(tx_tx), Some(rx_rx))
                    }
                    Err(err) => {
                        self.control.icmp_bound.store(false, Ordering::Relaxed);
                        self.logs.log(format!(
                            "[TRANSPORT] не удалось запустить потоки ICMP ({err}), работает только UDP"
                        ));
                        (None, None)
                    }
                }
            }
            Err(err) => {
                self.control.icmp_bound.store(false, Ordering::Relaxed);
                self.logs.log(format!(
                    "[TRANSPORT] raw ICMP недоступен ({err}), работает только UDP"
                ));
                (None, None)
            }
        };

        // ICMP режим: забираем у ядра ping-ответы на время жизни транспорта
        // (restore on Drop), на обычные пинги отвечаем сами.
        if self.control.sync_icmp_sysctl() {
            self.logs
                .log("[TRANSPORT] icmp_echo_ignore_all=1 (будет восстановлен при остановке)");
        }

        if udp_alt.is_some() {
            self.logs.log(format!(
                "[TRANSPORT] Rust hybrid listener готов: UDP primary :{} + UDP alt :{} + ICMP RAW (режим={})",
                self.control.wg_port,
                self.alt_port,
                self.control.mode().as_str()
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
                icmp_tx: icmp_tx.clone(),
                obfs: self.obfs.clone(),
                control: self.control.clone(),
            },
            ServerObfsRecv {
                udp_primary,
                udp_alt,
                icmp_tx,
                icmp_rx,
                obfs: self.obfs.clone(),
                control: self.control.clone(),
                udp_primary_buf: vec![0u8; MAX_UDP_DATAGRAM],
                udp_alt_buf: vec![0u8; MAX_UDP_DATAGRAM],
                out_buf: Vec::with_capacity(2048),
                ping_replies: HashMap::new(),
            },
        ))
    }
}

#[derive(Clone)]
pub struct ServerObfsSend {
    udp_primary: Arc<UdpSocket>,
    udp_alt: Option<Arc<UdpSocket>>,
    icmp_tx: Option<mpsc::Sender<(Vec<u8>, Ipv4Addr)>>,
    obfs: Arc<WgObfs>,
    control: TransportControl,
}

impl UdpSend for ServerObfsSend {
    type SendManyBuf = ();

    async fn send_to(&self, packet: Packet, destination: SocketAddr) -> io::Result<()> {
        if destination.port() == 0 {
            return Ok(());
        }
        let Some((target, sock_kind, mask_data)) = ({
            let mut table = self.control.table.lock().unwrap_or_else(|e| e.into_inner());
            table.resolve_target(destination)
        }) else {
            // Never leak plaintext/obfs packets to unmapped virtual ports.
            return Ok(());
        };

        let mode = self.control.mode();
        match target {
            ClientTarget::Udp(real_addr, _kind) => {
                if !mode.allows_udp() {
                    return Ok(());
                }
                let socket = match sock_kind {
                    SockKind::AltUdp => self.udp_alt.as_ref().unwrap_or(&self.udp_primary),
                    _ => &self.udp_primary,
                };
                let mut owned_fallback = None;
                let fast = TX_BUF.with(|cell| {
                    let mut tx_buf = cell.borrow_mut();
                    let len = self
                        .obfs
                        .encode_into(packet.as_ref(), mask_data, &mut tx_buf);
                    if len == 0 {
                        return Some(Ok(0));
                    }
                    match socket.try_send_to(&tx_buf[..len], real_addr) {
                        Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                            owned_fallback = Some(tx_buf[..len].to_vec());
                            None
                        }
                        other => Some(other),
                    }
                });
                match fast {
                    Some(Ok(_)) => {}
                    Some(Err(e)) if udp::is_transient_udp_error(&e) => {}
                    Some(Err(e)) => return Err(e),
                    None => {
                        if let Some(wire) = owned_fallback {
                            if let Err(e) = socket.send_to(&wire, real_addr).await {
                                if !udp::is_transient_udp_error(&e) {
                                    return Err(e);
                                }
                            }
                        }
                    }
                }
            }
            ClientTarget::Icmp { ip, observed_id } => {
                if !mode.allows_icmp() {
                    return Ok(());
                }
                let Some(icmp_tx) = &self.icmp_tx else {
                    return Ok(());
                };
                let icmp_packet = TX_BUF.with(|cell| {
                    let mut tx_buf = cell.borrow_mut();
                    let len = self
                        .obfs
                        .encode_into(packet.as_ref(), mask_data, &mut tx_buf);
                    if len == 0 {
                        return Vec::new();
                    }
                    let mut icmp_buf = Vec::with_capacity(len.saturating_add(16));
                    encode_server_icmp_into(
                        &mut icmp_buf,
                        self.control.wg_port,
                        observed_id,
                        &tx_buf[..len],
                    );
                    icmp_buf
                });
                if icmp_packet.is_empty() {
                    return Ok(());
                }
                let _ = icmp_tx.try_send((icmp_packet, ip));
            }
        }
        Ok(())
    }
}

pub struct ServerObfsRecv {
    udp_primary: Arc<UdpSocket>,
    udp_alt: Option<Arc<UdpSocket>>,
    icmp_tx: Option<mpsc::Sender<(Vec<u8>, Ipv4Addr)>>,
    icmp_rx: Option<mpsc::Receiver<(Vec<u8>, SocketAddr)>>,
    obfs: Arc<WgObfs>,
    control: TransportControl,
    udp_primary_buf: Vec<u8>,
    udp_alt_buf: Vec<u8>,
    out_buf: Vec<u8>,
    ping_replies: HashMap<Ipv4Addr, Instant>,
}

impl UdpRecv for ServerObfsRecv {
    type RecvManyBuf = ();

    async fn recv_from(&mut self, _pool: &mut PacketBufPool) -> io::Result<(Packet, SocketAddr)> {
        let Self {
            udp_primary,
            udp_alt,
            icmp_tx,
            icmp_rx,
            obfs,
            control,
            udp_primary_buf,
            udp_alt_buf,
            out_buf,
            ping_replies,
        } = self;

        loop {
            let mode = control.mode();

            if let Some(rx) = icmp_rx.as_mut() {
                let mut icmp_closed = false;
                let maybe_pkt = tokio::select! {
                    r = udp_primary.recv_from(udp_primary_buf) => {
                        udp::handle_udp_recv(
                            r,
                            udp_primary_buf,
                            obfs,
                            control,
                            mode,
                            SockKind::PrimaryUdp,
                            out_buf,
                        )?
                    }
                    r = async {
                        if let Some(ref sock) = udp_alt {
                            sock.recv_from(udp_alt_buf).await
                        } else {
                            std::future::pending().await
                        }
                    } => {
                        udp::handle_udp_recv(
                            r,
                            udp_alt_buf,
                            obfs,
                            control,
                            mode,
                            SockKind::AltUdp,
                            out_buf,
                        )?
                    }
                    r = rx.recv() => match r {
                        Some((bytes, src_addr)) => icmp::process_icmp_frame(
                            &bytes,
                            src_addr,
                            obfs,
                            control,
                            mode,
                            IcmpReplyState {
                                tx: icmp_tx,
                                replies: ping_replies,
                            },
                            out_buf,
                        ),
                        None => {
                            icmp_closed = true;
                            None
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
                    r = udp_primary.recv_from(udp_primary_buf) => {
                        udp::handle_udp_recv(
                            r,
                            udp_primary_buf,
                            obfs,
                            control,
                            mode,
                            SockKind::PrimaryUdp,
                            out_buf,
                        )?
                    }
                    r = sock_alt.recv_from(udp_alt_buf) => {
                        udp::handle_udp_recv(
                            r,
                            udp_alt_buf,
                            obfs,
                            control,
                            mode,
                            SockKind::AltUdp,
                            out_buf,
                        )?
                    }
                };
                if let Some(item) = maybe_pkt {
                    return Ok(item);
                }
            } else {
                let r = udp_primary.recv_from(udp_primary_buf).await;
                if let Some(item) = udp::handle_udp_recv(
                    r,
                    udp_primary_buf,
                    obfs,
                    control,
                    mode,
                    SockKind::PrimaryUdp,
                    out_buf,
                )? {
                    return Ok(item);
                }
            }
        }
    }
}
