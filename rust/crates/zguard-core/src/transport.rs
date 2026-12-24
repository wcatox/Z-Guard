//! WireGuard transport adapters: `wgobfs` over plain UDP and over ICMP/CGNAT.
//!
//! gotatun hands us complete WireGuard datagrams through its
//! `UdpTransportFactory` trait. We transform handshake messages with
//! [`zguard_proto::WgObfs`] and, in ICMP mode, wrap the result into echo
//! requests exactly like `udp2icmp:cgnat`.

#![allow(unsafe_code)]

use std::cell::RefCell;
use std::io;
use std::mem::MaybeUninit;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use gotatun::packet::{Packet, PacketBufPool};
use gotatun::udp::{UdpRecv, UdpSend, UdpTransportFactory, UdpTransportFactoryParams};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use zguard_proto::udp2icmp::{
    decap_client_slice, encode_client_icmp_into, IcmpMessage, ICMP_ECHO_REPLY,
};
use zguard_proto::WgObfs;

const MAX_UDP_DATAGRAM: usize = 65_535;
const ICMP_CHANNEL_CAPACITY: usize = 2048;
const ICMP_READ_TIMEOUT: Duration = Duration::from_millis(500);
const ICMP_SOCKET_BUF_SIZE: usize = 2 * 1024 * 1024;
const ICMP_SOCKET_BUF_FALLBACK: &[usize] = &[1024 * 1024, 512 * 1024, 256 * 1024];

fn configure_socket_buffers(sock: &Socket) {
    for size in [4 * 1024 * 1024, 2 * 1024 * 1024, 1024 * 1024, 512 * 1024] {
        if sock.set_recv_buffer_size(size).is_ok() {
            break;
        }
    }
    for size in [4 * 1024 * 1024, 2 * 1024 * 1024, 1024 * 1024, 512 * 1024] {
        if sock.set_send_buffer_size(size).is_ok() {
            break;
        }
    }
}

fn configure_icmp_socket_buffers(sock: &Socket) {
    if sock.set_recv_buffer_size(ICMP_SOCKET_BUF_SIZE).is_err() {
        for &size in ICMP_SOCKET_BUF_FALLBACK {
            if sock.set_recv_buffer_size(size).is_ok() {
                break;
            }
        }
    }
    if sock.set_send_buffer_size(ICMP_SOCKET_BUF_SIZE).is_err() {
        for &size in ICMP_SOCKET_BUF_FALLBACK {
            if sock.set_send_buffer_size(size).is_ok() {
                break;
            }
        }
    }
    #[cfg(unix)]
    {
        let _ = sock.set_tos_v4(0x10);
    }
}

fn trace_enabled() -> bool {
    static TRACE: OnceLock<bool> = OnceLock::new();
    *TRACE.get_or_init(|| std::env::var_os("ZGUARD_TRACE").is_some())
}

fn random_ephemeral_port() -> u16 {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u32(std::process::id());
    40_000 + (h.finish() % 20_000) as u16
}

// Per-thread stack buffer for UDP TX: zero `Arc<Mutex<Vec<u8>>>` contention
// across Tokio workers. The `RefCell` borrow is always dropped before any
// `.await` (the `Vec` is only copied on the rare `WouldBlock` fallback).
thread_local! {
    static TX_BUF: RefCell<Vec<u8>> = RefCell::new(Vec::with_capacity(2048));
}

/// Transport selected by the panel/profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportMode {
    /// WireGuard over ICMP echo with CGNAT-safe identifiers.
    IcmpCgnat,
    /// WireGuard over plain UDP with `wgobfs` on handshakes.
    UdpWgobfs,
}

/// Configuration for one transport instance.
#[derive(Debug, Clone)]
pub struct ObfsConfig {
    pub mode: TransportMode,
    pub peer: SocketAddr,
    pub obfs_data: bool,
}

/// Factory passed to `DeviceBuilder::with_udp`.
pub struct ObfsTransportFactory {
    config: Arc<ObfsConfig>,
    obfs: Arc<WgObfs>,
}

impl ObfsTransportFactory {
    pub fn new(
        mode: TransportMode,
        secret: impl Into<String>,
        peer: SocketAddr,
    ) -> anyhow::Result<Self> {
        let secret = secret.into();
        Ok(Self {
            config: Arc::new(ObfsConfig {
                mode,
                peer,
                obfs_data: false,
            }),
            obfs: Arc::new(WgObfs::new(&secret)?),
        })
    }

    pub fn with_data_obfs(mut self, enabled: bool) -> Self {
        Arc::get_mut(&mut self.config).unwrap().obfs_data = enabled;
        self
    }

    pub fn mode(&self) -> TransportMode {
        self.config.mode
    }
}

impl UdpTransportFactory for ObfsTransportFactory {
    type Send = ObfsSend;
    type Recv = ObfsRecv;

    async fn bind(
        &mut self,
        params: &UdpTransportFactoryParams,
    ) -> io::Result<(Self::Send, Self::Recv)> {
        match self.config.mode {
            TransportMode::UdpWgobfs => {
                if !self.config.peer.is_ipv4() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "UDP transport requires an IPv4 peer address",
                    ));
                }
                let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
                if params.port != 0 {
                    let _ = sock.set_reuse_address(true);
                }
                configure_socket_buffers(&sock);
                sock.set_nonblocking(true)?;
                sock.bind(&SocketAddr::from(([0, 0, 0, 0], params.port)).into())?;
                let udp = UdpSocket::from_std(sock.into())?;
                #[cfg(windows)]
                disable_udp_connreset(&udp);
                let socket = Arc::new(udp);
                Ok((
                    ObfsSend::Udp(UdpObfsSend {
                        socket: socket.clone(),
                        obfs: self.obfs.clone(),
                        obfs_data: self.config.obfs_data,
                    }),
                    ObfsRecv::Udp(UdpObfsRecv {
                        socket,
                        obfs: self.obfs.clone(),
                        obfs_data: self.config.obfs_data,
                        buf: vec![0u8; MAX_UDP_DATAGRAM],
                        rx_buf: Vec::with_capacity(2048),
                    }),
                ))
            }
            TransportMode::IcmpCgnat => {
                if !self.config.peer.is_ipv4() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "ICMP transport requires an IPv4 peer address",
                    ));
                }
                let socket = Arc::new(open_icmp_socket()?);
                let (rx_tx, rx) = mpsc::channel(ICMP_CHANNEL_CAPACITY);
                let (tx, tx_rx) = mpsc::channel(ICMP_CHANNEL_CAPACITY);
                spawn_icmp_reader(socket.clone(), rx_tx)?;
                spawn_icmp_writer(socket, tx_rx, self.config.peer)?;

                let local_port = if params.port == 0 {
                    random_ephemeral_port()
                } else {
                    params.port
                };
                Ok((
                    ObfsSend::Icmp(IcmpObfsSend {
                        tx,
                        obfs: self.obfs.clone(),
                        peer: self.config.peer,
                        local_port,
                        obfs_data: self.config.obfs_data,
                    }),
                    ObfsRecv::Icmp(IcmpObfsRecv {
                        rx,
                        obfs: self.obfs.clone(),
                        peer: self.config.peer,
                        obfs_data: self.config.obfs_data,
                        rx_buf: Vec::with_capacity(2048),
                    }),
                ))
            }
        }
    }
}

/// Combined send half selected at bind time.
#[derive(Clone)]
pub enum ObfsSend {
    Udp(UdpObfsSend),
    Icmp(IcmpObfsSend),
}

/// Combined receive half selected at bind time.
pub enum ObfsRecv {
    Udp(UdpObfsRecv),
    Icmp(IcmpObfsRecv),
}

impl UdpSend for ObfsSend {
    type SendManyBuf = ();

    async fn send_to(&self, packet: Packet, destination: SocketAddr) -> io::Result<()> {
        match self {
            Self::Udp(sender) => sender.send_to(packet, destination).await,
            Self::Icmp(sender) => sender.send_to(packet, destination).await,
        }
    }
}

impl UdpRecv for ObfsRecv {
    type RecvManyBuf = ();

    async fn recv_from(&mut self, pool: &mut PacketBufPool) -> io::Result<(Packet, SocketAddr)> {
        match self {
            Self::Udp(receiver) => receiver.recv_from(pool).await,
            Self::Icmp(receiver) => receiver.recv_from(pool).await,
        }
    }
}

/// Plain UDP with `wgobfs` on handshakes.
#[derive(Clone)]
pub struct UdpObfsSend {
    socket: Arc<UdpSocket>,
    obfs: Arc<WgObfs>,
    obfs_data: bool,
}

impl UdpSend for UdpObfsSend {
    type SendManyBuf = ();

    async fn send_to(&self, packet: Packet, destination: SocketAddr) -> io::Result<()> {
        let mut owned_fallback: Option<Vec<u8>> = None;
        let fast_res: Option<io::Result<usize>> = TX_BUF.with(|cell| {
            let mut tx_buf = cell.borrow_mut();
            let len = self
                .obfs
                .encode_into(packet.as_ref(), self.obfs_data, &mut tx_buf);
            if len == 0 {
                return Some(Ok(0));
            }
            let wire = &tx_buf[..len];

            if trace_enabled() {
                eprintln!(
                    "[transport] udp send wg={} wire={} obfs_data={} -> {destination}",
                    packet.as_ref().len(),
                    wire.len(),
                    self.obfs_data
                );
            }

            match self.socket.try_send_to(wire, destination) {
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                    owned_fallback = Some(wire.to_vec());
                    None
                }
                other => Some(other),
            }
        });

        let result = match fast_res {
            Some(r) => r,
            None => {
                let wire = owned_fallback.as_deref().unwrap_or(&[]);
                self.socket.send_to(wire, destination).await
            }
        };

        if trace_enabled() {
            if let Err(ref e) = result {
                eprintln!("[transport] udp send error to {destination}: {e}");
            }
        }
        result?;
        Ok(())
    }
}

pub struct UdpObfsRecv {
    socket: Arc<UdpSocket>,
    obfs: Arc<WgObfs>,
    obfs_data: bool,
    buf: Vec<u8>,
    rx_buf: Vec<u8>,
}

impl UdpRecv for UdpObfsRecv {
    type RecvManyBuf = ();

    async fn recv_from(&mut self, _pool: &mut PacketBufPool) -> io::Result<(Packet, SocketAddr)> {
        loop {
            let result = self.socket.recv_from(&mut self.buf).await;

            if trace_enabled() {
                if let Err(ref e) = result {
                    eprintln!("[transport] udp recv error: {e}");
                }
            }

            let (length, source) = match result {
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
            let bytes = &self.buf[..length];

            let Some(len) = self.obfs.open_into(bytes, &mut self.rx_buf) else {
                continue;
            };
            let payload = &self.rx_buf[..len];

            if trace_enabled() {
                eprintln!(
                    "[transport] udp recv wire={} payload={} obfs_data={} from {source}",
                    length,
                    payload.len(),
                    self.obfs_data
                );
            }

            return Ok((Packet::copy_from(payload), source));
        }
    }
}

/// ICMP/CGNAT send half. Enqueues packets to a dedicated blocking TX thread
/// so Tokio worker threads never block on raw ICMP `send_to`.
#[derive(Clone)]
pub struct IcmpObfsSend {
    tx: mpsc::Sender<Vec<u8>>,
    obfs: Arc<WgObfs>,
    peer: SocketAddr,
    local_port: u16,
    obfs_data: bool,
}

impl UdpSend for IcmpObfsSend {
    type SendManyBuf = ();

    async fn send_to(&self, packet: Packet, _destination: SocketAddr) -> io::Result<()> {
        let mut tx_buf = Vec::with_capacity(packet.as_ref().len() + 64);
        let wg_len = self
            .obfs
            .encode_into(packet.as_ref(), self.obfs_data, &mut tx_buf);
        if wg_len == 0 {
            return Ok(());
        }
        let mut icmp_packet = Vec::with_capacity(wg_len + 16);
        encode_client_icmp_into(
            &mut icmp_packet,
            self.local_port,
            self.peer.port(),
            &tx_buf[..wg_len],
            true,
        );
        let icmp_len = icmp_packet.len();
        let result = match self.tx.try_send(icmp_packet) {
            Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => Ok(()),
            Err(mpsc::error::TrySendError::Closed(_)) => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "ICMP writer closed",
            )),
        };

        if trace_enabled() {
            eprintln!(
                "[transport] icmp send wg={} wg_wire={} icmp={} id={} seq={} obfs_data={} -> {}: {:?}",
                packet.as_ref().len(),
                wg_len,
                icmp_len,
                self.local_port ^ self.peer.port(),
                self.peer.port(),
                self.obfs_data,
                self.peer,
                result.as_ref().err()
            );
        }
        result
    }
}

/// ICMP/CGNAT receive half. A blocking helper thread owns `recv_from` because
/// Windows raw ICMP sockets and Unix ping sockets do not plug into tokio's
/// `AsyncFd`/IOCP paths cleanly.
pub struct IcmpObfsRecv {
    rx: mpsc::Receiver<(Vec<u8>, SocketAddr)>,
    obfs: Arc<WgObfs>,
    peer: SocketAddr,
    obfs_data: bool,
    rx_buf: Vec<u8>,
}

impl UdpRecv for IcmpObfsRecv {
    type RecvManyBuf = ();

    async fn recv_from(&mut self, _pool: &mut PacketBufPool) -> io::Result<(Packet, SocketAddr)> {
        loop {
            let (bytes, source) = match self.rx.try_recv() {
                Ok(item) => item,
                Err(_) => self.rx.recv().await.ok_or_else(|| {
                    io::Error::new(io::ErrorKind::BrokenPipe, "ICMP socket closed")
                })?,
            };

            if trace_enabled() {
                eprintln!("[transport] icmp raw {} bytes from {}", bytes.len(), source);
            }
            if !source.ip().is_unspecified() && source.ip() != self.peer.ip() {
                continue;
            }

            let Some((icmp_type, code, id, seq, payload)) =
                IcmpMessage::parse_icmp_echo_slice(&bytes)
            else {
                if trace_enabled() {
                    eprintln!("[transport] icmp parse failed");
                }
                continue;
            };

            if trace_enabled() {
                eprintln!(
                    "[transport] icmp type={} code={} id={} seq={} payload={}",
                    icmp_type,
                    code,
                    id,
                    seq,
                    payload.len()
                );
            }

            if icmp_type != ICMP_ECHO_REPLY || code != 0 {
                continue;
            }

            let Some((_src_port, _dst_port, udp_payload)) = decap_client_slice(id, seq, payload)
            else {
                continue;
            };

            let _ = self.obfs_data;
            let Some(len) = self.obfs.open_into(udp_payload, &mut self.rx_buf) else {
                continue;
            };
            let final_payload = Packet::copy_from(&self.rx_buf[..len]);

            return Ok((final_payload, self.peer));
        }
    }
}

#[cfg(windows)]
fn open_icmp_socket() -> io::Result<Socket> {
    let socket = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::ICMPV4))?;
    configure_icmp_socket(socket)
}

#[cfg(windows)]
pub(crate) fn disable_udp_connreset(socket: &UdpSocket) {
    use std::os::windows::io::AsRawSocket;

    const SIO_UDP_CONNRESET: u32 = 0x9800_000C;

    #[link(name = "ws2_32")]
    extern "system" {
        fn WSAIoctl(
            s: usize,
            dw_io_control_code: u32,
            lpv_in_buffer: *const u32,
            cb_in_buffer: u32,
            lpv_out_buffer: *mut u8,
            cb_out_buffer: u32,
            lpcb_bytes_returned: *mut u32,
            lp_overlapped: *mut u8,
            lp_completion_routine: *const u8,
        ) -> i32;
    }

    let raw = socket.as_raw_socket() as usize;
    let enable: u32 = 0;
    let mut bytes_returned: u32 = 0;
    unsafe {
        WSAIoctl(
            raw,
            SIO_UDP_CONNRESET,
            &enable,
            std::mem::size_of::<u32>() as u32,
            std::ptr::null_mut(),
            0,
            &mut bytes_returned,
            std::ptr::null_mut(),
            std::ptr::null(),
        );
    }
}

#[cfg(unix)]
fn open_icmp_socket() -> io::Result<Socket> {
    match Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::ICMPV4)) {
        Ok(socket) => configure_icmp_socket(socket),
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::PermissionDenied | io::ErrorKind::Unsupported
            ) =>
        {
            let raw = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::ICMPV4))?;
            configure_icmp_socket(raw)
        }
        Err(err) => Err(err),
    }
}

#[cfg(not(any(windows, unix)))]
fn open_icmp_socket() -> io::Result<Socket> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "ICMP transport is not implemented on this platform",
    ))
}

fn configure_icmp_socket(socket: Socket) -> io::Result<Socket> {
    configure_icmp_socket_buffers(&socket);
    socket.bind(&SocketAddr::from(([0, 0, 0, 0], 0)).into())?;
    socket.set_read_timeout(Some(ICMP_READ_TIMEOUT))?;
    Ok(socket)
}

fn spawn_icmp_reader(
    socket: Arc<Socket>,
    tx: mpsc::Sender<(Vec<u8>, SocketAddr)>,
) -> io::Result<()> {
    std::thread::Builder::new()
        .name("zguard-icmp-rx".to_string())
        .spawn(move || {
            let mut buf = vec![MaybeUninit::<u8>::uninit(); 65_536];
            loop {
                match socket.recv_from(&mut buf) {
                    Ok((length, address)) => {
                        let Some(peer) = address.as_socket() else {
                            continue;
                        };
                        let data = unsafe {
                            std::slice::from_raw_parts(buf.as_ptr() as *const u8, length)
                        }
                        .to_vec();
                        if tx.blocking_send((data, peer)).is_err() {
                            break;
                        }
                    }
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::WouldBlock
                                | io::ErrorKind::TimedOut
                                | io::ErrorKind::Interrupted
                                | io::ErrorKind::ConnectionReset
                                | io::ErrorKind::ConnectionAborted
                                | io::ErrorKind::ConnectionRefused
                        ) =>
                    {
                        if tx.is_closed() {
                            break;
                        }
                    }
                    Err(error) => {
                        if tx.is_closed() {
                            break;
                        }
                        if error.raw_os_error() != Some(10040) {
                            std::thread::sleep(Duration::from_millis(10));
                        }
                    }
                }
            }
        })?;
    Ok(())
}

fn spawn_icmp_writer(
    socket: Arc<Socket>,
    mut rx: mpsc::Receiver<Vec<u8>>,
    peer: SocketAddr,
) -> io::Result<()> {
    let address = socket2::SockAddr::from(peer);
    std::thread::Builder::new()
        .name("zguard-icmp-tx".to_string())
        .spawn(move || {
            while let Some(icmp_packet) = rx.blocking_recv() {
                let result = socket.send_to(&icmp_packet, &address);
                if trace_enabled() {
                    if let Err(ref e) = result {
                        eprintln!("[transport] icmp send error to {peer}: {e}");
                    }
                }
            }
        })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use gotatun::packet::Packet;
    use zguard_proto::HandshakeKind;

    fn handshake(kind: HandshakeKind) -> Vec<u8> {
        let mut out = vec![0u8; kind.size()];
        out[0] = kind.type_byte();
        out
    }

    #[tokio::test]
    async fn udp_transport_obfuscates_handshakes_both_ways() {
        let server = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let server_addr = server.local_addr().unwrap();

        let secret = "transport-test-secret";
        let server_obfs = WgObfs::new(secret).unwrap();
        let request = handshake(HandshakeKind::Initiation);
        let expected_request = request.clone();

        let server_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let (n, peer) = server.recv_from(&mut buf).await.unwrap();
            let decrypted = server_obfs.open(&buf[..n]).unwrap();
            assert_eq!(decrypted, expected_request);

            let response = {
                let mut data = vec![0u8; HandshakeKind::Response.size()];
                data[0] = HandshakeKind::Response.type_byte();
                data
            };
            let expected_response = response.clone();
            let wire = server_obfs.seal(&response).unwrap();
            server.send_to(&wire, peer).await.unwrap();
            expected_response
        });

        let mut factory =
            ObfsTransportFactory::new(TransportMode::UdpWgobfs, secret, server_addr).unwrap();
        let (send, mut recv) = factory
            .bind(&UdpTransportFactoryParams {
                addr: None,
                port: 0,
                #[cfg(target_os = "linux")]
                fwmark: None,
            })
            .await
            .unwrap();

        send.send_to(Packet::copy_from(request.as_slice()), server_addr)
            .await
            .unwrap();

        let mut pool = PacketBufPool::new(4);
        let (packet, source) = recv.recv_from(&mut pool).await.unwrap();
        assert_eq!(source, server_addr);
        assert_eq!(packet.as_ref(), server_task.await.unwrap().as_slice());
    }

    #[test]
    fn transport_mode_is_selectable() {
        let factory = ObfsTransportFactory::new(
            TransportMode::IcmpCgnat,
            "s",
            "127.0.0.1:1".parse().unwrap(),
        )
        .unwrap();
        assert_eq!(factory.mode(), TransportMode::IcmpCgnat);
    }

    #[test]
    fn with_data_obfs_builder_works() {
        let factory = ObfsTransportFactory::new(
            TransportMode::UdpWgobfs,
            "test-secret",
            "127.0.0.1:51820".parse().unwrap(),
        )
        .unwrap()
        .with_data_obfs(true);
        assert!(factory.config.obfs_data);
    }

    #[tokio::test]
    async fn icmp_pipeline_decodes_handshake_and_data_without_dropping_bursts() {
        use zguard_proto::udp2icmp::encode_server_icmp_into;

        let secret = "icmp-burst-secret";
        let peer: SocketAddr = "198.51.100.10:51820".parse().unwrap();
        let obfs = Arc::new(WgObfs::new(secret).unwrap());

        for obfs_data in [false, true] {
            let (tx, rx) = mpsc::channel(32);
            let mut recv = IcmpObfsRecv {
                rx,
                obfs: obfs.clone(),
                peer,
                obfs_data,
                rx_buf: Vec::with_capacity(2048),
            };

            let resp = handshake(HandshakeKind::Response);
            let mut wire = Vec::new();
            let resp_len = obfs.encode_into(&resp, obfs_data, &mut wire);
            let mut icmp_pkt = Vec::new();
            encode_server_icmp_into(&mut icmp_pkt, peer.port(), 0x1234, &wire[..resp_len]);
            tx.send((icmp_pkt, peer)).await.unwrap();

            let mut expected_data = Vec::new();
            for seq_num in 0..9u8 {
                let mut wg_data = vec![0xAA; 64];
                wg_data[0] = 4;
                wg_data[1] = 0;
                wg_data[2] = 0;
                wg_data[3] = 0;
                wg_data[8] = seq_num;
                expected_data.push(wg_data.clone());

                let mut masked_wire = Vec::new();
                let dlen = obfs.encode_into(&wg_data, obfs_data, &mut masked_wire);
                let mut icmp_data = Vec::new();
                encode_server_icmp_into(&mut icmp_data, peer.port(), 0x1234, &masked_wire[..dlen]);
                tx.send((icmp_data, peer)).await.unwrap();
            }

            let mut pool = PacketBufPool::new(4);
            let (first, src) = recv.recv_from(&mut pool).await.unwrap();
            assert_eq!(src, peer);
            assert_eq!(first.as_ref(), resp.as_slice());

            for exp in &expected_data {
                let (pkt, _) = recv.recv_from(&mut pool).await.unwrap();
                assert_eq!(pkt.as_ref(), exp.as_slice());
            }
        }
    }

    #[tokio::test]
    async fn icmp_send_is_nonblocking_and_handles_backpressure() {
        let peer: SocketAddr = "198.51.100.10:51820".parse().unwrap();
        let obfs = Arc::new(WgObfs::new("icmp-tx-secret").unwrap());
        let (tx, mut rx) = mpsc::channel(1);
        let sender = IcmpObfsSend {
            tx,
            obfs,
            peer,
            local_port: 41234,
            obfs_data: false,
        };
        let pkt = handshake(HandshakeKind::Initiation);
        sender
            .send_to(Packet::copy_from(pkt.as_slice()), peer)
            .await
            .unwrap();
        // Second send hits Full channel -> drops cleanly without blocking.
        sender
            .send_to(Packet::copy_from(pkt.as_slice()), peer)
            .await
            .unwrap();
        assert!(rx.try_recv().is_ok());
        drop(rx);
        let err = sender
            .send_to(Packet::copy_from(pkt.as_slice()), peer)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }
}
