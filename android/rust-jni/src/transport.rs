use std::io;
use std::mem::MaybeUninit;
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use gotatun::packet::{Packet, PacketBufPool};
use gotatun::udp::{UdpRecv, UdpSend, UdpTransportFactory, UdpTransportFactoryParams};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use zguard_core::TransportMode;
use zguard_proto::udp2icmp::{
    decap_client_slice, encode_client_icmp_into, IcmpMessage, ICMP_ECHO_REPLY,
};
use zguard_proto::WgObfs;

const MAX_UDP_DATAGRAM: usize = 65_535;
const ICMP_CHANNEL_CAPACITY: usize = 2048;
const ICMP_READ_TIMEOUT: Duration = Duration::from_millis(500);
const ICMP_SCRATCH_SIZE: usize = 4096;

pub type ProtectFd = Arc<dyn Fn(i32) -> bool + Send + Sync>;

fn configure_socket_buffers(sock: &Socket) {
    for size in [2 * 1024 * 1024, 1024 * 1024, 512 * 1024] {
        if sock.set_recv_buffer_size(size).is_ok() {
            break;
        }
    }
    for size in [2 * 1024 * 1024, 1024 * 1024, 512 * 1024] {
        if sock.set_send_buffer_size(size).is_ok() {
            break;
        }
    }
}

#[cfg(unix)]
fn set_tos_low_delay(sock: &Socket) {
    let _ = sock.set_tos_v4(0x10);
}

#[derive(Clone)]
pub struct ProtectedObfsFactory {
    mode: TransportMode,
    peer: SocketAddr,
    obfs: Arc<WgObfs>,
    protect: ProtectFd,
    obfs_data: bool,
}

impl ProtectedObfsFactory {
    pub fn new(
        mode: TransportMode,
        secret: &str,
        peer: SocketAddr,
        protect: ProtectFd,
        obfs_data: bool,
    ) -> anyhow::Result<Self> {
        Ok(Self {
            mode,
            peer,
            obfs: Arc::new(WgObfs::new(secret)?),
            protect,
            obfs_data,
        })
    }
}

impl UdpTransportFactory for ProtectedObfsFactory {
    type Send = AndroidSend;
    type Recv = AndroidRecv;

    async fn bind(
        &mut self,
        params: &UdpTransportFactoryParams,
    ) -> io::Result<(Self::Send, Self::Recv)> {
        match self.mode {
            TransportMode::UdpWgobfs => {
                let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
                configure_socket_buffers(&sock);
                #[cfg(unix)]
                set_tos_low_delay(&sock);
                sock.set_nonblocking(true)?;
                sock.bind(&SocketAddr::from(([0, 0, 0, 0], params.port)).into())?;
                if !(self.protect)(sock.as_raw_fd()) {
                    return Err(io::Error::other("VpnService.protect(udp_fd) failed"));
                }
                let socket = Arc::new(UdpSocket::from_std(sock.into())?);
                Ok((
                    AndroidSend::Udp {
                        socket: socket.clone(),
                        obfs: self.obfs.clone(),
                        obfs_data: self.obfs_data,
                        tx_buf: Arc::new(Mutex::new(Vec::with_capacity(2048))),
                    },
                    AndroidRecv::Udp {
                        socket,
                        obfs: self.obfs.clone(),
                        buf: vec![0u8; MAX_UDP_DATAGRAM],
                        rx_buf: Vec::with_capacity(2048),
                    },
                ))
            }
            TransportMode::IcmpCgnat => {
                let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::ICMPV4))?;
                socket.bind(&SocketAddr::from(([0, 0, 0, 0], 0)).into())?;
                configure_socket_buffers(&socket);
                #[cfg(unix)]
                set_tos_low_delay(&socket);
                socket.set_read_timeout(Some(ICMP_READ_TIMEOUT))?;
                if !(self.protect)(socket.as_raw_fd()) {
                    return Err(io::Error::other("VpnService.protect(icmp_fd) failed"));
                }
                let socket = Arc::new(socket);
                let (rx_tx, rx) = mpsc::channel(ICMP_CHANNEL_CAPACITY);
                let (tx_tx, tx_rx) = mpsc::channel(ICMP_CHANNEL_CAPACITY);
                let stop_flag = Arc::new(AtomicBool::new(false));
                spawn_icmp_reader(socket.clone(), rx_tx, stop_flag.clone())?;
                spawn_icmp_writer(socket, tx_rx, stop_flag.clone())?;
                let local_port = if params.port == 0 {
                    random_ephemeral_port()
                } else {
                    params.port
                };
                Ok((
                    AndroidSend::Icmp {
                        icmp_tx: tx_tx,
                        obfs: self.obfs.clone(),
                        peer: self.peer,
                        local_port,
                        obfs_data: self.obfs_data,
                        wg_buf: Arc::new(Mutex::new(Vec::with_capacity(2048))),
                    },
                    AndroidRecv::Icmp {
                        rx,
                        obfs: self.obfs.clone(),
                        peer: self.peer,
                        stop_flag,
                        rx_buf: Vec::with_capacity(2048),
                    },
                ))
            }
        }
    }
}

fn random_ephemeral_port() -> u16 {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u32(std::process::id());
    40_000 + (h.finish() % 20_000) as u16
}

#[derive(Clone)]
pub enum AndroidSend {
    Udp {
        socket: Arc<UdpSocket>,
        obfs: Arc<WgObfs>,
        obfs_data: bool,
        tx_buf: Arc<Mutex<Vec<u8>>>,
    },
    Icmp {
        icmp_tx: mpsc::Sender<(Vec<u8>, SocketAddr)>,
        obfs: Arc<WgObfs>,
        peer: SocketAddr,
        local_port: u16,
        obfs_data: bool,
        wg_buf: Arc<Mutex<Vec<u8>>>,
    },
}

pub enum AndroidRecv {
    Udp {
        socket: Arc<UdpSocket>,
        obfs: Arc<WgObfs>,
        buf: Vec<u8>,
        rx_buf: Vec<u8>,
    },
    Icmp {
        rx: mpsc::Receiver<(Vec<u8>, SocketAddr)>,
        obfs: Arc<WgObfs>,
        peer: SocketAddr,
        stop_flag: Arc<AtomicBool>,
        rx_buf: Vec<u8>,
    },
}

impl UdpSend for AndroidSend {
    type SendManyBuf = ();

    async fn send_to(&self, packet: Packet, destination: SocketAddr) -> io::Result<()> {
        match self {
            Self::Udp {
                socket,
                obfs,
                obfs_data,
                tx_buf,
            } => {
                let mut owned_fallback = None;
                let fast = {
                    let mut guard = tx_buf.lock().unwrap_or_else(|e| e.into_inner());
                    let len = obfs.encode_into(packet.as_ref(), *obfs_data, &mut guard);
                    match socket.try_send_to(&guard[..len], destination) {
                        Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                            owned_fallback = Some(guard[..len].to_vec());
                            None
                        }
                        other => Some(other),
                    }
                };
                match fast {
                    Some(Ok(_)) => {}
                    Some(Err(e)) if is_transient_udp_error(&e) => {}
                    Some(Err(e)) => return Err(e),
                    None => {
                        if let Some(wire) = owned_fallback {
                            if let Err(e) = socket.send_to(&wire, destination).await {
                                if !is_transient_udp_error(&e) {
                                    return Err(e);
                                }
                            }
                        }
                    }
                }
                Ok(())
            }
            Self::Icmp {
                icmp_tx,
                obfs,
                peer,
                local_port,
                obfs_data,
                wg_buf,
            } => {
                let mut wire = Vec::with_capacity(packet.len() + 64);
                {
                    let mut wg_guard = wg_buf.lock().unwrap_or_else(|e| e.into_inner());
                    let len = obfs.encode_into(packet.as_ref(), *obfs_data, &mut wg_guard);
                    encode_client_icmp_into(
                        &mut wire,
                        *local_port,
                        peer.port(),
                        &wg_guard[..len],
                        true,
                    );
                }
                let _ = icmp_tx.try_send((wire, *peer));
                Ok(())
            }
        }
    }
}

impl UdpRecv for AndroidRecv {
    type RecvManyBuf = ();

    async fn recv_from(&mut self, _pool: &mut PacketBufPool) -> io::Result<(Packet, SocketAddr)> {
        match self {
            Self::Udp {
                socket,
                obfs,
                buf,
                rx_buf,
            } => loop {
                let (len, source) = match socket.recv_from(buf).await {
                    Ok(pair) => pair,
                    Err(e) if is_transient_udp_error(&e) => continue,
                    Err(e) => return Err(e),
                };
                let bytes = &buf[..len];
                if let Some(out_len) = obfs.open_into(bytes, rx_buf) {
                    return Ok((Packet::copy_from(&rx_buf[..out_len]), source));
                }
            },
            Self::Icmp {
                rx,
                obfs,
                peer,
                rx_buf,
                ..
            } => loop {
                let (bytes, source) = rx.recv().await.ok_or_else(|| {
                    io::Error::new(io::ErrorKind::BrokenPipe, "ICMP socket closed")
                })?;
                if !source.ip().is_unspecified() && source.ip() != peer.ip() {
                    continue;
                }
                let Some((icmp_type, code, id, seq, payload)) =
                    IcmpMessage::parse_icmp_echo_slice(&bytes)
                else {
                    continue;
                };
                if icmp_type != ICMP_ECHO_REPLY || code != 0 {
                    continue;
                }
                let Some((_src_port, _dst_port, udp_payload)) =
                    decap_client_slice(id, seq, payload)
                else {
                    continue;
                };
                if let Some(out_len) = obfs.open_into(udp_payload, rx_buf) {
                    return Ok((Packet::copy_from(&rx_buf[..out_len]), *peer));
                }
            },
        }
    }
}

fn is_transient_udp_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
            | io::ErrorKind::TimedOut
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkDown
    )
}

fn spawn_icmp_writer(
    socket: Arc<Socket>,
    mut rx: mpsc::Receiver<(Vec<u8>, SocketAddr)>,
    stop_flag: Arc<AtomicBool>,
) -> io::Result<()> {
    std::thread::Builder::new()
        .name("zguard-android-icmp-tx".into())
        .spawn(move || {
            while let Some((packet, peer)) = rx.blocking_recv() {
                if stop_flag.load(Ordering::Relaxed) {
                    break;
                }
                let addr = SockAddr::from(peer);
                let _ = socket.send_to(&packet, &addr);
            }
        })
        .map(|_| ())
}

fn spawn_icmp_reader(
    socket: Arc<Socket>,
    tx: mpsc::Sender<(Vec<u8>, SocketAddr)>,
    stop_flag: Arc<AtomicBool>,
) -> io::Result<()> {
    std::thread::Builder::new()
        .name("zguard-android-icmp-rx".into())
        .spawn(move || {
            let mut buf = vec![MaybeUninit::<u8>::uninit(); ICMP_SCRATCH_SIZE];
            loop {
                if stop_flag.load(Ordering::Relaxed) {
                    break;
                }
                match socket.recv_from(&mut buf) {
                    Ok((len, addr)) => {
                        let Some(peer) = addr.as_socket() else {
                            continue;
                        };
                        let data =
                            unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), len) }
                                .to_vec();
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
                                | io::ErrorKind::ConnectionReset
                                | io::ErrorKind::ConnectionAborted
                                | io::ErrorKind::ConnectionRefused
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
                        std::thread::sleep(Duration::from_millis(10));
                    }
                }
            }
        })
        .map(|_| ())
}

impl Drop for AndroidRecv {
    fn drop(&mut self) {
        if let Self::Icmp { stop_flag, .. } = self {
            stop_flag.store(true, Ordering::Relaxed);
        }
    }
}
