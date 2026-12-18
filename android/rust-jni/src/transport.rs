use std::io;
use std::mem::MaybeUninit;
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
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
                    },
                    AndroidRecv::Udp {
                        socket,
                        obfs: self.obfs.clone(),
                        obfs_data: self.obfs_data,
                        buf: vec![0u8; MAX_UDP_DATAGRAM],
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
                let (tx, rx) = mpsc::channel(ICMP_CHANNEL_CAPACITY);
                let stop_flag = Arc::new(AtomicBool::new(false));
                let reader_handle = spawn_icmp_reader(socket.clone(), tx, stop_flag.clone());
                let local_port = if params.port == 0 {
                    51_821
                } else {
                    params.port
                };
                Ok((
                    AndroidSend::Icmp {
                        socket,
                        obfs: self.obfs.clone(),
                        peer: self.peer,
                        local_port,
                        obfs_data: self.obfs_data,
                        tx_buf: Arc::new(Mutex::new(Vec::with_capacity(256))),
                    },
                    AndroidRecv::Icmp {
                        rx,
                        obfs: self.obfs.clone(),
                        peer: self.peer,
                        obfs_data: self.obfs_data,
                        stop_flag,
                        reader_handle: Some(reader_handle),
                        rx_buf: Vec::with_capacity(2048),
                    },
                ))
            }
        }
    }
}

#[derive(Clone)]
pub enum AndroidSend {
    Udp {
        socket: Arc<UdpSocket>,
        obfs: Arc<WgObfs>,
        obfs_data: bool,
    },
    Icmp {
        socket: Arc<Socket>,
        obfs: Arc<WgObfs>,
        peer: SocketAddr,
        local_port: u16,
        obfs_data: bool,
        tx_buf: Arc<Mutex<Vec<u8>>>,
    },
}

pub enum AndroidRecv {
    Udp {
        socket: Arc<UdpSocket>,
        obfs: Arc<WgObfs>,
        obfs_data: bool,
        buf: Vec<u8>,
    },
    Icmp {
        rx: mpsc::Receiver<(Vec<u8>, SocketAddr)>,
        obfs: Arc<WgObfs>,
        peer: SocketAddr,
        obfs_data: bool,
        stop_flag: Arc<AtomicBool>,
        reader_handle: Option<JoinHandle<()>>,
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
            } => {
                let mut wire = Vec::new();
                if *obfs_data {
                    let len = obfs.encode_into(packet.as_ref(), true, &mut wire);
                    socket.send_to(&wire[..len], destination).await?;
                } else {
                    let encoded = obfs
                        .encode(packet.as_ref())
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                    socket.send_to(encoded.as_ref(), destination).await?;
                }
                Ok(())
            }
            Self::Icmp {
                socket,
                obfs,
                peer,
                local_port,
                obfs_data,
                tx_buf,
            } => {
                let mut wire = Vec::with_capacity(packet.as_ref().len() + 64);
                let payload_slice: &[u8] = if *obfs_data {
                    let len = obfs.encode_into(packet.as_ref(), true, &mut wire);
                    &wire[..len]
                } else {
                    let len = obfs.encode_into(packet.as_ref(), false, &mut wire);
                    &wire[..len]
                };
                let mut icmp_guard = tx_buf.lock().unwrap_or_else(|e| e.into_inner());
                encode_client_icmp_into(
                    &mut icmp_guard,
                    *local_port,
                    peer.port(),
                    payload_slice,
                    true,
                );
                let addr = SockAddr::from(*peer);
                socket.send_to(&icmp_guard, &addr)?;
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
                obfs_data,
                buf,
            } => {
                let (len, source) = socket.recv_from(buf).await?;
                let bytes = &buf[..len];
                let payload = if *obfs_data {
                    let mut out = Vec::new();
                    if let Some(len) = obfs.open_into(bytes, &mut out) {
                        Packet::copy_from(&out[..len])
                    } else {
                        Packet::copy_from(bytes)
                    }
                } else {
                    match obfs.open(bytes) {
                        Some(decrypted) => Packet::copy_from(decrypted.as_slice()),
                        None => Packet::copy_from(bytes),
                    }
                };
                Ok((payload, source))
            }
            Self::Icmp {
                rx,
                obfs,
                peer,
                obfs_data,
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
                let Some((src_port, dst_port, udp_payload)) = decap_client_slice(id, seq, payload)
                else {
                    continue;
                };
                let _ = (src_port, dst_port);
                let payload = if *obfs_data {
                    if let Some(len) = obfs.open_into(udp_payload, rx_buf) {
                        Packet::copy_from(&rx_buf[..len])
                    } else {
                        Packet::copy_from(udp_payload)
                    }
                } else {
                    match obfs.open(udp_payload) {
                        Some(decrypted) => Packet::copy_from(decrypted.as_slice()),
                        None => Packet::copy_from(udp_payload),
                    }
                };
                return Ok((payload, *peer));
            },
        }
    }
}

fn spawn_icmp_reader(
    socket: Arc<Socket>,
    tx: mpsc::Sender<(Vec<u8>, SocketAddr)>,
    stop_flag: Arc<AtomicBool>,
) -> JoinHandle<()> {
    std::thread::Builder::new()
        .name("zguard-android-icmp-rx".into())
        .spawn(move || {
            let mut buf = [MaybeUninit::<u8>::uninit(); ICMP_SCRATCH_SIZE];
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
        .expect("spawn icmp reader")
}

impl Drop for AndroidRecv {
    fn drop(&mut self) {
        if let Self::Icmp {
            stop_flag,
            reader_handle,
            ..
        } = self
        {
            stop_flag.store(true, Ordering::Relaxed);
            if let Some(handle) = reader_handle.take() {
                let _ = handle.join();
            }
        }
    }
}
