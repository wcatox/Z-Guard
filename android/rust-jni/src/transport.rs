use std::io;
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::time::Duration;

use gotatun::packet::{Packet, PacketBufPool};
use gotatun::udp::{UdpRecv, UdpSend, UdpTransportFactory, UdpTransportFactoryParams};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use zguard_core::TransportMode;
use zguard_proto::{decap_client, encap_client, IcmpMessage, WgObfs, ICMP_ECHO_REPLY};

const MAX_UDP_DATAGRAM: usize = 65_535;
const ICMP_CHANNEL_CAPACITY: usize = 2048;
const ICMP_READ_TIMEOUT: Duration = Duration::from_millis(500);

pub type ProtectFd = Arc<dyn Fn(i32) -> bool + Send + Sync>;

fn configure_socket_buffers(sock: &Socket) {
    for size in [4 * 1024 * 1024, 2 * 1024 * 1024, 1024 * 1024] {
        if sock.set_recv_buffer_size(size).is_ok() {
            break;
        }
    }
    for size in [4 * 1024 * 1024, 2 * 1024 * 1024, 1024 * 1024] {
        if sock.set_send_buffer_size(size).is_ok() {
            break;
        }
    }
}

pub struct ProtectedObfsFactory {
    mode: TransportMode,
    peer: SocketAddr,
    obfs: Arc<WgObfs>,
    protect: ProtectFd,
}

impl ProtectedObfsFactory {
    pub fn new(
        mode: TransportMode,
        secret: &str,
        peer: SocketAddr,
        protect: ProtectFd,
    ) -> anyhow::Result<Self> {
        Ok(Self {
            mode,
            peer,
            obfs: Arc::new(WgObfs::new(secret)?),
            protect,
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
                    },
                    AndroidRecv::Udp {
                        socket,
                        obfs: self.obfs.clone(),
                        buf: vec![0u8; MAX_UDP_DATAGRAM],
                    },
                ))
            }
            TransportMode::IcmpCgnat => {
                let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::ICMPV4))?;
                socket.bind(&SocketAddr::from(([0, 0, 0, 0], 0)).into())?;
                configure_socket_buffers(&socket);
                socket.set_read_timeout(Some(ICMP_READ_TIMEOUT))?;
                if !(self.protect)(socket.as_raw_fd()) {
                    return Err(io::Error::other("VpnService.protect(icmp_fd) failed"));
                }
                let socket = Arc::new(socket);
                let (tx, rx) = mpsc::channel(ICMP_CHANNEL_CAPACITY);
                spawn_icmp_reader(socket.clone(), tx);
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
                    },
                    AndroidRecv::Icmp {
                        rx,
                        obfs: self.obfs.clone(),
                        peer: self.peer,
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
    },
    Icmp {
        socket: Arc<Socket>,
        obfs: Arc<WgObfs>,
        peer: SocketAddr,
        local_port: u16,
    },
}

pub enum AndroidRecv {
    Udp {
        socket: Arc<UdpSocket>,
        obfs: Arc<WgObfs>,
        buf: Vec<u8>,
    },
    Icmp {
        rx: mpsc::Receiver<(Vec<u8>, SocketAddr)>,
        obfs: Arc<WgObfs>,
        peer: SocketAddr,
    },
}

impl UdpSend for AndroidSend {
    type SendManyBuf = ();

    async fn send_to(&self, packet: Packet, destination: SocketAddr) -> io::Result<()> {
        match self {
            Self::Udp { socket, obfs } => {
                let wire = obfs
                    .encode(packet.as_ref())
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                socket.send_to(wire.as_ref(), destination).await?;
                Ok(())
            }
            Self::Icmp {
                socket,
                obfs,
                peer,
                local_port,
            } => {
                let wire = obfs
                    .encode(packet.as_ref())
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                let msg = encap_client(*local_port, peer.port(), wire.as_ref(), true);
                let bytes = msg.to_bytes();
                let addr = socket2::SockAddr::from(*peer);
                socket.send_to(&bytes, &addr)?;
                Ok(())
            }
        }
    }
}

impl UdpRecv for AndroidRecv {
    type RecvManyBuf = ();

    async fn recv_from(&mut self, _pool: &mut PacketBufPool) -> io::Result<(Packet, SocketAddr)> {
        match self {
            Self::Udp { socket, obfs, buf } => {
                let (len, source) = socket.recv_from(buf).await?;
                let bytes = &buf[..len];
                let payload = match obfs.open(bytes) {
                    Some(decrypted) => Packet::copy_from(decrypted.as_slice()),
                    None => Packet::copy_from(bytes),
                };
                Ok((payload, source))
            }
            Self::Icmp { rx, obfs, peer } => loop {
                let (bytes, source) = rx.recv().await.ok_or_else(|| {
                    io::Error::new(io::ErrorKind::BrokenPipe, "ICMP socket closed")
                })?;
                if !source.ip().is_unspecified() && source.ip() != peer.ip() {
                    continue;
                }
                let Some(message) = IcmpMessage::parse(&bytes) else {
                    continue;
                };
                if message.icmp_type != ICMP_ECHO_REPLY {
                    continue;
                }
                let Some(udp) = decap_client(&message) else {
                    continue;
                };
                let payload = match obfs.open(&udp.payload) {
                    Some(decrypted) => decrypted,
                    None => udp.payload,
                };
                return Ok((Packet::copy_from(payload.as_slice()), *peer));
            },
        }
    }
}

fn spawn_icmp_reader(socket: Arc<Socket>, tx: mpsc::Sender<(Vec<u8>, SocketAddr)>) {
    std::thread::Builder::new()
        .name("zguard-android-icmp-rx".into())
        .spawn(move || {
            let mut buf = [std::mem::MaybeUninit::<u8>::uninit(); 4096];
            loop {
                match socket.recv_from(&mut buf) {
                    Ok((len, addr)) => {
                        let Some(peer) = addr.as_socket() else {
                            continue;
                        };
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
        .expect("spawn icmp reader");
}
