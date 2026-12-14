//! WireGuard transport adapters: `wgobfs` over plain UDP and over ICMP/CGNAT.
//!
//! gotatun hands us complete WireGuard datagrams through its
//! `UdpTransportFactory` trait. We transform handshake messages with
//! [`zguard_proto::WgObfs`] and, in ICMP mode, wrap the result into echo
//! requests exactly like `udp2icmp:cgnat`.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use gotatun::packet::{Packet, PacketBufPool};
use gotatun::udp::{UdpRecv, UdpSend, UdpTransportFactory, UdpTransportFactoryParams};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use zguard_proto::{decap_client, encap_client, IcmpMessage, WgObfs, ICMP_ECHO_REPLY};

const MAX_UDP_DATAGRAM: usize = 65_535;
const ICMP_CHANNEL_CAPACITY: usize = 2048;
const ICMP_READ_TIMEOUT: Duration = Duration::from_millis(500);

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
            config: Arc::new(ObfsConfig { mode, peer }),
            obfs: Arc::new(WgObfs::new(&secret)?),
        })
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
                let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
                let _ = sock.set_reuse_address(true);
                configure_socket_buffers(&sock);
                sock.set_nonblocking(true)?;
                sock.bind(&SocketAddr::from(([0, 0, 0, 0], params.port)).into())?;
                let socket = Arc::new(UdpSocket::from_std(sock.into())?);
                Ok((
                    ObfsSend::Udp(UdpObfsSend {
                        socket: socket.clone(),
                        obfs: self.obfs.clone(),
                    }),
                    ObfsRecv::Udp(UdpObfsRecv {
                        socket,
                        obfs: self.obfs.clone(),
                        buf: vec![0u8; MAX_UDP_DATAGRAM],
                    }),
                ))
            }
            TransportMode::IcmpCgnat => {
                let socket = Arc::new(open_icmp_socket()?);
                let (tx, rx) = mpsc::channel(ICMP_CHANNEL_CAPACITY);
                spawn_icmp_reader(socket.clone(), tx);

                let local_port = if params.port == 0 {
                    51_821
                } else {
                    params.port
                };
                Ok((
                    ObfsSend::Icmp(IcmpObfsSend {
                        socket,
                        obfs: self.obfs.clone(),
                        peer: self.config.peer,
                        local_port,
                    }),
                    ObfsRecv::Icmp(IcmpObfsRecv {
                        rx,
                        obfs: self.obfs.clone(),
                        peer: self.config.peer,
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
}

impl UdpSend for UdpObfsSend {
    type SendManyBuf = ();

    async fn send_to(&self, packet: Packet, destination: SocketAddr) -> io::Result<()> {
        let wire = self
            .obfs
            .encode(packet.as_ref())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        if trace_enabled() {
            eprintln!(
                "[transport] udp send wg={} wire={} -> {destination}",
                packet.as_ref().len(),
                wire.len()
            );
        }
        self.socket.send_to(wire.as_ref(), destination).await?;
        Ok(())
    }
}

pub struct UdpObfsRecv {
    socket: Arc<UdpSocket>,
    obfs: Arc<WgObfs>,
    buf: Vec<u8>,
}

impl UdpRecv for UdpObfsRecv {
    type RecvManyBuf = ();

    async fn recv_from(&mut self, _pool: &mut PacketBufPool) -> io::Result<(Packet, SocketAddr)> {
        let (length, source) = self.socket.recv_from(&mut self.buf).await?;
        let bytes = &self.buf[..length];
        let decrypted = self.obfs.open(bytes);
        let payload = decrypted.as_deref().unwrap_or(bytes);
        if trace_enabled() {
            eprintln!(
                "[transport] udp recv wire={} payload={} from {source}",
                length,
                payload.len()
            );
        }
        Ok((Packet::copy_from(payload), source))
    }
}

/// ICMP/CGNAT send half.
#[derive(Clone)]
pub struct IcmpObfsSend {
    socket: Arc<Socket>,
    obfs: Arc<WgObfs>,
    peer: SocketAddr,
    local_port: u16,
}

impl UdpSend for IcmpObfsSend {
    type SendManyBuf = ();

    async fn send_to(&self, packet: Packet, _destination: SocketAddr) -> io::Result<()> {
        let wire = self
            .obfs
            .encode(packet.as_ref())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;

        let message = encap_client(self.local_port, self.peer.port(), wire.as_ref(), true);
        let bytes = message.to_bytes();
        let address = socket2::SockAddr::from(self.peer);
        let result = self.socket.send_to(&bytes, &address);
        if trace_enabled() {
            eprintln!(
                "[transport] icmp send wg={} wire={} icmp={} id={} seq={} -> {}: {:?}",
                packet.as_ref().len(),
                wire.len(),
                bytes.len(),
                message.id,
                message.seq,
                self.peer,
                result.as_ref().err()
            );
        }
        result?;
        Ok(())
    }
}

/// ICMP/CGNAT receive half. A blocking helper thread owns `recv_from` because
/// Windows raw ICMP sockets and Unix ping sockets do not plug into tokio's
/// `AsyncFd`/IOCP paths cleanly.
pub struct IcmpObfsRecv {
    rx: mpsc::Receiver<(Vec<u8>, SocketAddr)>,
    obfs: Arc<WgObfs>,
    peer: SocketAddr,
}

impl UdpRecv for IcmpObfsRecv {
    type RecvManyBuf = ();

    async fn recv_from(&mut self, _pool: &mut PacketBufPool) -> io::Result<(Packet, SocketAddr)> {
        loop {
            let (bytes, source) =
                self.rx.recv().await.ok_or_else(|| {
                    io::Error::new(io::ErrorKind::BrokenPipe, "ICMP socket closed")
                })?;

            if trace_enabled() {
                eprintln!("[transport] icmp raw {} bytes from {}", bytes.len(), source);
            }
            if !source.ip().is_unspecified() && source.ip() != self.peer.ip() {
                continue;
            }
            let Some(message) = IcmpMessage::parse(&bytes) else {
                if trace_enabled() {
                    eprintln!("[transport] icmp parse failed");
                }
                continue;
            };
            if trace_enabled() {
                eprintln!(
                    "[transport] icmp type={} code={} id={} seq={} payload={}",
                    message.icmp_type,
                    message.code,
                    message.id,
                    message.seq,
                    message.payload.len()
                );
            }
            if message.icmp_type != ICMP_ECHO_REPLY {
                continue;
            }
            let Some(udp) = decap_client(&message) else {
                continue;
            };
            let payload = match self.obfs.open(&udp.payload) {
                Some(decrypted) => decrypted,
                None => udp.payload,
            };
            return Ok((Packet::copy_from(payload.as_slice()), self.peer));
        }
    }
}

#[cfg(windows)]
fn open_icmp_socket() -> io::Result<Socket> {
    // Windows requires an administrator raw socket; the desktop app already
    // runs with a `requireAdministrator` manifest.
    let socket = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::ICMPV4))?;
    configure_icmp_socket(socket)
}

#[cfg(unix)]
fn open_icmp_socket() -> io::Result<Socket> {
    // Linux/Android unprivileged ping socket (`SOCK_DGRAM` + `IPPROTO_ICMP`).
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::ICMPV4))?;
    configure_icmp_socket(socket)
}

#[cfg(not(any(windows, unix)))]
fn open_icmp_socket() -> io::Result<Socket> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "ICMP transport is not implemented on this platform",
    ))
}

fn configure_icmp_socket(socket: Socket) -> io::Result<Socket> {
    configure_socket_buffers(&socket);
    socket.bind(&SocketAddr::from(([0, 0, 0, 0], 0)).into())?;
    socket.set_read_timeout(Some(ICMP_READ_TIMEOUT))?;
    Ok(socket)
}

fn trace_enabled() -> bool {
    std::env::var_os("ZGUARD_TRACE").is_some()
}

fn spawn_icmp_reader(socket: Arc<Socket>, tx: mpsc::Sender<(Vec<u8>, SocketAddr)>) {
    std::thread::Builder::new()
        .name("zguard-icmp-rx".to_string())
        .spawn(move || {
            let mut buf = vec![std::mem::MaybeUninit::<u8>::uninit(); 65_536];
            loop {
                match socket.recv_from(&mut buf) {
                    Ok((length, address)) => {
                        let Some(peer) = address.as_socket() else {
                            continue;
                        };
                        // SAFETY: `recv_from` initialized exactly `length` leading
                        // bytes of `buf`; the slice is copied immediately.
                        #[allow(unsafe_code)]
                        let data = unsafe {
                            std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), length).to_vec()
                        };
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
        })
        .expect("spawn ICMP reader thread");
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
}
