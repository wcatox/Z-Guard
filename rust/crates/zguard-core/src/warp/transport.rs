//! Cloudflare WARP UDP transport.
//!
//! Stamps the WARP `reserved` bytes onto outbound datagrams and zeroes them
//! on inbound datagrams, exactly like the reference clients.
//!
//! Zero `unsafe`.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use gotatun::packet::{Packet, PacketBufPool};
use gotatun::udp::{UdpRecv, UdpSend, UdpTransportFactory, UdpTransportFactoryParams};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;

const WARP_RECV_BUF: usize = 65_535;
const WARP_SOCK_BUF_SIZE: usize = 4 * 1024 * 1024;
const WARP_SOCK_BUF_FALLBACK: &[usize] = &[2 * 1024 * 1024, 1024 * 1024, 512 * 1024];

pub struct WarpTransportFactory {
    reserved: [u8; 3],
    use_reserved: bool,
}

impl WarpTransportFactory {
    pub fn new(reserved: [u8; 3], use_reserved: bool) -> Self {
        Self {
            reserved,
            use_reserved,
        }
    }
}

impl UdpTransportFactory for WarpTransportFactory {
    type Send = WarpUdpSend;
    type Recv = WarpUdpRecv;

    async fn bind(
        &mut self,
        params: &UdpTransportFactoryParams,
    ) -> io::Result<(Self::Send, Self::Recv)> {
        let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
        if params.port != 0 {
            let _ = sock.set_reuse_address(true);
        }
        configure_socket_buffers(&sock);
        sock.set_nonblocking(true)?;
        sock.bind(&SocketAddr::from(([0, 0, 0, 0], params.port)).into())?;
        let socket = Arc::new(UdpSocket::from_std(sock.into())?);
        Ok((
            WarpUdpSend {
                socket: socket.clone(),
                reserved: self.reserved,
                use_reserved: self.use_reserved,
            },
            WarpUdpRecv {
                socket,
                buf: vec![0u8; WARP_RECV_BUF],
            },
        ))
    }
}

fn configure_socket_buffers(sock: &Socket) {
    for size in [
        WARP_SOCK_BUF_SIZE,
        WARP_SOCK_BUF_FALLBACK[0],
        WARP_SOCK_BUF_FALLBACK[1],
        WARP_SOCK_BUF_FALLBACK[2],
    ] {
        if sock.set_recv_buffer_size(size).is_ok() {
            break;
        }
    }
    for size in [
        WARP_SOCK_BUF_SIZE,
        WARP_SOCK_BUF_FALLBACK[0],
        WARP_SOCK_BUF_FALLBACK[1],
        WARP_SOCK_BUF_FALLBACK[2],
    ] {
        if sock.set_send_buffer_size(size).is_ok() {
            break;
        }
    }
}

/// UDP send half: stamps `reserved` onto `wire[1..4]` of outbound datagrams.
#[derive(Clone)]
pub struct WarpUdpSend {
    socket: Arc<UdpSocket>,
    reserved: [u8; 3],
    use_reserved: bool,
}

impl UdpSend for WarpUdpSend {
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

/// `try_send_to` fast-path, falling back to `send_to().await` only on `WouldBlock`.
impl WarpUdpSend {
    async fn try_or_blocking_send(&self, bytes: &[u8], destination: SocketAddr) -> io::Result<()> {
        match self.socket.try_send_to(bytes, destination) {
            Ok(_) => Ok(()),
            Err(ref error) if error.kind() == io::ErrorKind::WouldBlock => {
                self.socket.send_to(bytes, destination).await?;
                Ok(())
            }
            Err(error) => Err(error),
        }
    }
}

/// UDP recv half: zeroes `bytes[1..4]` of inbound datagrams.
pub struct WarpUdpRecv {
    socket: Arc<UdpSocket>,
    buf: Vec<u8>,
}

impl UdpRecv for WarpUdpRecv {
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

#[cfg(test)]
mod tests {
    use super::*;
    use gotatun::packet::Packet;

    fn params(port: u16) -> UdpTransportFactoryParams {
        UdpTransportFactoryParams {
            addr: None,
            port,
            #[cfg(target_os = "linux")]
            fwmark: None,
        }
    }

    async fn bind_pair(
        reserved: [u8; 3],
        use_reserved: bool,
    ) -> (WarpUdpSend, WarpUdpRecv, std::net::SocketAddr) {
        let mut factory = WarpTransportFactory::new(reserved, use_reserved);
        let (send, recv) = factory.bind(&params(0)).await.unwrap();
        let local = recv.socket.local_addr().unwrap();
        (send, recv, local)
    }

    #[tokio::test]
    async fn warp_transport_stamps_reserved_on_outbound() {
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer.local_addr().unwrap();

        let (send, _recv, _local) = bind_pair([1, 2, 3], true).await;

        send.send_to(Packet::copy_from(&[10, 20, 30, 40, 50]), peer_addr)
            .await
            .unwrap();

        let mut buf = [0u8; 65535];
        let (n, _) =
            tokio::time::timeout(std::time::Duration::from_secs(5), peer.recv_from(&mut buf))
                .await
                .expect("inbound datagram")
                .unwrap();
        assert_eq!(&buf[..n], &[10, 1, 2, 3, 50]);
    }

    #[tokio::test]
    async fn warp_transport_passthrough_when_reserved_disabled() {
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer.local_addr().unwrap();

        let (send, _recv, _local) = bind_pair([1, 2, 3], false).await;

        send.send_to(Packet::copy_from(&[10, 20, 30, 40]), peer_addr)
            .await
            .unwrap();

        let mut buf = [0u8; 65535];
        let (n, _) =
            tokio::time::timeout(std::time::Duration::from_secs(5), peer.recv_from(&mut buf))
                .await
                .expect("inbound datagram")
                .unwrap();
        assert_eq!(&buf[..n], &[10, 20, 30, 40]);
    }

    #[tokio::test]
    async fn warp_transport_zeroes_reserved_on_inbound() {
        let (_send, mut recv, local) = bind_pair([9, 9, 9], true).await;
        let target = std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
            local.port(),
        );

        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        peer.send_to(&[7, 8, 9, 10, 11], target).await.unwrap();

        let mut pool = PacketBufPool::new(4);
        let (packet, source) =
            tokio::time::timeout(std::time::Duration::from_secs(5), recv.recv_from(&mut pool))
                .await
                .expect("inbound datagram")
                .unwrap();
        assert_eq!(source, peer.local_addr().unwrap());
        assert_eq!(packet.as_ref(), &[7, 0, 0, 0, 11]);
    }

    #[tokio::test]
    async fn warp_transport_ignores_short_inbound_datagrams() {
        let (_send, mut recv, local) = bind_pair([9, 9, 9], true).await;
        let target = std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
            local.port(),
        );

        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        peer.send_to(&[7, 8, 9], target).await.unwrap();

        let mut pool = PacketBufPool::new(4);
        let (packet, _source) =
            tokio::time::timeout(std::time::Duration::from_secs(5), recv.recv_from(&mut pool))
                .await
                .expect("inbound datagram")
                .unwrap();
        assert_eq!(packet.as_ref(), &[7, 8, 9]);
    }

    #[test]
    fn warp_transport_factory_construction() {
        let factory = WarpTransportFactory::new([1, 2, 3], true);
        // Just exercises the constructor; `bind` needs an async runtime.
        let _ = factory;
    }
}
