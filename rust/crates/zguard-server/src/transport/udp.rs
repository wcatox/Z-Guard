use std::io;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;

use gotatun::packet::Packet;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use zguard_proto::WgObfs;

use super::session::SockKind;
use super::{configure_socket_buffers, decode_payload, is_wireguard_data, TransportControl};
use crate::store::ServerTransportMode;

pub(super) fn is_transient_udp_error(err: &io::Error) -> bool {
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
            | io::ErrorKind::Other
    )
}

fn process_udp_datagram(
    obfs: &WgObfs,
    control: &TransportControl,
    mode: ServerTransportMode,
    raw: &[u8],
    real_src: SocketAddr,
    kind: SockKind,
    out_buf: &mut Vec<u8>,
) -> Option<(Packet, SocketAddr)> {
    if !mode.allows_udp() || raw.len() < 4 {
        return None;
    }
    let payload_len = decode_payload(obfs, raw, out_buf)?;
    let payload = &out_buf[..payload_len];
    let is_data = is_wireguard_data(payload);
    let vaddr = {
        let mut table = control.table.lock().unwrap_or_else(|e| e.into_inner());
        if is_data {
            // Only forward data packets for already-authenticated sessions.
            table.lookup_udp(real_src, kind)?
        } else {
            let mapped = table.map_udp(real_src, kind);
            if mapped.port() == 0 {
                return None;
            }
            mapped
        }
    };
    control.udp_rx_pkts.fetch_add(1, Ordering::Relaxed);
    if is_data {
        control.set_client_sent_masked(vaddr, !is_wireguard_data(raw));
    }
    Some((Packet::copy_from(payload), vaddr))
}

pub(super) fn handle_udp_recv(
    res: io::Result<(usize, SocketAddr)>,
    buf: &[u8],
    obfs: &WgObfs,
    control: &TransportControl,
    mode: ServerTransportMode,
    kind: SockKind,
    out_buf: &mut Vec<u8>,
) -> io::Result<Option<(Packet, SocketAddr)>> {
    match res {
        Ok((len, real_src)) => Ok(process_udp_datagram(
            obfs,
            control,
            mode,
            &buf[..len],
            real_src,
            kind,
            out_buf,
        )),
        Err(e) if is_transient_udp_error(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

pub(super) async fn bind_udp_socket(port: u16) -> io::Result<UdpSocket> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    let _ = sock.set_reuse_address(true);
    configure_socket_buffers(&sock);
    sock.set_nonblocking(true)?;
    sock.bind(&SocketAddr::from(([0, 0, 0, 0], port)).into())?;
    UdpSocket::from_std(sock.into())
}
