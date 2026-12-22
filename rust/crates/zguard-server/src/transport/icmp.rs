use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use gotatun::packet::Packet;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::sync::mpsc;
use zguard_proto::udp2icmp::decap_server_slice;
use zguard_proto::{encode_server_icmp_into, IcmpMessage, WgObfs, ICMP_ECHO_REQUEST};

use super::{configure_socket_buffers, decode_payload, is_wireguard_data, TransportControl};
use crate::store::ServerTransportMode;

pub(super) const ICMP_CHANNEL_CAP: usize = 4096;
const PING_REPLY_MIN_INTERVAL: Duration = Duration::from_millis(200);
const PING_REPLY_PEERS_MAX: usize = 4096;
const MAX_PLAIN_PING_PAYLOAD: usize = 128;

/// Temporarily sets `net.ipv4.icmp_echo_ignore_all=1` so the kernel does not
/// answer pings before our raw-socket pipeline sees them, and restores the
/// previous value when the transport shuts down.
#[cfg(target_os = "linux")]
pub(super) struct IcmpEchoSysctlGuard {
    path: &'static str,
    original: String,
    active: bool,
}

#[cfg(target_os = "linux")]
impl IcmpEchoSysctlGuard {
    const SYSCTL_PATH: &'static str = "/proc/sys/net/ipv4/icmp_echo_ignore_all";

    /// Returns `None` when the sysctl is unreadable or unwritable (container
    /// without `/proc/sys` access, non-root, ...).
    pub(super) fn activate() -> Option<Self> {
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
pub(super) struct IcmpEchoSysctlGuard;

#[cfg(not(target_os = "linux"))]
impl IcmpEchoSysctlGuard {
    pub(super) fn activate() -> Option<Self> {
        None
    }
}

pub(super) struct IcmpReplyState<'a> {
    pub tx: &'a Option<mpsc::Sender<(Vec<u8>, Ipv4Addr)>>,
    pub replies: &'a mut HashMap<Ipv4Addr, Instant>,
}

fn reply_to_plain_ping_with(
    reply: IcmpReplyState<'_>,
    src_ip: Ipv4Addr,
    id: u16,
    seq: u16,
    payload: &[u8],
) {
    if payload.len() > MAX_PLAIN_PING_PAYLOAD {
        return;
    }
    let Some(tx) = reply.tx else {
        return;
    };
    let now = Instant::now();
    let max_age = PING_REPLY_MIN_INTERVAL * 10;

    if reply.replies.len() >= PING_REPLY_PEERS_MAX {
        reply
            .replies
            .retain(|_, &mut ts| now.duration_since(ts) < max_age);
        if reply.replies.len() >= PING_REPLY_PEERS_MAX {
            reply.replies.clear();
        }
    }

    if let Some(last) = reply.replies.get(&src_ip) {
        if now.duration_since(*last) < PING_REPLY_MIN_INTERVAL {
            return;
        }
    }
    let mut pkt = Vec::with_capacity(payload.len().saturating_add(16));
    encode_server_icmp_into(&mut pkt, seq, id, payload);
    if tx.try_send((pkt, src_ip)).is_ok() {
        reply.replies.insert(src_ip, now);
    }
}

pub(super) fn process_icmp_frame(
    bytes: &[u8],
    src_addr: SocketAddr,
    obfs: &WgObfs,
    control: &TransportControl,
    mode: ServerTransportMode,
    reply: IcmpReplyState<'_>,
    out_buf: &mut Vec<u8>,
) -> Option<(Packet, SocketAddr)> {
    let IpAddr::V4(src_ip) = src_addr.ip() else {
        return None;
    };
    let (icmp_type, code, id, seq, payload) = IcmpMessage::parse_icmp_echo_slice(bytes)?;
    if icmp_type != ICMP_ECHO_REQUEST || code != 0 {
        return None;
    }
    if !mode.allows_icmp() {
        if control.icmp_guard_active() {
            reply_to_plain_ping_with(reply, src_ip, id, seq, payload);
        }
        return None;
    }
    let Some((_s, _d, udp_payload)) = decap_server_slice(id, seq, payload, true) else {
        reply_to_plain_ping_with(reply, src_ip, id, seq, payload);
        return None;
    };
    let Some(payload_len) = decode_payload(obfs, udp_payload, out_buf) else {
        reply_to_plain_ping_with(reply, src_ip, id, seq, payload);
        return None;
    };
    let wire_payload = &out_buf[..payload_len];
    let is_data = is_wireguard_data(wire_payload);
    let vaddr_opt = {
        let mut table = control.table.lock().unwrap_or_else(|e| e.into_inner());
        if is_data {
            table.lookup_icmp(src_ip, id)
        } else {
            let mapped = table.map_icmp(src_ip, id);
            (mapped.port() != 0).then_some(mapped)
        }
    };
    if let Some(vaddr) = vaddr_opt {
        control.icmp_rx_pkts.fetch_add(1, Ordering::Relaxed);
        if is_data {
            control.set_client_sent_masked(vaddr, !is_wireguard_data(udp_payload));
        }
        Some((Packet::copy_from(wire_payload), vaddr))
    } else if is_data {
        // Unauthenticated `[4,0,0,0]` with no existing session:
        // answer like an ordinary ping to eliminate the DPI oracle.
        reply_to_plain_ping_with(reply, src_ip, id, seq, payload);
        None
    } else {
        None
    }
}

pub(super) fn open_raw_icmp_socket() -> io::Result<Socket> {
    let sock = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::ICMPV4))?;
    configure_socket_buffers(&sock);
    sock.set_read_timeout(Some(Duration::from_millis(500)))?;
    Ok(sock)
}

pub(super) fn spawn_icmp_writer(
    socket: Arc<Socket>,
    mut rx: mpsc::Receiver<(Vec<u8>, Ipv4Addr)>,
) -> io::Result<()> {
    std::thread::Builder::new()
        .name("zguard-srv-icmp-tx".to_string())
        .spawn(move || {
            while let Some((packet, ip)) = rx.blocking_recv() {
                let dst = SockAddr::from(SocketAddr::new(IpAddr::V4(ip), 0));
                let _ = socket.send_to(&packet, &dst);
            }
        })?;
    Ok(())
}

pub(super) fn spawn_icmp_reader(
    socket: Arc<Socket>,
    tx: mpsc::Sender<(Vec<u8>, SocketAddr)>,
) -> io::Result<()> {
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
        })?;
    Ok(())
}
