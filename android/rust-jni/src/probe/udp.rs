use std::collections::{HashMap, VecDeque};
use std::net::Ipv4Addr;
use std::os::fd::AsRawFd;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use smoltcp::iface::{SocketHandle, SocketSet};
use smoltcp::socket::udp;
use smoltcp::wire::IpEndpoint;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch, Notify};

use super::autolearn::AutoLearn;
use crate::dns::FakeIpNat;
use crate::transport::ProtectFd;

pub(super) const PROBE_UDP_PORTS: &[u16] = &[443];
const UDP_STALL_TIMEOUT: Duration = Duration::from_secs(4);
pub(super) const UDP_BUF: usize = 16 * 1024;
pub(super) const UDP_META: usize = 16;
const MAX_UDP_REPLIES: usize = 64;
const MAX_UDP_FLOWS_PER_SLOT: usize = 8;

pub(super) type UdpReplyQueue = Arc<Mutex<VecDeque<(Vec<u8>, IpEndpoint)>>>;

pub(super) struct UdpClientFlow {
    real: Ipv4Addr,
    up_tx: mpsc::Sender<Vec<u8>>,
    pub(super) abort_tx: watch::Sender<bool>,
    first_tx_at: Instant,
    last_seen: Instant,
    got_reply: bool,
}

/// A smoltcp UDP socket bound to a (fake_ip, port) multiplexing concurrent client endpoints.
pub(super) struct UdpSlot {
    pub(super) handle: SocketHandle,
    pub(super) fake: Ipv4Addr,
    pub(super) port: u16,
    /// Upstream -> relay replies (datagram + originating app endpoint).
    pub(super) replies: UdpReplyQueue,
    /// Active per-client upstream flows so a second QUIC socket never drops the first.
    pub(super) clients: HashMap<IpEndpoint, UdpClientFlow>,
    /// Domain name from FakeIpNat for QUIC stall detection.
    pub(super) domain: String,
}

/// Bridge smoltcp UDP sessions on the probe pool (QUIC :443) to protected real-IP sockets.
/// The relay is per fake-IP, so replies are sent back to the client the slot last saw.
pub(super) fn pump_udp(
    sockets: &mut SocketSet,
    udp_slots: &mut [UdpSlot],
    nat: &Arc<Mutex<FakeIpNat>>,
    protect: &ProtectFd,
    wakeup: &Arc<Notify>,
    stop: watch::Receiver<bool>,
    auto: &mut AutoLearn,
) {
    let now = Instant::now();
    for slot in udp_slots.iter_mut() {
        // Promoted / expired fake: tear down all client flows on this slot.
        let owned = nat
            .lock()
            .map(|n| n.is_active_probe(slot.fake))
            .unwrap_or(false);
        if !owned {
            if !slot.clients.is_empty() {
                for (_, flow) in slot.clients.drain() {
                    let _ = flow.abort_tx.send(true);
                }
            }
            continue;
        }

        // 1. Drain app datagrams off the smoltcp socket.
        let mut incoming: Vec<(Vec<u8>, IpEndpoint)> = Vec::new();
        loop {
            let next = {
                let s = sockets.get_mut::<udp::Socket>(slot.handle);
                match s.recv() {
                    Ok((d, m)) => Some((d.to_vec(), m.endpoint)),
                    Err(_) => None,
                }
            };
            match next {
                Some((data, client)) => incoming.push((data, client)),
                None => break,
            }
        }

        for (data, client) in incoming {
            let Some(real) = nat
                .lock()
                .ok()
                .and_then(|n| n.probe_target(slot.fake).map(|t| t.real))
            else {
                continue;
            };
            let need_spawn = match slot.clients.get(&client) {
                Some(existing) if existing.real == real && !existing.up_tx.is_closed() => false,
                Some(_) => {
                    if let Some(old) = slot.clients.remove(&client) {
                        let _ = old.abort_tx.send(true);
                    }
                    true
                }
                None => true,
            };
            if need_spawn {
                if slot.clients.len() >= MAX_UDP_FLOWS_PER_SLOT {
                    if let Some(oldest_ep) = slot
                        .clients
                        .iter()
                        .min_by_key(|(_, f)| f.last_seen)
                        .map(|(ep, _)| *ep)
                    {
                        if let Some(old) = slot.clients.remove(&oldest_ep) {
                            let _ = old.abort_tx.send(true);
                        }
                    }
                }
                let (up_tx, up_rx) = mpsc::channel::<Vec<u8>>(32);
                let (abort_tx, abort_rx) = watch::channel(false);
                slot.clients.insert(
                    client,
                    UdpClientFlow {
                        real,
                        up_tx,
                        abort_tx,
                        first_tx_at: now,
                        last_seen: now,
                        got_reply: false,
                    },
                );
                start_upstream_udp(
                    real,
                    slot.port,
                    client,
                    up_rx,
                    abort_rx,
                    slot.replies.clone(),
                    protect.clone(),
                    wakeup.clone(),
                    stop.clone(),
                );
            }
            if let Some(flow) = slot.clients.get_mut(&client) {
                flow.last_seen = now;
                let _ = flow.up_tx.try_send(data);
            }
        }

        // 2. Push relayed upstream replies back into the app-side smoltcp socket.
        loop {
            let next = {
                let mut q = slot.replies.lock().unwrap_or_else(|e| e.into_inner());
                q.pop_front()
            };
            let Some((data, client)) = next else { break };
            let sent = sockets
                .get_mut::<udp::Socket>(slot.handle)
                .send_slice(&data, client)
                .is_ok();
            if !sent {
                let mut q = slot.replies.lock().unwrap_or_else(|e| e.into_inner());
                q.push_front((data, client));
                break;
            }
            if let Some(flow) = slot.clients.get_mut(&client) {
                if !flow.got_reply && !slot.domain.is_empty() {
                    auto.record_success(&slot.domain);
                }
                flow.got_reply = true;
                flow.last_seen = now;
            }
        }

        // 3. Per-client QUIC stall detection and idle cleanup.
        let mut drop_clients = Vec::new();
        for (&ep, flow) in slot.clients.iter() {
            if !flow.got_reply && now.duration_since(flow.first_tx_at) > UDP_STALL_TIMEOUT {
                if !slot.domain.is_empty() {
                    auto.record_failure(&slot.domain, "QUIC stall");
                }
                drop_clients.push(ep);
            } else if now.duration_since(flow.last_seen) > Duration::from_secs(60) {
                drop_clients.push(ep);
            }
        }
        for ep in drop_clients {
            if let Some(old) = slot.clients.remove(&ep) {
                let _ = old.abort_tx.send(true);
            }
        }
    }
}

/// Spawn one protected upstream relay per (fake_ip, port, client_endpoint).
#[allow(clippy::too_many_arguments)]
fn start_upstream_udp(
    real: Ipv4Addr,
    port: u16,
    client: IpEndpoint,
    mut up_rx: mpsc::Receiver<Vec<u8>>,
    mut abort_rx: watch::Receiver<bool>,
    replies: UdpReplyQueue,
    protect: ProtectFd,
    wakeup: Arc<Notify>,
    mut stop: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await else {
            return;
        };
        if !protect(sock.as_raw_fd()) {
            return;
        }
        if sock.connect((real, port)).await.is_err() {
            return;
        }
        let mut buf = [0u8; UDP_BUF];
        loop {
            loop {
                match sock.try_recv(&mut buf) {
                    Ok(n) if n > 0 => {
                        let mut q = replies.lock().unwrap_or_else(|e| e.into_inner());
                        if q.len() >= MAX_UDP_REPLIES {
                            break;
                        }
                        q.push_back((buf[..n].to_vec(), client));
                        drop(q);
                        wakeup.notify_one();
                    }
                    _ => break,
                }
            }
            tokio::select! {
                biased;

                _ = stop.changed() => break,
                _ = abort_rx.changed() => break,

                d = up_rx.recv() => {
                    let Some(data) = d else { break };
                    if sock.send(&data).await.is_err() {
                        break;
                    }
                }

                r = sock.recv(&mut buf) => {
                    match r {
                        Ok(n) if n > 0 => {
                            let mut q = replies.lock().unwrap_or_else(|e| e.into_inner());
                            if q.len() < MAX_UDP_REPLIES {
                                q.push_back((buf[..n].to_vec(), client));
                                drop(q);
                                wakeup.notify_one();
                            }
                        }
                        Ok(_) => {}
                        Err(_) => break,
                    }
                }
            }
            if *abort_rx.borrow_and_update() || *stop.borrow_and_update() {
                break;
            }
        }
    });
}
