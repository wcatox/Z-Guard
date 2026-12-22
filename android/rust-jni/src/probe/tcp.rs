use std::collections::{HashMap, VecDeque};
use std::net::{Ipv4Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use smoltcp::iface::{SocketHandle, SocketSet};
use smoltcp::socket::tcp;
use smoltcp::wire::IpAddress;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpSocket;
use tokio::sync::{mpsc, watch, Notify};
use zguard_core::LogBuffer;

use super::autolearn::AutoLearn;
use crate::dns::FakeIpNat;
use crate::transport::ProtectFd;

const TLS_PORT: u16 = 443;
pub(super) const PROBE_TCP_PORTS: &[u16] = &[443, 80];
pub(super) const TCP_SLOTS_PER_PORT: usize = 4;
const STALL_TIMEOUT: Duration = Duration::from_secs(5);
pub(super) const TCP_BUF: usize = 8 * 1024;
const MAX_FROM_UP_BYTES: usize = 128 * 1024;
const MAX_APP_TX_QUEUE: usize = 32;

pub(super) enum FlowEvent {
    /// Upstream connected OK.
    Connected,
    /// Upstream closed after `after_hello` bytes were sent with no reply seen.
    Closed { after_hello: bool },
    /// Upstream reset/aborted after `after_hello` was sent.
    Failed { after_hello: bool },
    /// Upstream never connected (refused / unreachable) — never counted as a block.
    ConnectFailed,
    /// TCP SYN timed out (4s) on a DPI port (443/80) — potential blackhole, record for auto-learn.
    SynTimeout,
}

type TcpUpQueue = Arc<Mutex<(VecDeque<Vec<u8>>, usize)>>;

/// A single bridged inbound TCP connection.
pub(super) struct TcpFlow {
    id: usize,
    domain: String,
    /// Bounded app -> upstream queue (`None` once the app sends FIN / CloseWait).
    app_tx: Option<mpsc::Sender<Vec<u8>>>,
    /// Bounded upstream -> app mailbox + tracked byte count, drained into smoltcp each tick.
    from_up: TcpUpQueue,
    /// Signals the upstream task to give up.
    abort_tx: watch::Sender<bool>,
    /// Whether the app has sent its first payload (the TLS ClientHello) upstream.
    hello_sent: bool,
    hello_at: Option<Instant>,
    /// Whether the server has replied yet (=> not DPI-blocked).
    got_reply: bool,
    /// Upstream sent EOF: drain `from_up` completely, then send graceful FIN via `sock.close()`.
    upstream_eof: bool,
    /// Timestamp when `sock.close()` was called so abandoned half-closed flows cannot pin slots.
    closed_at: Option<Instant>,
}

/// A smoltcp TCP listener slot for one (fake_ip, port). smoltcp 0.12 accepts exactly one
/// connection per socket, so several slots are kept per endpoint.
pub(super) struct TcpSlot {
    pub(super) fake_ip: Ipv4Addr,
    pub(super) port: u16,
    pub(super) handle: SocketHandle,
}

pub(super) fn listen_slot(sock: &mut tcp::Socket, fake: Ipv4Addr, port: u16) {
    let ep = smoltcp::wire::IpListenEndpoint {
        addr: Some(IpAddress::from(fake)),
        port,
    };
    let _ = sock.listen(ep);
}

/// Bridge newly-accepted TCP sockets and shuttle bytes for active flows.
#[allow(clippy::too_many_arguments)]
pub(super) fn pump_tcp(
    sockets: &mut SocketSet,
    slots: &[TcpSlot],
    flows: &mut HashMap<SocketHandle, TcpFlow>,
    by_id: &mut HashMap<usize, SocketHandle>,
    flow_seq: &mut usize,
    ev_tx: &mpsc::UnboundedSender<(usize, FlowEvent)>,
    wakeup: &Arc<Notify>,
    nat: &Arc<Mutex<FakeIpNat>>,
    protect: &ProtectFd,
    auto: &mut AutoLearn,
    stop: watch::Receiver<bool>,
) {
    // 1. Detect freshly established slots and start an upstream task for each.
    for slot in slots.iter() {
        let established = {
            let s = sockets.get::<tcp::Socket>(slot.handle);
            s.state() == tcp::State::Established
        };
        if established && !flows.contains_key(&slot.handle) {
            // Reuse the slot only if it is a listener we know how to reach.
            let Some(target) = nat.lock().ok().and_then(|n| n.probe_target(slot.fake_ip)) else {
                // Fake no longer owned by the relay (promoted / expired) — reset the app.
                sockets.get_mut::<tcp::Socket>(slot.handle).abort();
                continue;
            };
            *flow_seq += 1;
            let id = *flow_seq;
            let (app_tx, app_rx) = mpsc::channel::<Vec<u8>>(MAX_APP_TX_QUEUE);
            let from_up: TcpUpQueue = Arc::new(Mutex::new((VecDeque::new(), 0)));
            let (abort_tx, abort_rx) = watch::channel(false);
            by_id.insert(id, slot.handle);
            flows.insert(
                slot.handle,
                TcpFlow {
                    id,
                    domain: target.domain,
                    app_tx: Some(app_tx),
                    from_up: from_up.clone(),
                    abort_tx,
                    hello_sent: false,
                    hello_at: None,
                    got_reply: false,
                    upstream_eof: false,
                    closed_at: None,
                },
            );
            start_upstream(
                id,
                target.real,
                slot.port,
                slot.port == TLS_PORT,
                ev_tx.clone(),
                app_rx,
                from_up,
                wakeup.clone(),
                abort_rx,
                protect.clone(),
                stop.clone(),
            );
        }
    }

    // 2. App -> upstream, and upstream -> app, for every live flow.
    let handles: Vec<SocketHandle> = flows.keys().copied().collect();
    for handle in handles {
        let Some(flow) = flows.get_mut(&handle) else {
            continue;
        };
        let domain = flow.domain.clone();
        let is_tls = {
            sockets
                .get::<tcp::Socket>(handle)
                .local_endpoint()
                .map(|e| e.port == TLS_PORT)
                .unwrap_or(false)
        };

        // App -> upstream (backpressure: stop reading when bounded channel has no slot).
        {
            let sock = sockets.get_mut::<tcp::Socket>(handle);
            if let Some(ref tx) = flow.app_tx {
                let mut buf = [0u8; 8 * 1024];
                while sock.can_recv() && tx.capacity() > 0 {
                    match sock.recv_slice(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if is_tls && !flow.hello_sent {
                                flow.hello_sent = true;
                                flow.hello_at = Some(Instant::now());
                            }
                            if tx.try_send(buf[..n].to_vec()).is_err() {
                                break;
                            }
                        }
                    }
                }
            }
            if flow.app_tx.is_some()
                && !sock.can_recv()
                && matches!(
                    sock.state(),
                    tcp::State::CloseWait | tcp::State::Closing | tcp::State::LastAck
                )
            {
                // App sent FIN: drop app_tx so upstream task shuts down its write-half promptly.
                flow.app_tx = None;
            }
        }

        // Upstream -> app.
        let queue_empty = {
            let sock = sockets.get_mut::<tcp::Socket>(handle);
            let mut guard = flow.from_up.lock().unwrap_or_else(|e| e.into_inner());
            let (q, queued_bytes) = &mut *guard;
            let mut wrote_any = false;
            while let Some(front) = q.front_mut() {
                if front.is_empty() {
                    q.pop_front();
                    continue;
                }
                match sock.send_slice(front) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        wrote_any = true;
                        *queued_bytes = queued_bytes.saturating_sub(n);
                        if n == front.len() {
                            q.pop_front();
                        } else {
                            front.drain(..n);
                            break;
                        }
                    }
                }
            }
            if wrote_any && is_tls && !flow.got_reply {
                // Server answered the ClientHello → not DPI-blocked.
                flow.got_reply = true;
                auto.record_success(&domain);
            }
            q.is_empty()
        };

        if flow.upstream_eof && queue_empty && flow.closed_at.is_none() {
            let sock = sockets.get_mut::<tcp::Socket>(handle);
            if matches!(
                sock.state(),
                tcp::State::Established | tcp::State::CloseWait
            ) {
                sock.close();
                flow.closed_at = Some(Instant::now());
            }
        }

        // Socket torn down by the peer (app) or half-closed timeout → clean up & free slot immediately.
        let (closed, should_abort) = {
            let s = sockets.get::<tcp::Socket>(handle);
            let timed_out = flow
                .closed_at
                .is_some_and(|t| t.elapsed() > Duration::from_secs(10));
            let finished = matches!(s.state(), tcp::State::Closed | tcp::State::TimeWait);
            (
                finished || timed_out,
                !matches!(s.state(), tcp::State::Closed),
            )
        };
        if closed {
            if should_abort {
                sockets.get_mut::<tcp::Socket>(handle).abort();
            }
            teardown(handle, flows, by_id);
        }
    }

    // 3. Re-arm slots whose connection finished.
    for slot in slots.iter() {
        if flows.contains_key(&slot.handle) {
            continue;
        }
        let s = sockets.get::<tcp::Socket>(slot.handle);
        if s.is_listening() || s.is_open() {
            continue;
        }
        let _ = s;
        let s = sockets.get_mut::<tcp::Socket>(slot.handle);
        s.abort();
        listen_slot(s, slot.fake_ip, slot.port);
    }
}

/// Spawn the upstream connector/shuttler task for a TCP flow.
#[allow(clippy::too_many_arguments)]
fn start_upstream(
    id: usize,
    real: Ipv4Addr,
    port: u16,
    is_tls: bool,
    ev_tx: mpsc::UnboundedSender<(usize, FlowEvent)>,
    mut app_rx: mpsc::Receiver<Vec<u8>>,
    from_up: TcpUpQueue,
    wakeup: Arc<Notify>,
    mut abort_rx: watch::Receiver<bool>,
    protect: ProtectFd,
    mut stop: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        let peer = SocketAddr::from((real, port));
        let Ok(socket) = TcpSocket::new_v4() else {
            let _ = ev_tx.send((id, FlowEvent::ConnectFailed));
            return;
        };
        // Bypass the tunnel BEFORE connect() so SYN never enters TUN; fail closed if protect() fails.
        if !protect(socket.as_raw_fd()) {
            let _ = ev_tx.send((id, FlowEvent::ConnectFailed));
            return;
        }
        let stream = match tokio::time::timeout(Duration::from_secs(4), socket.connect(peer)).await
        {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                // Real connection error (refused/unreachable) — not a DPI signal.
                let is_timeout = matches!(e.kind(), std::io::ErrorKind::TimedOut);
                let _ = ev_tx.send(if is_timeout && is_tls {
                    (id, FlowEvent::SynTimeout)
                } else {
                    (id, FlowEvent::ConnectFailed)
                });
                return;
            }
            Err(_) => {
                // Timeout (Elapsed) — SYN blackhole on TLS port, record for auto-learn.
                let _ = ev_tx.send(if is_tls {
                    (id, FlowEvent::SynTimeout)
                } else {
                    (id, FlowEvent::ConnectFailed)
                });
                return;
            }
        };
        let _ = ev_tx.send((id, FlowEvent::Connected));

        let (mut rd, mut wr) = stream.into_split();
        let mut buf = [0u8; 8 * 1024];
        let mut hello_sent = false; // only tracked for TLS (port 443)
        let mut app_closed = false;

        loop {
            let read_paused = from_up
                .lock()
                .map(|g| g.1 >= MAX_FROM_UP_BYTES)
                .unwrap_or(false);
            tokio::select! {
                _ = stop.changed() => break,
                _ = abort_rx.changed() => break,

                b = app_rx.recv(), if !app_closed => {
                    match b {
                        Some(data) => {
                            if is_tls && !data.is_empty() {
                                hello_sent = true;
                            }
                            if wr.write_all(&data).await.is_err() {
                                let _ = ev_tx.send((id, FlowEvent::Failed { after_hello: is_tls && hello_sent }));
                                break;
                            }
                        }
                        None => {
                            app_closed = true;
                            let _ = wr.shutdown().await;
                        }
                    }
                }

                r = rd.read(&mut buf), if !read_paused => {
                    match r {
                        Ok(0) => {
                            let _ = ev_tx.send((id, FlowEvent::Closed { after_hello: is_tls && hello_sent }));
                            break;
                        }
                        Ok(n) => {
                            let mut guard = from_up.lock().unwrap_or_else(|e| e.into_inner());
                            guard.0.push_back(buf[..n].to_vec());
                            guard.1 = guard.1.saturating_add(n);
                            drop(guard);
                            wakeup.notify_one();
                        }
                        Err(_) => {
                            let _ = ev_tx.send((id, FlowEvent::Failed { after_hello: is_tls && hello_sent }));
                            break;
                        }
                    }
                }

                _ = tokio::time::sleep(Duration::from_millis(15)), if read_paused => {
                    wakeup.notify_one();
                }
            }
        }
    });
}

pub(super) fn handle_flow_event(
    handle: SocketHandle,
    ev: FlowEvent,
    flows: &mut HashMap<SocketHandle, TcpFlow>,
    by_id: &mut HashMap<usize, SocketHandle>,
    sockets: &mut SocketSet,
    auto: &mut AutoLearn,
    logs: &Arc<LogBuffer>,
) {
    let domain = match flows.get(&handle) {
        Some(f) => f.domain.clone(),
        None => return,
    };
    match ev {
        FlowEvent::Connected => {}
        FlowEvent::ConnectFailed => {
            let s = sockets.get_mut::<tcp::Socket>(handle);
            s.abort();
            teardown(handle, flows, by_id);
        }
        FlowEvent::SynTimeout => {
            // SYN timeout on DPI port (443/80) — potential ISP blackhole, record for auto-learn.
            logs.log(format!("[AUTO-DPI] {domain} SYN timeout"));
            auto.record_failure(&domain, "SYN timeout");
            let s = sockets.get_mut::<tcp::Socket>(handle);
            s.abort();
            teardown(handle, flows, by_id);
        }
        FlowEvent::Closed { after_hello } => {
            let (got_reply, has_pending_up) = flows
                .get(&handle)
                .map(|f| {
                    let pending = f.from_up.lock().map(|g| !g.0.is_empty()).unwrap_or(false);
                    (f.got_reply, pending)
                })
                .unwrap_or((false, false));
            if after_hello && !got_reply && !has_pending_up {
                logs.log(format!("[AUTO-DPI] {domain} closed after ClientHello"));
                auto.record_failure(&domain, "closed after ClientHello");
                let s = sockets.get_mut::<tcp::Socket>(handle);
                s.abort();
                teardown(handle, flows, by_id);
            } else if let Some(flow) = flows.get_mut(&handle) {
                // Defer graceful FIN until pump_tcp finishes draining `from_up` into smoltcp.
                flow.upstream_eof = true;
            }
        }
        FlowEvent::Failed { after_hello } => {
            let (got_reply, has_pending_up) = flows
                .get(&handle)
                .map(|f| {
                    let pending = f.from_up.lock().map(|g| !g.0.is_empty()).unwrap_or(false);
                    (f.got_reply, pending)
                })
                .unwrap_or((false, false));
            if after_hello && !got_reply && !has_pending_up {
                logs.log(format!("[AUTO-DPI] {domain} reset after ClientHello"));
                auto.record_failure(&domain, "reset after ClientHello");
            }
            let s = sockets.get_mut::<tcp::Socket>(handle);
            s.abort();
            teardown(handle, flows, by_id);
        }
    }
}

pub(super) fn teardown(
    handle: SocketHandle,
    flows: &mut HashMap<SocketHandle, TcpFlow>,
    by_id: &mut HashMap<usize, SocketHandle>,
) {
    if let Some(f) = flows.remove(&handle) {
        let _ = f.abort_tx.send(true);
        by_id.remove(&f.id);
    }
}

/// Stall detector: a ClientHello forwarded with no server reply within STALL_TIMEOUT is a
/// DPI black-hole; abort the app connection and count the failure.
pub(super) fn check_stalls(
    flows: &mut HashMap<SocketHandle, TcpFlow>,
    by_id: &mut HashMap<usize, SocketHandle>,
    sockets: &mut SocketSet,
    auto: &mut AutoLearn,
    logs: &Arc<LogBuffer>,
) {
    let now = Instant::now();
    let mut stalled = Vec::new();
    for (h, f) in flows.iter() {
        if f.hello_sent && !f.got_reply {
            if let Some(t) = f.hello_at {
                if now.duration_since(t) > STALL_TIMEOUT {
                    stalled.push((*h, f.domain.clone()));
                }
            }
        }
    }
    for (h, domain) in &stalled {
        logs.log(format!("[AUTO-DPI] {domain} stall after ClientHello"));
        auto.record_failure(domain, "stall after ClientHello");
        sockets.get_mut::<tcp::Socket>(*h).abort();
    }
    for (h, _) in stalled {
        teardown(h, flows, by_id);
    }
}
