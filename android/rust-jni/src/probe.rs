//! Direct-probe userspace relay + DPI-block auto-learner (`AutoLearn`).
//!
//! Serves the `198.19.0.0/16` fake-IP pool that [`crate::dns::FakeIpNat::alloc_probe_fake`]
//! hands out in Split mode. The phone resolves an unknown foreign domain to a
//! `198.19.x.x` address and connects to it; the TUN reader forwards those packets here,
//! where the relay:
//!   1. terminates the app's TCP/UDP session with `smoltcp` (raw IPv4, medium-ip),
//!   2. opens a *protected* (VPN-bypassing) socket to the real IP via `VpnService.protect`,
//!   3. watches the TLS `ClientHello` on port 443: an immediate reset after the hello, or a
//!      stall with no server reply, is counted as a DPI block for that domain. Past the
//!      threshold the domain is appended to `autohostlist.txt` and [`crate::dns::FakeIpNat::promote_to_vpn`]
//!      moves it onto WireGuard, so retries and future DNS go through the tunnel.
//!
//! The probe relay intentionally focuses on the TLS/QUIC ports DPI actually blocks
//! (`PROBE_TCP_PORTS` / `PROBE_UDP_PORTS`); everything outside that set never reaches it
//! because the DNS layer returns a real IP directly.

use std::collections::{HashMap, VecDeque};
use std::net::{Ipv4Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{self, DeviceCapabilities, Medium};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::Instant as SmInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, UdpSocket};
use tokio::sync::{mpsc, watch, Notify};
use zguard_core::lists::{is_auto_eligible, normalize_domain, ListStore};
use zguard_core::LogBuffer;

use crate::dns::FakeIpNat;
use crate::transport::ProtectFd;

/// Second-octet of the probe pool, used for the interface's dummy local address.
const PROBE_GW: Ipv4Addr = Ipv4Addr::new(198, 19, 0, 1);
/// TCP ports bridged for each probe fake-IP. Only [`TLS_PORT`] drives `AutoLearn`.
const TLS_PORT: u16 = 443;
const PROBE_TCP_PORTS: &[u16] = &[443, 80];
const PROBE_UDP_PORTS: &[u16] = &[443];
/// Concurrent inbound TCP sockets kept ready per (fake_ip, port) — smoltcp 0.12 has no
/// backlog, so a fixed pool bounds how many simultaneous connections the relay accepts.
const TCP_SLOTS_PER_PORT: usize = 3;

const STALL_TIMEOUT: Duration = Duration::from_secs(5);
const UDP_STALL_TIMEOUT: Duration = Duration::from_secs(4);
const FAIL_WINDOW: Duration = Duration::from_secs(60);
const FAIL_THRESHOLD: usize = 2;

const TCP_BUF: usize = 16 * 1024;
const UDP_BUF: usize = 8 * 1024;
const UDP_META: usize = 8;
/// Maximum live probe fake-IPs tracked by the relay before new ones are ignored.
const MAX_FAKES: usize = 512;

// ---------------------------------------------------------------------------
// DPI block detector
// ---------------------------------------------------------------------------

/// Per-domain DPI-failure accounting, driven entirely from the relay tick.
struct AutoLearn {
    lists: Arc<ListStore>,
    nat: Arc<Mutex<FakeIpNat>>,
    logs: Arc<LogBuffer>,
    failures: HashMap<String, Vec<Instant>>,
}

impl AutoLearn {
    fn new(lists: Arc<ListStore>, nat: Arc<Mutex<FakeIpNat>>, logs: Arc<LogBuffer>) -> Self {
        Self {
            lists,
            nat,
            logs,
            failures: HashMap::new(),
        }
    }

    fn eligible(&self, domain: &str) -> bool {
        let d = normalize_domain(domain);
        !d.is_empty() && is_auto_eligible(&d, &self.lists.snapshot(), None)
    }

    /// A direct TLS connection for `domain` looked DPI-blocked (reset/stall after the
    /// ClientHello). Records it and, past the threshold, learns + promotes to VPN.
    fn record_failure(&mut self, domain: &str, reason: &str) {
        let domain = normalize_domain(domain);
        if domain.is_empty() || !self.eligible(&domain) {
            return;
        }
        let now = Instant::now();
        let entries = self.failures.entry(domain.clone()).or_default();
        entries.retain(|t| now.duration_since(*t) <= FAIL_WINDOW);
        entries.push(now);
        if entries.len() < FAIL_THRESHOLD {
            return;
        }
        self.failures.remove(&domain);

        match self.lists.append_auto(&domain) {
            Ok(true) => {
                self.logs
                    .log(format!("[AUTO-DPI] + {domain} → VPN ({reason})"));
                if let Ok(mut nat) = self.nat.lock() {
                    nat.promote_to_vpn(&domain);
                }
                let _ = self.lists.flush_auto();
            }
            Ok(false) => {}
            Err(e) => self
                .logs
                .log(format!("[AUTO-DPI] append_auto {domain}: {e}")),
        }
    }

    /// A direct connection succeeded — forget any pending failures for the domain.
    fn record_success(&mut self, domain: &str) {
        self.failures.remove(&normalize_domain(domain));
    }
}

// ---------------------------------------------------------------------------
// smoltcp device backed by in-process FIFOs (raw IPv4, medium-ip)
// ---------------------------------------------------------------------------

/// A queue-based [`phy::Device`]. The TUN reader pushes probe packets into `inbound`;
/// after each `iface.poll`, `outbound` holds the reply frames to write back to the TUN.
pub struct TunIpDevice {
    inbound: VecDeque<Vec<u8>>,
    outbound: VecDeque<Vec<u8>>,
    mtu: usize,
}

impl TunIpDevice {
    fn new(mtu: u16) -> Self {
        Self {
            inbound: VecDeque::new(),
            outbound: VecDeque::new(),
            mtu: (mtu as usize).clamp(1280, 1500),
        }
    }
}

pub struct TunRxToken {
    data: Vec<u8>,
}

impl phy::RxToken for TunRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.data)
    }
}

pub struct TunTxToken<'a> {
    out: &'a mut VecDeque<Vec<u8>>,
}

impl<'a> phy::TxToken for TunTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let result = f(&mut buf);
        self.out.push_back(buf);
        result
    }
}

impl phy::Device for TunIpDevice {
    type RxToken<'a> = TunRxToken;
    type TxToken<'a> = TunTxToken<'a>;

    fn receive(&mut self, _ts: SmInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.inbound.pop_front()?;
        Some((
            TunRxToken { data: pkt },
            TunTxToken {
                out: &mut self.outbound,
            },
        ))
    }

    fn transmit(&mut self, _ts: SmInstant) -> Option<Self::TxToken<'_>> {
        Some(TunTxToken {
            out: &mut self.outbound,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

// ---------------------------------------------------------------------------
// Relay sessions
// ---------------------------------------------------------------------------

enum FlowEvent {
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

/// A single bridged inbound TCP connection.
struct TcpFlow {
    id: usize,
    domain: String,
    /// App -> upstream (bytes read from the smoltcp socket).
    app_tx: mpsc::UnboundedSender<Vec<u8>>,
    /// Upstream -> app mailbox, drained into smoltcp each tick.
    from_up: Arc<Mutex<VecDeque<Vec<u8>>>>,
    /// Signals the upstream task to give up.
    abort_tx: watch::Sender<bool>,
    /// Whether the app has sent its first payload (the TLS ClientHello) upstream.
    hello_sent: bool,
    hello_at: Option<Instant>,
    /// Whether the server has replied yet (=> not DPI-blocked).
    got_reply: bool,
}

/// A smoltcp TCP listener slot for one (fake_ip, port). smoltcp 0.12 accepts exactly one
/// connection per socket, so several slots are kept per endpoint.
struct TcpSlot {
    fake_ip: Ipv4Addr,
    port: u16,
    handle: SocketHandle,
}

type UdpReplyQueue = Arc<Mutex<VecDeque<(Vec<u8>, IpEndpoint)>>>;

/// A smoltcp UDP socket bound to a (fake_ip, port) plus its protected upstream relay state.
/// The relay is per fake-IP, so app replies are NATed back to the client the slot last saw.
struct UdpSlot {
    handle: SocketHandle,
    fake: Ipv4Addr,
    real: Ipv4Addr,
    port: u16,
    last_client: Option<IpEndpoint>,
    /// Upstream -> relay replies (datagram + the app endpoint to reply to).
    replies: UdpReplyQueue,
    /// App -> upstream datagram queue for the running relay task.
    up_tx: Option<mpsc::UnboundedSender<(Vec<u8>, IpEndpoint)>>,
    /// Aborts the current relay task when the client changes.
    abort_tx: Option<watch::Sender<bool>>,
    /// Domain name from FakeIpNat for QUIC stall detection.
    domain: String,
    /// First outbound datagram timestamp for stall detection.
    first_tx_at: Option<Instant>,
    /// Whether we've received any reply from the upstream server.
    got_reply: bool,
}

enum ProbeCtl {
    Register(Ipv4Addr),
    Unregister(Ipv4Addr),
}

/// Handle given to the tunnel so it can notify the relay of allocated / evicted probe IPs.
pub struct ProbeRelay {
    ctl_tx: mpsc::UnboundedSender<ProbeCtl>,
}

impl ProbeRelay {
    /// Register `fake_ip` so the relay opens listeners before the app connects.
    pub fn register(&self, fake_ip: Ipv4Addr) {
        let _ = self.ctl_tx.send(ProbeCtl::Register(fake_ip));
    }

    /// Unregister an evicted `fake_ip` and free its smoltcp sockets.
    pub fn unregister(&self, fake_ip: Ipv4Addr) {
        let _ = self.ctl_tx.send(ProbeCtl::Unregister(fake_ip));
    }
}

/// Everything the relay needs. Built once per tunnel from `start_inner`.
pub struct ProbeRelayHandle {
    /// Feed a TUN packet destined to a probe fake-IP into the relay.
    pub tun_in: mpsc::Sender<Vec<u8>>,
    /// The control sender lives inside `ProbeRelay`; kept here for symmetry.
    pub relay: ProbeRelay,
}

/// Spawn the probe relay. Returns the relay handle plus the outbound TUN writer receiver
/// (packets to `198.19.x.x` replies) and the control receiver, already wired into a task.
#[allow(clippy::too_many_arguments)]
pub fn spawn(
    mtu: u16,
    enabled: bool,
    tun_out: mpsc::Sender<Vec<u8>>,
    nat: Arc<Mutex<FakeIpNat>>,
    lists: Arc<ListStore>,
    logs: Arc<LogBuffer>,
    protect: ProtectFd,
    stop: watch::Receiver<bool>,
) -> ProbeRelayHandle {
    let (tun_in_tx, tun_in_rx) = mpsc::channel::<Vec<u8>>(512);
    let (ctl_tx, ctl_rx) = mpsc::unbounded_channel::<ProbeCtl>();
    let (ev_tx, ev_rx) = mpsc::unbounded_channel::<(usize, FlowEvent)>();
    tokio::spawn(run_probe_relay(
        mtu, enabled, tun_in_rx, tun_out, ctl_rx, ev_rx, ev_tx, nat, lists, logs, protect, stop,
    ));
    ProbeRelayHandle {
        tun_in: tun_in_tx,
        relay: ProbeRelay { ctl_tx },
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_probe_relay(
    mtu: u16,
    enabled: bool,
    mut tun_in: mpsc::Receiver<Vec<u8>>,
    tun_out: mpsc::Sender<Vec<u8>>,
    mut ctl: mpsc::UnboundedReceiver<ProbeCtl>,
    mut events: mpsc::UnboundedReceiver<(usize, FlowEvent)>,
    ev_tx: mpsc::UnboundedSender<(usize, FlowEvent)>,
    nat: Arc<Mutex<FakeIpNat>>,
    lists: Arc<ListStore>,
    logs: Arc<LogBuffer>,
    protect: ProtectFd,
    mut stop: watch::Receiver<bool>,
) {
    if !enabled {
        // Auto-learn disabled: nothing to relay or detect. Drain so senders don't stall.
        loop {
            tokio::select! {
                _ = stop.changed() => break,
                _ = tun_in.recv() => {}
                _ = ctl.recv() => {}
                _ = events.recv() => {}
            }
        }
        return;
    }

    let base = Instant::now();
    let now = || SmInstant::from_millis(base.elapsed().as_millis() as i64);

    let mut device = TunIpDevice::new(mtu);
    let mut config = Config::new(HardwareAddress::Ip);
    config.random_seed = (base.elapsed().as_nanos() as u64) ^ 0x5f3a_1971_0bad_c0de;
    let mut iface = Interface::new(config, &mut device, now());

    // AnyIP: accept every 198.19.x.x by giving the interface a dummy address and making
    // it the gateway of the (implicit) default route.
    iface.set_any_ip(true);
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::v4(198, 19, 0, 1), 32));
    });
    let _ = iface.routes_mut().add_default_ipv4_route(PROBE_GW);

    let mut sockets = SocketSet::new(vec![]);
    let mut auto = AutoLearn::new(lists, nat.clone(), logs.clone());

    let mut slots: Vec<TcpSlot> = Vec::new();
    let mut udp_slots: Vec<UdpSlot> = Vec::new();
    let mut flows: HashMap<SocketHandle, TcpFlow> = HashMap::new();
    let mut by_id: HashMap<usize, SocketHandle> = HashMap::new();
    let mut registered: HashMap<Ipv4Addr, bool> = HashMap::new();
    let mut flow_seq: usize = 0;

    let wakeup = Arc::new(Notify::new());

    loop {
        let idle_delay =
            if flows.is_empty() && device.inbound.is_empty() && device.outbound.is_empty() {
                Duration::from_millis(500)
            } else {
                Duration::from_millis(10)
            };
        let mut need_poll = false;

        tokio::select! {
            biased;

            _ = stop.changed() => break,

            pkt = tun_in.recv() => {
                match pkt {
                    Some(p) => {
                        device.inbound.push_back(p);
                        while let Ok(more) = tun_in.try_recv() {
                            device.inbound.push_back(more);
                        }
                        need_poll = true;
                    }
                    None => break,
                }
            }

            msg = ctl.recv() => {
                match msg {
                    Some(ProbeCtl::Register(fake)) => {
                        if registered.len() < MAX_FAKES && !registered.contains_key(&fake) {
                            registered.insert(fake, true);
                            add_listeners(fake, &mut sockets, &mut slots, &mut udp_slots, &nat);
                        }
                    }
                    Some(ProbeCtl::Unregister(old_fake)) => {
                        if registered.remove(&old_fake).is_some() {
                            remove_listeners(
                                old_fake,
                                &mut sockets,
                                &mut slots,
                                &mut udp_slots,
                                &mut flows,
                                &mut by_id,
                            );
                        }
                    }
                    None => {}
                }
            }

            ev = events.recv() => {
                if let Some((id, ev)) = ev {
                    if let Some(&h) = by_id.get(&id) {
                        handle_flow_event(h, ev, &mut flows, &mut by_id, &mut sockets, &mut auto, &logs);
                        need_poll = true;
                    }
                }
            }

            _ = wakeup.notified() => {
                need_poll = true;
            }

            _ = tokio::time::sleep(idle_delay) => {
                need_poll = true;
            }
        }

        if need_poll {
            let ts = now();
            iface.poll(ts, &mut device, &mut sockets);

            // Drain any relay replies back to the TUN.
            while let Some(pkt) = device.outbound.pop_front() {
                let _ = tun_out.try_send(pkt);
            }

            pump_tcp(
                &mut sockets,
                &slots,
                &mut flows,
                &mut by_id,
                &mut flow_seq,
                &ev_tx,
                &wakeup,
                &nat,
                &protect,
                &mut auto,
                stop.clone(),
            );
            pump_udp(
                &mut sockets,
                &mut udp_slots,
                &nat,
                &protect,
                &wakeup,
                stop.clone(),
                &mut auto,
            );
            check_stalls(&mut flows, &mut by_id, &mut sockets, &mut auto, &logs);

            let ts = now();
            iface.poll(ts, &mut device, &mut sockets);
            while let Some(pkt) = device.outbound.pop_front() {
                let _ = tun_out.try_send(pkt);
            }
        }
    }

    // Flush pending replies on shutdown.
    while let Some(pkt) = device.outbound.pop_front() {
        let _ = tun_out.try_send(pkt);
    }
}

/// Add a listener slot per TCP port and one UDP socket per UDP port for a probe fake-IP.
fn add_listeners(
    fake: Ipv4Addr,
    sockets: &mut SocketSet,
    slots: &mut Vec<TcpSlot>,
    udp_slots: &mut Vec<UdpSlot>,
    nat: &Arc<Mutex<FakeIpNat>>,
) {
    for &port in PROBE_TCP_PORTS {
        for _ in 0..TCP_SLOTS_PER_PORT {
            let mut sock = tcp::Socket::new(
                tcp::SocketBuffer::new(vec![0u8; TCP_BUF]),
                tcp::SocketBuffer::new(vec![0u8; TCP_BUF]),
            );
            listen_slot(&mut sock, fake, port);
            let handle = sockets.add(sock);
            slots.push(TcpSlot {
                fake_ip: fake,
                port,
                handle,
            });
        }
    }
    for &port in PROBE_UDP_PORTS {
        let mut sock = udp::Socket::new(
            udp::PacketBuffer::new(
                vec![udp::PacketMetadata::EMPTY; UDP_META],
                vec![0u8; UDP_BUF],
            ),
            udp::PacketBuffer::new(
                vec![udp::PacketMetadata::EMPTY; UDP_META],
                vec![0u8; UDP_BUF],
            ),
        );
        let ep = smoltcp::wire::IpListenEndpoint {
            addr: Some(IpAddress::from(fake)),
            port,
        };
        let _ = sock.bind(ep);
        let handle = sockets.add(sock);
        let target = nat.lock().ok().and_then(|n| n.probe_target(fake));
        let domain = target.map(|t| t.domain).unwrap_or_default();
        udp_slots.push(UdpSlot {
            handle,
            fake,
            real: fake,
            port,
            last_client: None,
            replies: Arc::new(Mutex::new(VecDeque::new())),
            up_tx: None,
            abort_tx: None,
            domain,
            first_tx_at: None,
            got_reply: false,
        });
    }
}

fn remove_listeners(
    fake: Ipv4Addr,
    sockets: &mut SocketSet,
    slots: &mut Vec<TcpSlot>,
    udp_slots: &mut Vec<UdpSlot>,
    flows: &mut HashMap<SocketHandle, TcpFlow>,
    by_id: &mut HashMap<usize, SocketHandle>,
) {
    let mut i = 0;
    while i < slots.len() {
        if slots[i].fake_ip == fake {
            let slot = slots.swap_remove(i);
            teardown(slot.handle, flows, by_id);
            sockets.remove(slot.handle);
        } else {
            i += 1;
        }
    }
    let mut j = 0;
    while j < udp_slots.len() {
        if udp_slots[j].fake == fake {
            let mut slot = udp_slots.swap_remove(j);
            if let Some(a) = slot.abort_tx.take() {
                let _ = a.send(true);
            }
            sockets.remove(slot.handle);
        } else {
            j += 1;
        }
    }
}

fn listen_slot(sock: &mut tcp::Socket, fake: Ipv4Addr, port: u16) {
    let ep = smoltcp::wire::IpListenEndpoint {
        addr: Some(IpAddress::from(fake)),
        port,
    };
    let _ = sock.listen(ep);
}

/// Bridge newly-accepted TCP sockets and shuttle bytes for active flows.
#[allow(clippy::too_many_arguments)]
fn pump_tcp(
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
            let (app_tx, app_rx) = mpsc::unbounded_channel::<Vec<u8>>();
            let from_up: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::new()));
            let (abort_tx, abort_rx) = watch::channel(false);
            by_id.insert(id, slot.handle);
            flows.insert(
                slot.handle,
                TcpFlow {
                    id,
                    domain: target.domain,
                    app_tx,
                    from_up: from_up.clone(),
                    abort_tx,
                    hello_sent: false,
                    hello_at: None,
                    got_reply: false,
                },
            );
            start_upstream(
                id,
                target.real,
                slot.port,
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

        // App -> upstream.
        {
            let sock = sockets.get_mut::<tcp::Socket>(handle);
            let mut buf = [0u8; 8 * 1024];
            let mut forwarded = 0usize;
            while sock.can_recv() {
                match sock.recv_slice(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        forwarded += n;
                        if is_tls && !flow.hello_sent {
                            flow.hello_sent = true;
                            flow.hello_at = Some(Instant::now());
                        }
                        let _ = flow.app_tx.send(buf[..n].to_vec());
                    }
                }
            }
            let _ = forwarded;
        }

        // Upstream -> app.
        {
            let sock = sockets.get_mut::<tcp::Socket>(handle);
            let mut q = flow.from_up.lock().unwrap_or_else(|e| e.into_inner());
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
        }

        // Socket torn down by the peer (app) → clean up.
        let closed = {
            let s = sockets.get::<tcp::Socket>(handle);
            matches!(s.state(), tcp::State::Closed | tcp::State::TimeWait)
        };
        if closed {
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
    ev_tx: mpsc::UnboundedSender<(usize, FlowEvent)>,
    mut app_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    from_up: Arc<Mutex<VecDeque<Vec<u8>>>>,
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
        // Bypass the tunnel BEFORE connect() so SYN never enters TUN.
        let _ = protect(socket.as_raw_fd());
        let stream = match tokio::time::timeout(Duration::from_secs(4), socket.connect(peer)).await
        {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                // Real connection error (refused/unreachable) — not a DPI signal.
                let is_timeout = matches!(e.kind(), std::io::ErrorKind::TimedOut);
                let _ = ev_tx.send(if is_timeout {
                    (id, FlowEvent::SynTimeout)
                } else {
                    (id, FlowEvent::ConnectFailed)
                });
                return;
            }
            Err(_) => {
                // Timeout (Elapsed) — SYN blackhole on DPI port, record for auto-learn.
                let _ = ev_tx.send((id, FlowEvent::SynTimeout));
                return;
            }
        };
        let _ = ev_tx.send((id, FlowEvent::Connected));

        let (mut rd, mut wr) = stream.into_split();
        let mut buf = [0u8; 16 * 1024];
        let mut hello_sent = false; // whether we've written any app bytes upstream
        let mut app_closed = false;

        loop {
            tokio::select! {
                _ = stop.changed() => break,
                _ = abort_rx.changed() => break,

                b = app_rx.recv(), if !app_closed => {
                    match b {
                        Some(data) => {
                            hello_sent = !data.is_empty() || hello_sent;
                            if wr.write_all(&data).await.is_err() {
                                let _ = ev_tx.send((id, FlowEvent::Failed { after_hello: hello_sent }));
                                break;
                            }
                        }
                        None => {
                            app_closed = true;
                            let _ = wr.shutdown().await;
                        }
                    }
                }

                r = rd.read(&mut buf) => {
                    match r {
                        Ok(0) => {
                            let _ = ev_tx.send((id, FlowEvent::Closed { after_hello: hello_sent }));
                            break;
                        }
                        Ok(n) => {
                            from_up.lock().unwrap_or_else(|e| e.into_inner()).push_back(buf[..n].to_vec());
                            wakeup.notify_waiters();
                        }
                        Err(_) => {
                            let _ = ev_tx.send((id, FlowEvent::Failed { after_hello: hello_sent }));
                            break;
                        }
                    }
                }
            }
        }
    });
}

fn handle_flow_event(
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
        FlowEvent::Closed { after_hello } | FlowEvent::Failed { after_hello } => {
            // A reset / clean close right after the ClientHello with no reply => block.
            let got_reply = flows.get(&handle).map(|f| f.got_reply).unwrap_or(false);
            if after_hello && !got_reply {
                let reason = match ev {
                    FlowEvent::Failed { .. } => "reset after ClientHello",
                    _ => "closed after ClientHello",
                };
                logs.log(format!("[AUTO-DPI] {domain} {reason}"));
                auto.record_failure(&domain, reason);
            }
            let s = sockets.get_mut::<tcp::Socket>(handle);
            s.abort();
            teardown(handle, flows, by_id);
        }
    }
}

fn teardown(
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
fn check_stalls(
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

/// Bridge smoltcp UDP sessions on the probe pool (QUIC :443) to protected real-IP sockets.
/// The relay is per fake-IP, so replies are sent back to the client the slot last saw.
fn pump_udp(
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
        // Promoted / expired fake: hand the slot back to the gotatun path.
        let owned = nat
            .lock()
            .map(|n| n.is_active_probe(slot.fake))
            .unwrap_or(false);
        if !owned {
            if slot.up_tx.take().is_some() {
                if let Some(a) = slot.abort_tx.take() {
                    let _ = a.send(true);
                }
                slot.real = slot.fake;
                slot.last_client = None;
                slot.first_tx_at = None;
                slot.got_reply = false;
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
            let same_client = matches!(slot.last_client, Some(prev) if prev == client);
            let rebind = slot.up_tx.is_none() || slot.real != real || !same_client;
            if rebind {
                if let Some(a) = slot.abort_tx.take() {
                    let _ = a.send(true);
                }
                let (up_tx, up_rx) = mpsc::unbounded_channel::<(Vec<u8>, IpEndpoint)>();
                let (abort_tx, abort_rx) = watch::channel(false);
                slot.up_tx = Some(up_tx.clone());
                slot.abort_tx = Some(abort_tx);
                slot.real = real;
                slot.first_tx_at = None;
                slot.got_reply = false;
                start_upstream_udp(
                    real,
                    slot.port,
                    up_rx,
                    abort_rx,
                    slot.replies.clone(),
                    protect.clone(),
                    wakeup.clone(),
                    stop.clone(),
                );
            }
            slot.last_client = Some(client);
            if slot.first_tx_at.is_none() {
                slot.first_tx_at = Some(now);
            }
            let _ = slot.up_tx.as_ref().map(|tx| tx.send((data, client)));
        }

        // 2. Push relayed upstream replies back into the app-side smoltcp socket.
        let mut got_any_reply = false;
        loop {
            let next = {
                let mut q = slot.replies.lock().unwrap_or_else(|e| e.into_inner());
                q.pop_front()
            };
            let Some((data, client)) = next else { break };
            got_any_reply = true;
            let sent = sockets
                .get_mut::<udp::Socket>(slot.handle)
                .send_slice(&data, client)
                .is_ok();
            if !sent {
                break;
            }
        }
        if got_any_reply {
            slot.got_reply = true;
        }

        // 3. QUIC stall detection: if we've sent data but received no reply within
        //    UDP_STALL_TIMEOUT, abort the slot and record a DPI failure for auto-learn.
        if slot.first_tx_at.is_some() && !slot.got_reply {
            if let Some(first_tx) = slot.first_tx_at {
                if now.duration_since(first_tx) > UDP_STALL_TIMEOUT {
                    if !slot.domain.is_empty() {
                        auto.record_failure(&slot.domain, "QUIC stall");
                    }
                    if let Some(a) = slot.abort_tx.take() {
                        let _ = a.send(true);
                    }
                    slot.up_tx = None;
                    slot.first_tx_at = None;
                    slot.got_reply = false;
                    slot.real = slot.fake;
                    slot.last_client = None;
                }
            }
        }
    }
}

/// Spawn one protected upstream relay per (fake_ip, port): forwards queued datagrams to the
/// real server and pushes every reply into the slot's mailbox for the relay tick.
#[allow(clippy::too_many_arguments)]
fn start_upstream_udp(
    real: Ipv4Addr,
    port: u16,
    mut up_rx: mpsc::UnboundedReceiver<(Vec<u8>, IpEndpoint)>,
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
        let mut last_client = IpEndpoint::new(IpAddress::from(real), port);
        let mut buf = [0u8; UDP_BUF];
        loop {
            // Забрать ответы, накопившиеся с прошлого тика (не блокируя отправку).
            loop {
                match sock.try_recv(&mut buf) {
                    Ok(n) if n > 0 => {
                        replies
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .push_back((buf[..n].to_vec(), last_client));
                        wakeup.notify_waiters();
                    }
                    _ => break,
                }
            }
            tokio::select! {
                biased;

                _ = stop.changed() => break,
                _ = abort_rx.changed() => break,

                d = up_rx.recv() => {
                    let Some((data, client)) = d else { break };
                    if sock.send(&data).await.is_err() {
                        break;
                    }
                    last_client = client;
                }

                r = sock.recv(&mut buf) => {
                    match r {
                        Ok(n) if n > 0 => {
                            replies
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .push_back((buf[..n].to_vec(), last_client));
                            wakeup.notify_waiters();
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
