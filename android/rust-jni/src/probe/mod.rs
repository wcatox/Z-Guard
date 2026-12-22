//! Direct-probe userspace relay + DPI-block auto-learner (`AutoLearn`).

mod autolearn;
mod device;
mod tcp;
mod udp;

use std::collections::{HashMap, VecDeque};
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::socket::{tcp as sm_tcp, udp as sm_udp};
use smoltcp::time::Instant as SmInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr};
use tokio::sync::{mpsc, watch, Notify};
use zguard_core::lists::ListStore;
use zguard_core::LogBuffer;

use crate::dns::FakeIpNat;
use crate::transport::ProtectFd;

use autolearn::AutoLearn;
#[allow(unused_imports)]
pub use device::{TunIpDevice, TunRxToken, TunTxToken};
use tcp::{
    check_stalls, handle_flow_event, listen_slot, pump_tcp, teardown, FlowEvent, TcpFlow, TcpSlot,
    PROBE_TCP_PORTS, TCP_BUF, TCP_SLOTS_PER_PORT,
};
use udp::{pump_udp, UdpSlot, PROBE_UDP_PORTS, UDP_BUF, UDP_META};

const PROBE_GW: Ipv4Addr = Ipv4Addr::new(198, 19, 0, 1);
const MAX_FAKES: usize = 64;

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
            _ = stop.changed() => break,

            msg = ctl.recv() => {
                if let Some(first) = msg {
                    handle_ctl(
                        first,
                        &mut registered,
                        &mut sockets,
                        &mut slots,
                        &mut udp_slots,
                        &mut flows,
                        &mut by_id,
                        &nat,
                    );
                    while let Ok(more) = ctl.try_recv() {
                        handle_ctl(
                            more,
                            &mut registered,
                            &mut sockets,
                            &mut slots,
                            &mut udp_slots,
                            &mut flows,
                            &mut by_id,
                            &nat,
                        );
                    }
                }
            }

            pkt = tun_in.recv() => {
                while let Ok(m) = ctl.try_recv() {
                    handle_ctl(
                        m,
                        &mut registered,
                        &mut sockets,
                        &mut slots,
                        &mut udp_slots,
                        &mut flows,
                        &mut by_id,
                        &nat,
                    );
                }
                while let Ok((id, ev)) = events.try_recv() {
                    if let Some(&h) = by_id.get(&id) {
                        handle_flow_event(h, ev, &mut flows, &mut by_id, &mut sockets, &mut auto, &logs);
                        unregister_promoted(
                            &mut auto,
                            &mut registered,
                            &mut sockets,
                            &mut slots,
                            &mut udp_slots,
                            &mut flows,
                            &mut by_id,
                        );
                    }
                }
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

            ev = events.recv() => {
                if let Some((id, ev)) = ev {
                    if let Some(&h) = by_id.get(&id) {
                        handle_flow_event(h, ev, &mut flows, &mut by_id, &mut sockets, &mut auto, &logs);
                        unregister_promoted(
                            &mut auto,
                            &mut registered,
                            &mut sockets,
                            &mut slots,
                            &mut udp_slots,
                            &mut flows,
                            &mut by_id,
                        );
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
            unregister_promoted(
                &mut auto,
                &mut registered,
                &mut sockets,
                &mut slots,
                &mut udp_slots,
                &mut flows,
                &mut by_id,
            );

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

#[allow(clippy::too_many_arguments)]
fn handle_ctl(
    msg: ProbeCtl,
    registered: &mut HashMap<Ipv4Addr, bool>,
    sockets: &mut SocketSet,
    slots: &mut Vec<TcpSlot>,
    udp_slots: &mut Vec<UdpSlot>,
    flows: &mut HashMap<SocketHandle, TcpFlow>,
    by_id: &mut HashMap<usize, SocketHandle>,
    nat: &Arc<Mutex<FakeIpNat>>,
) {
    match msg {
        ProbeCtl::Register(fake) => {
            if registered.contains_key(&fake) {
                return;
            }
            if registered.len() >= MAX_FAKES {
                let stale: Vec<Ipv4Addr> = nat
                    .lock()
                    .map(|n| {
                        registered
                            .keys()
                            .copied()
                            .filter(|&ip| !n.is_active_probe(ip))
                            .collect()
                    })
                    .unwrap_or_default();
                for old_fake in stale {
                    if registered.remove(&old_fake).is_some() {
                        remove_listeners(old_fake, sockets, slots, udp_slots, flows, by_id);
                    }
                }
            }
            let still_active = nat.lock().map(|n| n.is_active_probe(fake)).unwrap_or(false);
            if still_active && registered.len() < MAX_FAKES {
                registered.insert(fake, true);
                add_listeners(fake, sockets, slots, udp_slots, nat);
            }
        }
        ProbeCtl::Unregister(old_fake) if registered.remove(&old_fake).is_some() => {
            remove_listeners(old_fake, sockets, slots, udp_slots, flows, by_id);
        }
        _ => {}
    }
}

fn unregister_promoted(
    auto: &mut AutoLearn,
    registered: &mut HashMap<Ipv4Addr, bool>,
    sockets: &mut SocketSet,
    slots: &mut Vec<TcpSlot>,
    udp_slots: &mut Vec<UdpSlot>,
    flows: &mut HashMap<SocketHandle, TcpFlow>,
    by_id: &mut HashMap<usize, SocketHandle>,
) {
    for fake in auto.take_promoted() {
        if registered.remove(&fake).is_some() {
            remove_listeners(fake, sockets, slots, udp_slots, flows, by_id);
        }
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
            let mut sock = sm_tcp::Socket::new(
                sm_tcp::SocketBuffer::new(vec![0u8; TCP_BUF]),
                sm_tcp::SocketBuffer::new(vec![0u8; TCP_BUF]),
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
        let mut sock = sm_udp::Socket::new(
            sm_udp::PacketBuffer::new(
                vec![sm_udp::PacketMetadata::EMPTY; UDP_META],
                vec![0u8; UDP_BUF],
            ),
            sm_udp::PacketBuffer::new(
                vec![sm_udp::PacketMetadata::EMPTY; UDP_META],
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
            port,
            replies: Arc::new(Mutex::new(VecDeque::new())),
            clients: HashMap::new(),
            domain,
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
            for (_, flow) in slot.clients.drain() {
                let _ = flow.abort_tx.send(true);
            }
            sockets.remove(slot.handle);
        } else {
            j += 1;
        }
    }
}
