use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

const SESSION_TTL: Duration = Duration::from_secs(300);
const MAX_SESSIONS: usize = 16_384;
const MAX_SESSIONS_PER_IP: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct IcmpKey {
    ip: Ipv4Addr,
    observed_id: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SockKind {
    PrimaryUdp,
    AltUdp,
    Icmp,
}

#[derive(Debug, Clone, Copy)]
pub(super) enum ClientTarget {
    Udp(SocketAddr, SockKind),
    Icmp { ip: Ipv4Addr, observed_id: u16 },
}

impl ClientTarget {
    fn ip(self) -> IpAddr {
        match self {
            Self::Udp(addr, _) => addr.ip(),
            Self::Icmp { ip, .. } => IpAddr::V4(ip),
        }
    }
}

#[derive(Debug, Clone)]
struct SessionEntry {
    target: ClientTarget,
    last_seen: Instant,
    client_sent_masked: bool,
}

#[derive(Debug, Clone)]
pub struct EndpointView {
    pub real_endpoint: String,
    pub transport: &'static str,
}

pub(super) struct SessionTable {
    next_vport: u16,
    icmp_to_vport: HashMap<IcmpKey, u16>,
    udp_to_vport: HashMap<SocketAddr, u16>,
    vport_to_entry: HashMap<u16, SessionEntry>,
    udp_ip_counts: HashMap<IpAddr, usize>,
    icmp_ip_counts: HashMap<Ipv4Addr, usize>,
    last_purge: Instant,
}

impl SessionTable {
    pub(super) fn new() -> Self {
        Self {
            next_vport: 10_000,
            icmp_to_vport: HashMap::new(),
            udp_to_vport: HashMap::new(),
            vport_to_entry: HashMap::new(),
            udp_ip_counts: HashMap::new(),
            icmp_ip_counts: HashMap::new(),
            last_purge: Instant::now(),
        }
    }

    fn alloc_vport(&mut self) -> u16 {
        for _ in 0..55_000 {
            let p = self.next_vport;
            self.next_vport = if self.next_vport >= 64_999 {
                10_000
            } else {
                self.next_vport + 1
            };
            if !self.vport_to_entry.contains_key(&p) {
                return p;
            }
        }
        10_000
    }

    fn remove_vport(&mut self, vp: u16) {
        if let Some(entry) = self.vport_to_entry.remove(&vp) {
            match entry.target {
                ClientTarget::Udp(addr, _kind) => {
                    self.udp_to_vport.remove(&addr);
                    if let Some(cnt) = self.udp_ip_counts.get_mut(&addr.ip()) {
                        *cnt = cnt.saturating_sub(1);
                        if *cnt == 0 {
                            self.udp_ip_counts.remove(&addr.ip());
                        }
                    }
                }
                ClientTarget::Icmp { ip, observed_id } => {
                    self.icmp_to_vport.remove(&IcmpKey { ip, observed_id });
                    if let Some(cnt) = self.icmp_ip_counts.get_mut(&ip) {
                        *cnt = cnt.saturating_sub(1);
                        if *cnt == 0 {
                            self.icmp_ip_counts.remove(&ip);
                        }
                    }
                }
            }
        }
    }

    fn purge_expired(&mut self, now: Instant) {
        self.last_purge = now;
        let expired: Vec<u16> = self
            .vport_to_entry
            .iter()
            .filter(|(_, e)| now.duration_since(e.last_seen) > SESSION_TTL)
            .map(|(p, _)| *p)
            .collect();
        for vp in expired {
            self.remove_vport(vp);
        }
    }

    fn purge_if_needed(&mut self, now: Instant) {
        if now.duration_since(self.last_purge) < Duration::from_secs(15) {
            return;
        }
        self.purge_expired(now);
    }

    pub(super) fn lookup_udp(&mut self, real: SocketAddr, kind: SockKind) -> Option<SocketAddr> {
        let now = Instant::now();
        self.purge_if_needed(now);
        let &vp = self.udp_to_vport.get(&real)?;
        let entry = self.vport_to_entry.get_mut(&vp)?;
        entry.target = ClientTarget::Udp(real, kind);
        entry.last_seen = now;
        Some(SocketAddr::new(real.ip(), vp))
    }

    pub(super) fn lookup_icmp(&mut self, ip: Ipv4Addr, observed_id: u16) -> Option<SocketAddr> {
        let now = Instant::now();
        self.purge_if_needed(now);
        let key = IcmpKey { ip, observed_id };
        let &vp = self.icmp_to_vport.get(&key)?;
        let entry = self.vport_to_entry.get_mut(&vp)?;
        entry.last_seen = now;
        Some(SocketAddr::new(IpAddr::V4(ip), vp))
    }

    pub(super) fn map_udp(&mut self, real: SocketAddr, kind: SockKind) -> SocketAddr {
        let now = Instant::now();
        self.purge_if_needed(now);

        let ip = real.ip();
        if let Some(&vp) = self.udp_to_vport.get(&real) {
            let client_sent_masked = self
                .vport_to_entry
                .get(&vp)
                .map(|entry| entry.client_sent_masked)
                .unwrap_or(false);
            self.vport_to_entry.insert(
                vp,
                SessionEntry {
                    target: ClientTarget::Udp(real, kind),
                    last_seen: now,
                    client_sent_masked,
                },
            );
            return SocketAddr::new(real.ip(), vp);
        }

        if self.udp_ip_counts.get(&ip).copied().unwrap_or(0) >= MAX_SESSIONS_PER_IP {
            self.purge_expired(now);
            if self.udp_ip_counts.get(&ip).copied().unwrap_or(0) >= MAX_SESSIONS_PER_IP {
                return SocketAddr::new(ip, 0);
            }
        }

        if self.vport_to_entry.len() >= MAX_SESSIONS {
            self.purge_expired(now);
            if self.vport_to_entry.len() >= MAX_SESSIONS {
                self.evict_oldest();
            }
        }

        let vp = self.alloc_vport();
        self.udp_to_vport.insert(real, vp);
        *self.udp_ip_counts.entry(ip).or_insert(0) += 1;
        self.vport_to_entry.insert(
            vp,
            SessionEntry {
                target: ClientTarget::Udp(real, kind),
                last_seen: now,
                client_sent_masked: false,
            },
        );
        SocketAddr::new(real.ip(), vp)
    }

    pub(super) fn map_icmp(&mut self, ip: Ipv4Addr, observed_id: u16) -> SocketAddr {
        let now = Instant::now();
        self.purge_if_needed(now);

        let key = IcmpKey { ip, observed_id };
        if let Some(&vp) = self.icmp_to_vport.get(&key) {
            let client_sent_masked = self
                .vport_to_entry
                .get(&vp)
                .map(|entry| entry.client_sent_masked)
                .unwrap_or(false);
            self.vport_to_entry.insert(
                vp,
                SessionEntry {
                    target: ClientTarget::Icmp { ip, observed_id },
                    last_seen: now,
                    client_sent_masked,
                },
            );
            return SocketAddr::new(IpAddr::V4(ip), vp);
        }

        if self.icmp_ip_counts.get(&ip).copied().unwrap_or(0) >= MAX_SESSIONS_PER_IP {
            self.purge_expired(now);
            if self.icmp_ip_counts.get(&ip).copied().unwrap_or(0) >= MAX_SESSIONS_PER_IP {
                return SocketAddr::new(IpAddr::V4(ip), 0);
            }
        }

        if self.vport_to_entry.len() >= MAX_SESSIONS {
            self.purge_expired(now);
            if self.vport_to_entry.len() >= MAX_SESSIONS {
                self.evict_oldest();
            }
        }

        let vp = self.alloc_vport();
        self.icmp_to_vport.insert(key, vp);
        *self.icmp_ip_counts.entry(ip).or_insert(0) += 1;
        self.vport_to_entry.insert(
            vp,
            SessionEntry {
                target: ClientTarget::Icmp { ip, observed_id },
                last_seen: now,
                client_sent_masked: false,
            },
        );
        SocketAddr::new(IpAddr::V4(ip), vp)
    }

    fn evict_oldest(&mut self) {
        if let Some((&oldest_vp, _)) = self.vport_to_entry.iter().min_by_key(|(_, e)| e.last_seen) {
            self.remove_vport(oldest_vp);
        }
    }

    pub(super) fn resolve_target(
        &mut self,
        virtual_addr: SocketAddr,
    ) -> Option<(ClientTarget, SockKind, bool)> {
        let entry = self.vport_to_entry.get(&virtual_addr.port())?;
        if entry.target.ip() != virtual_addr.ip() {
            return None;
        }
        let kind = match entry.target {
            ClientTarget::Udp(_, kind) => kind,
            ClientTarget::Icmp { .. } => SockKind::Icmp,
        };
        Some((entry.target, kind, entry.client_sent_masked))
    }

    pub(super) fn set_client_sent_masked(&mut self, virtual_addr: SocketAddr, masked: bool) {
        if let Some(entry) = self.vport_to_entry.get_mut(&virtual_addr.port()) {
            if entry.target.ip() == virtual_addr.ip() {
                entry.client_sent_masked = masked;
            }
        }
    }

    #[allow(dead_code)]
    pub(super) fn client_sent_masked(&self, virtual_addr: SocketAddr) -> bool {
        self.vport_to_entry
            .get(&virtual_addr.port())
            .filter(|e| e.target.ip() == virtual_addr.ip())
            .map(|e| e.client_sent_masked)
            .unwrap_or(false)
    }

    pub(super) fn describe_virtual(&self, virtual_addr: SocketAddr) -> Option<EndpointView> {
        let entry = self.vport_to_entry.get(&virtual_addr.port())?;
        if entry.target.ip() != virtual_addr.ip() {
            return None;
        }
        Some(match entry.target {
            ClientTarget::Udp(real, kind) => EndpointView {
                real_endpoint: format!(
                    "{} ({})",
                    real,
                    match kind {
                        SockKind::PrimaryUdp => "udp-primary",
                        SockKind::AltUdp => "udp-alt",
                        SockKind::Icmp => "icmp",
                    }
                ),
                transport: "udp_wgobfs",
            },
            ClientTarget::Icmp { ip, observed_id } => EndpointView {
                real_endpoint: format!("{ip} (icmp:#{observed_id:04x})"),
                transport: "icmp_cgnat",
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_table_global_limit() {
        let mut table = SessionTable::new();
        let _base_ip = Ipv4Addr::new(10, 0, 0, 1);

        for i in 0..MAX_SESSIONS + 100 {
            let ip = Ipv4Addr::new(10, 0, (((i / 254) % 254) + 1) as u8, ((i % 254) + 1) as u8);
            let addr = SocketAddr::new(IpAddr::V4(ip), 12345 + ((i % 1000) as u16));
            let vaddr = table.map_udp(addr, SockKind::PrimaryUdp);
            assert_ne!(vaddr.port(), 0, "vport should not be 0 for valid mappings");
        }

        assert!(
            table.vport_to_entry.len() <= MAX_SESSIONS,
            "global session count should not exceed MAX_SESSIONS"
        );
    }

    #[test]
    fn session_table_per_ip_limit_udp() {
        let mut table = SessionTable::new();
        let ip = Ipv4Addr::new(192, 168, 1, 100);

        for port in 10000..10000 + MAX_SESSIONS_PER_IP + 10 {
            let addr = SocketAddr::new(IpAddr::V4(ip), port as u16);
            let vaddr = table.map_udp(addr, SockKind::PrimaryUdp);
            if port < 10000 + MAX_SESSIONS_PER_IP {
                assert_ne!(
                    vaddr.port(),
                    0,
                    "first MAX_SESSIONS_PER_IP should get valid vports"
                );
            }
        }

        let ip_count = table
            .udp_ip_counts
            .get(&IpAddr::V4(ip))
            .copied()
            .unwrap_or(0);
        assert!(
            ip_count <= MAX_SESSIONS_PER_IP,
            "per-IP UDP session count should not exceed MAX_SESSIONS_PER_IP"
        );
    }

    #[test]
    fn session_table_per_ip_limit_icmp() {
        let mut table = SessionTable::new();
        let ip = Ipv4Addr::new(192, 168, 1, 200);

        for id in 0..MAX_SESSIONS_PER_IP + 10 {
            let vaddr = table.map_icmp(ip, id as u16);
            if id < MAX_SESSIONS_PER_IP {
                assert_ne!(
                    vaddr.port(),
                    0,
                    "first MAX_SESSIONS_PER_IP should get valid vports"
                );
            }
        }

        let ip_count = table.icmp_ip_counts.get(&ip).copied().unwrap_or(0);
        assert!(
            ip_count <= MAX_SESSIONS_PER_IP,
            "per-IP ICMP session count should not exceed MAX_SESSIONS_PER_IP"
        );
    }

    #[test]
    fn session_table_purge_expired() {
        let mut table = SessionTable::new();
        let ip = Ipv4Addr::new(10, 10, 10, 10);
        let addr = SocketAddr::new(IpAddr::V4(ip), 50000);

        table.map_udp(addr, SockKind::PrimaryUdp);
        assert_eq!(table.vport_to_entry.len(), 1);

        if let Some(entry) = table.vport_to_entry.values_mut().next() {
            entry.last_seen = Instant::now() - SESSION_TTL - Duration::from_secs(10);
        }

        let future = Instant::now() + Duration::from_secs(20);
        table.purge_if_needed(future);

        assert_eq!(
            table.vport_to_entry.len(),
            0,
            "expired entries should be purged"
        );
        assert_eq!(table.udp_to_vport.len(), 0);
        assert!(table.udp_ip_counts.is_empty());
    }

    #[test]
    fn session_table_evict_oldest_on_cap() {
        let mut table = SessionTable::new();

        for i in 0..MAX_SESSIONS + 10 {
            let ip = Ipv4Addr::new(10, 0, 0, ((i % 254) + 1) as u8);
            let addr = SocketAddr::new(IpAddr::V4(ip), 12345 + (i as u16 % 1000));
            table.map_udp(addr, SockKind::PrimaryUdp);
        }

        assert!(
            table.vport_to_entry.len() <= MAX_SESSIONS,
            "evict_oldest should keep session count at or below MAX_SESSIONS"
        );
    }

    #[test]
    fn session_table_lookup_does_not_create_entry() {
        let mut table = SessionTable::new();
        let udp_peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), 54321);
        assert!(table.lookup_udp(udp_peer, SockKind::PrimaryUdp).is_none());
        assert!(table
            .lookup_icmp(Ipv4Addr::new(198, 51, 100, 2), 0x1234)
            .is_none());
        assert!(table.vport_to_entry.is_empty());

        let vaddr = table.map_udp(udp_peer, SockKind::PrimaryUdp);
        assert_eq!(table.lookup_udp(udp_peer, SockKind::AltUdp), Some(vaddr));
    }

    #[test]
    fn session_table_resolve_checks_ip_match() {
        let mut table = SessionTable::new();
        let real = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), 40000);
        let vaddr = table.map_udp(real, SockKind::PrimaryUdp);
        table.set_client_sent_masked(vaddr, true);

        let wrong_ip = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99)), vaddr.port());
        assert!(table.resolve_target(wrong_ip).is_none());
        assert!(table.describe_virtual(wrong_ip).is_none());
        assert!(!table.client_sent_masked(wrong_ip));

        table.set_client_sent_masked(wrong_ip, false);
        assert!(table.client_sent_masked(vaddr));
        let resolved = table.resolve_target(vaddr).expect("matching IP resolves");
        assert!(resolved.2);
    }

    #[test]
    fn session_table_update_existing_at_cap_does_not_evict() {
        let mut table = SessionTable::new();
        let mut first_addr = None;
        for i in 0..MAX_SESSIONS {
            let ip = Ipv4Addr::new(10, 1, ((i / 250) % 250 + 1) as u8, ((i % 250) + 1) as u8);
            let addr = SocketAddr::new(IpAddr::V4(ip), 20000 + (i % 64) as u16);
            if first_addr.is_none() {
                first_addr = Some(addr);
            }
            let vaddr = table.map_udp(addr, SockKind::PrimaryUdp);
            assert_ne!(vaddr.port(), 0);
        }
        assert_eq!(table.vport_to_entry.len(), MAX_SESSIONS);

        let existing = first_addr.unwrap();
        let v1 = table.udp_to_vport[&existing];
        let v2 = table.map_udp(existing, SockKind::PrimaryUdp).port();
        assert_eq!(v1, v2);
        assert_eq!(table.vport_to_entry.len(), MAX_SESSIONS);
    }

    #[test]
    fn map_udp_purges_expired_entries_before_rejecting_per_ip_limit() {
        let mut table = SessionTable::new();
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
        for port in 1..=(MAX_SESSIONS_PER_IP as u16) {
            let mapped = table.map_udp(SocketAddr::new(ip, 10_000 + port), SockKind::PrimaryUdp);
            assert_ne!(mapped.port(), 0);
        }
        // Expire all entries while keeping last_purge fresh (<15s).
        let stale = Instant::now() - SESSION_TTL - Duration::from_secs(5);
        for entry in table.vport_to_entry.values_mut() {
            entry.last_seen = stale;
        }
        table.last_purge = Instant::now();

        let fresh = table.map_udp(SocketAddr::new(ip, 55_555), SockKind::PrimaryUdp);
        assert_ne!(
            fresh.port(),
            0,
            "expired per-IP entries should be purged on demand"
        );
        assert_eq!(table.vport_to_entry.len(), 1);
    }
}
