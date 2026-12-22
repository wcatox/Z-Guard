use std::collections::{HashMap, HashSet, VecDeque};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use zguard_core::lists::normalize_domain;

const FLOW_TTL: Duration = Duration::from_secs(300);
const FLOW_MAX: usize = 8192;

/// Second octet of the WireGuard fake-IP pool (198.18.0.0/16).
const VPN_OCTET: u32 = 18;
/// Second octet of the local direct-probe relay pool (198.19.0.0/16).
const PROBE_OCTET: u32 = 19;
/// Allocatable host range inside each /16: `.0.10` .. `.255.250`.
const POOL_START: u32 = 10;
const POOL_END: u32 = 65_530;
const POOL_SPAN: u32 = POOL_END - POOL_START + 1;

#[derive(Debug, Clone)]
pub struct DnsQuestion {
    pub qname: String,
    pub qtype: u16,
    pub q_end: usize,
}

pub fn parse_question(pkt: &[u8]) -> Option<DnsQuestion> {
    if pkt.len() < 12 {
        return None;
    }
    let qr = (pkt[2] & 0x80) != 0;
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qr || qdcount == 0 {
        return None;
    }
    let mut pos = 12usize;
    let mut labels = Vec::new();
    let mut jumped = false;
    let mut qname_end = 0usize;
    let mut hops = 0usize;

    loop {
        if pos >= pkt.len() || hops > 32 {
            return None;
        }
        hops += 1;
        let len = pkt[pos];
        if len == 0 {
            if !jumped {
                qname_end = pos + 1;
            }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= pkt.len() {
                return None;
            }
            if !jumped {
                qname_end = pos + 2;
                jumped = true;
            }
            let off = (((len & 0x3F) as usize) << 8) | (pkt[pos + 1] as usize);
            pos = off;
            continue;
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        let l = len as usize;
        pos += 1;
        if pos + l > pkt.len() {
            return None;
        }
        if let Ok(s) = std::str::from_utf8(&pkt[pos..pos + l]) {
            labels.push(s.to_ascii_lowercase());
        }
        pos += l;
    }

    if qname_end == 0 || qname_end + 4 > pkt.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([pkt[qname_end], pkt[qname_end + 1]]);
    Some(DnsQuestion {
        qname: labels.join("."),
        qtype,
        q_end: qname_end + 4,
    })
}

fn skip_dns_name(pkt: &[u8], mut pos: usize) -> Option<usize> {
    let mut hops = 0usize;
    while pos < pkt.len() && hops < 64 {
        hops += 1;
        let len = pkt[pos];
        if len == 0 {
            return Some(pos + 1);
        }
        if (len & 0xC0) == 0xC0 {
            return (pos + 2 <= pkt.len()).then_some(pos + 2);
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        pos += 1 + (len as usize);
    }
    None
}

pub fn extract_a_records(pkt: &[u8]) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    if pkt.len() < 12 {
        return out;
    }
    let qd = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let an = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let mut pos = 12usize;
    for _ in 0..qd {
        let Some(next) = skip_dns_name(pkt, pos) else {
            return out;
        };
        if next + 4 > pkt.len() {
            return out;
        }
        pos = next + 4;
    }
    for _ in 0..an {
        let Some(next) = skip_dns_name(pkt, pos) else {
            break;
        };
        if next + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
        let rclass = u16::from_be_bytes([pkt[next + 2], pkt[next + 3]]);
        let rdlen = u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]) as usize;
        let rdata_start = next + 10;
        if rdata_start + rdlen > pkt.len() {
            break;
        }
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            let ip = Ipv4Addr::new(
                pkt[rdata_start],
                pkt[rdata_start + 1],
                pkt[rdata_start + 2],
                pkt[rdata_start + 3],
            );
            if !zguard_core::is_unsafe_ip(Ipv4Addr::UNSPECIFIED, ip) && !is_fake_ip(ip) {
                out.push(ip);
            }
        }
        pos = rdata_start + rdlen;
    }
    out
}

pub fn build_empty_noerror(req: &[u8], q_end: usize) -> Vec<u8> {
    let end = q_end.min(req.len());
    let mut resp = req[..end].to_vec();
    if resp.len() >= 12 {
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[4..6].copy_from_slice(&1u16.to_be_bytes());
        resp[6..8].copy_from_slice(&0u16.to_be_bytes());
        resp[8..10].copy_from_slice(&0u16.to_be_bytes());
        resp[10..12].copy_from_slice(&0u16.to_be_bytes());
    }
    resp
}

pub fn build_a_response(req: &[u8], q_end: usize, ip: Ipv4Addr, ttl_secs: u32) -> Vec<u8> {
    let mut resp = build_empty_noerror(req, q_end);
    if resp.len() < 12 {
        return resp;
    }
    resp[6..8].copy_from_slice(&1u16.to_be_bytes());
    // Name pointer to offset 12 (0xC00C), Type A (1), Class IN (1), TTL, RDLength 4, IPv4
    resp.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]);
    resp.extend_from_slice(&ttl_secs.to_be_bytes());
    resp.extend_from_slice(&4u16.to_be_bytes());
    resp.extend_from_slice(&ip.octets());
    resp
}

pub fn wrap_ipv4_udp(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let total_len = 20 + udp_len;
    let mut pkt = vec![0u8; total_len];

    pkt[0] = 0x45;
    pkt[1] = 0x00;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[4..6].copy_from_slice(&0u16.to_be_bytes());
    pkt[6..8].copy_from_slice(&[0x40, 0x00]); // DF
    pkt[8] = 64;
    pkt[9] = 17; // UDP
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());
    let ip_csum = ipv4_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[28..].copy_from_slice(payload);

    let udp_csum = udp_ipv4_checksum(src_ip, dst_ip, &pkt[20..]);
    pkt[26..28].copy_from_slice(&udp_csum.to_be_bytes());
    pkt
}

fn ones_sum(data: &[u8], mut acc: u32) -> u32 {
    let mut i = 0;
    while i + 1 < data.len() {
        acc += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        acc += (data[i] as u32) << 8;
    }
    acc
}

fn finish_csum(mut acc: u32) -> u16 {
    while (acc >> 16) != 0 {
        acc = (acc & 0xFFFF) + (acc >> 16);
    }
    !(acc as u16)
}

fn ipv4_checksum(hdr: &[u8]) -> u16 {
    finish_csum(ones_sum(hdr, 0))
}

fn udp_ipv4_checksum(src: Ipv4Addr, dst: Ipv4Addr, udp: &[u8]) -> u16 {
    let mut acc = 0u32;
    acc = ones_sum(&src.octets(), acc);
    acc = ones_sum(&dst.octets(), acc);
    acc += 17u32;
    acc += udp.len() as u32;
    acc = ones_sum(udp, acc);
    let c = finish_csum(acc);
    if c == 0 {
        0xFFFF
    } else {
        c
    }
}

/// RFC 1624 incremental checksum update when replacing an IPv4 address.
fn csum_replace4(old_csum: u16, old_ip: Ipv4Addr, new_ip: Ipv4Addr) -> u16 {
    let o = old_ip.octets();
    let n = new_ip.octets();
    let mut acc = (!old_csum) as u32;
    acc += (!u16::from_be_bytes([o[0], o[1]])) as u32;
    acc += (!u16::from_be_bytes([o[2], o[3]])) as u32;
    acc += u16::from_be_bytes([n[0], n[1]]) as u32;
    acc += u16::from_be_bytes([n[2], n[3]]) as u32;
    finish_csum(acc)
}

/// Any address in the `198.18.0.0/15` fake range (VPN + probe pools).
pub fn is_fake_ip(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 198 && (b == VPN_OCTET as u8 || b == PROBE_OCTET as u8)
}

/// Mapping of a fake-IP to its real destination and originating domain.
#[derive(Debug, Clone)]
pub struct ProbeTarget {
    pub real: Ipv4Addr,
    pub domain: String,
}

pub struct FakeIpNat {
    vpn_next: u32,
    probe_next: u32,
    /// Both pools feed the outbound rewrite path so promoted entries flow to gotatun.
    fake_to_real: HashMap<Ipv4Addr, Ipv4Addr>,
    real_to_vpn: HashMap<Ipv4Addr, Ipv4Addr>,
    /// Keyed by `(normalized_domain, real_ip)` so shared CDN IPs never collide across domains.
    real_to_probe: HashMap<(String, Ipv4Addr), Ipv4Addr>,
    /// Fake-IPs currently owned by the direct-probe relay (subset of the probe pool).
    probe_fakes: HashSet<Ipv4Addr>,
    fake_domain: HashMap<Ipv4Addr, String>,
    domain_fake: HashMap<String, Vec<Ipv4Addr>>,
    /// FIFO order of probe fake-IPs for LRU eviction when pool is full (>= 64).
    probe_order: VecDeque<Ipv4Addr>,
    flows: HashMap<(u8, u16, Ipv4Addr), (Ipv4Addr, Instant)>,
}

impl FakeIpNat {
    pub fn new() -> Self {
        Self {
            vpn_next: 0,
            probe_next: 0,
            fake_to_real: HashMap::new(),
            real_to_vpn: HashMap::new(),
            real_to_probe: HashMap::new(),
            probe_fakes: HashSet::new(),
            fake_domain: HashMap::new(),
            domain_fake: HashMap::new(),
            probe_order: VecDeque::new(),
            flows: HashMap::new(),
        }
    }

    pub fn fake_count(&self) -> usize {
        self.fake_to_real.len()
    }

    fn next_slot(counter: &mut u32, octet: u32) -> Ipv4Addr {
        let idx = POOL_START + (*counter % POOL_SPAN);
        *counter = counter.wrapping_add(1);
        Ipv4Addr::from((198u32 << 24) | (octet << 16) | idx)
    }

    fn bind_fake(
        &mut self,
        fake: Ipv4Addr,
        real: Ipv4Addr,
        domain: &str,
        track_domain_probe: bool,
    ) {
        let domain = normalize_domain(domain);
        let old_real = self.fake_to_real.insert(fake, real);
        let old_dom = self.fake_domain.remove(&fake);
        if let Some(prev_real) = old_real {
            if self.real_to_vpn.get(&prev_real) == Some(&fake) {
                self.real_to_vpn.remove(&prev_real);
            }
            if let Some(ref prev_dom) = old_dom {
                let prev_key = (prev_dom.clone(), prev_real);
                if self.real_to_probe.get(&prev_key) == Some(&fake) {
                    self.real_to_probe.remove(&prev_key);
                }
            } else {
                self.real_to_probe.retain(|_, v| *v != fake);
            }
        }
        if let Some(prev_dom) = old_dom {
            if let Some(vec) = self.domain_fake.get_mut(&prev_dom) {
                vec.retain(|&ip| ip != fake);
                if vec.is_empty() {
                    self.domain_fake.remove(&prev_dom);
                }
            }
        }
        if !domain.is_empty() {
            self.fake_domain.insert(fake, domain.clone());
            if track_domain_probe {
                let vec = self.domain_fake.entry(domain).or_default();
                if !vec.contains(&fake) {
                    vec.push(fake);
                }
            }
        }
    }

    /// Allocate a WireGuard fake-IP (`198.18.x.x`) for `real`/`domain`.
    pub fn alloc_vpn_fake(&mut self, real: Ipv4Addr, domain: &str) -> Ipv4Addr {
        if let Some(&existing) = self.real_to_vpn.get(&real) {
            self.probe_fakes.remove(&existing);
            return existing;
        }
        let fake = Self::next_slot(&mut self.vpn_next, VPN_OCTET);
        self.bind_fake(fake, real, domain, false);
        self.probe_fakes.remove(&fake);
        self.real_to_vpn.insert(real, fake);
        fake
    }

    /// Allocate a direct-probe relay fake-IP (`198.19.x.x`) for `real`/`domain`.
    /// Returns `(fake_ip, evicted_old_fake)` so `probe.rs` can tear down evicted sockets.
    pub fn alloc_probe_fake(
        &mut self,
        real: Ipv4Addr,
        domain: &str,
    ) -> Option<(Ipv4Addr, Option<Ipv4Addr>)> {
        let norm_dom = normalize_domain(domain);
        let probe_key = (norm_dom.clone(), real);
        if let Some(&existing) = self.real_to_probe.get(&probe_key) {
            self.probe_fakes.insert(existing);
            return Some((existing, None));
        }
        let mut evicted = None;
        if self.probe_fakes.len() >= 64 {
            while let Some(oldest) = self.probe_order.pop_front() {
                if self.probe_fakes.remove(&oldest) {
                    evicted = Some(oldest);
                    let old_real = self.fake_to_real.remove(&oldest);
                    let old_dom = self.fake_domain.remove(&oldest);
                    if let Some(prev_real) = old_real {
                        if let Some(ref prev_dom) = old_dom {
                            let old_key = (prev_dom.clone(), prev_real);
                            if self.real_to_probe.get(&old_key) == Some(&oldest) {
                                self.real_to_probe.remove(&old_key);
                            }
                        } else {
                            self.real_to_probe.retain(|_, v| *v != oldest);
                        }
                    }
                    if let Some(prev_dom) = old_dom {
                        if let Some(vec) = self.domain_fake.get_mut(&prev_dom) {
                            vec.retain(|&ip| ip != oldest);
                            if vec.is_empty() {
                                self.domain_fake.remove(&prev_dom);
                            }
                        }
                    }
                    break;
                }
            }
        }
        let fake = Self::next_slot(&mut self.probe_next, PROBE_OCTET);
        self.bind_fake(fake, real, &norm_dom, true);
        self.real_to_probe.insert(probe_key, fake);
        self.probe_fakes.insert(fake);
        self.probe_order.push_back(fake);
        Some((fake, evicted))
    }

    /// True while `ip` is a still-active probe fake (route it to the relay).
    pub fn is_active_probe(&self, ip: Ipv4Addr) -> bool {
        self.probe_fakes.contains(&ip)
    }

    /// Resolve the relay target for an active probe fake-IP.
    pub fn probe_target(&self, ip: Ipv4Addr) -> Option<ProbeTarget> {
        if !self.probe_fakes.contains(&ip) {
            return None;
        }
        let real = *self.fake_to_real.get(&ip)?;
        let domain = self.fake_domain.get(&ip).cloned().unwrap_or_default();
        Some(ProbeTarget { real, domain })
    }

    /// Move ALL of a domain's probe fake-IPs onto the WireGuard path so any
    /// already-resolved `198.19.x.x` connections (and retries) are NAT'd straight to gotatun.
    /// Returns every promoted fake-IP so the probe relay can unregister them immediately.
    pub fn promote_to_vpn(&mut self, domain: &str) -> Vec<Ipv4Addr> {
        let domain = normalize_domain(domain);
        let Some(fakes) = self.domain_fake.remove(&domain) else {
            return Vec::new();
        };
        let mut promoted = Vec::new();
        for fake in fakes {
            if !self.probe_fakes.remove(&fake) {
                continue;
            }
            let Some(&real) = self.fake_to_real.get(&fake) else {
                continue;
            };
            self.real_to_probe.remove(&(domain.clone(), real));
            self.real_to_vpn.insert(real, fake);
            promoted.push(fake);
        }
        self.probe_order.retain(|ip| self.probe_fakes.contains(ip));
        promoted
    }

    /// Rewrites destination Fake-IP -> real IP before sending packet to gotatun.
    /// Returns false if destination is an unmapped/active-probe Fake-IP (packet dropped).
    pub fn rewrite_outbound(&mut self, pkt: &mut [u8]) -> bool {
        if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
            return true;
        }
        let ihl = ((pkt[0] & 0x0F) as usize) * 4;
        if ihl < 20 || pkt.len() < ihl {
            return false;
        }
        let dst = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
        if !is_fake_ip(dst) {
            return true;
        }
        // Live probe fakes belong to the relay, never to gotatun.
        if self.probe_fakes.contains(&dst) {
            return false;
        }
        let Some(&real) = self.fake_to_real.get(&dst) else {
            return false;
        };

        let proto = pkt[9];
        if (proto == 6 || proto == 17) && pkt.len() >= ihl + 8 {
            let sport = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
            let now = Instant::now();
            let flow_key = (proto, sport, real);
            if !self.flows.contains_key(&flow_key) && self.flows.len() >= FLOW_MAX {
                self.flows
                    .retain(|_, (_, ts)| now.duration_since(*ts) < FLOW_TTL);
                if self.flows.len() >= FLOW_MAX {
                    if let Some(oldest) = self
                        .flows
                        .iter()
                        .min_by_key(|(_, (_, ts))| *ts)
                        .map(|(k, _)| *k)
                    {
                        self.flows.remove(&oldest);
                    }
                }
            }
            self.flows.insert(flow_key, (dst, now));
        }

        pkt[16..20].copy_from_slice(&real.octets());
        let old_ip_csum = u16::from_be_bytes([pkt[10], pkt[11]]);
        let new_ip_csum = csum_replace4(old_ip_csum, dst, real);
        pkt[10..12].copy_from_slice(&new_ip_csum.to_be_bytes());

        if proto == 6 && pkt.len() >= ihl + 20 {
            let old_tcp = u16::from_be_bytes([pkt[ihl + 16], pkt[ihl + 17]]);
            let new_tcp = csum_replace4(old_tcp, dst, real);
            pkt[ihl + 16..ihl + 18].copy_from_slice(&new_tcp.to_be_bytes());
        } else if proto == 17 && pkt.len() >= ihl + 8 {
            let old_udp = u16::from_be_bytes([pkt[ihl + 6], pkt[ihl + 7]]);
            if old_udp != 0 {
                let mut new_udp = csum_replace4(old_udp, dst, real);
                if new_udp == 0 {
                    new_udp = 0xFFFF;
                }
                pkt[ihl + 6..ihl + 8].copy_from_slice(&new_udp.to_be_bytes());
            }
        }
        true
    }

    /// Rewrites source real IP -> Fake-IP on inbound gotatun packets matching an active Fake-IP flow.
    pub fn rewrite_inbound(&mut self, pkt: &mut [u8]) {
        if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
            return;
        }
        let ihl = ((pkt[0] & 0x0F) as usize) * 4;
        let proto = pkt[9];
        if ihl < 20 || (proto != 6 && proto != 17) || pkt.len() < ihl + 8 {
            return;
        }
        let src = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
        let dport = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
        let Some((fake, ts)) = self.flows.get_mut(&(proto, dport, src)) else {
            return;
        };
        let fake = *fake;
        *ts = Instant::now();

        pkt[12..16].copy_from_slice(&fake.octets());
        let old_ip_csum = u16::from_be_bytes([pkt[10], pkt[11]]);
        let new_ip_csum = csum_replace4(old_ip_csum, src, fake);
        pkt[10..12].copy_from_slice(&new_ip_csum.to_be_bytes());

        if proto == 6 && pkt.len() >= ihl + 20 {
            let old_tcp = u16::from_be_bytes([pkt[ihl + 16], pkt[ihl + 17]]);
            let new_tcp = csum_replace4(old_tcp, src, fake);
            pkt[ihl + 16..ihl + 18].copy_from_slice(&new_tcp.to_be_bytes());
        } else if proto == 17 {
            let old_udp = u16::from_be_bytes([pkt[ihl + 6], pkt[ihl + 7]]);
            if old_udp != 0 {
                let mut new_udp = csum_replace4(old_udp, src, fake);
                if new_udp == 0 {
                    new_udp = 0xFFFF;
                }
                pkt[ihl + 6..ihl + 8].copy_from_slice(&new_udp.to_be_bytes());
            }
        }
    }
}
