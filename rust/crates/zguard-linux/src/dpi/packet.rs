use std::collections::HashMap;
use std::mem::{size_of, zeroed};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use zguard_core::is_unsafe_ip;
use zguard_dpi::assets::{DISCORD_DISCOVERY, QUIC_INITIAL, STUN, TLS_CLIENT_HELLO};
use zguard_dpi::checksum::fix_ipv4_checksums;
use zguard_dpi::strategy::{
    DpiStrategy, SplitOrder, SplitPos, TcpRule, UdpFakeBlob, UdpFakeKind, UdpRule,
};
use zguard_dpi::tls::ClientHello;

use super::autolearn::AutoLearn;
use super::nfqueue::{NF_ACCEPT, NF_DROP};
use super::LinuxDpiConfig;

#[derive(Clone, Copy, Hash, PartialEq, Eq)]
pub(super) struct FlowKey {
    pub(super) src_ip: Ipv4Addr,
    pub(super) src_port: u16,
    pub(super) dst_ip: Ipv4Addr,
    pub(super) dst_port: u16,
}

pub(super) struct HelloFrag {
    buf: Vec<u8>,
    base_seq: u32,
    pub(super) updated: Instant,
}

pub(super) struct UdpFlowState {
    out_packets: u32,
    last_inject: Option<Instant>,
    pub(super) last_seen: Instant,
}

fn try_reassemble_hello(
    frags: &mut HashMap<FlowKey, HelloFrag>,
    key: FlowKey,
    seq: u32,
    payload: &[u8],
) -> Option<(ClientHello, usize, u32)> {
    let now = Instant::now();
    if payload.starts_with(&[0x16, 0x03]) {
        if frags.len() >= 512 {
            frags.retain(|_, f| f.updated.elapsed() < Duration::from_secs(5));
            let oldest = (frags.len() >= 512)
                .then(|| frags.iter().min_by_key(|(_, f)| f.updated).map(|(k, _)| *k))
                .flatten();
            if let Some(oldest_key) = oldest {
                frags.remove(&oldest_key);
            }
        }
        frags.insert(
            key,
            HelloFrag {
                buf: payload.to_vec(),
                base_seq: seq,
                updated: now,
            },
        );
        return None;
    }
    let frag = frags.get_mut(&key)?;
    if seq == frag.base_seq.wrapping_add(frag.buf.len() as u32)
        && frag.buf.len() + payload.len() <= 4096
    {
        let prev_len = frag.buf.len();
        let base_seq = frag.base_seq;
        frag.buf.extend_from_slice(payload);
        frag.updated = now;
        if let Some(parsed) = ClientHello::parse(&frag.buf) {
            frags.remove(&key);
            return Some((parsed, prev_len, base_seq));
        }
    }
    None
}

fn domain_matches_pattern(domain_lower: &str, pattern: &str) -> bool {
    let pat = pattern.trim().trim_start_matches('.').to_ascii_lowercase();
    if pat.is_empty() {
        return false;
    }
    domain_lower == pat
        || (domain_lower.len() > pat.len()
            && domain_lower.ends_with(&pat)
            && domain_lower.as_bytes()[domain_lower.len() - pat.len() - 1] == b'.')
}

fn corrupt_udp_checksum(pkt: &mut [u8], ihl: usize) {
    let off = ihl + 6;
    if off + 2 > pkt.len() {
        return;
    }
    let orig = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
    let mut bad = orig ^ 0x0001;
    if bad == 0 {
        bad = 0x0002;
    }
    pkt[off..off + 2].copy_from_slice(&bad.to_be_bytes());
}

fn random_md5_bytes() -> [u8; 16] {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let mut out = [0u8; 16];
    let h1 = RandomState::new().build_hasher().finish().to_ne_bytes();
    let h2 = RandomState::new().build_hasher().finish().to_ne_bytes();
    out[..8].copy_from_slice(&h1);
    out[8..].copy_from_slice(&h2);
    out
}

#[allow(clippy::too_many_arguments)]
pub(super) fn handle_packet(
    raw_fd: libc::c_int,
    pkt: &[u8],
    cfg: &LinuxDpiConfig,
    strategy: &DpiStrategy,
    auto: &mut AutoLearn,
    hello_frags: &mut HashMap<FlowKey, HelloFrag>,
    udp_flows: &mut HashMap<FlowKey, UdpFlowState>,
) -> u32 {
    if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
        return NF_ACCEPT;
    }
    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl {
        return NF_ACCEPT;
    }
    let proto = pkt[9];
    let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
    let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);

    if proto == 6 && pkt.len() >= ihl + 20 {
        let tcp = &pkt[ihl..];
        let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
        let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
        let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
        let data_off = ((tcp[12] >> 4) as usize) * 4;
        let flags = tcp[13];
        let key = FlowKey {
            src_ip,
            src_port,
            dst_ip,
            dst_port,
        };

        if (flags & 0x04) != 0 {
            // Incoming RST (nft prerouting -10 / iptables mangle INPUT+FORWARD):
            // dst_ip is local/LAN, src_ip is remote server.
            if !is_unsafe_ip(cfg.vps_ip, src_ip) {
                auto.on_incoming_rst(src_ip, src_port, dst_ip, dst_port);
            }
            hello_frags.remove(&FlowKey {
                src_ip: dst_ip,
                src_port: dst_port,
                dst_ip: src_ip,
                dst_port: src_port,
            });
            return NF_ACCEPT;
        }
        if is_unsafe_ip(cfg.vps_ip, dst_ip) {
            return NF_ACCEPT;
        }
        if (flags & 0x01) != 0 {
            hello_frags.remove(&key);
            auto.on_established(&key);
            return NF_ACCEPT;
        }
        if (flags & 0x02) != 0 && (flags & 0x10) == 0 {
            auto.on_syn(key, seq);
            return NF_ACCEPT;
        }
        if data_off < 20 || pkt.len() <= ihl + data_off {
            return NF_ACCEPT;
        }
        let payload = &pkt[ihl + data_off..];
        let (hello, prev_len, base_seq) = if let Some(h) = ClientHello::parse(payload) {
            hello_frags.remove(&key);
            (h, 0usize, seq)
        } else if let Some(reassembled) = try_reassemble_hello(hello_frags, key, seq, payload) {
            reassembled
        } else {
            if matches!(payload.first(), Some(0x14 | 0x17)) {
                hello_frags.remove(&key);
                auto.on_established(&key);
            }
            return NF_ACCEPT;
        };
        auto.on_client_hello(key, &hello.sni, base_seq);

        let snap = cfg.lists.snapshot();
        let is_direct = snap.direct.matches(&hello.sni);
        let is_auto = snap.auto.matches(&hello.sni);
        let is_vpn = snap.vpn.matches(&hello.sni);
        if is_vpn {
            return NF_ACCEPT;
        }
        let sni_lower = hello.sni.to_ascii_lowercase();

        for rule in &strategy.tcp_rules {
            if !port_matches(&rule.port_ranges, dst_port) {
                continue;
            }
            if rule.exclude_direct && is_direct {
                continue;
            }
            if rule.exclude_vpn && is_vpn {
                continue;
            }
            if !rule.exclude_domains.is_empty()
                && rule
                    .exclude_domains
                    .iter()
                    .any(|d| domain_matches_pattern(&sni_lower, d))
            {
                continue;
            }
            if !rule.include_domains.is_empty()
                && !rule
                    .include_domains
                    .iter()
                    .any(|d| domain_matches_pattern(&sni_lower, d))
            {
                continue;
            }
            let matched = (rule.match_direct && is_direct)
                || (rule.match_auto && is_auto)
                || (!rule.match_direct && !rule.match_auto);
            if !matched {
                continue;
            }
            if apply_tcp_rule(raw_fd, pkt, ihl, data_off, &hello, prev_len, rule) {
                return NF_DROP;
            }
            return NF_ACCEPT;
        }
    } else if proto == 17 && pkt.len() >= ihl + 8 {
        if is_unsafe_ip(cfg.vps_ip, dst_ip) {
            return NF_ACCEPT;
        }
        let udp = &pkt[ihl..];
        let src_port = u16::from_be_bytes([udp[0], udp[1]]);
        let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
        let payload = &udp[8..];
        let snap = cfg.lists.snapshot();
        let cached_dom = cfg
            .ip_cache
            .as_ref()
            .and_then(|c| c.lookup(dst_ip))
            .map(|d| d.to_ascii_lowercase());
        let is_direct = cached_dom
            .as_deref()
            .is_some_and(|d| snap.direct.matches(d));
        let is_auto = cached_dom.as_deref().is_some_and(|d| snap.auto.matches(d));
        let is_vpn = cached_dom.as_deref().is_some_and(|d| snap.vpn.matches(d));
        if is_vpn {
            return NF_ACCEPT;
        }
        for rule in &strategy.udp_rules {
            if !port_matches(&rule.port_ranges, dst_port) {
                continue;
            }
            if rule.exclude_direct && is_direct {
                continue;
            }
            if rule.exclude_vpn && is_vpn {
                continue;
            }
            if !rule.exclude_domains.is_empty()
                && cached_dom.as_deref().is_some_and(|dom| {
                    rule.exclude_domains
                        .iter()
                        .any(|d| domain_matches_pattern(dom, d))
                })
            {
                continue;
            }
            if !rule.include_domains.is_empty()
                && !cached_dom.as_deref().is_some_and(|dom| {
                    rule.include_domains
                        .iter()
                        .any(|d| domain_matches_pattern(dom, d))
                })
            {
                continue;
            }
            let hostlist_matched = (rule.match_direct && is_direct)
                || (rule.match_auto && is_auto)
                || (!rule.match_direct && !rule.match_auto);
            if !hostlist_matched {
                continue;
            }
            if !udp_payload_matches(rule.payload_kind, payload) {
                continue;
            }
            if let Some(limit) = rule.out_limit {
                let key = FlowKey {
                    src_ip,
                    src_port,
                    dst_ip,
                    dst_port,
                };
                let now = Instant::now();
                if !udp_flows.contains_key(&key) && udp_flows.len() >= 4096 {
                    udp_flows.retain(|_, f| f.last_seen.elapsed() < Duration::from_secs(60));
                    if udp_flows.len() >= 4096 {
                        if let Some(oldest) = udp_flows
                            .iter()
                            .min_by_key(|(_, f)| f.last_seen)
                            .map(|(k, _)| *k)
                        {
                            udp_flows.remove(&oldest);
                        }
                    }
                }
                let flow = udp_flows.entry(key).or_insert(UdpFlowState {
                    out_packets: 0,
                    last_inject: None,
                    last_seen: now,
                });
                if flow
                    .last_inject
                    .is_some_and(|t| t.elapsed() >= Duration::from_secs(15))
                {
                    flow.out_packets = 0;
                }
                flow.out_packets = flow.out_packets.saturating_add(1);
                flow.last_seen = now;
                if flow.out_packets > u32::from(limit) {
                    return NF_ACCEPT;
                }
                flow.last_inject = Some(now);
            }
            send_udp_fakes(raw_fd, pkt, ihl, rule);
            return NF_ACCEPT;
        }
    }
    NF_ACCEPT
}

fn build_tcp_fake(
    pkt: &[u8],
    ihl: usize,
    data_off: usize,
    fake_payload: &[u8],
    rule: &TcpRule,
) -> Option<Vec<u8>> {
    let mut options = pkt[ihl + 20..ihl + data_off].to_vec();
    let mut ts_patched = false;
    if let Some(ts_delta) = rule.fake_ts_offset {
        let mut i = 0usize;
        while i < options.len() {
            match options[i] {
                0 => break,
                1 => i += 1,
                8 if i + 10 <= options.len() && options[i + 1] == 10 => {
                    let ts_val = u32::from_be_bytes([
                        options[i + 2],
                        options[i + 3],
                        options[i + 4],
                        options[i + 5],
                    ]);
                    let patched = ts_val.wrapping_add_signed(ts_delta);
                    options[i + 2..i + 6].copy_from_slice(&patched.to_be_bytes());
                    ts_patched = true;
                    break;
                }
                _ => {
                    if i + 1 >= options.len() {
                        break;
                    }
                    let opt_len = usize::from(options[i + 1]);
                    if opt_len < 2 || i + opt_len > options.len() {
                        break;
                    }
                    i += opt_len;
                }
            }
        }
    }
    if rule.fake_md5 {
        if 20 + options.len() + 20 > 60 {
            let mut kept_ts = Vec::new();
            if rule.fake_ts_offset.is_some() {
                let mut i = 0usize;
                while i < options.len() {
                    match options[i] {
                        0 => break,
                        1 => i += 1,
                        8 if i + 10 <= options.len() && options[i + 1] == 10 => {
                            kept_ts.extend_from_slice(&options[i..i + 10]);
                            kept_ts.extend_from_slice(&[1, 1]);
                            break;
                        }
                        _ => {
                            if i + 1 >= options.len() {
                                break;
                            }
                            let opt_len = usize::from(options[i + 1]);
                            if opt_len < 2 || i + opt_len > options.len() {
                                break;
                            }
                            i += opt_len;
                        }
                    }
                }
            }
            options = kept_ts;
        }
        options.extend_from_slice(&[19, 18]);
        options.extend_from_slice(&random_md5_bytes());
        while !(20 + options.len()).is_multiple_of(4) {
            options.push(1);
        }
    }
    let tcp_hdr_len = 20 + options.len();
    if tcp_hdr_len > 60 {
        return None;
    }
    let total = ihl + tcp_hdr_len + fake_payload.len();
    if total > u16::MAX as usize {
        return None;
    }
    let mut fake = Vec::with_capacity(total);
    fake.extend_from_slice(&pkt[..ihl + 20]);
    fake.extend_from_slice(&options);
    fake.extend_from_slice(fake_payload);
    fake[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    if let Some(ttl) = rule.fake_ttl {
        fake[8] = ttl;
    }
    let orig_seq = u32::from_be_bytes([fake[ihl + 4], fake[ihl + 5], fake[ihl + 6], fake[ihl + 7]]);
    let seq_offset = if rule.fake_ts_offset.is_some()
        && !ts_patched
        && !rule.fake_md5
        && rule.fake_ttl.is_none()
        && rule.fake_seq_offset == 0
    {
        -10_000
    } else {
        rule.fake_seq_offset
    };
    let fake_seq = orig_seq.wrapping_add_signed(seq_offset);
    fake[ihl + 4..ihl + 8].copy_from_slice(&fake_seq.to_be_bytes());
    fake[ihl + 12] = ((tcp_hdr_len / 4) as u8) << 4 | (fake[ihl + 12] & 0x0f);
    fake[ihl + 16..ihl + 18].copy_from_slice(&[0, 0]);
    fix_ipv4_checksums(&mut fake);
    if rule.fake_badsum {
        fake[ihl + 17] ^= 0x01;
    }
    Some(fake)
}

#[allow(clippy::too_many_arguments)]
fn apply_tcp_rule(
    raw_fd: libc::c_int,
    pkt: &[u8],
    ihl: usize,
    data_off: usize,
    hello: &ClientHello,
    prev_len: usize,
    rule: &TcpRule,
) -> bool {
    let hdr_len = ihl + data_off;
    let payload = &pkt[hdr_len..];
    if payload.len() < 4 {
        return false;
    }

    if rule.use_fake {
        let fake_payload = rule.custom_fake_blob.as_deref().unwrap_or_else(|| {
            if TLS_CLIENT_HELLO.len() > payload.len() {
                &TLS_CLIENT_HELLO[..payload.len()]
            } else {
                TLS_CLIENT_HELLO
            }
        });
        for _ in 0..rule.fake_repeats.max(1) {
            if let Some(fake) = build_tcp_fake(pkt, ihl, data_off, fake_payload, rule) {
                inject_ipv4(raw_fd, &fake);
            }
        }
    }

    let mut boundaries = vec![0usize];
    for pos in &rule.split_positions {
        let abs_candidate = match pos {
            SplitPos::Midsld => hello.midsld,
            SplitPos::Sni => hello.sni_offset.saturating_add(1),
            SplitPos::SniEnd => hello.sni_offset.saturating_add(hello.sni.len()),
            SplitPos::Byte(n) => *n,
        };
        if let Some(local) = abs_candidate
            .checked_sub(prev_len)
            .filter(|&n| n > 0 && n < payload.len())
        {
            boundaries.push(local);
        }
    }
    boundaries.push(payload.len());
    boundaries.sort_unstable();
    boundaries.dedup();

    if boundaries.len() <= 2 {
        // Fake-only rule (no split): accept original ClientHello instead of dropping it!
        return false;
    }

    let is_disorder = matches!(rule.split_order, Some(SplitOrder::Disorder));
    let mut segments = Vec::new();
    for window in boundaries.windows(2) {
        if window[1] > window[0] {
            let seg = build_tcp_segment(
                pkt,
                ihl,
                data_off,
                window[0] as u32,
                &payload[window[0]..window[1]],
            );
            segments.push(seg);
        }
    }

    if is_disorder {
        segments.reverse();
    }
    for seg in segments {
        inject_ipv4(raw_fd, &seg);
    }
    true
}

fn build_tcp_segment(
    pkt: &[u8],
    ihl: usize,
    data_off: usize,
    seq_add: u32,
    data: &[u8],
) -> Vec<u8> {
    let hdr_len = ihl + data_off;
    let mut seg = Vec::with_capacity(hdr_len + data.len());
    seg.extend_from_slice(&pkt[..hdr_len]);
    seg.extend_from_slice(data);
    let total = seg.len() as u16;
    seg[2..4].copy_from_slice(&total.to_be_bytes());
    let orig_seq = u32::from_be_bytes([seg[ihl + 4], seg[ihl + 5], seg[ihl + 6], seg[ihl + 7]]);
    let new_seq = orig_seq.wrapping_add(seq_add);
    seg[ihl + 4..ihl + 8].copy_from_slice(&new_seq.to_be_bytes());
    fix_ipv4_checksums(&mut seg);
    seg
}

fn send_udp_fakes(raw_fd: libc::c_int, pkt: &[u8], ihl: usize, rule: &UdpRule) {
    let blob = rule
        .custom_fake_blob
        .as_deref()
        .unwrap_or(match rule.fake_blob {
            UdpFakeBlob::QuicInitial => QUIC_INITIAL,
            UdpFakeBlob::DiscordDiscovery => DISCORD_DISCOVERY,
            UdpFakeBlob::Stun => STUN,
        });
    for _ in 0..rule.repeats.max(1) {
        let mut fake = Vec::with_capacity(ihl + 8 + blob.len());
        fake.extend_from_slice(&pkt[..ihl + 8]);
        fake.extend_from_slice(blob);
        let ip_len = fake.len() as u16;
        let udp_len = (8 + blob.len()) as u16;
        fake[2..4].copy_from_slice(&ip_len.to_be_bytes());
        fake[ihl + 4..ihl + 6].copy_from_slice(&udp_len.to_be_bytes());
        fix_ipv4_checksums(&mut fake);
        if rule.badsum {
            corrupt_udp_checksum(&mut fake, ihl);
        }
        inject_ipv4(raw_fd, &fake);
    }
}

fn inject_ipv4(raw_fd: libc::c_int, pkt: &[u8]) {
    if pkt.len() < 20 {
        return;
    }
    let mut dst: libc::sockaddr_in = unsafe { zeroed() };
    dst.sin_family = libc::AF_INET as u16;
    dst.sin_addr.s_addr = u32::from_ne_bytes([pkt[16], pkt[17], pkt[18], pkt[19]]);
    unsafe {
        let _ = libc::sendto(
            raw_fd,
            pkt.as_ptr().cast(),
            pkt.len(),
            0,
            (&dst as *const libc::sockaddr_in).cast(),
            size_of::<libc::sockaddr_in>() as libc::socklen_t,
        );
    }
}

fn port_matches(ranges: &[(u16, u16)], port: u16) -> bool {
    ranges.is_empty() || ranges.iter().any(|&(a, b)| port >= a && port <= b)
}

fn udp_payload_matches(kind: UdpFakeKind, payload: &[u8]) -> bool {
    match kind {
        UdpFakeKind::QuicInitial => {
            !payload.is_empty() && (payload[0] & 0x80) != 0 && payload.len() >= 1200
        }
        UdpFakeKind::DiscordStun => {
            let is_disc = payload.len() == 74
                && payload[0] == 0x00
                && payload[1] == 0x01
                && payload[2] == 0x00
                && payload[3] == 0x46;
            let is_stun = payload.len() >= 20
                && payload.len() <= 256
                && payload[4..8] == [0x21, 0x12, 0xa4, 0x42]
                && (payload[0] & 0xc0) == 0;
            is_disc || is_stun
        }
    }
}
