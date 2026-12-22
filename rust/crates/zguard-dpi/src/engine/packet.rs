use std::net::Ipv4Addr;

use crate::checksum::fix_ipv4_checksums;
use crate::strategy::{SplitOrder, SplitPos, TcpRule};
use crate::tls::ClientHello;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct FlowKey {
    pub(super) local_port: u16,
    pub(super) remote_ip: Ipv4Addr,
    pub(super) remote_port: u16,
}

pub(super) fn domain_matches_pattern(domain_lower: &str, pattern: &str) -> bool {
    let pat = pattern.trim().trim_start_matches('.').to_ascii_lowercase();
    if pat.is_empty() {
        return false;
    }
    domain_lower == pat
        || (domain_lower.len() > pat.len()
            && domain_lower.ends_with(&pat)
            && domain_lower.as_bytes()[domain_lower.len() - pat.len() - 1] == b'.')
}

pub(super) fn corrupt_udp_checksum(pkt: &mut [u8], ip_header_len: usize) {
    let off = ip_header_len + 6;
    if off + 2 > pkt.len() {
        return;
    }
    let orig = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
    let mut bad = orig ^ 0x0001;
    // In IPv4 UDP, 0x0000 means "no checksum" (accepted unconditionally by receivers).
    if bad == 0 {
        bad = 0x0002;
    }
    pkt[off..off + 2].copy_from_slice(&bad.to_be_bytes());
}

#[derive(Clone, Copy, Default)]
pub(super) struct TcpFooling {
    md5: bool,
    ttl: Option<u8>,
    ts_offset: Option<i32>,
}

impl TcpFooling {
    pub(super) fn from_rule(rule: &TcpRule) -> Self {
        Self {
            md5: rule.fake_md5,
            ttl: rule.fake_ttl,
            ts_offset: rule.fake_ts_offset,
        }
    }
}

pub(super) fn build_tcp_packet(
    original: &[u8],
    ip_header_len: usize,
    tcp: &TcpView<'_>,
    payload: &[u8],
    seq: u32,
    fooling: TcpFooling,
) -> Option<Vec<u8>> {
    if original.len() < ip_header_len + 20 {
        return None;
    }
    let mut options = original[ip_header_len + 20..ip_header_len + tcp.header_len].to_vec();
    let mut ts_patched = false;
    if let Some(ts_delta) = fooling.ts_offset {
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
    let effective_seq = if fooling.ts_offset.is_some()
        && !ts_patched
        && !fooling.md5
        && fooling.ttl.is_none()
        && seq == tcp.seq
    {
        seq.wrapping_add_signed(-10_000)
    } else {
        seq
    };
    if fooling.md5 {
        // TCP header max is 60 bytes (40 bytes of options). MD5 option needs 18 bytes (+ up to 2 pad).
        if 20 + options.len() + 20 > 60 {
            let mut kept_ts = Vec::new();
            if fooling.ts_offset.is_some() {
                let mut i = 0usize;
                while i < options.len() {
                    match options[i] {
                        0 => break,
                        1 => i += 1,
                        8 if i + 10 <= options.len() && options[i + 1] == 10 => {
                            kept_ts.extend_from_slice(&options[i..i + 10]);
                            kept_ts.extend_from_slice(&[1, 1]); // pad to 12 bytes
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
        options.extend_from_slice(&random_bytes());
        while !(20 + options.len()).is_multiple_of(4) {
            options.push(1);
        }
    }
    let tcp_header_len = 20 + options.len();
    if tcp_header_len > 60 {
        return None;
    }
    let total_len = ip_header_len + tcp_header_len + payload.len();
    if total_len > u16::MAX as usize {
        return None;
    }
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&original[..ip_header_len]);
    out.extend_from_slice(&original[ip_header_len..ip_header_len + 20]);
    out.extend_from_slice(&options);
    out.extend_from_slice(payload);
    if let Some(ttl) = fooling.ttl {
        out[8] = ttl;
    }
    out[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    out[ip_header_len + 4..ip_header_len + 8].copy_from_slice(&effective_seq.to_be_bytes());
    out[ip_header_len + 12] = ((tcp_header_len / 4) as u8) << 4 | (out[ip_header_len + 12] & 0x0f);
    out[ip_header_len + 16..ip_header_len + 18].copy_from_slice(&[0, 0]);
    fix_ipv4_checksums(&mut out);
    Some(out)
}

pub(super) fn build_udp_packet(original: &[u8], ip: &Ipv4View, payload: &[u8]) -> Option<Vec<u8>> {
    let udp_offset = ip.header_len;
    if original.len() < udp_offset + 8 {
        return None;
    }
    let total_len = udp_offset + 8 + payload.len();
    if total_len > u16::MAX as usize {
        return None;
    }
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&original[..udp_offset]);
    out.extend_from_slice(&original[udp_offset..udp_offset + 8]);
    out.extend_from_slice(payload);
    out[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    out[udp_offset + 4..udp_offset + 6]
        .copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    out[udp_offset + 6..udp_offset + 8].copy_from_slice(&[0, 0]);
    fix_ipv4_checksums(&mut out);
    Some(out)
}

pub(super) fn split_segments<'a>(
    payload: &'a [u8],
    hello: &ClientHello,
    positions: &[SplitPos],
    order: SplitOrder,
) -> Vec<(usize, &'a [u8])> {
    split_segments_at(payload, hello, 0, positions, order)
}

pub(super) fn split_segments_at<'a>(
    payload: &'a [u8],
    hello: &ClientHello,
    base_offset: usize,
    positions: &[SplitPos],
    order: SplitOrder,
) -> Vec<(usize, &'a [u8])> {
    let mut boundaries = vec![0usize];
    for pos in positions {
        let abs_offset = match *pos {
            SplitPos::Byte(n) => n,
            SplitPos::Sni => hello.sni_offset.saturating_add(1),
            SplitPos::SniEnd => hello.sni_offset.saturating_add(hello.sni.len()),
            SplitPos::Midsld => hello.midsld,
        };
        if let Some(offset) = abs_offset.checked_sub(base_offset) {
            if offset > 0 && offset < payload.len() {
                boundaries.push(offset);
            }
        }
    }
    boundaries.push(payload.len());
    boundaries.sort_unstable();
    boundaries.dedup();
    if boundaries.len() <= 2 {
        return Vec::new();
    }
    let mut segments = Vec::with_capacity(boundaries.len() - 1);
    for window in boundaries.windows(2) {
        if window[1] > window[0] {
            segments.push((window[0], &payload[window[0]..window[1]]));
        }
    }
    if order == SplitOrder::Disorder {
        segments.reverse();
    }
    segments
}

pub(super) struct Ipv4View {
    pub(super) header_len: usize,
    pub(super) protocol: u8,
    pub(super) src_ip: Ipv4Addr,
    pub(super) dst_ip: Ipv4Addr,
    pub(super) src_port: u16,
    pub(super) dst_port: u16,
}

pub(super) fn parse_ipv4(data: &[u8]) -> Option<Ipv4View> {
    if data.len() < 20 || data[0] >> 4 != 4 {
        return None;
    }
    let header_len = usize::from(data[0] & 0x0f) * 4;
    if header_len < 20 || data.len() < header_len {
        return None;
    }
    let src_ip = Ipv4Addr::new(data[12], data[13], data[14], data[15]);
    let dst_ip = Ipv4Addr::new(data[16], data[17], data[18], data[19]);
    let (src_port, dst_port) = if data[9] == 6 || data[9] == 17 {
        if data.len() < header_len + 4 {
            return None;
        }
        (
            u16::from_be_bytes([data[header_len], data[header_len + 1]]),
            u16::from_be_bytes([data[header_len + 2], data[header_len + 3]]),
        )
    } else {
        (0, 0)
    };
    Some(Ipv4View {
        header_len,
        protocol: data[9],
        src_ip,
        dst_ip,
        src_port,
        dst_port,
    })
}

pub(super) struct TcpView<'a> {
    pub(super) header_len: usize,
    pub(super) seq: u32,
    pub(super) flags: u8,
    pub(super) payload: &'a [u8],
}

impl TcpView<'_> {
    pub(super) fn is_syn_only(&self) -> bool {
        (self.flags & 0x12) == 0x02
    }
    pub(super) fn is_rst(&self) -> bool {
        (self.flags & 0x04) != 0
    }
    pub(super) fn is_fin_or_rst(&self) -> bool {
        (self.flags & 0x05) != 0
    }
}

pub(super) fn parse_tcp(data: &[u8], ip_header_len: usize) -> Option<TcpView<'_>> {
    if data.len() < ip_header_len + 20 {
        return None;
    }
    let tcp = &data[ip_header_len..];
    let header_len = usize::from(tcp[12] >> 4) * 4;
    if header_len < 20 || tcp.len() < header_len {
        return None;
    }
    Some(TcpView {
        header_len,
        seq: u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
        flags: tcp[13],
        payload: &tcp[header_len..],
    })
}

fn random_bytes() -> [u8; 16] {
    let mut out = [0u8; 16];
    getrandom::getrandom(&mut out).expect("getrandom failed");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assets::TLS_CLIENT_HELLO;

    #[test]
    fn split_segments_are_reversed_for_disorder() {
        let hello = ClientHello::parse(TLS_CLIENT_HELLO).unwrap();
        let segments = split_segments(
            TLS_CLIENT_HELLO,
            &hello,
            &[SplitPos::Byte(1), SplitPos::Midsld],
            SplitOrder::Disorder,
        );
        assert_eq!(segments.len(), 3);
        assert_eq!(segments[0].0, hello.midsld);
        assert_eq!(segments[2].0, 0);
    }

    #[test]
    fn domain_matches_pattern_avoids_substring_false_positives() {
        assert!(domain_matches_pattern("x.com", "x.com"));
        assert!(domain_matches_pattern("api.x.com", "x.com"));
        assert!(domain_matches_pattern("api.x.com", ".x.com"));
        assert!(!domain_matches_pattern("yandex.com", "x.com"));
        assert!(!domain_matches_pattern("notx.com", "x.com"));
    }

    #[test]
    fn corrupt_udp_checksum_never_produces_zero() {
        for orig in [0x0000u16, 0x0001, 0xffff, 0x1234] {
            let mut pkt = vec![0u8; 28];
            pkt[26..28].copy_from_slice(&orig.to_be_bytes());
            corrupt_udp_checksum(&mut pkt, 20);
            let bad = u16::from_be_bytes([pkt[26], pkt[27]]);
            assert_ne!(bad, 0);
            assert_ne!(bad, orig);
        }
    }

    #[test]
    fn build_tcp_packet_trims_options_when_md5_would_overflow() {
        // 20-byte IPv4 + 52-byte TCP (20 fixed + 32 options) + 4-byte payload
        let mut orig = vec![0u8; 20 + 52 + 4];
        orig[0] = 0x45;
        let orig_len = orig.len() as u16;
        orig[2..4].copy_from_slice(&orig_len.to_be_bytes());
        orig[8] = 64;
        orig[9] = 6;
        orig[20 + 12] = (52 / 4) << 4;
        // Put a valid 10-byte TCP timestamp option inside the 32 option bytes
        orig[20 + 20] = 8;
        orig[20 + 21] = 10;
        orig[20 + 22..20 + 26].copy_from_slice(&1000u32.to_be_bytes());
        for b in &mut orig[20 + 30..20 + 52] {
            *b = 1; // NOP padding
        }
        let tcp = parse_tcp(&orig, 20).unwrap();
        let built = build_tcp_packet(
            &orig,
            20,
            &tcp,
            b"fake",
            100,
            TcpFooling {
                md5: true,
                ttl: Some(5),
                ts_offset: Some(-100),
            },
        )
        .expect("md5 fake must not drop when original packet has >20 bytes of options");
        let hdr_len = usize::from(built[20 + 12] >> 4) * 4;
        assert!(hdr_len <= 60);
        assert!(hdr_len >= 40);
    }
}
