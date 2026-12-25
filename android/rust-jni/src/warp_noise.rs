//! Client-side pre-handshake camouflage and expanded endpoint pool for Cloudflare WARP.
//!
//! Cloudflare runs standard WireGuard on the server side, so we must NOT modify WireGuard
//! headers (`S1-S4`/`H1-H4`). Instead, we emit short protocol-mimicking UDP packets
//! from the same socket right before each outbound WireGuard `HandshakeInit` (`len == 148`,
//! `bytes[0] == 1`) — covering both initial connects and 2–3 minute rekeys.
//!
//! Every emitted packet stays strictly below 1200 bytes to avoid IP fragmentation.
//! Zero `unsafe`.

use std::collections::HashSet;
use std::fs::File;
use std::io::{self, Read};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::net::UdpSocket;
use tokio::time::sleep;

/// Maximum camouflage packet payload size (strictly below minimum IPv6/tunnel MTU 1280).
pub const MAX_NOISE_PACKET_LEN: usize = 1160;

/// Supported client-side WARP camouflage presets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WarpNoiseMode {
    Auto,
    Quic,
    Dns,
    Stun,
    Junk,
    Off,
}

impl WarpNoiseMode {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "quic" => Self::Quic,
            "dns" => Self::Dns,
            "stun" => Self::Stun,
            "junk" | "raw" => Self::Junk,
            "off" | "none" => Self::Off,
            _ => Self::Auto,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Quic => "quic",
            Self::Dns => "dns",
            Self::Stun => "stun",
            Self::Junk => "junk",
            Self::Off => "off",
        }
    }

    /// Returns concrete presets to try in order for `Auto`, or just `[self]` when explicit.
    pub fn probe_order(self, preferred: Option<WarpNoiseMode>) -> Vec<WarpNoiseMode> {
        match self {
            Self::Auto => {
                let mut order = Vec::with_capacity(5);
                let mut push_unique = |m: WarpNoiseMode| {
                    if m != Self::Auto && !order.contains(&m) {
                        order.push(m);
                    }
                };
                if let Some(pref) = preferred {
                    push_unique(pref);
                }
                push_unique(Self::Quic);
                push_unique(Self::Dns);
                push_unique(Self::Stun);
                push_unique(Self::Junk);
                push_unique(Self::Off);
                order
            }
            concrete => vec![concrete],
        }
    }
}

/// One UDP packet in a pre-handshake camouflage burst.
#[derive(Debug, Clone)]
pub struct NoisePacket {
    pub payload: Vec<u8>,
    pub delay_ms: u64,
}

/// Diverse Cloudflare WARP anycast endpoints across multiple `/24` ranges and non-standard ports.
pub const EXTENDED_WARP_ENDPOINTS: &[&str] = &[
    // 188.114.* range (often survives ISP blocks targeting 162.159.*)
    "188.114.96.1:2408",
    "188.114.97.1:500",
    "188.114.98.1:4500",
    "188.114.99.1:1701",
    "188.114.96.2:854",
    "188.114.97.2:859",
    "188.114.98.2:864",
    "188.114.99.2:878",
    "188.114.96.3:880",
    "188.114.97.3:890",
    "188.114.98.3:894",
    "188.114.99.3:903",
    "188.114.96.4:908",
    "188.114.97.4:928",
    "188.114.98.4:934",
    "188.114.99.4:939",
    "188.114.96.5:942",
    "188.114.97.5:1002",
    "188.114.98.5:1014",
    "188.114.99.5:1070",
    "188.114.96.6:1180",
    "188.114.97.6:1387",
    "188.114.98.6:1843",
    "188.114.99.6:2371",
    // 162.159.* range across non-default Cloudflare WARP ports
    "162.159.192.1:2408",
    "162.159.193.1:500",
    "162.159.195.1:4500",
    "162.159.192.2:1701",
    "162.159.193.2:854",
    "162.159.195.2:859",
    "162.159.192.3:864",
    "162.159.193.3:880",
    "162.159.195.3:891",
    "162.159.192.4:903",
    "162.159.193.4:928",
    "162.159.195.4:945",
    "162.159.192.5:955",
    "162.159.193.5:968",
    "162.159.195.5:987",
    "162.159.192.6:1010",
    "162.159.193.6:1074",
    "162.159.195.6:2506",
    "162.159.192.7:3138",
    "162.159.193.7:3476",
    "162.159.195.7:3854",
    "162.159.192.8:4177",
    "162.159.193.8:5279",
    "162.159.195.8:7156",
    "162.159.192.9:7559",
    "162.159.193.9:8854",
    "engage.cloudflareclient.com:2408",
];

const EXTRA_PREFIXES: &[&str] = &[
    "188.114.96",
    "188.114.97",
    "188.114.98",
    "188.114.99",
    "162.159.192",
    "162.159.193",
    "162.159.195",
];

const EXTRA_PORTS: &[u16] = &[
    500, 854, 859, 864, 878, 880, 890, 891, 894, 903, 908, 928, 934, 939, 942, 943, 945, 946, 955,
    968, 987, 988, 1002, 1010, 1014, 1018, 1070, 1074, 1180, 1387, 1701, 1843, 2371, 2408, 2506,
    3138, 3476, 3581, 3854, 4177, 4198, 4233, 4500, 5279, 5956, 7103, 7152, 7156, 7281, 7559, 8319,
    8742, 8854, 8886,
];

const DNS_DOMAINS: &[&str] = &[
    "cloudflare.com",
    "one.one.one.one",
    "www.google.com",
    "www.gstatic.com",
    "api.cloudflare.com",
];

static RNG_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Fast splitmix64/xorshift64* PRNG seeded from `/dev/urandom` (with time+counter fallback).
struct FastRng {
    state: u64,
}

impl FastRng {
    fn from_os() -> Self {
        let mut seed_bytes = [0u8; 8];
        let ok = File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut seed_bytes))
            .is_ok();
        let mut state = if ok {
            u64::from_le_bytes(seed_bytes)
        } else {
            0
        };
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x9e37_79b9_7f4a_7c15);
        let seq = RNG_COUNTER.fetch_add(1, Ordering::Relaxed);
        state ^= nanos.rotate_left(17) ^ seq.wrapping_mul(0xbf58_476d_1ce4_e5b9);
        if state == 0 {
            state = 0x9e37_79b9_7f4a_7c15;
        }
        Self { state }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn range_usize(&mut self, min_inc: usize, max_inc: usize) -> usize {
        if min_inc >= max_inc {
            return min_inc;
        }
        let span = (max_inc - min_inc) + 1;
        min_inc + (self.next_u64() as usize % span)
    }

    fn range_u64(&mut self, min_inc: u64, max_inc: u64) -> u64 {
        if min_inc >= max_inc {
            return min_inc;
        }
        let span = (max_inc - min_inc) + 1;
        min_inc + (self.next_u64() % span)
    }

    fn fill(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }
}

/// Returns up to `count` pseudo-random unique Cloudflare WARP endpoints outside `existing`.
pub fn sample_extra_endpoints(existing: &HashSet<String>, count: usize) -> Vec<String> {
    let mut rng = FastRng::from_os();
    let mut seen = existing.clone();
    let mut out = Vec::with_capacity(count);
    for _ in 0..(count * 4) {
        if out.len() >= count {
            break;
        }
        let prefix = EXTRA_PREFIXES[rng.range_usize(0, EXTRA_PREFIXES.len() - 1)];
        let host_octet = rng.range_usize(1, 10);
        let port = EXTRA_PORTS[rng.range_usize(0, EXTRA_PORTS.len() - 1)];
        let ep = format!("{prefix}.{host_octet}:{port}");
        if seen.insert(ep.clone()) {
            out.push(ep);
        }
    }
    out
}

/// Builds a randomized list of diverse Cloudflare WARP scan endpoints.
pub fn build_scan_endpoint_pool(preferred_saved: &[String], extra_random: usize) -> Vec<String> {
    let mut out =
        Vec::with_capacity(preferred_saved.len() + EXTENDED_WARP_ENDPOINTS.len() + extra_random);
    let mut seen = HashSet::new();
    for ep in preferred_saved {
        let t = ep.trim();
        if !t.is_empty() && seen.insert(t.to_string()) {
            out.push(t.to_string());
        }
    }
    for &ep in EXTENDED_WARP_ENDPOINTS {
        if seen.insert(ep.to_string()) {
            out.push(ep.to_string());
        }
    }
    for ep in sample_extra_endpoints(&seen, extra_random) {
        out.push(ep);
    }
    out
}

/// Builds a syntactically valid QUIC v1 Initial-shaped UDP datagram under MTU.
fn build_quic_initial(rng: &mut FastRng) -> Vec<u8> {
    let total_len = rng.range_usize(960, 1140).min(MAX_NOISE_PACKET_LEN);
    let mut pkt = vec![0u8; total_len];
    // Long Header (1) | Fixed Bit (1) | Initial Type (00) | Reserved/PN len bits
    pkt[0] = 0xC0 | (rng.next_u64() as u8 & 0x03);
    // QUIC v1 version
    pkt[1..5].copy_from_slice(&[0x00, 0x00, 0x00, 0x01]);
    // DCID len = 8
    pkt[5] = 8;
    rng.fill(&mut pkt[6..14]);
    // SCID len = 8
    pkt[14] = 8;
    rng.fill(&mut pkt[15..23]);
    // Token len = 0
    pkt[23] = 0;
    // 2-byte QUIC variable-length integer payload length (0x4000 prefix)
    let header_len = 26;
    let payload_len = total_len.saturating_sub(header_len) as u16;
    pkt[24] = 0x40 | ((payload_len >> 8) as u8 & 0x3F);
    pkt[25] = (payload_len & 0xFF) as u8;
    rng.fill(&mut pkt[header_len..]);
    pkt
}

/// Builds a standard DNS query packet (A or AAAA, RD=1) with random transaction ID.
fn build_dns_query(rng: &mut FastRng, domain: &str) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    let txid = (rng.next_u64() as u16).to_be_bytes();
    pkt.extend_from_slice(&txid);
    // Flags: standard query, recursion desired (0x0100)
    pkt.extend_from_slice(&[0x01, 0x00]);
    // QDCOUNT = 1, ANCOUNT/NSCOUNT/ARCOUNT = 0
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in domain.split('.') {
        let len = label.len().min(63) as u8;
        pkt.push(len);
        pkt.extend_from_slice(&label.as_bytes()[..len as usize]);
    }
    pkt.push(0x00);
    // QTYPE: A (1) or AAAA (28)
    let qtype: u16 = if rng.next_u64() & 1 == 0 { 1 } else { 28 };
    pkt.extend_from_slice(&qtype.to_be_bytes());
    // QCLASS: IN (1)
    pkt.extend_from_slice(&[0x00, 0x01]);
    pkt
}

/// Builds an RFC 5389 STUN Binding Request with magic cookie and random 12-byte TxID.
fn build_stun_binding(rng: &mut FastRng) -> Vec<u8> {
    let mut pkt = vec![0u8; 20];
    // Binding Request (0x0001), message length 0 (0x0000)
    pkt[0..4].copy_from_slice(&[0x00, 0x01, 0x00, 0x00]);
    // Magic cookie 0x2112A442
    pkt[4..8].copy_from_slice(&[0x21, 0x12, 0xA4, 0x42]);
    rng.fill(&mut pkt[8..20]);
    pkt
}

fn build_junk_packet(rng: &mut FastRng, min_len: usize, max_len: usize) -> Vec<u8> {
    let len = rng
        .range_usize(min_len, max_len)
        .clamp(16, MAX_NOISE_PACKET_LEN);
    let mut pkt = vec![0u8; len];
    rng.fill(&mut pkt);
    // Avoid accidentally starting with a WireGuard message type byte (1..=4).
    if matches!(pkt[0], 1..=4) {
        pkt[0] = pkt[0].wrapping_add(16);
    }
    pkt
}

/// Generates a burst of pre-handshake camouflage UDP packets for `mode`.
pub fn build_noise_burst(mode: WarpNoiseMode) -> Vec<NoisePacket> {
    let effective = match mode {
        WarpNoiseMode::Auto => WarpNoiseMode::Quic,
        other => other,
    };
    if effective == WarpNoiseMode::Off {
        return Vec::new();
    }
    let mut rng = FastRng::from_os();
    let mut out = Vec::with_capacity(6);
    match effective {
        WarpNoiseMode::Quic => {
            out.push(NoisePacket {
                payload: build_quic_initial(&mut rng),
                delay_ms: rng.range_u64(3, 8),
            });
            for _ in 0..2 {
                out.push(NoisePacket {
                    payload: build_junk_packet(&mut rng, 40, 108),
                    delay_ms: rng.range_u64(2, 7),
                });
            }
        }
        WarpNoiseMode::Dns => {
            for _ in 0..2 {
                let dom = DNS_DOMAINS[rng.range_usize(0, DNS_DOMAINS.len() - 1)];
                out.push(NoisePacket {
                    payload: build_dns_query(&mut rng, dom),
                    delay_ms: rng.range_u64(3, 8),
                });
            }
            let junk_n = rng.range_usize(2, 3);
            for _ in 0..junk_n {
                out.push(NoisePacket {
                    payload: build_junk_packet(&mut rng, 40, 132),
                    delay_ms: rng.range_u64(2, 7),
                });
            }
        }
        WarpNoiseMode::Stun => {
            for _ in 0..2 {
                out.push(NoisePacket {
                    payload: build_stun_binding(&mut rng),
                    delay_ms: rng.range_u64(3, 8),
                });
            }
            let junk_n = rng.range_usize(2, 3);
            for _ in 0..junk_n {
                out.push(NoisePacket {
                    payload: build_junk_packet(&mut rng, 40, 116),
                    delay_ms: rng.range_u64(2, 7),
                });
            }
        }
        WarpNoiseMode::Junk => {
            let count = rng.range_usize(4, 6);
            for _ in 0..count {
                out.push(NoisePacket {
                    payload: build_junk_packet(&mut rng, 40, 136),
                    delay_ms: rng.range_u64(2, 8),
                });
            }
        }
        WarpNoiseMode::Auto | WarpNoiseMode::Off => {}
    }
    out
}

/// Sends a camouflage burst over `socket` to `destination` before a WireGuard `HandshakeInit`.
///
/// Best-effort: transient `WouldBlock` or send failures on individual noise packets are
/// swallowed so the real handshake can still proceed.
pub async fn send_noise_burst(socket: &UdpSocket, destination: SocketAddr, mode: WarpNoiseMode) {
    let burst = build_noise_burst(mode);
    for pkt in burst {
        let send_res = match socket.try_send_to(&pkt.payload, destination) {
            Ok(_) => Ok(()),
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                socket.send_to(&pkt.payload, destination).await.map(|_| ())
            }
            Err(e) => Err(e),
        };
        if send_res.is_err() {
            break;
        }
        if pkt.delay_ms > 0 {
            sleep(Duration::from_millis(pkt.delay_ms)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noise_mode_parse_and_auto_order() {
        assert_eq!(WarpNoiseMode::parse("QUIC"), WarpNoiseMode::Quic);
        assert_eq!(WarpNoiseMode::parse("dns"), WarpNoiseMode::Dns);
        assert_eq!(WarpNoiseMode::parse("stun"), WarpNoiseMode::Stun);
        assert_eq!(WarpNoiseMode::parse("junk"), WarpNoiseMode::Junk);
        assert_eq!(WarpNoiseMode::parse("raw"), WarpNoiseMode::Junk);
        assert_eq!(WarpNoiseMode::parse("off"), WarpNoiseMode::Off);
        assert_eq!(WarpNoiseMode::parse("anything_else"), WarpNoiseMode::Auto);

        let order = WarpNoiseMode::Auto.probe_order(Some(WarpNoiseMode::Dns));
        assert_eq!(
            order,
            vec![
                WarpNoiseMode::Dns,
                WarpNoiseMode::Quic,
                WarpNoiseMode::Stun,
                WarpNoiseMode::Junk,
                WarpNoiseMode::Off,
            ]
        );
        assert_eq!(
            WarpNoiseMode::Stun.probe_order(Some(WarpNoiseMode::Dns)),
            vec![WarpNoiseMode::Stun]
        );
    }

    #[test]
    fn burst_formats_and_mtu_bounds() {
        assert!(build_noise_burst(WarpNoiseMode::Off).is_empty());

        let quic = build_noise_burst(WarpNoiseMode::Quic);
        assert!(quic.len() >= 3);
        let q0 = &quic[0].payload;
        assert_eq!(q0[0] & 0xF0, 0xC0);
        assert_eq!(&q0[1..5], &[0x00, 0x00, 0x00, 0x01]);
        let varint_len = (((q0[24] & 0x3F) as usize) << 8) | q0[25] as usize;
        assert_eq!(varint_len, q0.len() - 26);
        assert!(quic.iter().all(|p| p.payload.len() <= MAX_NOISE_PACKET_LEN));

        let dns = build_noise_burst(WarpNoiseMode::Dns);
        assert!(dns.len() >= 4);
        assert_eq!(&dns[0].payload[2..6], &[0x01, 0x00, 0x00, 0x01]);
        assert!(dns.iter().all(|p| p.payload.len() <= MAX_NOISE_PACKET_LEN));

        let stun = build_noise_burst(WarpNoiseMode::Stun);
        assert!(stun.len() >= 4);
        assert_eq!(
            &stun[0].payload[0..8],
            &[0, 1, 0, 0, 0x21, 0x12, 0xA4, 0x42]
        );
        assert_eq!(stun[0].payload.len(), 20);
        assert!(stun.iter().all(|p| p.payload.len() <= MAX_NOISE_PACKET_LEN));

        let junk = build_noise_burst(WarpNoiseMode::Junk);
        assert!((4..=6).contains(&junk.len()));
        assert!(junk
            .iter()
            .all(|p| p.payload.len() <= MAX_NOISE_PACKET_LEN && !(1..=4).contains(&p.payload[0])));
    }

    #[test]
    fn endpoint_pool_is_deduped_and_diverse() {
        let saved = vec!["188.114.96.1:2408".to_string(), "1.2.3.4:500".to_string()];
        let pool = build_scan_endpoint_pool(&saved, 6);
        assert_eq!(pool[0], "188.114.96.1:2408");
        assert_eq!(pool[1], "1.2.3.4:500");
        assert!(pool.iter().any(|e| e.starts_with("188.114.")));
        assert!(pool.iter().any(|e| e.starts_with("162.159.")));
        let unique: HashSet<_> = pool.iter().collect();
        assert_eq!(unique.len(), pool.len());
    }
}
