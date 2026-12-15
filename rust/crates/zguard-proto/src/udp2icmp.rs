//! UDP-over-ICMP encapsulation (`udp2icmp` / `udp2icmp:cgnat`).
//!
//! This mirrors `udp2icmp()` from zapret2's `lua/zapret-obfs.lua` in the
//! configuration used by Z-Guard:
//!
//! * client ICMP type/code: `8/0` (echo request)
//! * server ICMP type/code: `0/0` (echo reply)
//! * `cgnat` enabled: the client appends `be16(sport ^ dport)` to the payload
//!   so the server can recover ports even after a CGNAT rewrites the ICMP id.
//!
//! Ordering on the wire (matching `lua/zguard.lua`):
//!
//! * client send: `wgobfs` first, then `udp2icmp`
//! * client receive: `udp2icmp` first, then `wgobfs` decrypt
//! * server send: `wgobfs` first, then `udp2icmp`
//! * server receive: `udp2icmp` first, then `wgobfs` decrypt

use std::collections::HashMap;

pub const ICMP_ECHO_REPLY: u8 = 0;
pub const ICMP_ECHO_REQUEST: u8 = 8;
pub const ICMP_HEADER_LEN: usize = 8;
pub const DEFAULT_ID_TTL_SECS: u64 = 60;

/// A parsed ICMP echo message (IPv4 only, matching the Z-Guard VPS).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IcmpMessage {
    pub icmp_type: u8,
    pub code: u8,
    pub id: u16,
    pub seq: u16,
    pub payload: Vec<u8>,
}

impl IcmpMessage {
    /// Build an ICMP echo message with a valid checksum.
    pub fn new(icmp_type: u8, code: u8, id: u16, seq: u16, payload: Vec<u8>) -> Self {
        Self {
            icmp_type,
            code,
            id,
            seq,
            payload,
        }
    }

    /// Serialize the ICMP header and payload, computing the checksum.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(ICMP_HEADER_LEN + self.payload.len());
        out.push(self.icmp_type);
        out.push(self.code);
        out.extend_from_slice(&[0, 0]); // checksum placeholder
        out.extend_from_slice(&self.id.to_be_bytes());
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.payload);

        let sum = checksum(&out);
        out[2..4].copy_from_slice(&sum.to_be_bytes());
        out
    }

    /// Parse a bare ICMP message or an IPv4 packet whose payload is ICMP.
    ///
    /// Windows raw sockets deliver the IPv4 header, while Unix ping sockets
    /// deliver only the ICMP header. Both forms are accepted.
    pub fn parse(buf: &[u8]) -> Option<Self> {
        let offset = ipv4_header_len(buf)?;
        let icmp = buf.get(offset..)?;
        if icmp.len() < ICMP_HEADER_LEN {
            return None;
        }
        if checksum(icmp) != 0 {
            return None;
        }

        Some(Self {
            icmp_type: icmp[0],
            code: icmp[1],
            id: u16::from_be_bytes([icmp[4], icmp[5]]),
            seq: u16::from_be_bytes([icmp[6], icmp[7]]),
            payload: icmp[ICMP_HEADER_LEN..].to_vec(),
        })
    }
}

/// A decapsulated UDP datagram and the ports recovered from the ICMP header.
///
/// The payload is *not* deobfuscated; pass it to [`crate::wgobfs::WgObfs::open`]
/// when it is a handshake response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpView {
    pub src_port: u16,
    pub dst_port: u16,
    pub payload: Vec<u8>,
}

/// Encapsulate a client UDP datagram into an ICMP echo request.
///
/// `cgnat` appends `be16(sport ^ dport)` to the payload and adds two bytes to
/// the packet, exactly like `udp2icmp:cgnat`.
pub fn encap_client(src_port: u16, dst_port: u16, payload: &[u8], cgnat: bool) -> IcmpMessage {
    let id = src_port ^ dst_port;
    let mut inner = Vec::with_capacity(payload.len() + usize::from(cgnat) * 2);
    inner.extend_from_slice(payload);
    if cgnat {
        inner.extend_from_slice(&id.to_be_bytes());
    }

    IcmpMessage::new(ICMP_ECHO_REQUEST, 0, id, dst_port, inner)
}

/// Decapsulate an echo request on the server side.
///
/// With `cgnat`, the last two payload bytes carry the original `sport ^ dport`
/// value and are removed. The caller must remember the observed ICMP id:
///
/// ```ignore
/// let udp = decap_server(&msg, true)?;
/// map.store(FlowKey::new(src_ip, dst_ip, udp.src_port, udp.dst_port), msg.id, now);
/// ```
pub fn decap_server(msg: &IcmpMessage, cgnat: bool) -> Option<UdpView> {
    if msg.icmp_type != ICMP_ECHO_REQUEST || msg.code != 0 {
        return None;
    }

    if cgnat {
        if msg.payload.len() < 2 {
            return None;
        }
        let n = msg.payload.len();
        let tail = u16::from_be_bytes([msg.payload[n - 2], msg.payload[n - 1]]);
        Some(UdpView {
            src_port: tail ^ msg.seq,
            dst_port: msg.seq,
            payload: msg.payload[..n - 2].to_vec(),
        })
    } else {
        Some(UdpView {
            src_port: msg.id ^ msg.seq,
            dst_port: msg.seq,
            payload: msg.payload.clone(),
        })
    }
}

/// Encapsulate a server UDP datagram into an ICMP echo reply.
///
/// `icmp_id` must be the id originally observed on the matching client request
/// (see [`IcmpIdMap`]); the sequence number is the WireGuard source port, as in
/// `udp2icmp`'s server mode.
pub fn encap_server(src_port: u16, _dst_port: u16, icmp_id: u16, payload: &[u8]) -> IcmpMessage {
    IcmpMessage::new(ICMP_ECHO_REPLY, 0, icmp_id, src_port, payload.to_vec())
}

/// Decapsulate an echo reply on the client side.
///
/// The recovered ports follow `udp2icmp` exactly, but clients should normally
/// pass `payload` to WireGuard without trusting `dst_port`: on Android the
/// kernel owns the real ICMP id, so the derived port is not the local WG port.
pub fn decap_client(msg: &IcmpMessage) -> Option<UdpView> {
    if msg.icmp_type != ICMP_ECHO_REPLY || msg.code != 0 {
        return None;
    }
    Some(UdpView {
        src_port: msg.seq,
        dst_port: msg.id ^ msg.seq,
        payload: msg.payload.clone(),
    })
}

/// One's-complement Internet checksum, as used by ICMP.
pub fn checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let (chunks, remainder) = data.as_chunks::<2>();
    for chunk in chunks {
        sum += u16::from_be_bytes(*chunk) as u32;
    }
    if let Some(&byte) = remainder.first() {
        sum += (byte as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// `(src_ip, dst_ip, src_port, dst_port)` tuple used by the server-side CGNAT
/// id map.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub src: [u8; 4],
    pub dst: [u8; 4],
    pub src_port: u16,
    pub dst_port: u16,
}

impl FlowKey {
    pub const fn new(src: [u8; 4], dst: [u8; 4], src_port: u16, dst_port: u16) -> Self {
        Self {
            src,
            dst,
            src_port,
            dst_port,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct MapEntry {
    id: u16,
    seen: u64,
}

/// Server-side map that preserves the ICMP identifier observed on the client's
/// request so replies survive address/port translation.
///
/// Mirrors the `udp2icmp_map` global from `zapret-obfs.lua`, including the
/// 60-second default lifetime and the "purge at most once per second" rule.
pub const MAX_ICMP_MAP_ENTRIES: usize = 4096;

#[derive(Debug)]
pub struct IcmpIdMap {
    entries: HashMap<FlowKey, MapEntry>,
    ttl: u64,
    last_purge: Option<u64>,
}

impl Default for IcmpIdMap {
    fn default() -> Self {
        Self::new(DEFAULT_ID_TTL_SECS)
    }
}

impl IcmpIdMap {
    pub fn new(ttl_secs: u64) -> Self {
        Self {
            entries: HashMap::new(),
            ttl: ttl_secs,
            last_purge: None,
        }
    }

    pub fn ttl(&self) -> u64 {
        self.ttl
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Remember `id` for `key`, refreshing its timestamp.
    pub fn store(&mut self, key: FlowKey, id: u16, now: u64) {
        if self.entries.len() >= MAX_ICMP_MAP_ENTRIES {
            self.purge_expired(now);
            if self.entries.len() >= MAX_ICMP_MAP_ENTRIES {
                self.remove_oldest();
            }
        }
        self.purge(now);
        self.entries.insert(key, MapEntry { id, seen: now });
    }

    /// Remove all expired entries without the once-per-second rate limit.
    fn purge_expired(&mut self, now: u64) {
        let ttl = self.ttl;
        self.entries
            .retain(|_, entry| now < entry.seen.saturating_add(ttl));
    }

    /// Remove the oldest entry by `last_seen` timestamp.
    fn remove_oldest(&mut self) {
        if let Some((oldest_key, _)) = self
            .entries
            .iter()
            .min_by_key(|(_, entry)| entry.seen)
            .map(|(k, v)| (*k, v.seen))
        {
            self.entries.remove(&oldest_key);
        }
    }

    /// Look up and refresh an entry, returning `None` when it expired.
    pub fn lookup(&mut self, key: &FlowKey, now: u64) -> Option<u16> {
        self.purge(now);
        let entry = self.entries.get_mut(key)?;
        if now >= entry.seen.saturating_add(self.ttl) {
            self.entries.remove(key);
            return None;
        }
        entry.seen = now;
        Some(entry.id)
    }

    /// Drop expired entries. Runs at most once per second, like the Lua code.
    pub fn purge(&mut self, now: u64) {
        if self.last_purge == Some(now) {
            return;
        }
        self.last_purge = Some(now);
        let ttl = self.ttl;
        self.entries
            .retain(|_, entry| now < entry.seen.saturating_add(ttl));
    }
}

/// Returns the IPv4 header length when `buf` starts with an IPv4 header, `0`
/// for a bare ICMP message, or `None` for IPv6/truncated input.
fn ipv4_header_len(buf: &[u8]) -> Option<usize> {
    match buf.first() {
        Some(first) if first >> 4 == 4 => {
            if buf.len() < 20 {
                return None;
            }
            let ihl = ((first & 0x0f) as usize) * 4;
            if ihl < 20 || ihl > buf.len() {
                return None;
            }
            Some(ihl)
        }
        Some(first) if first >> 4 == 6 => None,
        _ => Some(0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: [u8; 4] = [10, 66, 66, 2];
    const B: [u8; 4] = [152, 70, 169, 133];

    #[test]
    fn checksum_matches_known_icmp_packet() {
        let packet = IcmpMessage::new(8, 0, 0x1234, 0x5678, vec![0xde, 0xad, 0xbe, 0xef]);
        let bytes = packet.to_bytes();
        assert_eq!(hex::encode(&bytes), "0800f1b512345678deadbeef");
        assert_eq!(checksum(&bytes), 0);
    }

    #[test]
    fn client_cgnat_appends_logical_id() {
        let payload = b"wireguard";
        let msg = encap_client(51_000, 51_820, payload, true);
        let id = 51_000u16 ^ 51_820u16;

        assert_eq!(msg.icmp_type, ICMP_ECHO_REQUEST);
        assert_eq!(msg.code, 0);
        assert_eq!(msg.id, id);
        assert_eq!(msg.seq, 51_820);
        assert_eq!(msg.payload.len(), payload.len() + 2);
        assert_eq!(&msg.payload[..payload.len()], payload);
        assert_eq!(&msg.payload[payload.len()..], &id.to_be_bytes());
    }

    #[test]
    fn server_cgnat_recovers_ports_and_strips_tail() {
        let msg = encap_client(51_000, 51_820, b"hello", true);
        let udp = decap_server(&msg, true).unwrap();

        assert_eq!(udp.src_port, 51_000);
        assert_eq!(udp.dst_port, 51_820);
        assert_eq!(udp.payload, b"hello");
    }

    #[test]
    fn server_cgnat_rejects_short_payload() {
        let msg = IcmpMessage::new(ICMP_ECHO_REQUEST, 0, 1, 2, vec![0xaa]);
        assert_eq!(decap_server(&msg, true), None);
    }

    #[test]
    fn non_cgnat_roundtrip_preserves_ports() {
        let msg = encap_client(40_000, 51_820, b"payload", false);
        let server_view = decap_server(&msg, false).unwrap();
        assert_eq!(server_view.src_port, 40_000);
        assert_eq!(server_view.dst_port, 51_820);
        assert_eq!(server_view.payload, b"payload");

        let reply = encap_server(51_820, 40_000, 40_000 ^ 51_820, b"reply");
        let client_view = decap_client(&reply).unwrap();
        assert_eq!(client_view.src_port, 51_820);
        assert_eq!(client_view.dst_port, 40_000);
        assert_eq!(client_view.payload, b"reply");
    }

    #[test]
    fn cgnat_reply_uses_mapped_id_and_keeps_payload() {
        let mut map = IcmpIdMap::default();
        let request = encap_client(51_000, 51_820, b"request", true);
        let udp = decap_server(&request, true).unwrap();
        let key = FlowKey::new(A, B, udp.src_port, udp.dst_port);

        // A CGNAT may replace the id seen by the server.
        let observed_id = 0x7777;
        map.store(key, observed_id, 1_000);

        let reply = encap_server(51_820, 51_000, map.lookup(&key, 1_001).unwrap(), b"reply");
        assert_eq!(reply.icmp_type, ICMP_ECHO_REPLY);
        assert_eq!(reply.id, observed_id);
        assert_eq!(reply.seq, 51_820);
        // The payload is not expanded on the server -> client direction.
        assert_eq!(reply.payload, b"reply");

        let view = decap_client(&reply).unwrap();
        assert_eq!(view.payload, b"reply");
    }

    #[test]
    fn rejects_wrong_type_or_code() {
        let req = IcmpMessage::new(ICMP_ECHO_REPLY, 0, 1, 2, vec![]);
        assert_eq!(decap_server(&req, true), None);

        let rep = IcmpMessage::new(ICMP_ECHO_REQUEST, 0, 1, 2, vec![]);
        assert_eq!(decap_client(&rep), None);

        let bad_code = IcmpMessage::new(ICMP_ECHO_REQUEST, 1, 1, 2, vec![]);
        assert_eq!(decap_server(&bad_code, true), None);
    }

    #[test]
    fn id_map_expires_entries() {
        let mut map = IcmpIdMap::new(60);
        let key = FlowKey::new(A, B, 51_000, 51_820);
        map.store(key, 0x1234, 1_000);
        assert_eq!(map.lookup(&key, 1_060), None);
        assert!(map.is_empty());
    }

    #[test]
    fn id_map_ttl_is_based_on_last_use() {
        let mut map = IcmpIdMap::new(60);
        let key = FlowKey::new(A, B, 1, 2);
        map.store(key, 7, 1_000);

        // A successful lookup refreshes the entry: it would have expired at
        // 1060, but after touching at 1030 it lives until 1090.
        assert_eq!(map.lookup(&key, 1_030), Some(7));
        assert_eq!(map.lookup(&key, 1_089), Some(7));
        assert_eq!(map.lookup(&key, 1_149), None);
    }

    #[test]
    fn parses_ipv4_prefixed_packet() {
        let packet = IcmpMessage::new(8, 0, 0xabcd, 1, b"abc".to_vec()).to_bytes();
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        ip.extend_from_slice(&packet);

        let parsed = IcmpMessage::parse(&ip).unwrap();
        assert_eq!(parsed, IcmpMessage::new(8, 0, 0xabcd, 1, b"abc".to_vec()));
        assert_eq!(IcmpMessage::parse(&packet).unwrap(), parsed);
    }

    #[test]
    fn parse_rejects_bad_checksum_and_ipv6() {
        let mut packet = IcmpMessage::new(8, 0, 1, 2, b"x".to_vec()).to_bytes();
        packet[2] ^= 0xff;
        assert_eq!(IcmpMessage::parse(&packet), None);

        let mut ipv6 = vec![0u8; 40];
        ipv6[0] = 0x60;
        assert_eq!(IcmpMessage::parse(&ipv6), None);
    }

    #[test]
    fn id_map_enforces_max_entries() {
        let mut map = IcmpIdMap::new(60);
        for i in 0..MAX_ICMP_MAP_ENTRIES {
            let key = FlowKey::new([10, 0, 0, 1], [10, 0, 0, 2], i as u16, 51820);
            map.store(key, 0x1234, 1000);
        }
        assert_eq!(map.len(), MAX_ICMP_MAP_ENTRIES);

        let new_key = FlowKey::new([10, 0, 0, 1], [10, 0, 0, 2], 9999, 51820);
        map.store(new_key, 0x5678, 1000);
        assert_eq!(map.len(), MAX_ICMP_MAP_ENTRIES);
        assert_eq!(map.lookup(&new_key, 1000), Some(0x5678));

        let mut found_any = false;
        for i in 0..MAX_ICMP_MAP_ENTRIES {
            let key = FlowKey::new([10, 0, 0, 1], [10, 0, 0, 2], i as u16, 51820);
            if map.lookup(&key, 1000).is_none() {
                found_any = true;
                break;
            }
        }
        assert!(found_any, "at least one old entry should have been evicted");
    }

    #[test]
    fn id_map_purge_expired_before_eviction() {
        let mut map = IcmpIdMap::new(60);
        for i in 0..MAX_ICMP_MAP_ENTRIES {
            let key = FlowKey::new([10, 0, 0, 1], [10, 0, 0, 2], i as u16, 51820);
            map.store(key, 0x1234, 1000);
        }
        assert_eq!(map.len(), MAX_ICMP_MAP_ENTRIES);

        let expired_key = FlowKey::new([10, 0, 0, 1], [10, 0, 0, 2], 0, 51820);
        map.store(expired_key, 0x1111, 2000);

        let new_key = FlowKey::new([10, 0, 0, 1], [10, 0, 0, 2], 9999, 51820);
        map.store(new_key, 0x2222, 2000);
        assert_eq!(map.len(), 2);
        assert_eq!(map.lookup(&new_key, 2000), Some(0x2222));
        assert_eq!(map.lookup(&expired_key, 2000), Some(0x1111));
    }
}
