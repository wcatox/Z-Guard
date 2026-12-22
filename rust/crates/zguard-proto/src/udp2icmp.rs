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
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&self.id.to_be_bytes());
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.payload);

        let sum = checksum(&out);
        out[2..4].copy_from_slice(&sum.to_be_bytes());
        out
    }

    /// Encode an ICMP echo message directly into `buf`, clearing it first.
    /// Avoids intermediate allocations on hot paths.
    pub fn encode_icmp_echo_into(
        buf: &mut Vec<u8>,
        icmp_type: u8,
        code: u8,
        id: u16,
        seq: u16,
        payload: &[u8],
    ) {
        buf.clear();
        buf.reserve(ICMP_HEADER_LEN + payload.len());
        buf.push(icmp_type);
        buf.push(code);
        buf.extend_from_slice(&[0, 0]);
        buf.extend_from_slice(&id.to_be_bytes());
        buf.extend_from_slice(&seq.to_be_bytes());
        buf.extend_from_slice(payload);

        let sum = checksum(buf);
        buf[2..4].copy_from_slice(&sum.to_be_bytes());
    }

    /// Parse a bare ICMP message or an IPv4 packet whose payload is ICMP.
    ///
    /// Windows raw sockets deliver the IPv4 header, while Unix ping sockets
    /// deliver only the ICMP header. Both forms are accepted.
    pub fn parse(buf: &[u8]) -> Option<Self> {
        let (offset, end) = ipv4_header_span(buf)?;
        let icmp = buf.get(offset..end)?;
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

    /// Zero-copy parse: verifies IPv4 header skip + ICMP checksum and returns
    /// `(icmp_type, code, id, seq, payload_slice)` without cloning the payload.
    pub fn parse_icmp_echo_slice(raw: &[u8]) -> Option<(u8, u8, u16, u16, &[u8])> {
        let (offset, end) = ipv4_header_span(raw)?;
        let icmp = raw.get(offset..end)?;
        if icmp.len() < ICMP_HEADER_LEN {
            return None;
        }
        if checksum(icmp) != 0 {
            return None;
        }

        let icmp_type = icmp[0];
        let code = icmp[1];
        let id = u16::from_be_bytes([icmp[4], icmp[5]]);
        let seq = u16::from_be_bytes([icmp[6], icmp[7]]);
        let payload = &icmp[ICMP_HEADER_LEN..];
        Some((icmp_type, code, id, seq, payload))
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

/// Zero-copy decapsulation for server: recovers ports from raw ICMP payload
/// slice without allocating. Requires the ICMP `id` and `seq` (dst_port) from
/// the ICMP header. Returns `(src_port, dst_port, payload_slice)`.
pub fn decap_server_slice(
    id: u16,
    seq: u16,
    raw_payload: &[u8],
    cgnat: bool,
) -> Option<(u16, u16, &[u8])> {
    if cgnat {
        if raw_payload.len() < 2 {
            return None;
        }
        let n = raw_payload.len();
        let tail = u16::from_be_bytes([raw_payload[n - 2], raw_payload[n - 1]]);
        Some((tail ^ seq, seq, &raw_payload[..n - 2]))
    } else {
        Some((id ^ seq, seq, raw_payload))
    }
}

/// Zero-copy decapsulation for client: recovers ports from raw ICMP payload
/// slice without allocating. Requires the observed `id` and `seq` from the
/// ICMP header. Returns `(src_port, dst_port, payload_slice)`.
pub fn decap_client_slice(id: u16, seq: u16, raw_payload: &[u8]) -> Option<(u16, u16, &[u8])> {
    Some((seq, id ^ seq, raw_payload))
}

/// Zero-alloc encapsulation of a client UDP datagram into an ICMP echo request
/// directly into `buf`. Computes checksum directly into the buffer without
/// any intermediate allocations.
///
/// `cgnat` appends `be16(src_port ^ dst_port)` to the payload.
pub fn encode_client_icmp_into(
    buf: &mut Vec<u8>,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
    cgnat: bool,
) {
    let id = src_port ^ dst_port;
    let cgnat_extra = usize::from(cgnat) * 2;
    buf.clear();
    buf.reserve(ICMP_HEADER_LEN + payload.len() + cgnat_extra);
    buf.push(ICMP_ECHO_REQUEST);
    buf.push(0);
    buf.extend_from_slice(&[0, 0]);
    buf.extend_from_slice(&id.to_be_bytes());
    buf.extend_from_slice(&dst_port.to_be_bytes());
    buf.extend_from_slice(payload);
    if cgnat {
        buf.extend_from_slice(&id.to_be_bytes());
    }
    let sum = checksum(buf);
    buf[2..4].copy_from_slice(&sum.to_be_bytes());
}

/// Zero-alloc encapsulation of a server UDP datagram into an ICMP echo reply
/// directly into `buf`. Computes checksum directly into the buffer without
/// any intermediate allocations.
pub fn encode_server_icmp_into(buf: &mut Vec<u8>, src_port: u16, icmp_id: u16, payload: &[u8]) {
    buf.clear();
    buf.reserve(ICMP_HEADER_LEN + payload.len());
    buf.push(ICMP_ECHO_REPLY);
    buf.push(0);
    buf.extend_from_slice(&[0, 0]);
    buf.extend_from_slice(&icmp_id.to_be_bytes());
    buf.extend_from_slice(&src_port.to_be_bytes());
    buf.extend_from_slice(payload);
    let sum = checksum(buf);
    buf[2..4].copy_from_slice(&sum.to_be_bytes());
}

/// One's-complement Internet checksum, as used by ICMP.
/// Optimized using `as_chunks::<8>()` for 64-bit accumulation.
pub fn checksum(data: &[u8]) -> u16 {
    let mut sum = 0u64;
    let (chunks8, rem8) = data.as_chunks::<8>();
    for chunk in chunks8 {
        let word0 = u16::from_be_bytes([chunk[0], chunk[1]]) as u64;
        let word1 = u16::from_be_bytes([chunk[2], chunk[3]]) as u64;
        let word2 = u16::from_be_bytes([chunk[4], chunk[5]]) as u64;
        let word3 = u16::from_be_bytes([chunk[6], chunk[7]]) as u64;
        sum += word0 + word1 + word2 + word3;
    }
    let (chunks2, rem2) = rem8.as_chunks::<2>();
    for chunk in chunks2 {
        sum += u16::from_be_bytes(*chunk) as u64;
    }
    if let Some(&byte) = rem2.first() {
        sum += (byte as u64) << 8;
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
        if let Some(entry) = self.entries.get_mut(&key) {
            entry.id = id;
            entry.seen = now;
            if self.last_purge != Some(now) {
                self.purge(now);
            }
            return;
        }
        if self.entries.len() >= MAX_ICMP_MAP_ENTRIES {
            self.purge_expired(now);
            if self.entries.len() >= MAX_ICMP_MAP_ENTRIES {
                self.remove_oldest();
            }
            self.last_purge = Some(now);
        } else if self.last_purge != Some(now) {
            self.purge(now);
        }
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

/// Returns `(offset, end)` for ICMP payload inside an IPv4 packet, `(0, buf.len())`
/// for a bare ICMP message, or `None` for IPv6/fragmented/truncated input.
fn ipv4_header_span(buf: &[u8]) -> Option<(usize, usize)> {
    match buf.first() {
        Some(first) if first >> 4 == 4 => {
            if buf.len() < 20 {
                return None;
            }
            let ihl = ((first & 0x0f) as usize) * 4;
            if ihl < 20 || ihl > buf.len() {
                return None;
            }
            // Reject fragmented IPv4 packets (MF flag or non-zero fragment offset).
            let flags_frag = u16::from_be_bytes([buf[6], buf[7]]);
            if flags_frag & 0x3fff != 0 {
                return None;
            }
            if buf[9] != 1 {
                return None;
            }
            let total_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
            if total_len < ihl || total_len > buf.len() {
                return None;
            }
            Some((ihl, total_len))
        }
        Some(first) if first >> 4 == 6 => None,
        _ => Some((0, buf.len())),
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
        ip[2..4].copy_from_slice(&((20 + packet.len()) as u16).to_be_bytes());
        ip[9] = 1;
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

    #[test]
    fn id_map_refresh_existing_at_cap_does_not_evict() {
        let mut map = IcmpIdMap::new(60);
        for i in 0..MAX_ICMP_MAP_ENTRIES {
            let key = FlowKey::new([10, 0, 0, 1], [10, 0, 0, 2], i as u16, 51820);
            map.store(key, i as u16, 1000);
        }
        let existing = FlowKey::new([10, 0, 0, 1], [10, 0, 0, 2], 42, 51820);
        map.store(existing, 0x9999, 1005);
        assert_eq!(map.len(), MAX_ICMP_MAP_ENTRIES);
        assert_eq!(map.lookup(&existing, 1005), Some(0x9999));
        let other = FlowKey::new([10, 0, 0, 1], [10, 0, 0, 2], 0, 51820);
        assert_eq!(map.lookup(&other, 1005), Some(0));
    }

    #[test]
    fn encode_icmp_echo_into_writes_checksummed_packet() {
        let mut buf = Vec::new();
        IcmpMessage::encode_icmp_echo_into(&mut buf, ICMP_ECHO_REQUEST, 0, 0x1234, 0x5678, b"test");
        let expected =
            IcmpMessage::new(ICMP_ECHO_REQUEST, 0, 0x1234, 0x5678, b"test".to_vec()).to_bytes();
        assert_eq!(buf, expected);
        assert_eq!(checksum(&buf), 0);
    }

    #[test]
    fn encode_icmp_echo_into_reuses_buffer() {
        let mut buf = vec![0xFF; 100];
        IcmpMessage::encode_icmp_echo_into(&mut buf, ICMP_ECHO_REPLY, 0, 0xabcd, 1, b"abc");
        assert_eq!(buf.len(), ICMP_HEADER_LEN + 3);
        assert_eq!(checksum(&buf), 0);
    }

    #[test]
    fn parse_icmp_echo_slice_bare_and_ipv4() {
        let packet = IcmpMessage::new(8, 0, 0x1234, 0x5678, b"payload".to_vec()).to_bytes();
        let (t, c, id, seq, payload) = IcmpMessage::parse_icmp_echo_slice(&packet).unwrap();
        assert_eq!(
            (t, c, id, seq, payload),
            (8, 0, 0x1234, 0x5678, b"payload".as_slice())
        );

        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&((20 + packet.len()) as u16).to_be_bytes());
        ip[9] = 1;
        ip.extend_from_slice(&packet);
        let (t, c, id, seq, payload) = IcmpMessage::parse_icmp_echo_slice(&ip).unwrap();
        assert_eq!(
            (t, c, id, seq, payload),
            (8, 0, 0x1234, 0x5678, b"payload".as_slice())
        );
    }

    #[test]
    fn parse_icmp_echo_slice_rejects_bad_checksum() {
        let mut packet = IcmpMessage::new(8, 0, 1, 2, b"x".to_vec()).to_bytes();
        packet[2] ^= 0xff;
        assert_eq!(IcmpMessage::parse_icmp_echo_slice(&packet), None);
    }

    #[test]
    fn decap_server_slice_cgnat_recovers_ports() {
        let msg = encap_client(51_000, 51_820, b"hello", true);
        let (src, dst, payload) = decap_server_slice(msg.id, msg.seq, &msg.payload, true).unwrap();
        assert_eq!(src, 51_000);
        assert_eq!(dst, 51_820);
        assert_eq!(payload, b"hello");
    }

    #[test]
    fn decap_server_slice_non_cgnat() {
        let msg = encap_client(40_000, 51_820, b"payload", false);
        let (src, dst, payload) = decap_server_slice(msg.id, msg.seq, &msg.payload, false).unwrap();
        assert_eq!(src, 40_000);
        assert_eq!(dst, 51_820);
        assert_eq!(payload, b"payload");
    }

    #[test]
    fn decap_server_slice_cgnat_rejects_short() {
        assert_eq!(decap_server_slice(0, 1, &[0xaa], true), None);
    }

    #[test]
    fn decap_client_slice_recovers_ports() {
        let msg = encap_server(51_820, 40_000, 40_000 ^ 51_820, b"reply");
        let (src, dst, payload) = decap_client_slice(msg.id, msg.seq, &msg.payload).unwrap();
        assert_eq!(src, 51_820);
        assert_eq!(dst, 40_000);
        assert_eq!(payload, b"reply");
    }

    #[test]
    fn slice_helpers_avoid_allocation() {
        let msg = encap_client(51_000, 51_820, b"test", true);
        let payload_ptr = msg.payload.as_ptr();

        let (_src, _dst, slice) = decap_server_slice(msg.id, msg.seq, &msg.payload, true).unwrap();
        assert_eq!(slice.as_ptr(), payload_ptr);

        let wire = msg.to_bytes();
        let (t, c, id, seq, payload) = IcmpMessage::parse_icmp_echo_slice(&wire).unwrap();
        let expected_payload_start = &wire[ICMP_HEADER_LEN..];
        assert_eq!(payload.as_ptr(), expected_payload_start.as_ptr());
        assert_eq!((t, c, id, seq), (msg.icmp_type, msg.code, msg.id, msg.seq));
    }

    #[test]
    fn encode_client_icmp_into_zero_alloc() {
        let mut buf = Vec::new();
        encode_client_icmp_into(&mut buf, 51_000, 51_820, b"hello", true);
        let expected = encap_client(51_000, 51_820, b"hello", true).to_bytes();
        assert_eq!(buf, expected);
        assert_eq!(checksum(&buf), 0);
    }

    #[test]
    fn encode_client_icmp_into_non_cgnat() {
        let mut buf = Vec::new();
        encode_client_icmp_into(&mut buf, 40_000, 51_820, b"payload", false);
        let expected = encap_client(40_000, 51_820, b"payload", false).to_bytes();
        assert_eq!(buf, expected);
        assert_eq!(checksum(&buf), 0);
    }

    #[test]
    fn encode_server_icmp_into_zero_alloc() {
        let mut buf = Vec::new();
        encode_server_icmp_into(&mut buf, 51_820, 40_000 ^ 51_820, b"reply");
        let expected = encap_server(51_820, 40_000, 40_000 ^ 51_820, b"reply").to_bytes();
        assert_eq!(buf, expected);
        assert_eq!(checksum(&buf), 0);
    }

    #[test]
    fn encode_icmp_into_reuses_buffer() {
        let mut buf = vec![0xFFu8; 200];
        encode_client_icmp_into(&mut buf, 51_000, 51_820, b"test", true);
        assert_eq!(buf.len(), ICMP_HEADER_LEN + 4 + 2);
        assert_eq!(checksum(&buf), 0);

        encode_server_icmp_into(&mut buf, 51_820, 40_000 ^ 51_820, b"reply2");
        assert_eq!(buf.len(), ICMP_HEADER_LEN + 6);
        assert_eq!(checksum(&buf), 0);
    }

    #[test]
    fn checksum_optimized_matches_original() {
        fn checksum_original(data: &[u8]) -> u16 {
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

        let test_cases = [
            &[][..],
            &[0x00][..],
            &[0xFF][..],
            &[0x12, 0x34][..],
            &[0x12, 0x34, 0x56][..],
            &[0x12, 0x34, 0x56, 0x78][..],
            &[0x12, 0x34, 0x56, 0x78, 0x9A][..],
            &[0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC][..],
            &[0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE][..],
            &[0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0][..],
            &[0xFF; 100][..],
            &[0x00; 100][..],
            &[0xAA; 1500][..],
        ];

        for data in test_cases {
            assert_eq!(
                checksum(data),
                checksum_original(data),
                "checksum mismatch for len={}",
                data.len()
            );
        }
    }

    #[test]
    fn checksum_randomized_matches_original() {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::Hasher;

        fn checksum_original(data: &[u8]) -> u16 {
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

        let mut hasher = DefaultHasher::new();
        for i in 0..1000 {
            let len = (i * 7) % 2000 + 1;
            let mut data = vec![0u8; len];
            for (j, byte) in data.iter_mut().enumerate() {
                hasher.write_usize(i * 2000 + j);
                *byte = (hasher.finish() & 0xFF) as u8;
            }
            assert_eq!(
                checksum(&data),
                checksum_original(&data),
                "random checksum mismatch at iteration {} len={}",
                i,
                len
            );
        }
    }
}
