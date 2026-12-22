//! Minimal DNS wire format helpers.
//!
//! Only the subset used by the Go client is implemented: parse one question,
//! build an A query for the bootstrap resolver, build an empty `NOERROR`
//! response, and extract A records. Forwarded packets are otherwise opaque.

use std::net::Ipv4Addr;

pub const TYPE_A: u16 = 1;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_HTTPS: u16 = 65;
pub const CLASS_IN: u16 = 1;
const MAX_NAME_LEN: usize = 255;
const MAX_POINTER_JUMPS: usize = 16;

/// One parsed DNS question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
    /// Offset just past the question section (QNAME + QTYPE + QCLASS).
    pub q_end: usize,
}

/// Parse the first question of a DNS message.
///
/// Compression pointers in a question are rejected, matching the Go client's
/// stricter parser and the fact that real queries do not compress QNAME.
pub fn parse_question(msg: &[u8]) -> Option<Question> {
    if msg.len() < 12 || u16::from_be_bytes([msg[4], msg[5]]) < 1 {
        return None;
    }

    let mut labels: Vec<String> = Vec::new();
    let mut offset = 12usize;
    let mut name_len = 0usize;
    loop {
        let length = *msg.get(offset)? as usize;
        if length == 0 {
            offset += 1;
            break;
        }
        if length & 0xc0 != 0 {
            return None;
        }
        let end = offset.checked_add(1 + length)?;
        if end > msg.len() {
            return None;
        }
        name_len = name_len.checked_add(1 + length)?;
        if name_len > MAX_NAME_LEN {
            return None;
        }
        labels.push(String::from_utf8_lossy(&msg[offset + 1..end]).into_owned());
        offset = end;
    }

    if offset + 4 > msg.len() {
        return None;
    }
    Some(Question {
        name: labels.join(".").to_ascii_lowercase(),
        qtype: u16::from_be_bytes([msg[offset], msg[offset + 1]]),
        qclass: u16::from_be_bytes([msg[offset + 2], msg[offset + 3]]),
        q_end: offset + 4,
    })
}

/// Build a recursive A query for the bootstrap resolver.
pub fn build_a_query(host: &str) -> Vec<u8> {
    build_query(host, TYPE_A)
}

fn next_txid() -> [u8; 2] {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
    let id = (hasher.finish() as u16).max(1);
    id.to_be_bytes()
}

/// Build a recursive query of an arbitrary type, returning `None` if any label
/// exceeds 63 bytes or the encoded wire name exceeds 255 bytes.
pub fn try_build_query(host: &str, qtype: u16) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(12 + host.len() + 6);
    out.extend_from_slice(&next_txid());
    out.extend_from_slice(&[0x01, 0x00]); // RD
    out.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]); // QD=1

    let mut wire_len = 1usize; // root zero byte
    for label in host.trim_end_matches('.').split('.') {
        if label.is_empty() {
            continue;
        }
        if label.len() > 63 {
            return None;
        }
        wire_len = wire_len.saturating_add(1 + label.len());
        if wire_len > 255 {
            return None;
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    if wire_len == 1 {
        return None;
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    Some(out)
}

/// Build a recursive query of an arbitrary type.
pub fn build_query(host: &str, qtype: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + host.len() + 6);
    out.extend_from_slice(&next_txid());
    out.extend_from_slice(&[0x01, 0x00]); // RD
    out.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]); // QD=1

    for label in host.trim_end_matches('.').split('.') {
        if label.is_empty() {
            continue;
        }
        if label.len() > 63 {
            out.truncate(12);
            break;
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    out
}

/// Build an empty `NOERROR` response that preserves the question section.
///
/// Used to suppress `AAAA` and `HTTPS` answers for VPN/Smart DNS domains.
pub fn build_empty_no_error(req: &[u8], q_end: usize) -> Option<Vec<u8>> {
    if q_end < 12 || q_end > req.len() {
        return None;
    }
    let mut resp = req[..q_end].to_vec();
    resp[2] = 0x81; // QR + RD
    resp[3] = 0x80; // RA + NOERROR
    resp[4..6].copy_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    resp[6..8].copy_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    resp[8..10].copy_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    resp[10..12].copy_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    Some(resp)
}

/// Extract every A/IN answer from a DNS response.
pub fn extract_a_answers(resp: &[u8]) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    if resp.len() < 12 {
        return out;
    }
    let qd = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let an = u16::from_be_bytes([resp[6], resp[7]]) as usize;

    let mut offset = 12usize;
    for _ in 0..qd {
        match skip_name(resp, offset) {
            Some(next) => offset = next,
            None => return out,
        }
        offset = match offset.checked_add(4) {
            Some(next) if next <= resp.len() => next,
            _ => return out,
        };
    }

    for _ in 0..an {
        offset = match skip_name(resp, offset) {
            Some(next) => next,
            None => return out,
        };
        if offset + 10 > resp.len() {
            break;
        }
        let rtype = u16::from_be_bytes([resp[offset], resp[offset + 1]]);
        let class = u16::from_be_bytes([resp[offset + 2], resp[offset + 3]]);
        let rdlen = u16::from_be_bytes([resp[offset + 8], resp[offset + 9]]) as usize;
        offset += 10;
        if offset + rdlen > resp.len() {
            break;
        }
        if rtype == TYPE_A && class == CLASS_IN && rdlen == 4 {
            out.push(Ipv4Addr::new(
                resp[offset],
                resp[offset + 1],
                resp[offset + 2],
                resp[offset + 3],
            ));
        }
        offset += rdlen;
    }
    out
}

/// Skip a possibly-compressed DNS name, returning the offset just past it.
pub fn skip_name(msg: &[u8], mut offset: usize) -> Option<usize> {
    let mut jumps = 0usize;
    while offset < msg.len() {
        let length = msg[offset];
        if length == 0 {
            return Some(offset + 1);
        }
        if length & 0xc0 == 0xc0 {
            jumps = jumps.checked_add(1)?;
            if jumps > MAX_POINTER_JUMPS {
                return None;
            }
            return (offset + 2 <= msg.len()).then_some(offset + 2);
        }
        if length & 0xc0 != 0 {
            return None;
        }
        let next = offset.checked_add(1 + length as usize)?;
        if next > msg.len() {
            return None;
        }
        offset = next;
    }
    None
}

/// True for query types that Z-Guard suppresses on tunneled domains.
pub fn is_suppressed_type(qtype: u16) -> bool {
    qtype == TYPE_AAAA || qtype == TYPE_HTTPS
}

/// Clamp TTL values in all answer records to at most `max_ttl`.
pub fn clamp_ttl(resp: &mut [u8], max_ttl: u32) {
    if resp.len() < 12 {
        return;
    }
    let qd = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let an = u16::from_be_bytes([resp[6], resp[7]]) as usize;

    let mut offset = 12usize;
    for _ in 0..qd {
        offset = match skip_name(resp, offset) {
            Some(next) => next,
            None => return,
        };
        if offset + 4 > resp.len() {
            return;
        }
        offset += 4;
    }

    for _ in 0..an {
        offset = match skip_name(resp, offset) {
            Some(next) => next,
            None => return,
        };
        if offset + 10 > resp.len() {
            return;
        }
        let rdlen = u16::from_be_bytes([resp[offset + 8], resp[offset + 9]]) as usize;
        let ttl_start = offset + 4;
        if ttl_start + 4 > resp.len() {
            return;
        }
        let ttl = u32::from_be_bytes([
            resp[ttl_start],
            resp[ttl_start + 1],
            resp[ttl_start + 2],
            resp[ttl_start + 3],
        ]);
        if ttl > max_ttl {
            resp[ttl_start..ttl_start + 4].copy_from_slice(&max_ttl.to_be_bytes());
        }
        offset += 10;
        if offset + rdlen > resp.len() {
            return;
        }
        offset += rdlen;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response_with_a(query: &[u8], ip: [u8; 4]) -> Vec<u8> {
        let question = parse_question(query).unwrap();
        let mut resp = query[..question.q_end].to_vec();
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[6..8].copy_from_slice(&1u16.to_be_bytes());
        // Answer: pointer to QNAME at 0x0c, type A, class IN, TTL 60, RDLEN 4.
        resp.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01]);
        resp.extend_from_slice(&60u32.to_be_bytes());
        resp.extend_from_slice(&4u16.to_be_bytes());
        resp.extend_from_slice(&ip);
        resp
    }

    #[test]
    fn parses_question() {
        let query = build_a_query("Example.COM.");
        let q = parse_question(&query).unwrap();
        assert_eq!(q.name, "example.com");
        assert_eq!(q.qtype, TYPE_A);
        assert_eq!(q.qclass, CLASS_IN);
        assert_eq!(q.q_end, query.len());
    }

    #[test]
    fn builds_query_without_empty_labels() {
        let query = build_a_query("a..b.example");
        let q = parse_question(&query).unwrap();
        assert_eq!(q.name, "a.b.example");
    }

    #[test]
    fn extracts_a_answers_through_compression() {
        let query = build_a_query("example.com");
        let resp = response_with_a(&query, [1, 2, 3, 4]);
        assert_eq!(extract_a_answers(&resp), vec![Ipv4Addr::new(1, 2, 3, 4)]);
    }

    #[test]
    fn ignores_non_a_records_and_truncated_data() {
        let query = build_a_query("example.com");
        let mut resp = response_with_a(&query, [1, 1, 1, 1]);
        // Change the last answer type to AAAA; no A records expected.
        let answer_type = resp.len() - 14;
        resp[answer_type..answer_type + 2].copy_from_slice(&TYPE_AAAA.to_be_bytes());
        resp[answer_type + 8..answer_type + 10].copy_from_slice(&16u16.to_be_bytes());
        assert!(extract_a_answers(&resp).is_empty());

        let mut short = response_with_a(&query, [1, 1, 1, 1]);
        short.truncate(short.len() - 2);
        assert!(extract_a_answers(&short).is_empty());
    }

    #[test]
    fn builds_empty_noerror_response() {
        let query = build_a_query("example.com");
        let q = parse_question(&query).unwrap();
        let resp = build_empty_no_error(&query, q.q_end).unwrap();

        assert_eq!(&resp[..2], &query[..2]);
        assert_eq!(resp[2] & 0x80, 0x80); // QR
        assert_eq!(resp[3] & 0x0f, 0); // NOERROR
        assert_eq!(u16::from_be_bytes([resp[4], resp[5]]), 1);
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 0);
        assert_eq!(resp.len(), q.q_end);
    }

    #[test]
    fn rejects_bad_messages() {
        assert_eq!(parse_question(&[]), None);
        assert_eq!(parse_question(&[0u8; 12]), None);
        let query = build_a_query("example.com");
        assert_eq!(parse_question(&query[..14]), None);

        let mut compressed = build_a_query("example.com");
        compressed[12] = 0xc0;
        assert_eq!(parse_question(&compressed), None);
    }

    #[test]
    fn rejects_overlong_dns_name() {
        let long_name = "a".repeat(63)
            + "."
            + &"b".repeat(63)
            + "."
            + &"c".repeat(63)
            + "."
            + &"d".repeat(63)
            + "."
            + &"e".repeat(3);
        assert!(long_name.len() > 255);
        let query = build_a_query(&long_name);
        assert_eq!(parse_question(&query), None);

        let mut query = build_a_query("example.com");
        query[12] = 0xff;
        query[13] = 0xff;
        assert_eq!(parse_question(&query), None);
    }

    #[test]
    fn suppressed_types_match_go() {
        assert!(is_suppressed_type(TYPE_AAAA));
        assert!(is_suppressed_type(TYPE_HTTPS));
        assert!(!is_suppressed_type(TYPE_A));
    }

    #[test]
    fn clamp_ttl_clamps_high_ttl() {
        let query = build_a_query("example.com");
        let mut resp = response_with_a(&query, [1, 2, 3, 4]);
        let ttl_offset = resp.len() - 10;
        resp[ttl_offset..ttl_offset + 4].copy_from_slice(&300u32.to_be_bytes());

        clamp_ttl(&mut resp, 15);
        let ttl = u32::from_be_bytes([
            resp[ttl_offset],
            resp[ttl_offset + 1],
            resp[ttl_offset + 2],
            resp[ttl_offset + 3],
        ]);
        assert_eq!(ttl, 15);
    }

    #[test]
    fn clamp_ttl_leaves_low_ttl_unchanged() {
        let query = build_a_query("example.com");
        let mut resp = response_with_a(&query, [1, 2, 3, 4]);
        let ttl_offset = resp.len() - 10;
        resp[ttl_offset..ttl_offset + 4].copy_from_slice(&10u32.to_be_bytes());

        clamp_ttl(&mut resp, 15);
        let ttl = u32::from_be_bytes([
            resp[ttl_offset],
            resp[ttl_offset + 1],
            resp[ttl_offset + 2],
            resp[ttl_offset + 3],
        ]);
        assert_eq!(ttl, 10);
    }

    #[test]
    fn skip_name_rejects_reserved_label_types() {
        let bad = [0x40u8, b'a', 0x00];
        assert_eq!(skip_name(&bad, 0), None);
        let bad2 = [0x80u8, b'a', 0x00];
        assert_eq!(skip_name(&bad2, 0), None);
    }
}
