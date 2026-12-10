//! Minimal TLS ClientHello parser: SNI and the `midsld` split marker.

/// Parsed ClientHello fields relevant to DPI bypass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientHello {
    pub sni: String,
    /// Offset of the first SNI byte inside the TCP payload.
    pub sni_offset: usize,
    /// Offset of the middle of the second-level domain inside the TCP payload.
    pub midsld: usize,
}

impl ClientHello {
    /// Parse a TCP payload that starts with a TLS handshake record.
    ///
    /// Returns `None` for fragmented/partial handshakes, non-TLS payloads and
    /// ClientHellos without SNI.
    pub fn parse(payload: &[u8]) -> Option<Self> {
        if payload.len() < 9 || payload[0] != 0x16 {
            return None;
        }
        let record_len = usize::from(u16::from_be_bytes([payload[3], payload[4]]));
        let record_end = 5usize.checked_add(record_len)?.min(payload.len());
        if record_len < 4 || record_end <= 5 {
            return None;
        }

        let handshake = &payload[5..record_end];
        if handshake.len() < 4 || handshake[0] != 0x01 {
            return None;
        }
        let hello_len = u24(&handshake[1..4]);
        let body = &handshake[4..4 + hello_len.min(handshake.len() - 4)];
        let hello_base = 5 + 4;

        let mut offset = 0usize;
        if body.len() < 34 {
            return None;
        }
        offset += 2 + 32; // legacy_version + random

        let session_len = *body.get(offset)? as usize;
        offset = offset.checked_add(1 + session_len)?;
        let cipher_len = usize::from(u16::from_be_bytes([
            *body.get(offset)?,
            *body.get(offset + 1)?,
        ]));
        offset = offset.checked_add(2 + cipher_len)?;
        let compression_len = *body.get(offset)? as usize;
        offset = offset.checked_add(1 + compression_len)?;

        let extensions_len = usize::from(u16::from_be_bytes([
            *body.get(offset)?,
            *body.get(offset + 1)?,
        ]));
        offset += 2;
        let extensions_end = offset.checked_add(extensions_len)?.min(body.len());

        while offset + 4 <= extensions_end {
            let ext_type = u16::from_be_bytes([body[offset], body[offset + 1]]);
            let ext_len = usize::from(u16::from_be_bytes([body[offset + 2], body[offset + 3]]));
            offset += 4;
            let ext_end = offset.checked_add(ext_len)?;
            if ext_end > extensions_end {
                return None;
            }

            if ext_type == 0 {
                let data = &body[offset..ext_end];
                if data.len() < 5 {
                    return None;
                }
                let list_len = usize::from(u16::from_be_bytes([data[0], data[1]]));
                if list_len + 2 > data.len() || data[2] != 0 {
                    return None;
                }
                let name_len = usize::from(u16::from_be_bytes([data[3], data[4]]));
                if 5 + name_len > data.len() {
                    return None;
                }
                let name = std::str::from_utf8(&data[5..5 + name_len]).ok()?;
                let name_offset_in_body = offset + 5;
                let sni_offset = hello_base + name_offset_in_body;
                let midsld = midsld_offset(name, sni_offset);
                return Some(Self {
                    sni: name.to_ascii_lowercase(),
                    sni_offset,
                    midsld,
                });
            }
            offset = ext_end;
        }
        None
    }
}

fn midsld_offset(name: &str, sni_offset: usize) -> usize {
    let labels: Vec<&str> = name.split('.').filter(|label| !label.is_empty()).collect();
    if labels.is_empty() {
        return sni_offset;
    }
    let index = labels.len().saturating_sub(2);
    let mut label_start = 0usize;
    for label in &labels[..index] {
        label_start += label.len() + 1;
    }
    label_start + labels[index].len() / 2 + sni_offset
}

fn u24(bytes: &[u8]) -> usize {
    (usize::from(bytes[0]) << 16) | (usize::from(bytes[1]) << 8) | usize::from(bytes[2])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assets::TLS_CLIENT_HELLO;

    #[test]
    fn parses_embedded_zapret_clienthello() {
        let hello = ClientHello::parse(TLS_CLIENT_HELLO).expect("embedded ClientHello");
        assert!(!hello.sni.is_empty());
        assert!(hello.midsld > hello.sni_offset);
        assert!(hello.midsld < TLS_CLIENT_HELLO.len());
        let sni_bytes = &TLS_CLIENT_HELLO[hello.sni_offset..hello.sni_offset + hello.sni.len()];
        assert_eq!(sni_bytes, hello.sni.as_bytes());
    }

    #[test]
    fn computes_midsld_for_second_level_domain() {
        assert_eq!(midsld_offset("example.com", 0), 3);
        assert_eq!(midsld_offset("www.example.com", 0), 7);
        assert_eq!(midsld_offset("a.b.example.com", 0), 7);
    }

    #[test]
    fn parses_truncated_clienthello_when_sni_is_present() {
        let full = ClientHello::parse(TLS_CLIENT_HELLO).expect("full ClientHello");
        let cut = full.sni_offset + full.sni.len() + 16;
        let truncated = &TLS_CLIENT_HELLO[..cut];
        let parsed = ClientHello::parse(truncated).expect("partial ClientHello with SNI");
        assert_eq!(parsed.sni, full.sni);
        assert_eq!(parsed.midsld, full.midsld);
    }

    #[test]
    fn rejects_non_tls_and_truncated() {
        assert!(ClientHello::parse(b"GET / HTTP/1.1\r\n\r\n").is_none());
        assert!(ClientHello::parse(&TLS_CLIENT_HELLO[..20]).is_none());
    }
}
