//! WireGuard message classification.
//!
//! `zguard_tunnel` in `lua/zguard.lua` recognizes handshake messages by an
//! exact size and the little-endian message type in the first four bytes:
//!
//! | type | message     | size |
//! |------|-------------|------|
//! | 1    | initiation  | 148  |
//! | 2    | response    | 92   |
//! | 3    | cookie      | 64   |
//!
//! Transport data (type 4) and keepalives are deliberately not classified so
//! that `wgobfs` leaves them untouched.

/// Size of a WireGuard handshake initiation message.
pub const INITIATION_LEN: usize = 148;
/// Size of a WireGuard handshake response message.
pub const RESPONSE_LEN: usize = 92;
/// Size of a WireGuard cookie reply message.
pub const COOKIE_LEN: usize = 64;

/// A WireGuard handshake message kind that `wgobfs` is allowed to encrypt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HandshakeKind {
    Initiation,
    Response,
    Cookie,
}

impl HandshakeKind {
    /// Size of the plaintext message on the wire.
    pub const fn size(self) -> usize {
        match self {
            Self::Initiation => INITIATION_LEN,
            Self::Response => RESPONSE_LEN,
            Self::Cookie => COOKIE_LEN,
        }
    }

    /// WireGuard message type byte (the first byte of the little-endian u32).
    pub const fn type_byte(self) -> u8 {
        match self {
            Self::Initiation => 1,
            Self::Response => 2,
            Self::Cookie => 3,
        }
    }
}

/// Classify a WireGuard datagram exactly like `detect_wg_l7()` from
/// `lua/zguard.lua`.
///
/// Returns `None` for transport data, keepalives, truncated packets and
/// anything whose leading four bytes are not `01 00 00 00`, `02 00 00 00` or
/// `03 00 00 00`.
pub fn handshake_kind(payload: &[u8]) -> Option<HandshakeKind> {
    match (payload.len(), payload.get(..4)) {
        (INITIATION_LEN, Some([1, 0, 0, 0])) => Some(HandshakeKind::Initiation),
        (RESPONSE_LEN, Some([2, 0, 0, 0])) => Some(HandshakeKind::Response),
        (COOKIE_LEN, Some([3, 0, 0, 0])) => Some(HandshakeKind::Cookie),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(kind: HandshakeKind) -> Vec<u8> {
        let mut out = vec![0u8; kind.size()];
        out[0] = kind.type_byte();
        out
    }

    #[test]
    fn classifies_all_handshakes() {
        for kind in [
            HandshakeKind::Initiation,
            HandshakeKind::Response,
            HandshakeKind::Cookie,
        ] {
            assert_eq!(handshake_kind(&msg(kind)), Some(kind));
        }
    }

    #[test]
    fn rejects_wrong_type_byte() {
        let mut m = msg(HandshakeKind::Initiation);
        m[0] = 4;
        assert_eq!(handshake_kind(&m), None);
    }

    #[test]
    fn rejects_wrong_length() {
        let mut m = msg(HandshakeKind::Response);
        m.push(0);
        assert_eq!(handshake_kind(&m), None);
    }

    #[test]
    fn rejects_transport_data_and_keepalive() {
        let mut data = vec![0u8; 32];
        data[0] = 4;
        assert_eq!(handshake_kind(&data), None);

        let keepalive = [4u8, 0, 0, 0];
        assert_eq!(handshake_kind(&keepalive), None);
    }

    #[test]
    fn rejects_nonzero_reserved_bytes() {
        let mut m = msg(HandshakeKind::Initiation);
        m[1] = 1;
        assert_eq!(handshake_kind(&m), None);
    }
}
