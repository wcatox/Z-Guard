//! WireGuard handshake obfuscation (`wgobfs`).
//!
//! Byte-for-byte compatible with `wgobfs()` from zapret2's
//! `lua/zapret-obfs.lua` as used by Z-Guard:
//!
//! * key: `HKDF-SHA256(salt = "wgobfs_salt", ikm = secret, info = "", L = 16)`
//! * cipher: AES-128-GCM
//! * plaintext: `be16(len(message)) || message || random padding`
//! * wire format: `iv (12) || tag (16) || ciphertext`
//!
//! Only handshake messages are encrypted. `zguard_tunnel` calls `wgobfs` with
//! `secret` and default padding (`padmin = 0`, `padmax = 16`), so the accepted
//! wire sizes are:
//!
//! | message    | plaintext | ciphertext | wire (with padding) |
//! |------------|-----------|------------|---------------------|
//! | initiation | 150       | 150        | 178..=194           |
//! | response   | 94        | 94         | 122..=138           |
//! | cookie     | 66        | 66         | 94..=110            |

use std::borrow::Cow;

use aes_gcm::{
    aead::{rand_core::RngCore, Aead, OsRng},
    Aes128Gcm, KeyInit, Nonce,
};
use hkdf::Hkdf;
use sha2::Sha256;

use crate::wireguard::{handshake_kind, HandshakeKind};

/// HKDF salt used by zapret2's `wgobfs`.
pub const WGOBFS_SALT: &[u8] = b"wgobfs_salt";
/// AES-GCM nonce length shipped in front of every encrypted message.
pub const IV_LEN: usize = 12;
/// AES-GCM authentication tag length.
pub const TAG_LEN: usize = 16;
/// Default minimum padding, matching `padmin` in `zapret-obfs.lua`.
pub const DEFAULT_PAD_MIN: usize = 0;
/// Default maximum padding, matching `padmax` in `zapret-obfs.lua`.
pub const DEFAULT_PAD_MAX: usize = 16;
/// `wgobfs` refuses to encrypt payloads of this size or larger.
pub const MAX_PLAINTEXT: usize = 65_506;

/// Errors produced while configuring or running `wgobfs`.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum WgObfsError {
    #[error("wgobfs: secret must not be empty")]
    EmptySecret,
    #[error("wgobfs: padmin must not exceed padmax")]
    InvalidPadding,
    #[error("wgobfs: payload is too large")]
    PayloadTooLarge,
    #[error("wgobfs: cryptographic operation failed")]
    Crypto,
}

/// A configured `wgobfs` instance.
#[derive(Clone)]
pub struct WgObfs {
    key: [u8; 16],
    padmin: usize,
    padmax: usize,
}

impl std::fmt::Debug for WgObfs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WgObfs")
            .field("key", &"<redacted>")
            .field("padmin", &self.padmin)
            .field("padmax", &self.padmax)
            .finish()
    }
}

impl WgObfs {
    /// Create an instance with the same defaults as Z-Guard's zapret2
    /// invocation (`padmin = 0`, `padmax = 16`).
    pub fn new(secret: &str) -> Result<Self, WgObfsError> {
        Self::with_padding(secret, DEFAULT_PAD_MIN, DEFAULT_PAD_MAX)
    }

    /// Create an instance with explicit padding bounds.
    pub fn with_padding(secret: &str, padmin: usize, padmax: usize) -> Result<Self, WgObfsError> {
        if secret.is_empty() {
            return Err(WgObfsError::EmptySecret);
        }
        if padmin > padmax {
            return Err(WgObfsError::InvalidPadding);
        }

        let hkdf = Hkdf::<Sha256>::new(Some(WGOBFS_SALT), secret.as_bytes());
        let mut key = [0u8; 16];
        hkdf.expand(&[], &mut key)
            .map_err(|_| WgObfsError::Crypto)?;

        Ok(Self {
            key,
            padmin,
            padmax,
        })
    }

    /// Derived AES-128-GCM key. Exposed for diagnostics and cross-checks.
    pub fn key(&self) -> &[u8; 16] {
        &self.key
    }

    /// Padding bounds used by this instance.
    pub fn padding(&self) -> (usize, usize) {
        (self.padmin, self.padmax)
    }

    /// Transform an outgoing WireGuard datagram.
    ///
    /// Handshake messages are encrypted; transport data, keepalives and any
    /// other payload are returned unchanged without copying.
    pub fn encode<'a>(&self, payload: &'a [u8]) -> Result<Cow<'a, [u8]>, WgObfsError> {
        if handshake_kind(payload).is_none() {
            return Ok(Cow::Borrowed(payload));
        }
        Ok(Cow::Owned(self.seal(payload)?))
    }

    /// Encrypt a handshake message with fresh random IV and padding.
    ///
    /// Prefer [`WgObfs::encode`] in the hot path: it only encrypts handshakes.
    pub fn seal(&self, payload: &[u8]) -> Result<Vec<u8>, WgObfsError> {
        if handshake_kind(payload).is_none() {
            // Callers that want the "leave data alone" behaviour must use
            // `encode`. Reaching this point with a data packet is a bug.
            return Ok(payload.to_vec());
        }
        if payload.len() >= MAX_PLAINTEXT {
            return Err(WgObfsError::PayloadTooLarge);
        }

        let span = self.padmax - self.padmin + 1;
        let mut rng = OsRng;
        let pad_len = self.padmin + (rng.next_u32() as usize % span);

        let mut iv = [0u8; IV_LEN];
        rng.fill_bytes(&mut iv);

        let mut pad = vec![0u8; pad_len];
        rng.fill_bytes(&mut pad);

        self.seal_fixed(payload, &iv, &pad)
    }

    /// Deterministic encryption used by tests: caller controls IV and padding.
    pub fn seal_fixed(
        &self,
        payload: &[u8],
        iv: &[u8; IV_LEN],
        pad: &[u8],
    ) -> Result<Vec<u8>, WgObfsError> {
        if payload.len() >= MAX_PLAINTEXT {
            return Err(WgObfsError::PayloadTooLarge);
        }

        let mut plaintext = Vec::with_capacity(2 + payload.len() + pad.len());
        plaintext.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        plaintext.extend_from_slice(payload);
        plaintext.extend_from_slice(pad);

        let cipher = Aes128Gcm::new_from_slice(&self.key).map_err(|_| WgObfsError::Crypto)?;
        let nonce = Nonce::from_slice(iv);
        let ct_and_tag = cipher
            .encrypt(nonce, plaintext.as_ref())
            .map_err(|_| WgObfsError::Crypto)?;

        // `aes-gcm` returns ciphertext || tag. The zapret2 wire format is
        // iv || tag || ciphertext.
        let (ciphertext, tag) = ct_and_tag.split_at(ct_and_tag.len() - TAG_LEN);
        let mut wire = Vec::with_capacity(IV_LEN + TAG_LEN + ciphertext.len());
        wire.extend_from_slice(iv);
        wire.extend_from_slice(tag);
        wire.extend_from_slice(ciphertext);
        Ok(wire)
    }

    /// Attempt to decrypt an incoming datagram.
    ///
    /// Returns `None` when the size does not match one of the accepted windows
    /// or when the GCM tag does not authenticate. Callers should then treat the
    /// datagram as plain WireGuard data.
    pub fn open(&self, wire: &[u8]) -> Option<Vec<u8>> {
        if !self.accepts_wire_len(wire.len()) {
            return None;
        }

        let (iv, rest) = wire.split_at(IV_LEN);
        let (tag, ciphertext) = rest.split_at(TAG_LEN);

        let mut ct_and_tag = Vec::with_capacity(ciphertext.len() + TAG_LEN);
        ct_and_tag.extend_from_slice(ciphertext);
        ct_and_tag.extend_from_slice(tag);

        let cipher = Aes128Gcm::new_from_slice(&self.key).ok()?;
        let plaintext = cipher
            .decrypt(Nonce::from_slice(iv), ct_and_tag.as_ref())
            .ok()?;

        if plaintext.len() < 2 {
            return None;
        }
        let len = u16::from_be_bytes([plaintext[0], plaintext[1]]) as usize;
        if len > plaintext.len() - 2 {
            return None;
        }
        Some(plaintext[2..2 + len].to_vec())
    }

    /// True when `len` could be a `wgobfs` ciphertext produced with this
    /// instance's padding settings.
    pub fn accepts_wire_len(&self, len: usize) -> bool {
        [
            HandshakeKind::Initiation,
            HandshakeKind::Response,
            HandshakeKind::Cookie,
        ]
        .into_iter()
        .any(|kind| {
            let base = 2 + IV_LEN + TAG_LEN + kind.size();
            len >= base + self.padmin && len <= base + self.padmax
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn handshake(kind: HandshakeKind) -> Vec<u8> {
        let mut out = vec![0u8; kind.size()];
        out[0] = kind.type_byte();
        for (i, b) in out.iter_mut().enumerate().skip(4) {
            *b = (i & 0xff) as u8;
        }
        out
    }

    #[test]
    fn key_matches_independent_hkdf() {
        let obfs = WgObfs::new("mycoolpassword").unwrap();
        assert_eq!(hex::encode(obfs.key()), "ef3dd2cae9367ddb761568417c2482a5");

        let obfs = WgObfs::new("test-secret").unwrap();
        assert_eq!(hex::encode(obfs.key()), "5c21516ceb2e58cfe8e5e89bf50daffa");
    }

    #[test]
    fn rejects_empty_secret() {
        assert!(matches!(WgObfs::new(""), Err(WgObfsError::EmptySecret)));
    }

    #[test]
    fn rejects_inverted_padding() {
        assert!(matches!(
            WgObfs::with_padding("secret", 17, 16),
            Err(WgObfsError::InvalidPadding)
        ));
    }

    #[test]
    fn wire_layout_is_iv_tag_ciphertext() {
        let obfs = WgObfs::new("mycoolpassword").unwrap();
        let payload = handshake(HandshakeKind::Initiation);
        let iv = [0x11u8; IV_LEN];
        let pad = [0xaau8; 5];
        let wire = obfs.seal_fixed(&payload, &iv, &pad).unwrap();

        assert_eq!(&wire[..IV_LEN], &iv);
        assert_eq!(wire.len(), IV_LEN + TAG_LEN + 2 + payload.len() + pad.len());
        assert_eq!(obfs.open(&wire).as_deref(), Some(payload.as_slice()));
    }

    #[test]
    fn roundtrips_all_handshakes() {
        let obfs = WgObfs::new("test-secret").unwrap();
        for kind in [
            HandshakeKind::Initiation,
            HandshakeKind::Response,
            HandshakeKind::Cookie,
        ] {
            let payload = handshake(kind);
            let wire = obfs.seal(&payload).unwrap();
            assert!(
                obfs.accepts_wire_len(wire.len()),
                "unexpected wire len {} for {:?}",
                wire.len(),
                kind
            );
            assert_eq!(obfs.open(&wire).as_deref(), Some(payload.as_slice()));
        }
    }

    #[test]
    fn open_rejects_wrong_secret() {
        let a = WgObfs::new("secret-a").unwrap();
        let b = WgObfs::new("secret-b").unwrap();
        let wire = a.seal(&handshake(HandshakeKind::Response)).unwrap();
        assert_eq!(b.open(&wire), None);
    }

    #[test]
    fn open_rejects_corrupted_tag() {
        let obfs = WgObfs::new("secret").unwrap();
        let mut wire = obfs.seal(&handshake(HandshakeKind::Cookie)).unwrap();
        wire[12] ^= 0x01;
        assert_eq!(obfs.open(&wire), None);
    }

    #[test]
    fn open_rejects_out_of_window_sizes() {
        let obfs = WgObfs::new("secret").unwrap();
        assert_eq!(obfs.open(&[]), None);
        assert_eq!(obfs.open(&[0u8; 177]), None);
        // A correctly sized but random buffer must fail authentication.
        assert_eq!(obfs.open(&[0u8; 178]), None);
        assert_eq!(obfs.open(&[0u8; 195]), None);
    }

    #[test]
    fn non_handshake_payload_is_borrowed_unchanged() {
        let obfs = WgObfs::new("secret").unwrap();
        let keepalive = [4u8, 0, 0, 0];
        match obfs.encode(&keepalive).unwrap() {
            Cow::Borrowed(bytes) => assert_eq!(bytes, &keepalive),
            Cow::Owned(_) => panic!("keepalive must not be copied or encrypted"),
        }

        let data = vec![9u8; 100];
        assert_eq!(obfs.encode(&data).unwrap().as_ref(), data.as_slice());
    }

    #[test]
    fn aes_gcm_matches_nist_vector() {
        // NIST SP 800-38D, AES-128-GCM, test case 1.
        let cipher = Aes128Gcm::new_from_slice(&[0u8; 16]).unwrap();
        let ct = cipher
            .encrypt(Nonce::from_slice(&[0u8; 12]), &[][..])
            .unwrap();
        assert_eq!(hex::encode(ct), "58e2fccefa7e3061367f1d57a4e7455a");

        // Test case 2: 16 zero bytes of plaintext.
        let ct = cipher
            .encrypt(Nonce::from_slice(&[0u8; 12]), &[0u8; 16][..])
            .unwrap();
        assert_eq!(
            hex::encode(ct),
            "0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf"
        );
    }
}
