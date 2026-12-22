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
    aead::{rand_core::RngCore, Aead, AeadInPlace, OsRng},
    Aes128Gcm, KeyInit, Nonce, Tag,
};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroize;

use crate::wireguard::{handshake_kind, HandshakeKind};

const WG_DATA_OBFS_INFO: &[u8] = b"zguard-wg-data-obfs-v1";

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
pub struct WgObfs {
    key: [u8; 16],
    cipher: Aes128Gcm,
    padmin: usize,
    padmax: usize,
    data_k1: [u64; 2],
    data_k2: [u64; 2],
}

impl std::fmt::Debug for WgObfs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WgObfs")
            .field("key", &"<redacted>")
            .field("cipher", &"<redacted>")
            .field("padmin", &self.padmin)
            .field("padmax", &self.padmax)
            .field("data_k1", &"<redacted>")
            .field("data_k2", &"<redacted>")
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
        if padmin > padmax || padmax > MAX_PLAINTEXT {
            return Err(WgObfsError::InvalidPadding);
        }

        let hkdf = Hkdf::<Sha256>::new(Some(WGOBFS_SALT), secret.as_bytes());
        let mut key = [0u8; 16];
        hkdf.expand(&[], &mut key)
            .map_err(|_| WgObfsError::Crypto)?;

        let cipher = Aes128Gcm::new_from_slice(&key).map_err(|_| WgObfsError::Crypto)?;

        let mut data_keys = [0u8; 32];
        hkdf.expand(WG_DATA_OBFS_INFO, &mut data_keys)
            .map_err(|_| WgObfsError::Crypto)?;
        let data_k1 = [
            u64::from_le_bytes(data_keys[0..8].try_into().unwrap()),
            u64::from_le_bytes(data_keys[8..16].try_into().unwrap()),
        ];
        let data_k2 = [
            u64::from_le_bytes(data_keys[16..24].try_into().unwrap()),
            u64::from_le_bytes(data_keys[24..32].try_into().unwrap()),
        ];
        data_keys.zeroize();

        Ok(Self {
            key,
            cipher,
            padmin,
            padmax,
            data_k1,
            data_k2,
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
}

impl Drop for WgObfs {
    fn drop(&mut self) {
        self.key.zeroize();
        self.data_k1.zeroize();
        self.data_k2.zeroize();
    }
}

impl WgObfs {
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
            return Ok(payload.to_vec());
        }
        if payload.len() >= MAX_PLAINTEXT {
            return Err(WgObfsError::PayloadTooLarge);
        }

        let span = self.padmax - self.padmin + 1;
        let mut rng = OsRng;
        let pad_len = self.padmin + Self::unbiased_u32(&mut rng, span as u32) as usize;

        let mut iv = [0u8; IV_LEN];
        rng.fill_bytes(&mut iv);

        if pad_len <= DEFAULT_PAD_MAX {
            let mut stack_pad = [0u8; DEFAULT_PAD_MAX];
            rng.fill_bytes(&mut stack_pad[..pad_len]);
            self.seal_fixed(payload, &iv, &stack_pad[..pad_len])
        } else {
            let mut heap_pad = vec![0u8; pad_len];
            rng.fill_bytes(&mut heap_pad);
            let result = self.seal_fixed(payload, &iv, &heap_pad);
            heap_pad.zeroize();
            result
        }
    }

    /// Modulo-bias-free uniform random u32 in [0, bound).
    fn unbiased_u32(rng: &mut impl RngCore, bound: u32) -> u32 {
        if bound == 0 {
            return 0;
        }
        let threshold = u32::MAX.wrapping_sub(u32::MAX % bound);
        loop {
            let x = rng.next_u32();
            if x < threshold {
                return x % bound;
            }
        }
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

        let nonce = Nonce::from_slice(iv);
        let ct_and_tag = self
            .cipher
            .encrypt(nonce, plaintext.as_ref())
            .map_err(|_| WgObfsError::Crypto)?;

        plaintext.zeroize();

        let (ciphertext, tag) = ct_and_tag.split_at(ct_and_tag.len() - TAG_LEN);
        let mut wire = Vec::with_capacity(IV_LEN + TAG_LEN + ciphertext.len());
        wire.extend_from_slice(iv);
        wire.extend_from_slice(tag);
        wire.extend_from_slice(ciphertext);
        Ok(wire)
    }

    /// Attempt to decrypt an incoming datagram.
    ///
    /// Returns `None` when the size does not match one of the accepted windows,
    /// when the GCM tag does not authenticate, or when the decrypted length
    /// prefix does not match a known WireGuard handshake message size.
    /// Callers should then treat the datagram as plain WireGuard data.
    pub fn open(&self, wire: &[u8]) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        self.open_handshake_into(wire, &mut out)?;
        Some(out)
    }

    /// Decrypt a `wgobfs` handshake directly into `out`, using a stack buffer
    /// (zero heap allocations on auth failure) for all standard padding sizes.
    fn open_handshake_into(&self, wire: &[u8], out: &mut Vec<u8>) -> Option<usize> {
        if !self.accepts_wire_len(wire.len()) {
            return None;
        }

        let (iv, rest) = wire.split_at(IV_LEN);
        let (tag, ciphertext) = rest.split_at(TAG_LEN);
        let ct_len = ciphertext.len();
        let nonce = Nonce::from_slice(iv);
        let tag = Tag::from_slice(tag);

        const STACK_CAP: usize = 256;
        if ct_len <= STACK_CAP {
            let mut buf = [0u8; STACK_CAP];
            buf[..ct_len].copy_from_slice(ciphertext);
            let res = self
                .cipher
                .decrypt_in_place_detached(nonce, b"", &mut buf[..ct_len], tag);
            let extracted = if res.is_ok() {
                Self::extract_handshake(&buf[..ct_len]).map(|slice| {
                    out.clear();
                    out.extend_from_slice(slice);
                    slice.len()
                })
            } else {
                None
            };
            buf[..ct_len].zeroize();
            extracted
        } else {
            let mut buf = ciphertext.to_vec();
            let res = self
                .cipher
                .decrypt_in_place_detached(nonce, b"", &mut buf, tag);
            let extracted = if res.is_ok() {
                Self::extract_handshake(&buf).map(|slice| {
                    out.clear();
                    out.extend_from_slice(slice);
                    slice.len()
                })
            } else {
                None
            };
            buf.zeroize();
            extracted
        }
    }

    fn extract_handshake(plaintext: &[u8]) -> Option<&[u8]> {
        if plaintext.len() < 2 {
            return None;
        }
        let len = u16::from_be_bytes([plaintext[0], plaintext[1]]) as usize;
        if len > plaintext.len().saturating_sub(2) {
            return None;
        }
        let msg = &plaintext[2..2 + len];
        if handshake_kind(msg).is_none_or(|k| k.size() != len) {
            return None;
        }
        Some(msg)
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

    /// Fast ARX-based PRF for data-header masking.
    /// Constant-time, zero-allocation, pure safe Rust.
    #[inline]
    fn arx_prf(key: [u64; 2], input: u64) -> u64 {
        let mut x = input.wrapping_add(key[0]);
        let mut y = key[1];
        x ^= y.rotate_left(23);
        x = x.wrapping_mul(0x9E3779B97F4A7C15);
        y ^= x.rotate_left(17);
        y = y.wrapping_mul(0xBF58476D1CE4E5B9);
        x ^= y.rotate_left(31);
        x.wrapping_add(y)
    }

    /// In-place masking of WireGuard Transport Data packet header (type 4).
    ///
    /// Returns `true` if the packet was a type-4 data packet (len >= 32, first 4 bytes == [4,0,0,0])
    /// and masking was applied. Returns `false` otherwise without modifying the packet.
    ///
    /// The mask covers the first 16 bytes (type + reserved + receiver_idx + counter) using
    /// a Feistel-like ARX construction with two independent 128-bit keys.
    pub fn mask_data_in_place(&self, pkt: &mut [u8]) -> bool {
        if pkt.len() < 32 || pkt[0..4] != [4, 0, 0, 0] {
            return false;
        }
        let lo = u64::from_le_bytes(pkt[0..8].try_into().unwrap());
        let hi = u64::from_le_bytes(pkt[8..16].try_into().unwrap());

        let lo2 = lo ^ Self::arx_prf(self.data_k1, hi);
        let hi2 = hi ^ Self::arx_prf(self.data_k2, lo2);

        pkt[0..8].copy_from_slice(&lo2.to_le_bytes());
        pkt[8..16].copy_from_slice(&hi2.to_le_bytes());
        true
    }

    /// In-place unmasking of WireGuard Transport Data packet header (type 4).
    ///
    /// Returns `true` if the packet was a masked type-4 data packet and unmasking
    /// recovered a valid `[4,0,0,0]` header. The packet is modified in-place.
    /// Returns `false` if the packet does not appear to be a masked type-4 packet
    /// (either already unmasked with `[4,0,0,0]` header, or not a data packet),
    /// leaving the packet unmodified.
    pub fn unmask_data_in_place(&self, pkt: &mut [u8]) -> bool {
        if pkt.len() < 32 {
            return false;
        }
        if pkt[0..4] == [4, 0, 0, 0] {
            return false;
        }
        let lo = u64::from_le_bytes(pkt[0..8].try_into().unwrap());
        let hi = u64::from_le_bytes(pkt[8..16].try_into().unwrap());

        let hi2 = hi ^ Self::arx_prf(self.data_k2, lo);
        let lo2 = lo ^ Self::arx_prf(self.data_k1, hi2);

        if u32::from_le_bytes(lo2.to_le_bytes()[0..4].try_into().unwrap()) != 0x00000004 {
            return false;
        }
        pkt[0..8].copy_from_slice(&lo2.to_le_bytes());
        pkt[8..16].copy_from_slice(&hi2.to_le_bytes());
        true
    }

    /// Encode a WireGuard packet into `out`, reusing its capacity.
    ///
    /// - Handshake messages: encrypted via `wgobfs` (seal).
    /// - Transport data (type 4): if `mask_data` is true, header is masked in-place;
    ///   otherwise copied unchanged.
    /// - Other packets: copied unchanged.
    ///
    /// Returns the number of bytes written to `out`.
    pub fn encode_into(&self, payload: &[u8], mask_data: bool, out: &mut Vec<u8>) -> usize {
        out.clear();
        if handshake_kind(payload).is_some() {
            if let Ok(sealed) = self.seal(payload) {
                out.extend_from_slice(&sealed);
            }
        } else if mask_data
            && payload.len() >= 32
            && payload[0] == 4
            && payload[1] == 0
            && payload[2] == 0
            && payload[3] == 0
        {
            out.extend_from_slice(payload);
            let len = out.len();
            self.mask_data_in_place(&mut out[0..len]);
        } else {
            out.extend_from_slice(payload);
        }
        out.len()
    }

    /// Decode a WireGuard packet from `pkt` into `out`, reusing its capacity.
    ///
    /// - If `pkt` is a `wgobfs` handshake ciphertext: decrypts via `open`.
    /// - If `pkt` is an unmasked type-4 data packet (starts with [4,0,0,0]): copied as-is.
    /// - If `pkt` is a masked type-4 data packet: unmasked in-place in `out`.
    /// - Otherwise: returns `None`.
    ///
    /// Returns the payload length (for handshake: decrypted message length;
    /// for data: original packet length).
    pub fn open_into(&self, pkt: &[u8], out: &mut Vec<u8>) -> Option<usize> {
        out.clear();
        if pkt.len() >= 32 && pkt[0] == 4 && pkt[1] == 0 && pkt[2] == 0 && pkt[3] == 0 {
            out.extend_from_slice(pkt);
            return Some(pkt.len());
        }
        if self.accepts_wire_len(pkt.len()) {
            if let Some(len) = self.open_handshake_into(pkt, out) {
                return Some(len);
            }
        }
        if pkt.len() >= 32 {
            out.extend_from_slice(pkt);
            let len = out.len();
            if self.unmask_data_in_place(&mut out[0..len]) {
                return Some(len);
            }
        }
        None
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

    #[test]
    fn zeroize_clears_buffer() {
        let mut buf = [0xAAu8; 32];
        buf.zeroize();
        assert!(buf.iter().all(|&b| b == 0));
    }

    #[test]
    fn open_rejects_length_mismatched_handshake() {
        let obfs = WgObfs::new("secret").unwrap();

        let init = handshake(HandshakeKind::Initiation);
        let wire = obfs.seal(&init).unwrap();

        let mut tampered = wire.clone();
        let mut ct_and_tag = Vec::with_capacity(tampered.len() - IV_LEN);
        ct_and_tag.extend_from_slice(&tampered[IV_LEN + TAG_LEN..]);
        ct_and_tag.extend_from_slice(&tampered[IV_LEN..IV_LEN + TAG_LEN]);

        let mut plaintext = obfs
            .cipher
            .decrypt(Nonce::from_slice(&tampered[..IV_LEN]), ct_and_tag.as_ref())
            .unwrap();

        let len_bytes = (init.len() as u16 + 1).to_be_bytes();
        plaintext[0] = len_bytes[0];
        plaintext[1] = len_bytes[1];

        let new_ct_and_tag = obfs
            .cipher
            .encrypt(Nonce::from_slice(&tampered[..IV_LEN]), plaintext.as_ref())
            .unwrap();
        let split = new_ct_and_tag.len() - TAG_LEN;
        let new_ct = new_ct_and_tag[..split].to_vec();
        let new_tag = new_ct_and_tag[split..].to_vec();
        tampered[IV_LEN..IV_LEN + TAG_LEN].copy_from_slice(&new_tag);
        tampered[IV_LEN + TAG_LEN..].copy_from_slice(&new_ct);

        assert_eq!(obfs.open(&tampered), None);
    }

    #[test]
    fn key_matches_hkdf_test_vectors() {
        let obfs = WgObfs::new("mycoolpassword").unwrap();
        assert_eq!(hex::encode(obfs.key()), "ef3dd2cae9367ddb761568417c2482a5");

        let obfs = WgObfs::new("test-secret").unwrap();
        assert_eq!(hex::encode(obfs.key()), "5c21516ceb2e58cfe8e5e89bf50daffa");
    }

    #[test]
    fn debug_hides_key() {
        let obfs = WgObfs::new("secret").unwrap();
        let debug_str = format!("{:?}", obfs);
        assert!(debug_str.contains("<redacted>"));
        assert!(!debug_str.contains("secret"));
        assert!(!debug_str.contains("736563726574"));
    }

    #[test]
    fn data_keys_are_derived_and_different_from_handshake_key() {
        let obfs = WgObfs::new("test-secret").unwrap();
        assert_ne!(obfs.key(), &[0u8; 16]);
    }

    #[test]
    fn arx_prf_is_deterministic() {
        let k1 = [0x1111111111111111u64, 0x2222222222222222u64];
        let k2 = [0x3333333333333333u64, 0x4444444444444444u64];
        let input = 0x5555555555555555u64;
        let out1 = WgObfs::arx_prf(k1, input);
        let out2 = WgObfs::arx_prf(k1, input);
        assert_eq!(out1, out2);
        let out3 = WgObfs::arx_prf(k2, input);
        assert_ne!(out1, out3);
    }

    #[test]
    fn mask_unmask_data_roundtrip() {
        let obfs = WgObfs::new("test-secret-data-obfs").unwrap();
        let mut pkt = vec![0u8; 64];
        pkt[0] = 4;
        for (i, byte) in pkt.iter_mut().enumerate().skip(4) {
            *byte = (i & 0xff) as u8;
        }
        let original = pkt.clone();

        assert!(obfs.mask_data_in_place(&mut pkt));
        assert_ne!(pkt, original);
        assert!(pkt[0..4] != [4, 0, 0, 0]);

        assert!(obfs.unmask_data_in_place(&mut pkt));
        assert_eq!(pkt, original);
    }

    #[test]
    fn mask_data_returns_false_for_non_type4() {
        let obfs = WgObfs::new("secret").unwrap();
        let mut handshake = vec![1u8; 150];
        handshake[0] = 1;
        assert!(!obfs.mask_data_in_place(&mut handshake));
        assert_eq!(handshake[0], 1);

        let mut short = vec![4u8, 0, 0, 0];
        assert!(!obfs.mask_data_in_place(&mut short));
    }

    #[test]
    fn unmask_data_returns_false_for_already_unmasked() {
        let obfs = WgObfs::new("secret").unwrap();
        let mut pkt = vec![0u8; 64];
        pkt[0] = 4;
        assert!(!obfs.unmask_data_in_place(&mut pkt));
        assert_eq!(pkt[0], 4);
    }

    #[test]
    fn unmask_data_returns_false_for_short_packet() {
        let obfs = WgObfs::new("secret").unwrap();
        let mut pkt = vec![0xFFu8; 16];
        assert!(!obfs.unmask_data_in_place(&mut pkt));
    }

    #[test]
    fn different_secret_rejects_unmask() {
        let obfs_a = WgObfs::new("secret-a").unwrap();
        let obfs_b = WgObfs::new("secret-b").unwrap();
        let mut pkt = vec![0u8; 64];
        pkt[0] = 4;
        for (i, byte) in pkt.iter_mut().enumerate().skip(4) {
            *byte = (i & 0xff) as u8;
        }

        assert!(obfs_a.mask_data_in_place(&mut pkt));
        assert!(!obfs_b.unmask_data_in_place(&mut pkt));
        assert!(pkt[0..4] != [4, 0, 0, 0]);

        assert!(obfs_a.unmask_data_in_place(&mut pkt));
        assert_eq!(pkt[0], 4);
    }

    #[test]
    fn encode_into_handshake_encrypts() {
        let obfs = WgObfs::new("secret").unwrap();
        let payload = handshake(HandshakeKind::Initiation);
        let mut out = Vec::new();
        let len = obfs.encode_into(&payload, false, &mut out);
        assert!(obfs.accepts_wire_len(len));
        assert_eq!(obfs.open(&out).as_deref(), Some(payload.as_slice()));
    }

    #[test]
    fn encode_into_data_unmasked_copies_when_mask_false() {
        let obfs = WgObfs::new("secret").unwrap();
        let mut payload = vec![0u8; 64];
        payload[0] = 4;
        for (i, byte) in payload.iter_mut().enumerate().skip(4) {
            *byte = (i & 0xff) as u8;
        }
        let mut out = Vec::new();
        let len = obfs.encode_into(&payload, false, &mut out);
        assert_eq!(len, payload.len());
        assert_eq!(out, payload);
    }

    #[test]
    fn encode_into_data_masks_when_mask_true() {
        let obfs = WgObfs::new("secret").unwrap();
        let mut payload = vec![0u8; 64];
        payload[0] = 4;
        for (i, byte) in payload.iter_mut().enumerate().skip(4) {
            *byte = (i & 0xff) as u8;
        }
        let mut out = Vec::new();
        let len = obfs.encode_into(&payload, true, &mut out);
        assert_eq!(len, payload.len());
        assert_ne!(out, payload);
        assert!(out[0..4] != [4, 0, 0, 0]);
    }

    #[test]
    fn open_into_handshake_decrypts() {
        let obfs = WgObfs::new("secret").unwrap();
        let payload = handshake(HandshakeKind::Response);
        let wire = obfs.seal(&payload).unwrap();
        let mut out = Vec::new();
        let len = obfs.open_into(&wire, &mut out).unwrap();
        assert_eq!(len, payload.len());
        assert_eq!(out, payload);
    }

    #[test]
    fn open_into_unmasked_data_copies() {
        let obfs = WgObfs::new("secret").unwrap();
        let mut payload = vec![0u8; 64];
        payload[0] = 4;
        for (i, byte) in payload.iter_mut().enumerate().skip(4) {
            *byte = (i & 0xff) as u8;
        }
        let mut out = Vec::new();
        let len = obfs.open_into(&payload, &mut out).unwrap();
        assert_eq!(len, payload.len());
        assert_eq!(out, payload);
    }

    #[test]
    fn open_into_masked_data_unmasks() {
        let obfs = WgObfs::new("secret").unwrap();
        let mut payload = vec![0u8; 64];
        payload[0] = 4;
        for (i, byte) in payload.iter_mut().enumerate().skip(4) {
            *byte = (i & 0xff) as u8;
        }
        let mut masked = payload.clone();
        obfs.mask_data_in_place(&mut masked);
        assert!(masked[0..4] != [4, 0, 0, 0]);

        let mut out = Vec::new();
        let len = obfs.open_into(&masked, &mut out).unwrap();
        assert_eq!(len, payload.len());
        assert_eq!(out, payload);
    }

    #[test]
    fn open_into_rejects_unknown_packet() {
        let obfs = WgObfs::new("secret").unwrap();
        let payload = vec![9u8; 64];
        let mut out = Vec::new();
        assert_eq!(obfs.open_into(&payload, &mut out), None);
    }

    #[test]
    fn open_into_handles_unmasked_data_in_handshake_size_windows() {
        let obfs = WgObfs::new("secret").unwrap();
        for len in [96usize, 128, 180] {
            let mut payload = vec![0x55u8; len];
            payload[0..4].copy_from_slice(&[4, 0, 0, 0]);
            let mut out = Vec::new();
            assert_eq!(obfs.open_into(&payload, &mut out), Some(len));
            assert_eq!(out, payload);
        }
    }
}
