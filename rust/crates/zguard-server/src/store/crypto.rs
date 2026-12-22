use aes_gcm::aead::{rand_core::RngCore, OsRng};
use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use gotatun::x25519::{PublicKey, StaticSecret};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroize;

use super::unix_now;

type HmacSha256 = Hmac<Sha256>;

pub fn gen_wg_keypair() -> (String, String) {
    let mut raw = [0u8; 32];
    OsRng.fill_bytes(&mut raw);
    let secret = StaticSecret::from(raw);
    raw.zeroize();
    let public = PublicKey::from(&secret);
    (
        STANDARD.encode(secret.to_bytes()),
        STANDARD.encode(public.as_bytes()),
    )
}

pub fn decode_key_32(b64: &str) -> Result<[u8; 32]> {
    let bytes = STANDARD
        .decode(b64.trim())
        .context("invalid base64 WireGuard key")?;
    bytes
        .try_into()
        .map_err(|_| anyhow!("WireGuard key must be 32 bytes"))
}

pub fn rand_hex(bytes_len: usize) -> String {
    let mut buf = vec![0u8; bytes_len];
    OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

pub fn hash_pass(pass: &str) -> String {
    hash_argon2(pass).unwrap_or_else(|_| {
        let salt = rand_hex(16);
        format!("{salt}:{}", derive_hash(pass, &salt))
    })
}

pub fn verify_pass(pass: &str, stored: &str) -> bool {
    if stored.starts_with("$argon2") {
        verify_argon2(pass, stored)
    } else {
        let Some((salt, expected_hex)) = stored.split_once(':') else {
            return false;
        };
        let got = derive_hash(pass, salt);
        ct_eq(got.as_bytes(), expected_hex.as_bytes())
    }
}

/// Returns true when the stored hash is a legacy HMAC value that should be
/// transparently upgraded to Argon2id on the next successful login.
pub fn needs_rehash(stored: &str) -> bool {
    !stored.starts_with("$argon2")
}

fn hash_argon2(pass: &str) -> Result<String> {
    use argon2::password_hash::{rand_core::OsRng, PasswordHasher, SaltString};
    use argon2::Argon2;
    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default()
        .hash_password(pass.as_bytes(), &salt)
        .map_err(|e| anyhow!("argon2 hash failed: {e}"))?;
    Ok(hash.to_string())
}

fn verify_argon2(pass: &str, stored: &str) -> bool {
    use argon2::password_hash::{PasswordHash, PasswordVerifier};
    use argon2::Argon2;
    match PasswordHash::new(stored) {
        Ok(parsed) => Argon2::default()
            .verify_password(pass.as_bytes(), &parsed)
            .is_ok(),
        Err(_) => false,
    }
}

fn derive_hash(pass: &str, salt: &str) -> String {
    let mut cur = pass.as_bytes().to_vec();
    let key = salt.as_bytes();
    for _ in 0..10_000 {
        let mut mac =
            HmacSha256::new_from_slice(key).expect("HMAC-SHA256 accepts keys of any length");
        mac.update(&cur);
        cur = mac.finalize().into_bytes().to_vec();
    }
    hex::encode(cur)
}

pub fn sign_session(secret: &str, user: &str, exp: i64) -> String {
    let payload = format!("{user}|{exp}");
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .expect("HMAC-SHA256 accepts keys of any length");
    mac.update(payload.as_bytes());
    let sig = hex::encode(mac.finalize().into_bytes());
    format!("{payload}|{sig}")
}

pub fn verify_session_for_user(secret: &str, expected_user: &str, cookie_val: &str) -> bool {
    verify_session_inner(secret, Some(expected_user), cookie_val)
}

#[cfg_attr(not(test), allow(dead_code))]
pub fn verify_session(secret: &str, cookie_val: &str) -> bool {
    verify_session_inner(secret, None, cookie_val)
}

fn verify_session_inner(secret: &str, expected_user: Option<&str>, cookie_val: &str) -> bool {
    let mut it = cookie_val.splitn(3, '|');
    let (Some(user), Some(exp_raw), Some(sig_hex)) = (it.next(), it.next(), it.next()) else {
        return false;
    };
    if user.is_empty() || sig_hex.contains('|') {
        return false;
    }
    if let Some(exp_user) = expected_user {
        if !ct_eq(user.as_bytes(), exp_user.as_bytes()) {
            return false;
        }
    }
    let Ok(exp) = exp_raw.parse::<i64>() else {
        return false;
    };
    if unix_now() > exp {
        return false;
    }
    let want = sign_session(secret, user, exp);
    let Some((_, want_sig)) = want.rsplit_once('|') else {
        return false;
    };
    ct_eq(want_sig.as_bytes(), sig_hex.as_bytes())
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_verify_session_valid() {
        let secret = "test-secret";
        let user = "admin";
        let exp = unix_now() + 3600;
        let token = sign_session(secret, user, exp);
        assert!(verify_session(secret, &token));
    }

    #[test]
    fn test_verify_session_expired() {
        let secret = "test-secret";
        let user = "admin";
        let exp = unix_now() - 3600;
        let token = sign_session(secret, user, exp);
        assert!(!verify_session(secret, &token));
    }

    #[test]
    fn test_verify_session_fake_sig() {
        let secret = "test-secret";
        let user = "admin";
        let exp = unix_now() + 3600;
        let mut token = sign_session(secret, user, exp);
        token.push('x');
        assert!(!verify_session(secret, &token));
    }

    #[test]
    fn test_verify_session_empty_user() {
        let secret = "test-secret";
        let exp = unix_now() + 3600;
        let payload = format!("|{exp}");
        let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(payload.as_bytes());
        let sig = hex::encode(mac.finalize().into_bytes());
        let token = format!("{payload}|{sig}");
        assert!(!verify_session(secret, &token));
    }

    #[test]
    fn test_verify_session_extra_pipe() {
        let secret = "test-secret";
        let user = "admin";
        let exp = unix_now() + 3600;
        let token = sign_session(secret, user, exp);
        let bad_token = format!("{token}|extra");
        assert!(!verify_session(secret, &bad_token));
    }

    #[test]
    fn test_verify_session_for_user_rejects_wrong_user() {
        let secret = "test-secret";
        let exp = unix_now() + 3600;
        let token = sign_session(secret, "oldadmin", exp);
        assert!(verify_session_for_user(secret, "oldadmin", &token));
        assert!(!verify_session_for_user(secret, "admin", &token));
    }
}
