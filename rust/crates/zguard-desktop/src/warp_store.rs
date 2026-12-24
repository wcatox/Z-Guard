//! Encrypted WARP profile storage using Windows DPAPI.
//!
//! `private_key` and `access_token` are encrypted at rest with
//! `zguard_windows::dpapi::protect_secret` / `unprotect_secret` so they
//! never hit disk in plaintext.

use std::path::Path;

use anyhow::Result;
use zguard_core::warp::WarpProfile;
use zguard_windows::dpapi::{protect_secret, unprotect_secret};

use crate::prefs::write_private_atomic;

pub const WARP_PROFILE_FILE: &str = "warp-profile.json";

pub fn load_warp_profile(dir: &Path) -> Option<WarpProfile> {
    let path = dir.join(WARP_PROFILE_FILE);
    let raw = std::fs::read_to_string(&path).ok()?;
    let mut profile: WarpProfile = serde_json::from_str(&raw).ok()?;
    profile.private_key = unprotect_secret(&profile.private_key).ok()?;
    profile.access_token = unprotect_secret(&profile.access_token).ok()?;
    if profile.private_key.is_empty() || profile.peer_public_key.is_empty() {
        return None;
    }
    Some(profile)
}

pub fn save_warp_profile(dir: &Path, profile: &WarpProfile) -> Result<()> {
    let mut stored = profile.clone();
    stored.private_key = protect_secret(&stored.private_key)?;
    stored.access_token = protect_secret(&stored.access_token)?;
    let bytes = serde_json::to_vec_pretty(&stored)?;
    write_private_atomic(&dir.join(WARP_PROFILE_FILE), &bytes)?;
    Ok(())
}

pub fn delete_warp_profile(dir: &Path) -> std::io::Result<()> {
    let path = dir.join(WARP_PROFILE_FILE);
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn save_and_load_roundtrip_encrypts_secrets() {
        let dir =
            std::env::temp_dir().join(format!("zguard-warp-store-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let profile = WarpProfile {
            device_id: "dev-12345678".into(),
            access_token: "tok-super-secret".into(),
            private_key: "priv-super-secret".into(),
            peer_public_key: "peer-pub-key".into(),
            endpoint: "162.159.192.1:2408".into(),
            address_v4: "172.16.0.2/32".into(),
            address_v6: "2606:4700::1/128".into(),
            reserved: [12, 34, 56],
            created_at: "2026-12-24T00:00:00.000Z".into(),
        };
        save_warp_profile(&dir, &profile).unwrap();

        let raw = std::fs::read_to_string(dir.join(WARP_PROFILE_FILE)).unwrap();
        assert!(!raw.contains("priv-super-secret"));
        assert!(!raw.contains("tok-super-secret"));
        assert!(raw.contains("dpapi:"));

        let loaded = load_warp_profile(&dir).unwrap();
        assert_eq!(loaded, profile);

        delete_warp_profile(&dir).unwrap();
        assert!(load_warp_profile(&dir).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
