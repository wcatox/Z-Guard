//! Cloudflare WARP support: client registration and the WARP UDP transport.
//!
//! `#![deny(unsafe_code)]` is inherited from the crate root; this module
//! contains zero `unsafe`.

pub mod api;
pub mod scanner;
pub mod transport;

pub use api::{register_warp, register_warp_at};
pub use scanner::{
    fetch_warp_trace, probe_warp_download_mbps, scan_warp_endpoints, WarpScanResult, WarpTraceInfo,
    SCAN_WARP_ENDPOINTS,
};
pub use transport::{WarpTransportFactory, WarpUdpRecv, WarpUdpSend};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use gotatun::x25519::{PublicKey, StaticSecret};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::result::Result as StdResult;
use zeroize::Zeroize;

pub const DEFAULT_WARP_API_BASE: &str = "https://api.cloudflareclient.com/v0a2158";

pub const DEFAULT_WARP_ENDPOINTS: &[&str] = &[
    "162.159.192.1:2408",
    "162.159.193.1:2408",
    "162.159.195.1:2408",
    "162.159.192.1:1701",
    "162.159.193.1:500",
    "162.159.192.1:4500",
    "188.114.96.1:2408",
    "188.114.97.1:2408",
    "188.114.98.1:500",
    "188.114.99.1:4500",
    "engage.cloudflareclient.com:2408",
];

/// A WARP client registration profile.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WarpProfile {
    pub device_id: String,
    pub access_token: String,
    pub private_key: String,
    pub peer_public_key: String,
    pub endpoint: String,
    pub address_v4: String,
    pub address_v6: String,
    pub reserved: [u8; 3],
    pub created_at: String,
}

impl fmt::Debug for WarpProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WarpProfile")
            .field("device_id", &self.device_id)
            .field("access_token", &"<redacted>")
            .field("private_key", &"<redacted>")
            .field("peer_public_key", &self.peer_public_key)
            .field("endpoint", &self.endpoint)
            .field("address_v4", &self.address_v4)
            .field("address_v6", &self.address_v6)
            .field("reserved", &self.reserved)
            .field("created_at", &self.created_at)
            .finish()
    }
}

impl Drop for WarpProfile {
    fn drop(&mut self) {
        self.private_key.zeroize();
        self.access_token.zeroize();
    }
}

/// Generate a Curve25519 keypair for WARP registration.
pub fn generate_keypair() -> (String, String) {
    let secret = StaticSecret::random();
    let public = PublicKey::from(&secret);
    (
        STANDARD.encode(secret.to_bytes()),
        STANDARD.encode(public.as_bytes()),
    )
}

/// Decode the first 3 bytes of a base64 client ID (WARP `reserved` bytes).
pub fn decode_client_id_reserved(client_id: &str) -> [u8; 3] {
    let Ok(decoded) = STANDARD.decode(client_id.trim()) else {
        return [0; 3];
    };
    if decoded.len() < 3 {
        return [0; 3];
    }
    [decoded[0], decoded[1], decoded[2]]
}

/// Parse a `host:port` WARP endpoint (IPv4 or hostname).
pub fn parse_warp_endpoint(raw: &str) -> StdResult<(String, u16), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("endpoint is empty".to_string());
    }
    if trimmed
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err("endpoint contains control characters or whitespace".to_string());
    }
    let (host, port_str) = trimmed
        .rsplit_once(':')
        .ok_or_else(|| "endpoint is missing :port".to_string())?;
    if host.is_empty()
        || host
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(
            "endpoint host is empty or contains control characters or whitespace".to_string(),
        );
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("invalid port: {port_str}"))?;
    if port == 0 {
        return Err("endpoint port must not be 0".to_string());
    }
    Ok((host.to_string(), port))
}

/// Normalize a `host:port` WARP endpoint.
pub fn normalize_warp_endpoint(raw: &str) -> StdResult<String, String> {
    let (host, port) = parse_warp_endpoint(raw)?;
    Ok(format!("{host}:{port}"))
}

/// Ordered, deduplicated candidate endpoints for a WARP profile.
pub fn candidate_endpoints(profile: &WarpProfile, override_ep: Option<&str>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut push = |ep: &str| {
        if !ep.is_empty() && seen.insert(ep.to_string()) {
            out.push(ep.to_string());
        }
    };
    if let Some(ep) = override_ep {
        if parse_warp_endpoint(ep).is_ok() {
            push(ep);
        }
    }
    if parse_warp_endpoint(&profile.endpoint).is_ok() {
        push(&profile.endpoint);
    }
    for ep in DEFAULT_WARP_ENDPOINTS {
        push(ep);
    }
    out
}

/// Normalize an IPv4 address to CIDR (append `/32` if no suffix).
pub fn normalize_cidr_v4(addr: &str) -> String {
    if addr.contains('/') {
        addr.to_string()
    } else {
        format!("{addr}/32")
    }
}

/// Normalize an IPv6 address to CIDR (append `/128` if missing and non-empty).
pub fn normalize_cidr_v6(addr: &str) -> String {
    if addr.is_empty() || addr.contains('/') {
        addr.to_string()
    } else {
        format!("{addr}/128")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_keypair_returns_valid_base64_keys() {
        let (private_b64, public_b64) = generate_keypair();
        let private = STANDARD
            .decode(&private_b64)
            .expect("private key is base64");
        let public = STANDARD.decode(&public_b64).expect("public key is base64");
        assert_eq!(private.len(), 32);
        assert_eq!(public.len(), 32);

        // The public key must derive from the private key.
        let arr: [u8; 32] = private.try_into().expect("32 bytes");
        let secret = StaticSecret::from(arr);
        let derived = PublicKey::from(&secret);
        assert_eq!(derived.as_bytes(), public.as_slice());

        // Two calls must not collide.
        let (private_b64_b, _) = generate_keypair();
        assert_ne!(private_b64, private_b64_b);
    }

    #[test]
    fn decode_client_id_reserved_cases() {
        // "AAAA" -> base64 of [0, 0, 0]
        assert_eq!(decode_client_id_reserved("AAAA"), [0, 0, 0]);
        // "AQID" -> base64 of [1, 2, 3]
        assert_eq!(decode_client_id_reserved("AQID"), [1, 2, 3]);
        // whitespace around is trimmed
        assert_eq!(decode_client_id_reserved("  AQID  "), [1, 2, 3]);
        // short decode -> [0, 0, 0]
        assert_eq!(decode_client_id_reserved("AQ"), [0, 0, 0]);
        // invalid base64 -> [0, 0, 0]
        assert_eq!(decode_client_id_reserved("not!!base64"), [0, 0, 0]);
        // empty -> [0, 0, 0]
        assert_eq!(decode_client_id_reserved(""), [0, 0, 0]);
    }

    #[test]
    fn parse_warp_endpoint_valid_and_invalid() {
        assert_eq!(
            parse_warp_endpoint("162.159.192.1:2408").unwrap(),
            ("162.159.192.1".to_string(), 2408)
        );
        assert_eq!(
            parse_warp_endpoint("engage.cloudflareclient.com:2408").unwrap(),
            ("engage.cloudflareclient.com".to_string(), 2408)
        );
        assert_eq!(
            normalize_warp_endpoint("  127.0.0.1:53  ").unwrap(),
            "127.0.0.1:53"
        );

        assert!(parse_warp_endpoint("").is_err());
        assert!(parse_warp_endpoint("   ").is_err());
        assert!(parse_warp_endpoint(":2408").is_err());
        assert!(parse_warp_endpoint("162.159.192.1:0").is_err());
        assert!(parse_warp_endpoint("162.159.192.1:99999").is_err());
        assert!(parse_warp_endpoint("162.159.192.1").is_err());
        assert!(parse_warp_endpoint("162.159.192.1:24 08").is_err());
        assert!(parse_warp_endpoint("162.\n159.192.1:2408").is_err());
        assert_eq!(
            parse_warp_endpoint("  162.159.192.1:2408  ").unwrap(),
            ("162.159.192.1".to_string(), 2408)
        );
    }

    #[test]
    fn candidate_endpoints_ordering_and_dedup() {
        let profile = WarpProfile {
            device_id: "d".into(),
            access_token: "t".into(),
            private_key: "k".into(),
            peer_public_key: "p".into(),
            endpoint: "162.159.193.1:2408".into(),
            address_v4: "1.2.3.4".into(),
            address_v6: "::1".into(),
            reserved: [0, 0, 0],
            created_at: "now".into(),
        };

        let none = candidate_endpoints(&profile, None);
        assert_eq!(none[0], "162.159.193.1:2408");
        assert!(none
            .iter()
            .all(|e| DEFAULT_WARP_ENDPOINTS.contains(&e.as_str()) || e == &profile.endpoint));
        assert_eq!(
            none.iter().filter(|e| **e == "162.159.193.1:2408").count(),
            1
        );

        let with_override = candidate_endpoints(&profile, Some("188.114.98.1:500"));
        assert_eq!(with_override[0], "188.114.98.1:500");
        assert_eq!(with_override[1], "162.159.193.1:2408");

        // Invalid override is skipped, profile endpoint still used.
        let bad_override = candidate_endpoints(&profile, Some("not:an:endpoint"));
        assert_eq!(bad_override[0], "162.159.193.1:2408");

        // Empty profile endpoint falls through to defaults.
        let empty_profile = WarpProfile {
            device_id: profile.device_id.clone(),
            access_token: profile.access_token.clone(),
            private_key: profile.private_key.clone(),
            peer_public_key: profile.peer_public_key.clone(),
            endpoint: String::new(),
            address_v4: profile.address_v4.clone(),
            address_v6: profile.address_v6.clone(),
            reserved: profile.reserved,
            created_at: profile.created_at.clone(),
        };
        let defaults = candidate_endpoints(&empty_profile, None);
        assert_eq!(defaults, DEFAULT_WARP_ENDPOINTS.to_vec());
    }

    #[test]
    fn warp_profile_debug_redacts_secrets() {
        let profile = WarpProfile {
            device_id: "device-1".into(),
            access_token: "secret-token-value".into(),
            private_key: "secret-private-key-value".into(),
            peer_public_key: "peer-key".into(),
            endpoint: "1.2.3.4:2408".into(),
            address_v4: "1.2.3.4/32".into(),
            address_v6: "::1/128".into(),
            reserved: [1, 2, 3],
            created_at: "2024-01-01T00:00:00Z".into(),
        };
        let text = format!("{:?}", profile);
        assert!(!text.contains("secret-token-value"));
        assert!(!text.contains("secret-private-key-value"));
        assert!(text.contains("<redacted>"));
        assert!(text.contains("device-1"));
        assert!(text.contains("peer-key"));
    }

    #[test]
    fn normalize_cidr_v4_and_v6() {
        assert_eq!(normalize_cidr_v4("1.2.3.4"), "1.2.3.4/32");
        assert_eq!(normalize_cidr_v4("1.2.3.4/24"), "1.2.3.4/24");
        assert_eq!(normalize_cidr_v6("2001:db8::1"), "2001:db8::1/128");
        assert_eq!(normalize_cidr_v6("2001:db8::1/64"), "2001:db8::1/64");
        assert_eq!(normalize_cidr_v6(""), "");
    }
}
