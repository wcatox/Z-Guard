use std::path::Path;

use base64::{
    engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD},
    Engine as _,
};
use serde::{Deserialize, Serialize};

use super::{
    default_routing_mode, default_server_ip, default_true, default_version, default_vpn_dns,
    is_false, is_true, is_zero_u16, write_private_atomic, LinkError, DEFAULT_KEEPALIVE,
    DEFAULT_MTU, DEFAULT_SERVER_IP, DEFAULT_VPN_DNS, LINK_PREFIX, MAX_LINK_LEN,
};

/// Tunnel transport selected by the panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    /// WireGuard datagrams wrapped into ICMP echo with CGNAT-safe identifiers.
    IcmpCgnat,
    /// Plain UDP to the VPS with `wgobfs` for handshake packets.
    UdpWgobfs,
}

/// WireGuard parameters embedded in a `zguard://` link.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WgConfig {
    #[serde(default)]
    pub client_priv: String,
    #[serde(default)]
    pub server_pub: String,
    #[serde(default)]
    pub address: String,
    #[serde(default = "default_server_ip")]
    pub server_ip: String,
    #[serde(default)]
    pub mtu: u16,
    #[serde(default)]
    pub keepalive: u16,
}

impl std::fmt::Debug for WgConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WgConfig")
            .field(
                "client_priv",
                &if self.client_priv.is_empty() {
                    "<empty>"
                } else {
                    "<redacted>"
                },
            )
            .field("server_pub", &self.server_pub)
            .field("address", &self.address)
            .field("server_ip", &self.server_ip)
            .field("mtu", &self.mtu)
            .field("keepalive", &self.keepalive)
            .finish()
    }
}

impl Default for WgConfig {
    fn default() -> Self {
        Self {
            client_priv: String::new(),
            server_pub: String::new(),
            address: String::new(),
            server_ip: default_server_ip(),
            mtu: DEFAULT_MTU,
            keepalive: DEFAULT_KEEPALIVE,
        }
    }
}

/// Routing parameters embedded in a `zguard://` link.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RoutingConfig {
    #[serde(default = "default_routing_mode")]
    pub mode: String,
    #[serde(default = "default_vpn_dns")]
    pub vpn_dns: String,
    #[serde(default)]
    pub lists_url: String,
}

impl Default for RoutingConfig {
    fn default() -> Self {
        Self {
            mode: default_routing_mode(),
            vpn_dns: default_vpn_dns(),
            lists_url: String::new(),
        }
    }
}

impl std::fmt::Debug for RoutingConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RoutingConfig")
            .field("mode", &self.mode)
            .field("vpn_dns", &self.vpn_dns)
            .field("lists_url", &redact_lists_url(&self.lists_url))
            .finish()
    }
}

fn redact_lists_url(url: &str) -> String {
    if let Some(idx) = url.find("/sub/") {
        let end = idx + "/sub/".len();
        format!("{}[REDACTED]", &url[..end])
    } else {
        url.to_string()
    }
}

/// A decoded `zguard://` profile.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Profile {
    #[serde(default = "default_version")]
    pub v: u32,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub endpoint: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub transport: String,
    #[serde(default)]
    pub secret: String,
    #[serde(default)]
    pub wg: WgConfig,
    #[serde(default)]
    pub routing: RoutingConfig,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub alt_port: u16,
    #[serde(default, skip_serializing_if = "is_false")]
    pub obfs_data: bool,
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub failover: bool,
}

impl std::fmt::Debug for Profile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Profile")
            .field("v", &self.v)
            .field("name", &self.name)
            .field(
                "endpoint",
                &if self.endpoint.is_empty() {
                    "<empty>"
                } else {
                    "[redacted]"
                },
            )
            .field("port", &self.port)
            .field("transport", &self.transport)
            .field(
                "secret",
                &if self.secret.is_empty() {
                    "<empty>"
                } else {
                    "<redacted>"
                },
            )
            .field("wg", &self.wg)
            .field("routing", &self.routing)
            .field("alt_port", &self.alt_port)
            .field("obfs_data", &self.obfs_data)
            .field("failover", &self.failover)
            .finish()
    }
}

impl Default for Profile {
    fn default() -> Self {
        Self {
            v: 1,
            name: String::new(),
            endpoint: String::new(),
            port: 0,
            transport: String::new(),
            secret: String::new(),
            wg: WgConfig::default(),
            routing: RoutingConfig::default(),
            alt_port: 0,
            obfs_data: false,
            failover: true,
        }
    }
}

impl Profile {
    /// Decode a `zguard://` link. Both unpadded and padded URL-safe base64 are
    /// accepted, matching the Go implementation.
    pub fn decode_link(raw: &str) -> Result<Self, LinkError> {
        let text = raw.trim();
        if text.len() > MAX_LINK_LEN {
            return Err(LinkError::Json("link exceeds maximum size".into()));
        }
        let encoded = text.strip_prefix(LINK_PREFIX).ok_or(LinkError::BadPrefix)?;
        let bytes = URL_SAFE_NO_PAD
            .decode(encoded)
            .or_else(|_| URL_SAFE.decode(encoded))
            .map_err(|_| LinkError::Base64)?;

        let mut profile: Self =
            serde_json::from_slice(&bytes).map_err(|e| LinkError::Json(e.to_string()))?;
        profile.normalize();
        profile.validate()?;
        Ok(profile)
    }

    /// Encode the profile into a `zguard://` link using unpadded URL-safe
    /// base64, exactly like the panel.
    pub fn encode_link(&self) -> Result<String, LinkError> {
        let bytes = serde_json::to_vec(self).map_err(|e| LinkError::Json(e.to_string()))?;
        Ok(format!("{LINK_PREFIX}{}", URL_SAFE_NO_PAD.encode(bytes)))
    }

    /// Apply the same defaults as the Go client, plus safe MTU/keepalive
    /// fallbacks for hand-written profiles.
    pub fn normalize(&mut self) {
        self.endpoint = self.endpoint.trim().to_string();

        if self.v == 0 {
            self.v = 1;
        }
        if self.wg.server_ip.trim().is_empty() {
            self.wg.server_ip = DEFAULT_SERVER_IP.to_string();
        }
        if self.routing.vpn_dns.trim().is_empty() {
            self.routing.vpn_dns = DEFAULT_VPN_DNS.to_string();
        }
        if self.wg.mtu == 0 {
            self.wg.mtu = DEFAULT_MTU;
        } else {
            self.wg.mtu = self.wg.mtu.clamp(1280, 1500);
        }
        if self.wg.keepalive == 0 {
            self.wg.keepalive = DEFAULT_KEEPALIVE;
        }
        if self.routing.mode != "full" {
            self.routing.mode = "electrovelik".to_string();
        }
    }

    /// Validate the minimum required fields.
    pub fn validate(&self) -> Result<(), LinkError> {
        if self.endpoint.is_empty()
            || self
                .endpoint
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(LinkError::Incomplete("endpoint"));
        }
        if self.port == 0 {
            return Err(LinkError::Incomplete("port"));
        }
        if self.secret.is_empty() {
            return Err(LinkError::Incomplete("secret"));
        }
        if self
            .wg
            .server_ip
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(LinkError::Incomplete("wg.server_ip"));
        }
        for (field, val) in [
            ("wg.client_priv", self.wg.client_priv.as_str()),
            ("wg.server_pub", self.wg.server_pub.as_str()),
            ("wg.address", self.wg.address.as_str()),
        ] {
            if val.chars().any(|c| matches!(c, '\r' | '\n' | '\0')) {
                return Err(LinkError::Incomplete(field));
            }
        }
        Ok(())
    }

    /// Returns the list of UDP ports to try for the primary transport.
    /// Always includes `port`. Includes `alt_port` if it is non-zero and
    /// different from `port`.
    pub fn effective_udp_ports(&self) -> Vec<u16> {
        let mut ports = vec![self.port];
        if self.alt_port != 0 && self.alt_port != self.port {
            ports.push(self.alt_port);
        }
        ports
    }

    /// The transport interpreted with the same fallback as the Go engine:
    /// anything except `udp_wgobfs` is ICMP/CGNAT.
    pub fn transport_kind(&self) -> Transport {
        if self.transport == "udp_wgobfs" {
            Transport::UdpWgobfs
        } else {
            Transport::IcmpCgnat
        }
    }

    /// Render the same `wg-quick` configuration as `exportWGConf` in the Go
    /// client. The Rust client does not shell out to `wireguard.exe`, but the
    /// file is still useful for diagnostics and manual fallback.
    fn sanitize_wg_value(raw: &str) -> String {
        raw.chars()
            .filter(|&c| !matches!(c, '\r' | '\n' | '\0'))
            .collect()
    }

    pub fn to_wireguard_conf(&self) -> String {
        format!(
            "[Interface]\n\
             PrivateKey = {}\n\
             Address = {}\n\
             MTU = {}\n\
             Table = off\n\
             \n\
             [Peer]\n\
             PublicKey = {}\n\
             Endpoint = {}:{}\n\
             AllowedIPs = 0.0.0.0/0\n\
             PersistentKeepalive = {}\n",
            Self::sanitize_wg_value(&self.wg.client_priv),
            Self::sanitize_wg_value(&self.wg.address),
            self.wg.mtu,
            Self::sanitize_wg_value(&self.wg.server_pub),
            Self::sanitize_wg_value(&self.endpoint),
            self.port,
            self.wg.keepalive
        )
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self, LinkError> {
        let mut profile: Self =
            serde_json::from_slice(bytes).map_err(|e| LinkError::Json(e.to_string()))?;
        profile.normalize();
        profile.validate()?;
        Ok(profile)
    }

    pub fn to_json_pretty(&self) -> Result<Vec<u8>, LinkError> {
        serde_json::to_vec_pretty(self).map_err(|e| LinkError::Json(e.to_string()))
    }

    pub fn load(path: impl AsRef<Path>) -> Result<Self, LinkError> {
        let bytes = std::fs::read(path).map_err(|e| LinkError::Io(e.to_string()))?;
        Self::from_json(&bytes)
    }

    pub fn save(&self, path: impl AsRef<Path>) -> Result<(), LinkError> {
        let bytes = self.to_json_pretty()?;
        write_private_atomic(path.as_ref(), &bytes).map_err(|e| LinkError::Io(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_JSON: &str = r#"{
        "v": 1,
        "name": "Main PC",
        "endpoint": "198.51.100.123",
        "port": 51820,
        "transport": "icmp_cgnat",
        "secret": "0123456789abcdef0123456789abcdef",
        "wg": {
            "client_priv": "client-private",
            "server_pub": "server-public",
            "address": "10.66.66.2/32",
            "server_ip": "10.66.66.1",
            "mtu": 1360,
            "keepalive": 15
        },
        "routing": {
            "mode": "electrovelik",
            "vpn_dns": "1.1.1.1",
            "lists_url": "http://10.66.66.1:8080/sub/token"
        }
    }"#;

    #[test]
    fn decodes_go_compatible_link() {
        let encoded = URL_SAFE_NO_PAD.encode(SAMPLE_JSON.as_bytes());
        let profile = Profile::decode_link(&format!("zguard://{encoded}")).unwrap();

        assert_eq!(profile.name, "Main PC");
        assert_eq!(profile.endpoint, "198.51.100.123");
        assert_eq!(profile.port, 51820);
        assert_eq!(profile.transport_kind(), Transport::IcmpCgnat);
        assert_eq!(profile.wg.mtu, 1360);
        assert_eq!(
            profile.routing.lists_url,
            "http://10.66.66.1:8080/sub/token"
        );
    }

    #[test]
    fn decodes_padded_base64_as_fallback() {
        let encoded = URL_SAFE.encode(SAMPLE_JSON.as_bytes());
        assert!(encoded.ends_with('='));
        let profile = Profile::decode_link(&format!("zguard://{encoded}")).unwrap();
        assert_eq!(profile.wg.address, "10.66.66.2/32");
    }

    #[test]
    fn link_roundtrip_is_stable() {
        let encoded = URL_SAFE_NO_PAD.encode(SAMPLE_JSON.as_bytes());
        let profile = Profile::decode_link(&format!("zguard://{encoded}")).unwrap();
        let link = profile.encode_link().unwrap();
        assert_eq!(Profile::decode_link(&link).unwrap(), profile);

        // No padding in generated links, matching Go's RawURLEncoding.
        assert!(!link.trim_start_matches(LINK_PREFIX).contains('='));
    }

    #[test]
    fn applies_defaults_for_missing_nested_fields() {
        let json = r#"{
            "endpoint": "198.51.100.123",
            "port": 51820,
            "secret": "s",
            "transport": "udp_wgobfs"
        }"#;
        let profile = Profile::from_json(json.as_bytes()).unwrap();
        assert_eq!(profile.wg.server_ip, DEFAULT_SERVER_IP);
        assert_eq!(profile.routing.vpn_dns, DEFAULT_VPN_DNS);
        assert_eq!(profile.wg.mtu, DEFAULT_MTU);
        assert_eq!(profile.wg.keepalive, DEFAULT_KEEPALIVE);
        assert_eq!(profile.transport_kind(), Transport::UdpWgobfs);
    }

    #[test]
    fn rejects_bad_links() {
        assert_eq!(
            Profile::decode_link("https://example.com"),
            Err(LinkError::BadPrefix)
        );
        assert_eq!(Profile::decode_link("zguard://!!!"), Err(LinkError::Base64));
        assert!(matches!(
            Profile::decode_link("zguard://e30"),
            Err(LinkError::Incomplete(_))
        ));
    }

    #[test]
    fn rejects_incomplete_profile() {
        let mut profile = Profile {
            endpoint: "198.51.100.123".into(),
            ..Default::default()
        };
        assert_eq!(profile.validate(), Err(LinkError::Incomplete("port")));

        profile.port = 51820;
        assert_eq!(profile.validate(), Err(LinkError::Incomplete("secret")));

        profile.secret = "s".into();
        assert_eq!(profile.validate(), Ok(()));
    }

    #[test]
    fn preserves_secret_bytes_exactly() {
        let json = r#"{
            "endpoint": "198.51.100.123",
            "port": 51820,
            "secret": "  secret with spaces  "
        }"#;
        let profile = Profile::from_json(json.as_bytes()).unwrap();
        assert_eq!(profile.secret, "  secret with spaces  ");
    }

    #[test]
    fn wireguard_conf_matches_go_layout() {
        let profile = Profile::from_json(SAMPLE_JSON.as_bytes()).unwrap();
        let conf = profile.to_wireguard_conf();
        assert!(conf.starts_with("[Interface]\nPrivateKey = client-private\n"));
        assert!(conf.contains("Table = off\n\n[Peer]\n"));
        assert!(conf.contains("Endpoint = 198.51.100.123:51820\n"));
        assert!(conf.ends_with("PersistentKeepalive = 15\n"));
    }

    #[test]
    fn wireguard_conf_rejects_and_strips_crlf_injection() {
        let mut profile = Profile::from_json(SAMPLE_JSON.as_bytes()).unwrap();
        profile.wg.address = "10.66.66.2/32\nPostUp = evil".into();
        assert_eq!(profile.validate(), Err(LinkError::Incomplete("wg.address")));
        let conf = profile.to_wireguard_conf();
        assert!(!conf.lines().any(|l| l.starts_with("PostUp")));
    }

    #[test]
    fn legacy_link_without_new_fields_decodes_identically() {
        let json = r#"{
            "v": 1,
            "name": "Legacy",
            "endpoint": "198.51.100.1",
            "port": 51820,
            "transport": "udp_wgobfs",
            "secret": "abcdef0123456789abcdef0123456789",
            "wg": {
                "client_priv": "priv",
                "server_pub": "pub",
                "address": "10.66.66.2/32",
                "server_ip": "10.66.66.1",
                "mtu": 1360,
                "keepalive": 15
            },
            "routing": {
                "mode": "electrovelik",
                "vpn_dns": "1.1.1.1",
                "lists_url": "http://example.com/sub"
            }
        }"#;
        let encoded = URL_SAFE_NO_PAD.encode(json.as_bytes());
        let profile = Profile::decode_link(&format!("zguard://{encoded}")).unwrap();

        assert_eq!(profile.alt_port, 0);
        assert!(!profile.obfs_data);
        assert!(profile.failover);
        assert_eq!(profile.effective_udp_ports(), vec![51820]);
    }

    #[test]
    fn link_roundtrip_with_alt_port_obfs_data_and_failover_false() {
        let json = r#"{
            "v": 2,
            "name": "Full",
            "endpoint": "198.51.100.1",
            "port": 51820,
            "transport": "udp_wgobfs",
            "secret": "abcdef0123456789abcdef0123456789",
            "alt_port": 443,
            "obfs_data": true,
            "failover": false,
            "wg": {
                "client_priv": "priv",
                "server_pub": "pub",
                "address": "10.66.66.2/32",
                "server_ip": "10.66.66.1",
                "mtu": 1360,
                "keepalive": 15
            },
            "routing": {
                "mode": "electrovelik",
                "vpn_dns": "1.1.1.1",
                "lists_url": "http://example.com/sub"
            }
        }"#;
        let encoded = URL_SAFE_NO_PAD.encode(json.as_bytes());
        let profile = Profile::decode_link(&format!("zguard://{encoded}")).unwrap();

        assert_eq!(profile.alt_port, 443);
        assert!(profile.obfs_data);
        assert!(!profile.failover);
        assert_eq!(profile.effective_udp_ports(), vec![51820, 443]);

        let link = profile.encode_link().unwrap();
        let decoded = Profile::decode_link(&link).unwrap();
        assert_eq!(decoded, profile);
    }

    #[test]
    fn link_roundtrip_with_alt_port_same_as_port_excludes_duplicate() {
        let json = r#"{
            "v": 1,
            "name": "SamePort",
            "endpoint": "198.51.100.1",
            "port": 51820,
            "transport": "udp_wgobfs",
            "secret": "abcdef0123456789abcdef0123456789",
            "alt_port": 51820,
            "obfs_data": false,
            "failover": true,
            "wg": {
                "client_priv": "priv",
                "server_pub": "pub",
                "address": "10.66.66.2/32",
                "server_ip": "10.66.66.1",
                "mtu": 1360,
                "keepalive": 15
            },
            "routing": {
                "mode": "electrovelik",
                "vpn_dns": "1.1.1.1",
                "lists_url": "http://example.com/sub"
            }
        }"#;
        let encoded = URL_SAFE_NO_PAD.encode(json.as_bytes());
        let profile = Profile::decode_link(&format!("zguard://{encoded}")).unwrap();

        assert_eq!(profile.effective_udp_ports(), vec![51820]);
    }

    #[test]
    fn validate_accepts_max_alt_port() {
        let profile = Profile {
            endpoint: "198.51.100.1".into(),
            port: 51820,
            secret: "secret".into(),
            alt_port: 65535,
            ..Default::default()
        };
        assert_eq!(profile.validate(), Ok(()));
    }

    #[test]
    fn json_serialization_omits_zero_alt_port_and_false_obfs_data_and_true_failover() {
        let profile = Profile {
            v: 2,
            name: "Test".into(),
            endpoint: "198.51.100.1".into(),
            port: 51820,
            transport: "udp_wgobfs".into(),
            secret: "secret".into(),
            alt_port: 0,
            obfs_data: false,
            failover: true,
            wg: WgConfig::default(),
            routing: RoutingConfig::default(),
        };
        let json = serde_json::to_string(&profile).unwrap();
        assert!(!json.contains("alt_port"));
        assert!(!json.contains("obfs_data"));
        assert!(!json.contains("failover"));

        let profile2 = Profile {
            alt_port: 443,
            obfs_data: true,
            failover: false,
            ..profile
        };
        let json2 = serde_json::to_string(&profile2).unwrap();
        assert!(json2.contains("alt_port"));
        assert!(json2.contains("obfs_data"));
        assert!(json2.contains("failover"));
    }
}
