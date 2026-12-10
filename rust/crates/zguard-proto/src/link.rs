//! `zguard://` links and the shared client configuration schema.
//!
//! The JSON schema is identical to the current Go client
//! (`app/config.go`), so existing profiles and panel links keep working:
//!
//! ```json
//! {
//!   "v": 1,
//!   "name": "Main PC",
//!   "endpoint": "198.51.100.123",
//!   "port": 51820,
//!   "transport": "icmp_cgnat",
//!   "secret": "…",
//!   "wg": {
//!     "client_priv": "…",
//!     "server_pub": "…",
//!     "address": "10.66.66.2/32",
//!     "server_ip": "10.66.66.1",
//!     "mtu": 1360,
//!     "keepalive": 15
//!   },
//!   "routing": {
//!     "mode": "electrovelik",
//!     "vpn_dns": "1.1.1.1",
//!     "lists_url": "http://10.66.66.1:8080/sub/<token>"
//!   }
//! }
//! ```

use std::path::Path;

use base64::{
    engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD},
    Engine as _,
};
use serde::{Deserialize, Serialize};

pub const DEFAULT_MTU: u16 = 1360;
pub const DEFAULT_KEEPALIVE: u16 = 15;
pub const DEFAULT_SERVER_IP: &str = "10.66.66.1";
pub const DEFAULT_VPN_DNS: &str = "1.1.1.1";
pub const LINK_PREFIX: &str = "zguard://";

/// Default Stream A arguments, copied verbatim from the Go client.
pub const DEFAULT_STREAM_A_ARGS: &str = concat!(
    "--filter-tcp=443 --filter-l7=tls --hostlist=direct-dpi.txt --out-range=-d10 ",
    "--payload=tls_client_hello --lua-desync=fake:blob=fake_default_tls:tcp_md5:tcp_seq=-10000:repeats=6 ",
    "--lua-desync=multisplit:pos=1,midsld ",
    "--new ",
    "--filter-tcp=2053,2083,2087,2096,8443 --filter-l7=tls --hostlist=direct-dpi.txt --out-range=-d10 ",
    "--payload=tls_client_hello --lua-desync=fake:blob=fake_default_tls:tcp_md5:tcp_seq=-10000:repeats=6 ",
    "--new ",
    "--filter-udp=443 --filter-l7=quic --hostlist=direct-dpi.txt --out-range=-d10 --payload=quic_initial ",
    "--lua-desync=fake:blob=fake_default_quic:repeats=11 ",
    "--new ",
    "--filter-udp=19294-19344,50000-65535 --filter-l7=discord,stun ",
    "--payload=discord_ip_discovery,stun --lua-desync=fake:blob=fake_default_quic:repeats=6 ",
    "--new ",
    "--filter-tcp=443 --filter-l7=tls --hostlist-exclude=direct-dpi.txt ",
    "--hostlist-exclude=vpn-domains.txt --hostlist-auto=autohostlist.txt ",
    "--hostlist-auto-fail-threshold=3 --hostlist-auto-fail-time=60 --out-range=-d10 ",
    "--payload=tls_client_hello --lua-desync=multisplit:pos=1,midsld"
);

/// Tunnel transport selected by the panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    /// WireGuard datagrams wrapped into ICMP echo with CGNAT-safe identifiers.
    IcmpCgnat,
    /// Plain UDP to the VPS with `wgobfs` for handshake packets.
    UdpWgobfs,
}

/// WireGuard parameters embedded in a `zguard://` link.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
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
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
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

/// A decoded `zguard://` profile.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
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
        }
    }
}

impl Profile {
    /// Decode a `zguard://` link. Both unpadded and padded URL-safe base64 are
    /// accepted, matching the Go implementation.
    pub fn decode_link(raw: &str) -> Result<Self, LinkError> {
        let text = raw.trim();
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
        if self.endpoint.is_empty() {
            return Err(LinkError::Incomplete("endpoint"));
        }
        if self.port == 0 {
            return Err(LinkError::Incomplete("port"));
        }
        if self.secret.is_empty() {
            return Err(LinkError::Incomplete("secret"));
        }
        Ok(())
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
            self.wg.client_priv,
            self.wg.address,
            self.wg.mtu,
            self.wg.server_pub,
            self.endpoint,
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
        std::fs::write(path, bytes).map_err(|e| LinkError::Io(e.to_string()))
    }
}

/// Client settings stored in `app-config.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppConfig {
    #[serde(default = "default_routing_mode")]
    pub routing_mode: String,
    #[serde(default = "default_true")]
    pub cloud_sync: bool,
    #[serde(default)]
    pub subnets: Vec<String>,
    #[serde(default)]
    pub apps: Vec<String>,
    #[serde(default = "default_stream_a_args")]
    pub stream_a_args: String,
    #[serde(default)]
    pub smart_dns: String,
    #[serde(default = "default_smart_dns_mode")]
    pub smart_dns_mode: String,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            routing_mode: default_routing_mode(),
            cloud_sync: true,
            subnets: Vec::new(),
            apps: Vec::new(),
            stream_a_args: default_stream_a_args(),
            smart_dns: String::new(),
            smart_dns_mode: default_smart_dns_mode(),
        }
    }
}

impl AppConfig {
    /// Normalize invalid values exactly like `loadSettings` in the Go client.
    pub fn normalize(&mut self) {
        if self.routing_mode != "full" {
            self.routing_mode = "electrovelik".to_string();
        }
        if self.smart_dns_mode != "all" {
            self.smart_dns_mode = "list".to_string();
        }
        self.smart_dns = self.smart_dns.trim().to_string();
        if self.stream_a_args.trim().is_empty() {
            self.stream_a_args = default_stream_a_args();
        }
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self, LinkError> {
        let mut config: Self =
            serde_json::from_slice(bytes).map_err(|e| LinkError::Json(e.to_string()))?;
        config.normalize();
        Ok(config)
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
        std::fs::write(path, bytes).map_err(|e| LinkError::Io(e.to_string()))
    }
}

/// Full routing + DPI bundle synchronized with `/sub/<token>/bundle.json`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CloudBundle {
    #[serde(default)]
    pub vpn: Vec<String>,
    #[serde(default)]
    pub direct: Vec<String>,
    #[serde(default)]
    pub smart: Vec<String>,
    #[serde(default)]
    pub auto: Vec<String>,
    #[serde(default)]
    pub subnets: Vec<String>,
    #[serde(default)]
    pub apps: Vec<String>,
    #[serde(default)]
    pub dpi_config: String,
}

impl CloudBundle {
    pub fn from_json(bytes: &[u8]) -> Result<Self, LinkError> {
        serde_json::from_slice(bytes).map_err(|e| LinkError::Json(e.to_string()))
    }

    pub fn to_json_pretty(&self) -> Result<Vec<u8>, LinkError> {
        serde_json::to_vec_pretty(self).map_err(|e| LinkError::Json(e.to_string()))
    }
}

/// Errors produced while parsing links or configuration.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum LinkError {
    #[error("link must start with zguard://")]
    BadPrefix,
    #[error("invalid base64 payload")]
    Base64,
    #[error("invalid json payload: {0}")]
    Json(String),
    #[error("incomplete link: missing {0}")]
    Incomplete(&'static str),
    #[error("io error: {0}")]
    Io(String),
}

fn default_version() -> u32 {
    1
}

fn default_server_ip() -> String {
    DEFAULT_SERVER_IP.to_string()
}

fn default_vpn_dns() -> String {
    DEFAULT_VPN_DNS.to_string()
}

fn default_routing_mode() -> String {
    "electrovelik".to_string()
}

fn default_smart_dns_mode() -> String {
    "list".to_string()
}

fn default_true() -> bool {
    true
}

fn default_stream_a_args() -> String {
    DEFAULT_STREAM_A_ARGS.to_string()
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
    fn app_config_defaults_match_go() {
        let config = AppConfig::from_json(b"{}").unwrap();
        assert_eq!(config.routing_mode, "electrovelik");
        assert!(config.cloud_sync);
        assert_eq!(config.smart_dns_mode, "list");
        assert_eq!(config.stream_a_args, DEFAULT_STREAM_A_ARGS);
        assert!(config.subnets.is_empty());
        assert!(config.apps.is_empty());
    }

    #[test]
    fn app_config_normalizes_invalid_values() {
        let json = r#"{
            "routing_mode": "bogus",
            "cloud_sync": false,
            "smart_dns": "  dns.example  ",
            "smart_dns_mode": "bogus",
            "stream_a_args": "   "
        }"#;
        let config = AppConfig::from_json(json.as_bytes()).unwrap();
        assert_eq!(config.routing_mode, "electrovelik");
        assert_eq!(config.smart_dns_mode, "list");
        assert_eq!(config.smart_dns, "dns.example");
        assert_eq!(config.stream_a_args, DEFAULT_STREAM_A_ARGS);
        assert!(!config.cloud_sync);
    }

    #[test]
    fn default_stream_a_args_contains_all_rules() {
        assert_eq!(DEFAULT_STREAM_A_ARGS.matches("--new").count(), 4);
        assert!(DEFAULT_STREAM_A_ARGS.contains("tcp_seq=-10000"));
        assert!(DEFAULT_STREAM_A_ARGS.contains("multisplit:pos=1,midsld"));
        assert!(DEFAULT_STREAM_A_ARGS.contains("fake_default_quic:repeats=11"));
        assert!(DEFAULT_STREAM_A_ARGS.contains("--filter-udp=19294-19344,50000-65535"));
    }
}
