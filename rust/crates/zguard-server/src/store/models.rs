use serde::{Deserialize, Serialize};
use zguard_proto::{AiConfig, CloudBundle};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerTransportMode {
    Hybrid,
    IcmpCgnat,
    UdpWgobfs,
}

impl ServerTransportMode {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "hybrid" => Some(Self::Hybrid),
            "icmp_cgnat" | "icmp" => Some(Self::IcmpCgnat),
            "udp_wgobfs" | "udp" => Some(Self::UdpWgobfs),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hybrid => "hybrid",
            Self::IcmpCgnat => "icmp_cgnat",
            Self::UdpWgobfs => "udp_wgobfs",
        }
    }

    pub fn allows_icmp(self) -> bool {
        matches!(self, Self::Hybrid | Self::IcmpCgnat)
    }

    pub fn allows_udp(self) -> bool {
        matches!(self, Self::Hybrid | Self::UdpWgobfs)
    }
}

pub(super) fn default_dns_upstreams() -> Vec<String> {
    vec![
        "1.1.1.1:53".to_string(),
        "8.8.8.8:53".to_string(),
        "9.9.9.9:53".to_string(),
    ]
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ServerCfg {
    #[serde(default)]
    pub public_ip: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default)]
    pub alt_port: u16,
    #[serde(default)]
    pub obfs_data: bool,
    #[serde(default = "default_wan")]
    pub wan_iface: String,
    #[serde(default = "default_transport")]
    pub transport: String,
    #[serde(default)]
    pub secret: String,
    #[serde(default)]
    pub server_priv: String,
    #[serde(default)]
    pub server_pub: String,
    #[serde(default = "default_subnet")]
    pub subnet: String,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    #[serde(default = "default_keepalive")]
    pub keepalive: u16,
    #[serde(default = "default_dns_upstreams")]
    pub dns_upstreams: Vec<String>,
    #[serde(default)]
    pub allow_sub_push: bool,
    #[serde(default)]
    pub share_ai_key_in_sub: bool,
}

impl std::fmt::Debug for ServerCfg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerCfg")
            .field("public_ip", &self.public_ip)
            .field("port", &self.port)
            .field("alt_port", &self.alt_port)
            .field("obfs_data", &self.obfs_data)
            .field("wan_iface", &self.wan_iface)
            .field("transport", &self.transport)
            .field(
                "secret",
                &if self.secret.is_empty() {
                    "<empty>"
                } else {
                    "<redacted>"
                },
            )
            .field(
                "server_priv",
                &if self.server_priv.is_empty() {
                    "<empty>"
                } else {
                    "<redacted>"
                },
            )
            .field("server_pub", &self.server_pub)
            .field("subnet", &self.subnet)
            .field("mtu", &self.mtu)
            .field("keepalive", &self.keepalive)
            .field("dns_upstreams", &self.dns_upstreams)
            .field("allow_sub_push", &self.allow_sub_push)
            .field("share_ai_key_in_sub", &self.share_ai_key_in_sub)
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Client {
    pub id: String,
    pub name: String,
    pub ip: String,
    pub priv_key: String,
    pub pub_key: String,
    pub enabled: bool,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub transport: String,
    #[serde(default)]
    pub total_rx: u64,
    #[serde(default)]
    pub total_tx: u64,
    #[serde(default)]
    pub traffic_limit_gb: u64,
    #[serde(default)]
    pub expires_at: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("ip", &self.ip)
            .field(
                "priv_key",
                &if self.priv_key.is_empty() {
                    "<empty>"
                } else {
                    "<redacted>"
                },
            )
            .field("pub_key", &self.pub_key)
            .field("enabled", &self.enabled)
            .field("created_at", &self.created_at)
            .field("transport", &self.transport)
            .field("total_rx", &self.total_rx)
            .field("total_tx", &self.total_tx)
            .field("traffic_limit_gb", &self.traffic_limit_gb)
            .field("expires_at", &self.expires_at)
            .field("note", &self.note)
            .finish()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DomainLists {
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

impl From<DomainLists> for CloudBundle {
    fn from(v: DomainLists) -> Self {
        Self {
            vpn: v.vpn,
            direct: v.direct,
            smart: v.smart,
            auto: v.auto,
            subnets: v.subnets,
            apps: v.apps,
            dpi_config: v.dpi_config,
            ai_config: None,
        }
    }
}

pub fn mask_api_key(key: &str) -> String {
    if key.is_empty() {
        return String::new();
    }
    if key.chars().count() > 8 {
        let prefix: String = key.chars().take(4).collect();
        format!("{prefix}****")
    } else {
        "****".to_string()
    }
}

pub fn sub_ai_config(cfg: &PanelConfig) -> Option<AiConfig> {
    if !cfg.ai_config.sync_with_panel {
        return None;
    }
    let mut ai = cfg.ai_config.clone();
    if !cfg.server.share_ai_key_in_sub {
        ai.api_key.clear();
    }
    Some(ai)
}

pub fn build_cloud_bundle(cfg: &PanelConfig) -> CloudBundle {
    let mut bundle: CloudBundle = cfg.lists.clone().into();
    bundle.ai_config = sub_ai_config(cfg);
    bundle
}

#[derive(Clone, Serialize, Deserialize)]
pub struct PanelConfig {
    pub admin_user: String,
    pub admin_pass_hash: String,
    pub session_secret: String,
    pub sub_token: String,
    pub server: ServerCfg,
    #[serde(default)]
    pub clients: Vec<Client>,
    #[serde(default)]
    pub lists: DomainLists,
    #[serde(default)]
    pub ai_config: AiConfig,
}

impl std::fmt::Debug for PanelConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PanelConfig")
            .field("admin_user", &self.admin_user)
            .field("admin_pass_hash", &"<redacted>")
            .field("session_secret", &"<redacted>")
            .field("sub_token", &"<redacted>")
            .field("server", &self.server)
            .field("clients", &self.clients)
            .field("lists", &self.lists)
            .field("ai_config", &self.ai_config)
            .finish()
    }
}

fn default_port() -> u16 {
    51820
}
fn default_wan() -> String {
    "ens3".to_string()
}
fn default_transport() -> String {
    "hybrid".to_string()
}
fn default_subnet() -> String {
    "10.66.66".to_string()
}
fn default_mtu() -> u16 {
    1360
}
fn default_keepalive() -> u16 {
    15
}
