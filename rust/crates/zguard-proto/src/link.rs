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

fn is_zero_u16(v: &u16) -> bool {
    *v == 0
}

fn is_false(v: &bool) -> bool {
    !*v
}

fn is_true(v: &bool) -> bool {
    *v
}

fn default_true() -> bool {
    true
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
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub alt_port: u16,
    #[serde(default, skip_serializing_if = "is_false")]
    pub obfs_data: bool,
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub failover: bool,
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

/// AI provider enumeration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AiProvider {
    #[default]
    OpenRouter,
    Gemini,
    Nvidia,
    OpenAi,
    Groq,
    DeepSeek,
    Anthropic,
    Custom,
}

impl AiProvider {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OpenRouter => "openrouter",
            Self::Gemini => "gemini",
            Self::Nvidia => "nvidia",
            Self::OpenAi => "openai",
            Self::Groq => "groq",
            Self::DeepSeek => "deepseek",
            Self::Anthropic => "anthropic",
            Self::Custom => "custom",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::OpenRouter => "OpenRouter",
            Self::Gemini => "Google Gemini",
            Self::Nvidia => "NVIDIA NIM",
            Self::OpenAi => "OpenAI",
            Self::Groq => "Groq",
            Self::DeepSeek => "DeepSeek",
            Self::Anthropic => "Anthropic Claude",
            Self::Custom => "Custom OpenAI-compatible",
        }
    }

    pub fn default_base_url(self) -> &'static str {
        match self {
            Self::OpenRouter => "https://openrouter.ai/api/v1",
            Self::Gemini => "https://generativelanguage.googleapis.com/v1beta",
            Self::Nvidia => "https://integrate.api.nvidia.com/v1",
            Self::OpenAi => "https://api.openai.com/v1",
            Self::Groq => "https://api.groq.com/openai/v1",
            Self::DeepSeek => "https://api.deepseek.com/v1",
            Self::Anthropic => "https://api.anthropic.com/v1",
            Self::Custom => "",
        }
    }

    pub fn default_model(self) -> &'static str {
        match self {
            Self::OpenRouter => "anthropic/claude-3.5-sonnet",
            Self::Gemini => "gemini-1.5-pro",
            Self::Nvidia => "meta/llama-3.1-70b-instruct",
            Self::OpenAi => "gpt-4o",
            Self::Groq => "llama-3.1-70b-versatile",
            Self::DeepSeek => "deepseek-chat",
            Self::Anthropic => "claude-3-5-sonnet-20241022",
            Self::Custom => "",
        }
    }

    pub fn preset_models(self) -> &'static [&'static str] {
        match self {
            Self::OpenRouter => &[
                "anthropic/claude-3.5-sonnet",
                "openai/gpt-4o",
                "google/gemini-pro-1.5",
                "meta-llama/llama-3.1-70b-instruct",
                "mistralai/mistral-large",
            ],
            Self::Gemini => &["gemini-1.5-pro", "gemini-1.5-flash", "gemini-1.0-pro"],
            Self::Nvidia => &[
                "meta/llama-3.1-70b-instruct",
                "meta/llama-3.1-8b-instruct",
                "nvidia/nemotron-3-ultra",
                "google/gemma-2-27b-it",
            ],
            Self::OpenAi => &["gpt-4o", "gpt-4o-mini", "gpt-4-turbo", "gpt-3.5-turbo"],
            Self::Groq => &[
                "llama-3.1-70b-versatile",
                "llama-3.1-8b-instant",
                "mixtral-8x7b-32768",
                "gemma2-9b-it",
            ],
            Self::DeepSeek => &["deepseek-chat", "deepseek-coder"],
            Self::Anthropic => &[
                "claude-3-5-sonnet-20241022",
                "claude-3-5-haiku-20241022",
                "claude-3-opus-20240229",
            ],
            Self::Custom => &[],
        }
    }

    pub fn all() -> &'static [Self] {
        &[
            Self::OpenRouter,
            Self::Gemini,
            Self::Nvidia,
            Self::OpenAi,
            Self::Groq,
            Self::DeepSeek,
            Self::Anthropic,
            Self::Custom,
        ]
    }
}

/// Customizable system prompts for each AI agent capability.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiPrompts {
    /// System prompt for the Tail Resolver agent.
    #[serde(default = "default_tail_resolver_prompt")]
    pub tail_resolver: String,

    /// System prompt for the DPI Trainer agent.
    #[serde(default = "default_dpi_trainer_prompt")]
    pub dpi_trainer: String,

    /// System prompt for the Routing Assistant agent.
    #[serde(default = "default_routing_assistant_prompt")]
    pub routing_assistant: String,

    /// System prompt for the Network Doctor agent.
    #[serde(default = "default_network_doctor_prompt")]
    pub network_doctor: String,
}

impl Default for AiPrompts {
    fn default() -> Self {
        Self {
            tail_resolver: default_tail_resolver_prompt(),
            dpi_trainer: default_dpi_trainer_prompt(),
            routing_assistant: default_routing_assistant_prompt(),
            network_doctor: default_network_doctor_prompt(),
        }
    }
}

impl AiPrompts {
    /// Reset all prompts to their built-in defaults.
    pub fn reset_defaults(&mut self) {
        self.tail_resolver = default_tail_resolver_prompt();
        self.dpi_trainer = default_dpi_trainer_prompt();
        self.routing_assistant = default_routing_assistant_prompt();
        self.network_doctor = default_network_doctor_prompt();
    }
}

fn default_tail_resolver_prompt() -> String {
    r#"You are a precise domain classifier for Z-Guard split-tunneling.

Given a target domain or user query and the current VPN/Direct lists, output ONLY a strict JSON object:

{
  "service": "canonical service name (e.g., "discord", "github", "steam")",
  "verdict": "vpn" | "dpi" | "junk",
  "dependencies": ["exact subdomain1", "exact subdomain2", ...],
  "reason": "one-sentence technical justification"
}

RULES:
- verdict "vpn": domain must go through the WireGuard tunnel (blocked/censored).
- verdict "dpi": domain is accessible directly but needs DPI desync (TLS/QUIC).
- verdict "junk": domain is a CDN root, telemetry, analytics, or irrelevant — NEVER add to any list.
- dependencies: ONLY targeted service subdomains (e.g., "api.discord.com", "cdn.discordapp.com"). NO root CDNs (googleapis.com, cloudfront.net, akamai.net, fastly.net, cloudflare.com, amazonaws.com, azureedge.net, fbcdn.net, cdn77.org, jsdelivr.net, unpkg.com, bunnycdn.com, b-cdn.net, gstatic.com, googleusercontent.com, gvt1.com, gvt2.com, edgekey.net, edgesuite.net, trafficmanager.net).
- If the input is a vague query ("make discord work"), infer the canonical service and its critical subdomains.
- Be concise. No extra fields. No markdown."#.to_string()
}

fn default_dpi_trainer_prompt() -> String {
    r#"You are a Z-Guard DPI bypass strategist. You know the EXACT working desync modes for zapret2 (Windows) and classic zapret (Linux/OpenWrt).

ZAPRET2 (Windows, --lua-desync=...):
- fake:blob=fake_default_tls:tcp_md5:tcp_seq=-10000:repeats=6  (TLS ClientHello spoof)
- fake:blob=fake_default_quic:repeats=11  (QUIC Initial spoof)
- multisplit:pos=1,midsld  (split at 1st byte, middle of SLD)
- multidisorder  (reorder TLS records)
- seqovl  (TCP sequence overlap)
- --filter-tcp=443 --filter-l7=tls
- --filter-udp=443 --filter-l7=quic

CLASSIC ZAPRET (Linux/OpenWrt, --dpi-desync=...):
- fake,disorder,fake_ttl,fake_len,split_seqovl,split_midsld,multisplit
- --filter-tcp=443 --filter-l7=tls
- --filter-udp=443 --filter-l7=quic

WARNING: Do NOT invent flags that do not exist in the above lists. Do NOT suggest "tamper", "modify", "host", "split_any", or other non-existent modes.

Given recent DPI telemetry events (failure reasons: TCP_RST_от_ТСПУ, Таймаут_после_ClientHello, Обрыв_QUIC, Троттлинг_после_16KB) and the current strategy string, output ONLY strict JSON:

{
  "candidates": [
    { "label": "short name", "explanation": "why this helps", "config": "full --lua-desync=... or --dpi-desync=... string" },
    { "label": "short name", "explanation": "why this helps", "config": "..." }
  ]
}

Return 2-3 candidates ordered by likelihood of success. No extra fields. No markdown."#.to_string()
}

fn default_routing_assistant_prompt() -> String {
    r#"You are Z-Guard's routing assistant. Translate natural-language user intent (Russian or English) + running .exe/app list into strict JSON routing changes.

Input context:
- User request (free text)
- Running processes (list of .exe names)
- Current VPN domains, Direct domains, Smart DNS domains, App rules

Output ONLY strict JSON:

{
  "explanation": "what you changed and why",
  "vpn_add": ["domain1", "domain2"],
  "direct_add": ["domain1", "domain2"],
  "smart_add": ["domain1", "domain2"],
  "apps_add": ["process.exe"],
  "apps_remove": ["process.exe"]
}

RULES:
- Preserve .ru / .рф / .su / .by / .kz / .uz domains in DIRECT unless user EXPLICITLY asks to tunnel them.
- Preserve games (steam, epic, battle.net, origin, gog, uplay, riot, minecraft) in DIRECT unless user EXPLICITLY asks to tunnel them.
- VPN: blocked social media, messaging, foreign news, streaming, AI services.
- DPI: services accessible directly but censored via TLS/QUIC inspection.
- Smart DNS: SNI-proxyable services (Google AI, Gemini, AI Studio).
- App rules: add process.exe to apps list to force its traffic into VPN.
- Be minimal. Only output domains that actually need to change. No extra fields. No markdown."#.to_string()
}

fn default_network_doctor_prompt() -> String {
    r#"You are Z-Guard's network diagnostician. Analyze sanitized JSON network diagnostics and output ONLY strict JSON.

Input fields (all sanitized, no secrets):
- adapters: [{name, ip, gateway, mtu, dns_servers}]
- conflicting_tuns: ["adapter_name", ...]
- dns_bind: {port: 53, success: bool, error: "..."}
- ping_10_66_66_1: {rtt_ms: int|null, success: bool}
- transport: "icmp_cgnat" | "udp_wgobfs"
- alt_port: int
- log_tail: "last 20 log lines (secrets redacted)"

Output ONLY strict JSON:

{
  "severity": "ok" | "warn" | "error",
  "summary": "one-sentence status",
  "root_cause": "technical root cause or null",
  "actions": ["action 1", "action 2", ...]
}

Severity rules:
- ok: tunnel up, ping < 200ms, no conflicts.
- warn: tunnel up but high latency, DNS issues, minor config mismatch.
- error: tunnel down, handshake fails, port conflict, DNS bind failure, MTU blackhole.

Actions must be concrete: "Switch transport to udp_wgobfs", "Set MTU to 1280", "Disable conflicting TUN adapter X", "Change alt_port to 443", "Restart service", etc.
No extra fields. No markdown."#.to_string()
}

fn default_temp() -> f32 {
    0.2
}

/// AI configuration embedded in profiles and synced with the panel.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub provider: AiProvider,
    #[serde(default)]
    pub api_key: String,
    #[serde(default)]
    pub base_url: String,
    #[serde(default)]
    pub model: String,
    #[serde(default = "default_temp")]
    pub temperature: f32,
    #[serde(default)]
    pub auto_resolve_tails: bool,
    #[serde(default = "default_true")]
    pub sync_with_panel: bool,
    #[serde(default)]
    pub prompts: AiPrompts,
}

impl Default for AiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            provider: AiProvider::default(),
            api_key: String::new(),
            base_url: String::new(),
            model: String::new(),
            temperature: 0.2,
            auto_resolve_tails: false,
            sync_with_panel: true,
            prompts: AiPrompts::default(),
        }
    }
}

impl PartialEq for AiConfig {
    fn eq(&self, other: &Self) -> bool {
        self.enabled == other.enabled
            && self.provider == other.provider
            && self.api_key == other.api_key
            && self.base_url == other.base_url
            && self.model == other.model
            && self.temperature.to_bits() == other.temperature.to_bits()
            && self.auto_resolve_tails == other.auto_resolve_tails
            && self.sync_with_panel == other.sync_with_panel
            && self.prompts == other.prompts
    }
}

impl Eq for AiConfig {}

impl AiConfig {
    /// Fill empty fields with provider defaults and clamp temperature.
    pub fn normalize(&mut self) {
        if self.base_url.trim().is_empty() {
            self.base_url = self.provider.default_base_url().to_string();
        }
        if self.model.trim().is_empty() {
            self.model = self.provider.default_model().to_string();
        }
        if self.prompts.tail_resolver.trim().is_empty() {
            self.prompts.tail_resolver = default_tail_resolver_prompt();
        }
        if self.prompts.dpi_trainer.trim().is_empty() {
            self.prompts.dpi_trainer = default_dpi_trainer_prompt();
        }
        if self.prompts.routing_assistant.trim().is_empty() {
            self.prompts.routing_assistant = default_routing_assistant_prompt();
        }
        if self.prompts.network_doctor.trim().is_empty() {
            self.prompts.network_doctor = default_network_doctor_prompt();
        }
        self.temperature = self.temperature.clamp(0.0, 1.5);
    }

    /// Return a copy with api_key redacted for diagnostics/logging.
    pub fn redacted(&self) -> Self {
        let mut cfg = self.clone();
        if !cfg.api_key.is_empty() {
            cfg.api_key = if cfg.api_key.chars().count() > 8 {
                let prefix: String = cfg.api_key.chars().take(4).collect();
                format!("{prefix}****")
            } else {
                "****".to_string()
            };
        }
        cfg
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self, LinkError> {
        let mut cfg: Self =
            serde_json::from_slice(bytes).map_err(|e| LinkError::Json(e.to_string()))?;
        cfg.normalize();
        Ok(cfg)
    }

    pub fn to_json_pretty(&self) -> Result<Vec<u8>, LinkError> {
        serde_json::to_vec_pretty(self).map_err(|e| LinkError::Json(e.to_string()))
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai_config: Option<AiConfig>,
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

    #[test]
    fn ai_provider_serialization() {
        let provider = AiProvider::OpenRouter;
        let json = serde_json::to_string(&provider).unwrap();
        assert_eq!(json, "\"open_router\"");

        let provider = AiProvider::Gemini;
        let json = serde_json::to_string(&provider).unwrap();
        assert_eq!(json, "\"gemini\"");

        let provider = AiProvider::Custom;
        let json = serde_json::to_string(&provider).unwrap();
        assert_eq!(json, "\"custom\"");
    }

    #[test]
    fn ai_provider_deserialization() {
        let provider: AiProvider = serde_json::from_str("\"open_router\"").unwrap();
        assert_eq!(provider, AiProvider::OpenRouter);

        let provider: AiProvider = serde_json::from_str("\"gemini\"").unwrap();
        assert_eq!(provider, AiProvider::Gemini);

        let provider: AiProvider = serde_json::from_str("\"custom\"").unwrap();
        assert_eq!(provider, AiProvider::Custom);
    }

    #[test]
    fn ai_provider_methods() {
        assert_eq!(AiProvider::OpenRouter.as_str(), "openrouter");
        assert_eq!(AiProvider::OpenRouter.display_name(), "OpenRouter");
        assert_eq!(
            AiProvider::OpenRouter.default_base_url(),
            "https://openrouter.ai/api/v1"
        );
        assert_eq!(
            AiProvider::OpenRouter.default_model(),
            "anthropic/claude-3.5-sonnet"
        );
        assert!(!AiProvider::OpenRouter.preset_models().is_empty());
        assert_eq!(AiProvider::all().len(), 8);
    }

    #[test]
    fn ai_prompts_default_and_reset() {
        let prompts = AiPrompts::default();
        assert!(!prompts.tail_resolver.is_empty());
        assert!(!prompts.dpi_trainer.is_empty());
        assert!(!prompts.routing_assistant.is_empty());
        assert!(!prompts.network_doctor.is_empty());

        let mut prompts2 = AiPrompts {
            tail_resolver: "custom".into(),
            dpi_trainer: "custom".into(),
            routing_assistant: "custom".into(),
            network_doctor: "custom".into(),
        };
        prompts2.reset_defaults();
        assert!(!prompts2.tail_resolver.is_empty());
        assert!(!prompts2.dpi_trainer.is_empty());
        assert!(!prompts2.routing_assistant.is_empty());
        assert!(!prompts2.network_doctor.is_empty());
        assert_ne!(prompts2.tail_resolver, "custom");
    }

    #[test]
    fn ai_config_default_and_normalize() {
        let cfg = AiConfig::default();
        assert!(!cfg.enabled);
        assert_eq!(cfg.provider, AiProvider::OpenRouter);
        assert!(cfg.api_key.is_empty());
        assert!(cfg.base_url.is_empty());
        assert!(cfg.model.is_empty());
        assert_eq!(cfg.temperature, 0.2);
        assert!(!cfg.auto_resolve_tails);
        assert!(cfg.sync_with_panel);

        let mut cfg = AiConfig {
            enabled: true,
            provider: AiProvider::Gemini,
            api_key: "test-key".into(),
            base_url: "".into(),
            model: "".into(),
            temperature: 2.0,
            auto_resolve_tails: false,
            sync_with_panel: true,
            prompts: AiPrompts {
                tail_resolver: "".into(),
                dpi_trainer: "".into(),
                routing_assistant: "".into(),
                network_doctor: "".into(),
            },
        };
        cfg.normalize();
        assert_eq!(
            cfg.base_url,
            "https://generativelanguage.googleapis.com/v1beta"
        );
        assert_eq!(cfg.model, "gemini-1.5-pro");
        assert!(cfg.temperature <= 1.5);
        assert!(!cfg.prompts.tail_resolver.is_empty());
        assert!(!cfg.prompts.dpi_trainer.is_empty());
        assert!(!cfg.prompts.routing_assistant.is_empty());
        assert!(!cfg.prompts.network_doctor.is_empty());
    }

    #[test]
    fn ai_config_redacted_masks_key() {
        let cfg = AiConfig {
            api_key: "sk-1234567890abcdef".into(),
            ..AiConfig::default()
        };
        let redacted = cfg.redacted();
        assert_eq!(redacted.api_key, "sk-1****");

        let cfg2 = AiConfig {
            api_key: "short".into(),
            ..AiConfig::default()
        };
        let redacted2 = cfg2.redacted();
        assert_eq!(redacted2.api_key, "****");
    }

    #[test]
    fn ai_config_serialization_roundtrip() {
        let cfg = AiConfig {
            enabled: true,
            provider: AiProvider::OpenRouter,
            api_key: "test-key".into(),
            base_url: "https://openrouter.ai/api/v1".into(),
            model: "anthropic/claude-3.5-sonnet".into(),
            temperature: 0.3,
            auto_resolve_tails: true,
            sync_with_panel: false,
            prompts: AiPrompts::default(),
        };
        let json = serde_json::to_string(&cfg).unwrap();
        let decoded: AiConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.enabled, cfg.enabled);
        assert_eq!(decoded.provider, cfg.provider);
        assert_eq!(decoded.api_key, cfg.api_key);
        assert_eq!(decoded.base_url, cfg.base_url);
        assert_eq!(decoded.model, cfg.model);
        assert_eq!(decoded.temperature, cfg.temperature);
        assert_eq!(decoded.auto_resolve_tails, cfg.auto_resolve_tails);
        assert_eq!(decoded.sync_with_panel, cfg.sync_with_panel);
    }

    #[test]
    fn cloud_bundle_without_ai_config_backwards_compat() {
        // JSON without ai_config field (legacy)
        let json = r#"{
            "vpn": ["example.com"],
            "direct": ["direct.example"],
            "smart": ["smart.example"],
            "auto": ["auto.example"],
            "subnets": ["10.0.0.0/8"],
            "apps": ["app.exe"],
            "dpi_config": "test config"
        }"#;
        let bundle: CloudBundle = serde_json::from_str(json).unwrap();
        assert_eq!(bundle.vpn, vec!["example.com"]);
        assert_eq!(bundle.direct, vec!["direct.example"]);
        assert_eq!(bundle.smart, vec!["smart.example"]);
        assert_eq!(bundle.auto, vec!["auto.example"]);
        assert_eq!(bundle.subnets, vec!["10.0.0.0/8"]);
        assert_eq!(bundle.apps, vec!["app.exe"]);
        assert_eq!(bundle.dpi_config, "test config");
        assert!(bundle.ai_config.is_none());
    }

    #[test]
    fn cloud_bundle_with_ai_config() {
        let ai_cfg = AiConfig {
            enabled: true,
            provider: AiProvider::Gemini,
            api_key: "gemini-key".into(),
            base_url: "https://generativelanguage.googleapis.com/v1beta".into(),
            model: "gemini-1.5-pro".into(),
            temperature: 0.1,
            auto_resolve_tails: true,
            sync_with_panel: true,
            prompts: AiPrompts::default(),
        };
        let bundle = CloudBundle {
            vpn: vec!["vpn.example".into()],
            direct: vec![],
            smart: vec![],
            auto: vec![],
            subnets: vec![],
            apps: vec![],
            dpi_config: "".into(),
            ai_config: Some(ai_cfg.clone()),
        };
        let json = serde_json::to_string(&bundle).unwrap();
        let decoded: CloudBundle = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.vpn, bundle.vpn);
        assert!(decoded.ai_config.is_some());
        let decoded_ai = decoded.ai_config.unwrap();
        assert_eq!(decoded_ai.enabled, ai_cfg.enabled);
        assert_eq!(decoded_ai.provider, ai_cfg.provider);
        assert_eq!(decoded_ai.api_key, ai_cfg.api_key);
    }

    #[test]
    fn cloud_bundle_omits_none_ai_config_in_json() {
        let bundle = CloudBundle {
            vpn: vec!["example.com".into()],
            ..Default::default()
        };
        let json = serde_json::to_string(&bundle).unwrap();
        assert!(!json.contains("ai_config"));
    }
}
