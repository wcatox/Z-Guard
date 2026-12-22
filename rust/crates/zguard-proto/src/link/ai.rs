use serde::{Deserialize, Serialize};

use super::{default_true, LinkError};

/// AI provider enumeration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AiProvider {
    #[default]
    #[serde(alias = "openrouter")]
    OpenRouter,
    Gemini,
    Nvidia,
    #[serde(alias = "openai")]
    OpenAi,
    Groq,
    #[serde(alias = "deepseek")]
    DeepSeek,
    Anthropic,
    Custom,
}

impl AiProvider {
    pub fn parse_loose(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "openrouter" | "open_router" => Some(Self::OpenRouter),
            "gemini" => Some(Self::Gemini),
            "nvidia" => Some(Self::Nvidia),
            "openai" | "open_ai" => Some(Self::OpenAi),
            "groq" => Some(Self::Groq),
            "deepseek" | "deep_seek" => Some(Self::DeepSeek),
            "anthropic" => Some(Self::Anthropic),
            "custom" => Some(Self::Custom),
            _ => None,
        }
    }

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
#[derive(Clone, Serialize, Deserialize)]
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

impl std::fmt::Debug for AiConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AiConfig")
            .field("enabled", &self.enabled)
            .field("provider", &self.provider)
            .field(
                "api_key",
                &if self.api_key.is_empty() {
                    "<empty>"
                } else {
                    "<redacted>"
                },
            )
            .field("base_url", &self.base_url)
            .field("model", &self.model)
            .field("temperature", &self.temperature)
            .field("auto_resolve_tails", &self.auto_resolve_tails)
            .field("sync_with_panel", &self.sync_with_panel)
            .field("prompts", &self.prompts)
            .finish()
    }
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
        if !self.temperature.is_finite() {
            self.temperature = default_temp();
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

#[cfg(test)]
mod tests {
    use super::*;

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
    fn ai_provider_accepts_compact_and_snake_aliases() {
        assert_eq!(
            serde_json::from_str::<AiProvider>("\"openrouter\"").unwrap(),
            AiProvider::OpenRouter
        );
        assert_eq!(
            serde_json::from_str::<AiProvider>("\"openai\"").unwrap(),
            AiProvider::OpenAi
        );
        assert_eq!(
            serde_json::from_str::<AiProvider>("\"deepseek\"").unwrap(),
            AiProvider::DeepSeek
        );
        assert_eq!(
            AiProvider::parse_loose("open_router"),
            Some(AiProvider::OpenRouter)
        );
        assert_eq!(
            AiProvider::parse_loose("OpenRouter"),
            Some(AiProvider::OpenRouter)
        );
        assert_eq!(
            AiProvider::parse_loose("deep_seek"),
            Some(AiProvider::DeepSeek)
        );
    }

    #[test]
    fn ai_config_normalize_replaces_nan_temperature() {
        let mut cfg = AiConfig {
            temperature: f32::NAN,
            ..AiConfig::default()
        };
        cfg.normalize();
        assert!(cfg.temperature.is_finite());
        assert!((cfg.temperature - 0.2).abs() < f32::EPSILON);
    }
}
