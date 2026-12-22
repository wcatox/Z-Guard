use std::path::Path;

use serde::{Deserialize, Serialize};

use super::ai::AiConfig;
use super::{
    default_routing_mode, default_smart_dns_mode, default_stream_a_args, default_true,
    write_private_atomic, LinkError,
};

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
        write_private_atomic(path.as_ref(), &bytes).map_err(|e| LinkError::Io(e.to_string()))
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

#[cfg(test)]
mod tests {
    use super::super::ai::{AiPrompts, AiProvider};
    use super::super::DEFAULT_STREAM_A_ARGS;
    use super::*;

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
