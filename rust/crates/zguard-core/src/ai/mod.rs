//! Multi-provider AI engine for Z-Guard: Tail Resolver, DPI Trainer, Routing Assistant, Network Doctor.

mod agents;
mod filters;
mod http;
mod providers;
mod redact;
mod telemetry;

pub use agents::{
    diagnose_network, diagnose_network_strict, resolve_tail, resolve_tail_strict,
    suggest_dpi_candidates, suggest_dpi_candidates_strict, suggest_routing, suggest_routing_strict,
    suggest_routing_with_smart, AdapterInfo, DnsBindInfo, DpiCandidate, NetworkDiagSnapshot,
    NetworkDiagnosis, PingInfo, RoutingSuggestion, TailResolution,
};
pub use filters::{extract_json_payload, filter_safe_tail_domains};
pub use http::validate_ai_base_url;
pub use providers::{
    list_ai_models, list_ai_models_strict, test_ai_connection, test_ai_connection_strict,
};
pub use telemetry::{DpiFailureReason, DpiTelemetryEvent, DpiTelemetryLog};

#[cfg(test)]
mod tests {
    use zguard_proto::{AiConfig, AiPrompts, AiProvider};

    fn test_cfg() -> AiConfig {
        AiConfig {
            enabled: true,
            provider: AiProvider::OpenRouter,
            api_key: "test-key".into(),
            base_url: "https://openrouter.ai/api/v1".into(),
            model: "test-model".into(),
            temperature: 0.2,
            auto_resolve_tails: false,
            sync_with_panel: true,
            prompts: AiPrompts::default(),
        }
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
    fn ai_config_normalize_fills_defaults() {
        let mut cfg = AiConfig {
            enabled: true,
            provider: AiProvider::Gemini,
            api_key: "key".into(),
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
            ..test_cfg()
        };
        let redacted = cfg.redacted();
        assert_eq!(redacted.api_key, "sk-1****");
    }
}
