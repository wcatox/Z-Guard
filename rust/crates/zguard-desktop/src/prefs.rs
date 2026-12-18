//! Persistent desktop UI and behavior preferences (`ui-prefs.json`).

use std::path::Path;

use iced::Font;
use serde::{Deserialize, Serialize};
use zguard_proto::AiConfig;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct UiPrefs {
    pub sidebar_open: bool,
    pub ui_scale: f32,
    pub font_offset: i8,
    pub font_family: String,
    pub auto_connect: bool,
    pub start_minimized: bool,
    pub minimize_to_tray: bool,
    pub hide_profile_details: bool,
    pub hide_doh_notice: bool,
    pub use_vps_ai_sync: bool,
    pub ai_config: AiConfig,
}

impl Default for UiPrefs {
    fn default() -> Self {
        Self {
            sidebar_open: true,
            ui_scale: 1.0,
            font_offset: 0,
            font_family: "sans".to_string(),
            auto_connect: false,
            start_minimized: false,
            minimize_to_tray: true,
            hide_profile_details: false,
            hide_doh_notice: false,
            use_vps_ai_sync: false,
            ai_config: AiConfig::default(),
        }
    }
}

impl UiPrefs {
    pub fn load(path: &Path) -> Self {
        let Ok(raw) = std::fs::read_to_string(path) else {
            return Self::default();
        };
        let mut prefs: Self = serde_json::from_str(&raw).unwrap_or_default();
        prefs.normalize();
        prefs
    }

    pub fn save(&self, path: &Path) {
        if let Ok(json) = serde_json::to_string_pretty(self) {
            let _ = std::fs::write(path, json);
        }
    }

    /// Persist UI prefs and mirror the local AI config into `ai-config.json`
    /// only when VPS AI sync is disabled (so synced config is never clobbered).
    pub fn save_with_lists(&self, prefs_path: &Path, lists_dir: &Path) {
        self.save(prefs_path);
        if !self.use_vps_ai_sync {
            let mut cfg = self.ai_config.clone();
            cfg.normalize();
            let _ = zguard_core::save_ai_config(lists_dir, &cfg);
        }
    }

    /// Switch to local-only AI edits: stop applying VPS-synced AI config.
    pub fn set_ai_local(&mut self) {
        self.use_vps_ai_sync = false;
    }

    /// Whether a VPS-synced AI config should overwrite the local one.
    /// Returns `false` when sync is disabled or the synced key is empty;
    /// otherwise compares normalized configs (preserving local `enabled`).
    pub fn should_apply_vps_ai(&self, synced: &AiConfig) -> bool {
        if !self.use_vps_ai_sync {
            return false;
        }
        if synced.api_key.trim().is_empty() {
            return false;
        }
        let mut candidate = synced.clone();
        candidate.enabled = self.ai_config.enabled;
        candidate.normalize();
        let mut current = self.ai_config.clone();
        current.normalize();
        candidate != current
    }

    pub fn normalize(&mut self) {
        self.ui_scale = self.ui_scale.clamp(0.85, 1.35);
        self.font_offset = self.font_offset.clamp(-2, 6);
        if self.font_family != "mono" {
            self.font_family = "sans".to_string();
        }
        self.ai_config.normalize();
    }

    pub fn px(&self, base: f32) -> f32 {
        (base * self.ui_scale).round()
    }

    pub fn font(&self, base: f32) -> f32 {
        ((base + f32::from(self.font_offset)) * self.ui_scale).max(10.0)
    }

    pub fn ui_font(&self) -> Font {
        if self.font_family == "mono" {
            Font::MONOSPACE
        } else {
            Font::DEFAULT
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synced_with_model(model: &str) -> AiConfig {
        AiConfig {
            api_key: "sk-test".to_string(),
            model: model.to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn default_disables_vps_ai_sync() {
        assert!(!UiPrefs::default().use_vps_ai_sync);
    }

    #[test]
    fn should_apply_vps_ai_false_when_sync_off_or_key_empty() {
        let prefs = UiPrefs::default();
        assert!(!prefs.should_apply_vps_ai(&synced_with_model("qwen/qwen4-35b-a3b")));

        let prefs = UiPrefs {
            use_vps_ai_sync: true,
            ..Default::default()
        };
        assert!(!prefs.should_apply_vps_ai(&AiConfig::default()));
    }

    #[test]
    fn should_apply_vps_ai_true_when_model_differs() {
        let mut prefs = UiPrefs {
            use_vps_ai_sync: true,
            ..Default::default()
        };
        assert!(prefs.should_apply_vps_ai(&synced_with_model("qwen/qwen4-35b-a3b")));

        let mut same = synced_with_model("");
        same.normalize();
        prefs.ai_config = same.clone();
        assert!(!prefs.should_apply_vps_ai(&same));
    }

    #[test]
    fn set_ai_local_disables_sync() {
        let mut prefs = UiPrefs {
            use_vps_ai_sync: true,
            ..Default::default()
        };
        prefs.set_ai_local();
        assert!(!prefs.use_vps_ai_sync);
    }
}
