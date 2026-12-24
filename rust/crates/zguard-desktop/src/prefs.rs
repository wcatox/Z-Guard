//! Persistent desktop UI and behavior preferences (`ui-prefs.json`).

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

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
    pub warp_endpoint_override: String,
    pub warp_routing_mode: String,
    pub warp_dns: String,
    pub warp_smart_dns_enabled: bool,
    pub warp_smart_dns: String,
    pub warp_mtu: u16,
    pub warp_use_reserved: bool,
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
            warp_endpoint_override: String::new(),
            warp_routing_mode: "full".to_string(),
            warp_dns: "1.1.1.1".to_string(),
            warp_smart_dns_enabled: true,
            warp_smart_dns: "dns.comss.one".to_string(),
            warp_mtu: 1280,
            warp_use_reserved: true,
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
            let _ = write_private_atomic(path, json.as_bytes());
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
        if !ai_config_has_credentials(synced) {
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
        if !self.ui_scale.is_finite() {
            self.ui_scale = 1.0;
        }
        self.ui_scale = self.ui_scale.clamp(0.85, 1.35);
        self.font_offset = self.font_offset.clamp(-2, 6);
        if self.font_family != "mono" {
            self.font_family = "sans".to_string();
        }
        self.ai_config.normalize();
        self.warp_endpoint_override = self.warp_endpoint_override.trim().to_string();
        if self.warp_routing_mode != "electrovelik" {
            self.warp_routing_mode = "full".to_string();
        }
        let dns_trim = self.warp_dns.trim();
        if dns_trim.parse::<std::net::Ipv4Addr>().is_err() {
            self.warp_dns = "1.1.1.1".to_string();
        } else if dns_trim != self.warp_dns {
            self.warp_dns = dns_trim.to_string();
        }
        self.warp_smart_dns = self.warp_smart_dns.trim().to_string();
        if self.warp_smart_dns.is_empty() {
            self.warp_smart_dns = "dns.comss.one".to_string();
        }
        self.warp_mtu = match self.warp_mtu {
            1360 => 1360,
            1420 => 1420,
            _ => 1280,
        };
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

pub(crate) fn is_loopback_base_url(url: &str) -> bool {
    let trimmed = url.trim();
    let Some(rest) = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
    else {
        return false;
    };
    let authority = rest
        .split('/')
        .next()
        .unwrap_or("")
        .split('?')
        .next()
        .unwrap_or("")
        .split('#')
        .next()
        .unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or("");
    let host = if let Some(after) = host_port.strip_prefix('[') {
        after.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

pub(crate) fn ai_config_has_credentials(cfg: &AiConfig) -> bool {
    !cfg.api_key.trim().is_empty()
        || (cfg.provider == zguard_proto::AiProvider::Custom && is_loopback_base_url(&cfg.base_url))
}

pub(crate) fn write_private_atomic(path: &Path, body: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("ui-prefs.json");
    let tmp = path.with_file_name(format!(".{file_name}.tmp.{pid}.{seq}"));

    let write_res = (|| -> std::io::Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(body)?;
        f.flush()?;
        f.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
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

    #[test]
    fn normalize_replaces_non_finite_ui_scale() {
        for bad in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            let mut prefs = UiPrefs {
                ui_scale: bad,
                ..Default::default()
            };
            prefs.normalize();
            assert_eq!(prefs.ui_scale, 1.0);
        }
    }

    #[test]
    fn custom_loopback_allows_empty_api_key() {
        let local_ollama = AiConfig {
            provider: zguard_proto::AiProvider::Custom,
            base_url: "http://127.0.0.1:11434/v1".into(),
            api_key: String::new(),
            ..Default::default()
        };
        assert!(ai_config_has_credentials(&local_ollama));

        let local_v6 = AiConfig {
            provider: zguard_proto::AiProvider::Custom,
            base_url: "http://[::1]:1234/v1".into(),
            api_key: String::new(),
            ..Default::default()
        };
        assert!(ai_config_has_credentials(&local_v6));

        let remote_custom = AiConfig {
            provider: zguard_proto::AiProvider::Custom,
            base_url: "https://api.example.com/v1".into(),
            api_key: String::new(),
            ..Default::default()
        };
        assert!(!ai_config_has_credentials(&remote_custom));
    }
}
