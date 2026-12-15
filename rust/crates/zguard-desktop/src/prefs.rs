//! Persistent desktop UI and behavior preferences (`ui-prefs.json`).

use std::path::Path;

use iced::Font;
use serde::{Deserialize, Serialize};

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

    pub fn normalize(&mut self) {
        self.ui_scale = self.ui_scale.clamp(0.85, 1.35);
        self.font_offset = self.font_offset.clamp(-2, 6);
        if self.font_family != "mono" {
            self.font_family = "sans".to_string();
        }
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
