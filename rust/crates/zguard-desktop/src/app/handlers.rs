use std::net::Ipv4Addr;
use std::path::Path;
#[cfg(windows)]
use std::path::PathBuf;
#[cfg(windows)]
use std::process::Command as ProcessCommand;
use std::time::{Duration, Instant, SystemTime};

use iced::widget::text_editor;
use iced::window::{self, Event as WindowEvent, Mode};
use iced::{Size, Task};
use tray_icon::menu::MenuEvent;
use zguard_dpi::{DpiStrategy, DPI_CONFIG_FILE};
use zguard_proto::{AiConfig, AiPrompts, AiProvider, AppConfig, CloudBundle, Profile};
use zguard_windows::list_running_processes;

use crate::backend::{
    ensure_dpi_config_file, extract_panel_port, BackendEvent, Command, EngineState,
};
use crate::icons;
use crate::prefs::{ai_config_has_credentials, write_private_atomic, UiPrefs};

use super::state::{
    CenterNotice, ConfigSubTab, EditorKind, LogSource, Message, Tab, AI_PROMPT_TABS, DPI_PRESETS,
    MIN_WIN_H, MIN_WIN_W, UPDATE_URL,
};
use super::App;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

impl App {
    pub(super) fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::Noop => Task::none(),
            Message::Frame(now) => {
                let dt = self
                    .last_anim_frame
                    .map(|prev| now.duration_since(prev).as_secs_f32().clamp(0.001, 0.05))
                    .unwrap_or(0.016);
                self.last_anim_frame = Some(now);

                let sidebar_speed = 1.0 - (-14.0 * dt).exp();
                let toast_speed = 1.0 - (-14.0 * dt).exp();
                let dpi_speed = 1.0 - (-if self.dpi_presets_open { 16.0 } else { 26.0 } * dt).exp();
                let sidebar_target = if self.prefs.sidebar_open { 1.0 } else { 0.0 };
                self.sidebar_anim = step_toward(self.sidebar_anim, sidebar_target, sidebar_speed);

                let toast_target = if self.toast.is_some() { 1.0 } else { 0.0 };
                self.toast_anim = step_toward(self.toast_anim, toast_target, toast_speed);

                let dpi_target = if self.dpi_presets_open { 1.0 } else { 0.0 };
                self.dpi_presets_anim = step_toward(self.dpi_presets_anim, dpi_target, dpi_speed);

                self.tab_anim = step_toward(self.tab_anim, 1.0, sidebar_speed);

                let seg_speed = 1.0 - (-16.0 * dt).exp();
                let routing_target = if self.config.routing_mode == "full" {
                    1.0
                } else {
                    0.0
                };
                let warp_target = if self.prefs.warp_routing_mode == "full" {
                    1.0
                } else {
                    0.0
                };
                let config_target = if self.config_sub == ConfigSubTab::DpiConfig {
                    1.0
                } else {
                    0.0
                };
                let log_target = match self.log_source {
                    LogSource::Service => 0.0,
                    LogSource::StreamA => 1.0,
                    LogSource::StreamB => 2.0,
                };
                self.routing_seg_anim =
                    step_toward(self.routing_seg_anim, routing_target, seg_speed);
                self.warp_seg_anim = step_toward(self.warp_seg_anim, warp_target, seg_speed);
                self.config_seg_anim = step_toward(self.config_seg_anim, config_target, seg_speed);
                self.log_seg_anim = step_toward(self.log_seg_anim, log_target, seg_speed);
                self.subtab_anim = step_toward(self.subtab_anim, 1.0, seg_speed);

                self.log_anim = step_toward(self.log_anim, 1.0, seg_speed);
                let menu_target = if self.app_menu_open { 1.0 } else { 0.0 };
                self.app_menu_anim = step_toward(self.app_menu_anim, menu_target, seg_speed);
                let modal_target = if self.import_open || self.proc_modal_open {
                    1.0
                } else {
                    0.0
                };
                self.modal_anim = step_toward(self.modal_anim, modal_target, seg_speed);

                if !self.is_animating() {
                    self.last_anim_frame = None;
                }
                Task::none()
            }
            Message::Tick => {
                let mut tasks = Vec::new();
                while let Some(ev) = self.backend.try_event() {
                    match ev {
                        BackendEvent::Status(status) => {
                            if matches!(
                                status.state,
                                EngineState::Disconnected | EngineState::Error(_)
                            ) && self.ai_dpi_running
                            {
                                self.ai_dpi_running = false;
                                self.ai_dpi_status = Some(("ИИ-тренер DPI отменён".into(), false));
                            }
                            if status.state != self.last_tray_state {
                                self.last_tray_state = status.state.clone();
                                if let Some(tray) = &self.tray {
                                    let _ =
                                        tray.set_icon(Some(icons::tray_icon_for(&status.state)));
                                }
                            }
                            let just_connected_warp = self.warp_active
                                && matches!(status.state, EngineState::Connected)
                                && !matches!(self.status.state, EngineState::Connected);
                            if just_connected_warp && !self.warp_trace_loading {
                                self.warp_trace_loading = true;
                                self.backend.send(Command::ProbeWarpTrace);
                            }
                            self.status = status;
                        }
                        BackendEvent::Notice(msg) => self.toast(msg),
                        BackendEvent::AutoListUpdated(text) => {
                            if !self.dirty_editors.contains(&EditorKind::Auto) {
                                self.auto = editor_content(&text);
                                self.auto_count_cache = clean_lines(&text).len();
                            }
                        }
                        BackendEvent::AutoListCleared => {
                            self.push_cloud_if_enabled();
                        }
                        BackendEvent::AppAutoAdded(exe) => {
                            let exe = exe.trim().to_ascii_lowercase();
                            if !exe.is_empty()
                                && !self
                                    .config
                                    .apps
                                    .iter()
                                    .any(|a| a.eq_ignore_ascii_case(&exe))
                            {
                                self.config.apps.push(exe.clone());
                                self.config.apps.sort();
                                self.config.apps.dedup();
                                self.save_config();
                                if !self.dirty_editors.contains(&EditorKind::Apps) {
                                    self.apps = editor_content(&self.config.apps.join("\n"));
                                }
                            }
                            if !exe.is_empty() {
                                self.toast(format!(
                                    "{exe} заблокирован — добавлен в Приложения (.exe)"
                                ));
                            }
                        }
                        BackendEvent::ListsSynced => {
                            let prev_stream_a = self.config.stream_a_args.clone();
                            self.reload_editors_from_disk();
                            self.auto_count_cache = clean_lines(&self.auto.text()).len();
                            if self.config.stream_a_args != prev_stream_a {
                                self.save_config();
                            }
                            self.backend.send(Command::ReloadRules);
                            if sync_ai_prefs_from_vps(&mut self.prefs, &self.dir) {
                                self.save_prefs();
                                self.ai_prompt_editors =
                                    ai_prompt_editors_from(&self.prefs.ai_config);
                                self.ai_models.clear();
                                self.ai_models_error = None;
                                self.backend.send(Command::UpdateAiConfig {
                                    config: self.prefs.ai_config.clone(),
                                    use_vps_ai_sync: self.prefs.use_vps_ai_sync,
                                });
                            }
                        }
                        BackendEvent::AiTestResult(result) => {
                            self.ai_test_running = false;
                            match result {
                                Ok(reply) => {
                                    self.ai_test_result =
                                        Some((format!("Соединение OK: {reply}"), true));
                                    self.toast(format!("ИИ: соединение OK ({reply})"));
                                }
                                Err(error) => {
                                    self.ai_test_result = Some((error.clone(), false));
                                    self.toast(format!("ИИ: {error}"));
                                }
                            }
                        }
                        BackendEvent::AiModelsLoaded(result) => {
                            self.ai_models_loading = false;
                            match result {
                                Ok(models) => {
                                    let count = models.len();
                                    self.ai_models = models;
                                    self.ai_models_error = None;
                                    self.toast(format!("ИИ: доступно моделей — {count}"));
                                }
                                Err(error) => {
                                    self.ai_models.clear();
                                    self.ai_models_error = Some(error.clone());
                                    self.toast(format!("ИИ модели: {error}"));
                                }
                            }
                        }
                        BackendEvent::AiTailResult { manual, result } => {
                            if manual {
                                self.ai_tail_pending = false;
                                match result {
                                    Ok(res) => {
                                        self.ai_tail_status = Some((
                                            format!(
                                                "Вердикт: {} · доменов: {} (безопасных: {})",
                                                res.verdict,
                                                res.dependencies.len(),
                                                res.safe_dependencies.len()
                                            ),
                                            true,
                                        ));
                                        self.ai_tail_preview = Some(res);
                                    }
                                    Err(error) => {
                                        self.ai_tail_status = Some((error.clone(), false));
                                        self.toast(format!("ИИ хвосты: {error}"));
                                    }
                                }
                            } else {
                                match result {
                                    Ok(res) => {
                                        if !self.ai_tail_pending {
                                            self.ai_tail_status = Some((
                                                format!(
                                                    "Авто: {} → {} (+{} доменов)",
                                                    res.service,
                                                    res.verdict,
                                                    res.safe_dependencies.len()
                                                ),
                                                true,
                                            ));
                                        }
                                    }
                                    Err(error) => {
                                        self.toast(format!("ИИ авто-хвост: {error}"));
                                    }
                                }
                            }
                        }
                        BackendEvent::AiDpiResult(result) => {
                            self.ai_dpi_running = false;
                            match result {
                                Ok(msg) => {
                                    let dpi_text = ensure_dpi_config_file(&self.dir);
                                    self.dpi_editor = editor_content(&dpi_text);
                                    self.dpi_parse_cache =
                                        DpiStrategy::parse(&dpi_text).map(|s| s.summary());
                                    self.config.stream_a_args = dpi_text;
                                    self.save_config();
                                    self.ai_dpi_status = Some((msg.clone(), true));
                                    self.toast(msg);
                                }
                                Err(error) => {
                                    self.ai_dpi_status = Some((error.clone(), false));
                                    self.toast(format!("ИИ-тренер DPI: {error}"));
                                }
                            }
                        }
                        BackendEvent::AiRoutingPreview(result) => {
                            self.ai_routing_pending = false;
                            match result {
                                Ok(suggestion) => {
                                    let summary = format!(
                                        "VPN +{} · Direct +{} · Smart +{} · Apps +{}/-{}",
                                        suggestion.vpn_add.len(),
                                        suggestion.direct_add.len(),
                                        suggestion.smart_add.len(),
                                        suggestion.apps_add.len(),
                                        suggestion.apps_remove.len()
                                    );
                                    self.ai_routing_status = Some((summary, true));
                                    self.ai_routing_preview = Some(suggestion);
                                }
                                Err(error) => {
                                    self.ai_routing_preview = None;
                                    self.ai_routing_status = Some((error.clone(), false));
                                    self.toast(format!("ИИ маршруты: {error}"));
                                }
                            }
                        }
                        BackendEvent::AiDiagResult(result) => {
                            self.ai_diag_running = false;
                            match &result {
                                Ok(diag) => self.toast(format!(
                                    "ИИ-доктор: {} — {}",
                                    diag.severity, diag.summary
                                )),
                                Err(error) => self.toast(format!("ИИ-доктор: {error}")),
                            }
                            self.ai_diag_result = Some(result);
                        }
                        BackendEvent::AiListsApplied => {
                            self.reload_editors_from_disk_quiet();
                            self.auto_count_cache = clean_lines(&self.auto.text()).len();
                            self.toast("Списки обновлены ИИ");
                        }
                        BackendEvent::WarpProfileUpdated(profile) => {
                            self.warp_profile = Some(*profile);
                            self.warp_busy = false;
                            self.warp_error = None;
                            self.toast("Профиль WARP обновлён");
                        }
                        BackendEvent::WarpError(err) => {
                            self.warp_busy = false;
                            self.warp_error = Some(err.clone());
                            self.toast(err);
                        }
                        BackendEvent::WarpScanResults(res) => {
                            self.warp_scanning = false;
                            match res {
                                Ok(results) if !results.is_empty() => {
                                    let best = results[0].clone();
                                    self.prefs.warp_endpoint_override = best.endpoint.clone();
                                    self.save_prefs_preserve_inputs();
                                    self.warp_scan_results = results;
                                    self.warp_error = None;
                                    self.toast(format!(
                                        "Лучший WARP: {} ({} мс)",
                                        best.endpoint, best.rtt_ms
                                    ));
                                    if self.warp_active
                                        && matches!(self.status.state, EngineState::Connected)
                                    {
                                        self.connect_warp();
                                    }
                                }
                                Ok(_) => {
                                    self.warp_scan_results.clear();
                                    self.toast("Ни один эндпоинт WARP не ответил");
                                }
                                Err(err) => {
                                    self.warp_error = Some(format!("Проверка WARP: {err}"));
                                    self.toast(format!("Проверка WARP: {err}"));
                                }
                            }
                        }
                        BackendEvent::WarpTraceUpdated(res) => {
                            self.warp_trace_loading = false;
                            match res {
                                Ok(info) => {
                                    self.warp_trace_info = Some(info);
                                }
                                Err(err) => {
                                    self.toast(format!("Trace WARP: {err}"));
                                }
                            }
                        }
                        BackendEvent::WarpSpeedUpdated(res) => {
                            self.warp_speed_loading = false;
                            match res {
                                Ok((mbps, ttfb_ms)) => {
                                    self.warp_speed_mbps = Some((mbps, ttfb_ms));
                                    self.toast(format!(
                                        "Скорость WARP: {mbps:.1} Мбит/с (TTFB {ttfb_ms} мс)"
                                    ));
                                }
                                Err(err) => {
                                    self.toast(format!("Тест скорости: {err}"));
                                }
                            }
                        }
                    }
                }

                if self.tab == Tab::Config && self.config_sub == ConfigSubTab::ProfileAndLogs {
                    self.refresh_logs_cache();
                }

                self.flush_dirty_if_due();

                if self
                    .toast
                    .as_ref()
                    .is_some_and(|(_, at)| at.elapsed() > Duration::from_secs(4))
                {
                    self.toast = None;
                    self.last_anim_frame = Some(Instant::now());
                }

                let now_wall = SystemTime::now();
                let now_mono = Instant::now();
                let mono_secs = now_mono.duration_since(self.last_mono).as_secs();
                let wall_secs = now_wall
                    .duration_since(self.last_wall)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                self.last_wall = now_wall;
                self.last_mono = now_mono;
                if (wall_secs > mono_secs.saturating_add(8) || mono_secs > 15)
                    && !self.window_hidden
                {
                    if let Some(id) = self.window_id {
                        tasks.push(
                            window::is_minimized(id)
                                .map(move |min| Message::ResolveWindowState(id, min)),
                        );
                    }
                }

                let mut tray_msgs = Vec::new();
                if let Some(ids) = &self.tray_ids {
                    while let Ok(event) = MenuEvent::receiver().try_recv() {
                        let id = event.id();
                        if id == &ids.show {
                            tray_msgs.push(Message::TrayShow);
                        } else if id == &ids.connect {
                            tray_msgs.push(Message::TrayConnect);
                        } else if id == &ids.disconnect {
                            tray_msgs.push(Message::TrayDisconnect);
                        } else if id == &ids.quit {
                            tray_msgs.push(Message::TrayQuit);
                        }
                    }
                }
                for m in tray_msgs {
                    tasks.push(self.update(m));
                }
                Task::batch(tasks)
            }
            Message::WindowEvent(id, ev) => {
                self.window_id = Some(id);
                match ev {
                    WindowEvent::CloseRequested => self.update(Message::CloseWindow),
                    WindowEvent::Resized(size) => {
                        if size.width >= MIN_WIN_W - 20.0 && size.height >= MIN_WIN_H - 20.0 {
                            self.window_size = size;
                            if !self.is_maximized {
                                self.last_good_size = size;
                            }
                            self.is_minimized = false;
                            Task::none()
                        } else if size.width > 0.0 && size.height > 0.0 && !self.is_minimized {
                            let allow = self
                                .last_resize_fix
                                .is_none_or(|t| t.elapsed() > Duration::from_millis(300));
                            if allow {
                                self.last_resize_fix = Some(Instant::now());
                                window::is_minimized(id)
                                    .map(move |min| Message::ResolveWindowState(id, min))
                            } else {
                                Task::none()
                            }
                        } else {
                            Task::none()
                        }
                    }
                    WindowEvent::Focused | WindowEvent::Rescaled(_) => {
                        if !self.is_minimized {
                            window::is_minimized(id)
                                .map(move |min| Message::ResolveWindowState(id, min))
                        } else {
                            Task::none()
                        }
                    }
                    _ => Task::none(),
                }
            }
            Message::ResolveWindowState(id, min) => {
                if self.window_hidden {
                    return Task::none();
                }
                if min == Some(true) {
                    self.is_minimized = true;
                    Task::none()
                } else {
                    self.is_minimized = false;
                    window::size(id).map(move |sz| Message::HealCollapsedWindow(id, sz))
                }
            }
            Message::HealCollapsedWindow(id, sz) => {
                if self.window_hidden {
                    return Task::none();
                }
                if sz.width < MIN_WIN_W - 20.0 || sz.height < MIN_WIN_H - 20.0 {
                    let target = Size::new(
                        self.last_good_size.width.max(960.0),
                        self.last_good_size.height.max(660.0),
                    );
                    self.window_size = target;
                    self.is_maximized = false;
                    self.logs.log("[UI] восстановлена геометрия окна после сна");
                    self.window_hidden = false;
                    Task::batch([
                        window::set_mode(id, Mode::Windowed),
                        window::resize(id, target),
                    ])
                } else {
                    self.window_size = sz;
                    Task::none()
                }
            }
            Message::WindowId(id) => {
                if let Some(wid) = id {
                    self.window_id = Some(wid);
                    if self.prefs.start_minimized && self.tray.is_some() {
                        self.window_hidden = true;
                        return window::set_mode(wid, Mode::Hidden);
                    }
                }
                Task::none()
            }
            Message::DragWindow => match self.window_id {
                Some(id) if !self.is_maximized => window::drag(id),
                _ => Task::none(),
            },
            Message::ResizeWindow(dir) => match self.window_id {
                Some(id) if !self.is_maximized => window::drag_resize(id, dir),
                _ => Task::none(),
            },
            Message::MinimizeWindow => {
                self.is_minimized = true;
                match self.window_id {
                    Some(id) => window::minimize(id, true),
                    None => Task::none(),
                }
            }
            Message::ToggleMaximize => match self.window_id {
                Some(id) => {
                    self.is_maximized = !self.is_maximized;
                    window::toggle_maximize(id)
                }
                None => Task::none(),
            },
            Message::CloseWindow => {
                if self.prefs.minimize_to_tray && self.tray.is_some() {
                    if let Some(id) = self.window_id {
                        self.toast("Свёрнуто в трей");
                        self.window_hidden = true;
                        return window::set_mode(id, Mode::Hidden);
                    }
                    Task::none()
                } else {
                    self.update(Message::TrayQuit)
                }
            }
            Message::ToggleSidebar => {
                self.prefs.sidebar_open = !self.prefs.sidebar_open;
                self.save_prefs();
                self.last_anim_frame = Some(Instant::now());
                Task::none()
            }
            Message::Tab(tab) => {
                self.navigate_tab(tab, true);
                Task::none()
            }
            Message::NavBack => {
                if self.tab_history_idx > 0 {
                    self.tab_history_idx -= 1;
                    let tab = self.tab_history[self.tab_history_idx];
                    self.navigate_tab(tab, false);
                }
                Task::none()
            }
            Message::NavForward => {
                if self.tab_history_idx + 1 < self.tab_history.len() {
                    self.tab_history_idx += 1;
                    let tab = self.tab_history[self.tab_history_idx];
                    self.navigate_tab(tab, false);
                }
                Task::none()
            }
            Message::ConfigSubTab(sub) => {
                if self.config_sub != sub {
                    self.subtab_dir = if sub == ConfigSubTab::DpiConfig {
                        1.0
                    } else {
                        -1.0
                    };
                    self.config_sub = sub;
                    self.subtab_anim = 0.0;
                    self.last_anim_frame = Some(Instant::now());
                    if sub == ConfigSubTab::ProfileAndLogs {
                        self.refresh_logs_cache();
                    }
                }
                self.dpi_presets_open = false;
                Task::none()
            }
            Message::LogSource(src) => {
                if self.log_source != src {
                    self.log_dir = if log_source_index(src) >= log_source_index(self.log_source) {
                        1.0
                    } else {
                        -1.0
                    };
                    self.log_source = src;
                    self.log_anim = 0.0;
                    self.last_anim_frame = Some(Instant::now());
                    if self.tab == Tab::Config && self.config_sub == ConfigSubTab::ProfileAndLogs {
                        self.refresh_logs_cache();
                    }
                }
                Task::none()
            }
            Message::CopyLogs => {
                let text = self.logs_cache_text.clone();
                self.toast("Журнал скопирован");
                iced::clipboard::write(text)
            }
            Message::ClearLogs => {
                self.logs.clear();
                self.logs_cache_text = "Записей пока нет".to_string();
                self.logs_cache_len = 0;
                self.logs_cache_first_line = String::new();
                self.logs_cache_last_line = String::new();
                self.toast("Журнал очищен");
                Task::none()
            }
            Message::ModeChanged(mode) => {
                self.config.routing_mode = if mode == "Полная" {
                    "full".into()
                } else {
                    "electrovelik".into()
                };
                self.save_config();
                self.backend
                    .send(Command::UpdateConfig(self.config.clone()));
                self.last_anim_frame = Some(Instant::now());
                self.toast("Режим маршрутизации обновлён");
                Task::none()
            }
            Message::SmartModeChanged(mode) => {
                self.config.smart_dns_mode = if mode == "Весь трафик" {
                    "all".into()
                } else {
                    "list".into()
                };
                self.save_config();
                self.backend
                    .send(Command::UpdateConfig(self.config.clone()));
                self.toast("Режим Smart DNS обновлён");
                Task::none()
            }
            Message::CloudSync(value) => {
                self.config.cloud_sync = value;
                self.save_config();
                self.backend
                    .send(Command::UpdateConfig(self.config.clone()));
                Task::none()
            }
            Message::SmartDnsChanged(value) => {
                self.smart_dns = value.clone();
                self.config.smart_dns = value;
                self.config_dirty_at = Some(Instant::now());
                Task::none()
            }
            Message::SmartPreset(preset) => {
                self.smart_dns = preset.clone();
                self.config.smart_dns = preset;
                self.save_config();
                self.backend
                    .send(Command::UpdateConfig(self.config.clone()));
                self.toast("Smart DNS обновлён");
                Task::none()
            }
            Message::CheckSmartDns => {
                self.toast("Проверка Smart DNS…");
                self.backend
                    .send(Command::ProbeSmartDns(self.smart_dns.clone()));
                Task::none()
            }
            Message::CheckYoutube => {
                self.toast("Проверка YouTube…");
                self.backend.send(Command::ProbeYoutube);
                Task::none()
            }
            Message::AiEnabled(value) => {
                self.prefs.ai_config.enabled = value;
                self.update_ai_prefs();
                self.toast(if value {
                    "ИИ-агент включён"
                } else {
                    "ИИ-агент выключен"
                });
                Task::none()
            }
            Message::AiUseVpsSync(value) => {
                self.prefs.use_vps_ai_sync = value;
                if value {
                    if let Ok(mut synced) = zguard_core::load_ai_config(&self.dir) {
                        if ai_config_has_credentials(&synced) {
                            let enabled = self.prefs.ai_config.enabled;
                            synced.normalize();
                            synced.enabled = enabled;
                            self.prefs.ai_config = synced;
                            self.ai_prompt_editors = ai_prompt_editors_from(&self.prefs.ai_config);
                            self.ai_models.clear();
                            self.ai_models_error = None;
                        }
                    }
                }
                self.update_ai_prefs();
                self.toast(if value {
                    "ИИ: настройки и ключ берутся с VPS (/sub)"
                } else {
                    "ИИ: используются локальные настройки"
                });
                Task::none()
            }
            Message::AiAutoResolveTails(value) => {
                self.prefs.set_ai_local();
                self.prefs.ai_config.auto_resolve_tails = value;
                self.update_ai_prefs();
                self.toast(if value {
                    "ИИ: автоподбор хвостов включён"
                } else {
                    "ИИ: автоподбор хвостов выключен"
                });
                Task::none()
            }
            Message::AiProviderPicked(name) => {
                if let Some(provider) = AiProvider::all()
                    .iter()
                    .copied()
                    .find(|provider| provider.display_name() == name)
                {
                    let was_vps = self.prefs.use_vps_ai_sync;
                    let provider_changed = self.prefs.ai_config.provider != provider;
                    let cleared_key = provider_changed && !self.prefs.ai_config.api_key.is_empty();
                    self.prefs.set_ai_local();
                    self.prefs.ai_config.provider = provider;
                    if provider_changed {
                        self.prefs.ai_config.api_key.clear();
                    }
                    self.prefs.ai_config.base_url = provider.default_base_url().to_string();
                    self.prefs.ai_config.model = provider.default_model().to_string();
                    self.ai_models.clear();
                    self.ai_models_error = None;
                    self.update_ai_prefs();
                    self.toast(if was_vps {
                        format!(
                            "Провайдер ИИ: {} (переключено в локальный режим{})",
                            provider.display_name(),
                            if cleared_key {
                                ", ключ сброшен"
                            } else {
                                ""
                            }
                        )
                    } else if cleared_key {
                        format!("Провайдер ИИ: {} (ключ сброшен)", provider.display_name())
                    } else {
                        format!("Провайдер ИИ: {}", provider.display_name())
                    });
                }
                Task::none()
            }
            Message::AiApiKeyChanged(value) => {
                self.prefs.set_ai_local();
                self.prefs.ai_config.api_key = value;
                self.mark_ai_prefs_dirty();
                Task::none()
            }
            Message::AiBaseUrlChanged(value) => {
                self.prefs.set_ai_local();
                self.prefs.ai_config.base_url = value;
                self.mark_ai_prefs_dirty();
                Task::none()
            }
            Message::AiModelChanged(value) => {
                self.prefs.set_ai_local();
                self.prefs.ai_config.model = value;
                self.mark_ai_prefs_dirty();
                Task::none()
            }
            Message::AiModelPicked(value) => {
                self.prefs.set_ai_local();
                self.prefs.ai_config.model = value;
                self.update_ai_prefs();
                Task::none()
            }
            Message::AiFetchModels => {
                if self.ai_models_loading {
                    return Task::none();
                }
                if self.prefs_dirty_at.is_some() {
                    self.save_prefs_preserve_inputs();
                }
                self.ai_models_loading = true;
                self.ai_models_error = None;
                self.backend
                    .send(Command::AiFetchModels(self.prefs.ai_config.clone()));
                self.toast("Запрос списка моделей ИИ…");
                Task::none()
            }
            Message::AiTest => {
                if self.ai_test_running {
                    return Task::none();
                }
                if self.prefs_dirty_at.is_some() {
                    self.save_prefs_preserve_inputs();
                }
                self.ai_test_running = true;
                self.ai_test_result = Some(("Проверка соединения…".into(), true));
                self.backend
                    .send(Command::AiTest(self.prefs.ai_config.clone()));
                Task::none()
            }
            Message::AiPromptTab(index) => {
                if index < AI_PROMPT_TABS.len() {
                    self.ai_prompt_tab = index;
                }
                Task::none()
            }
            Message::AiPromptEditor(index, action) => {
                if index < self.ai_prompt_editors.len() {
                    let is_edit = action.is_edit();
                    self.ai_prompt_editors[index].perform(action);
                    if is_edit {
                        self.prefs.set_ai_local();
                        let text = self.ai_prompt_editors[index].text();
                        *ai_prompt_mut(&mut self.prefs.ai_config, index) = text;
                        self.mark_ai_prefs_dirty();
                    }
                }
                Task::none()
            }
            Message::AiResetPrompts => {
                self.prefs.set_ai_local();
                self.prefs.ai_config.prompts = AiPrompts::default();
                self.prefs.ai_config.normalize();
                self.ai_prompt_editors = ai_prompt_editors_from(&self.prefs.ai_config);
                self.update_ai_prefs();
                self.toast("Промпты ИИ сброшены по умолчанию");
                Task::none()
            }
            Message::AiTailInputChanged(value) => {
                self.ai_tail_input = value;
                Task::none()
            }
            Message::AiTailResolve => {
                if self.ai_tail_pending {
                    return Task::none();
                }
                let text = self.ai_tail_input.trim().to_string();
                if text.is_empty() {
                    self.toast("Введите домен или запрос для ИИ-хвостов");
                    return Task::none();
                }
                self.ai_tail_pending = true;
                self.ai_tail_preview = None;
                self.ai_tail_status = Some(("Анализ хвоста сервиса…".into(), true));
                self.backend.send(Command::AiResolveTail(text));
                Task::none()
            }
            Message::AiApplyTailPreview => {
                if let Some(preview) = self.ai_tail_preview.take() {
                    self.ai_tail_status = Some(("Применение хвоста…".into(), true));
                    self.backend.send(Command::AiApplyTail(preview));
                }
                Task::none()
            }
            Message::AiDismissTailPreview => {
                self.ai_tail_preview = None;
                self.ai_tail_status = None;
                Task::none()
            }
            Message::AiRoutingInputChanged(value) => {
                self.ai_routing_input = value;
                Task::none()
            }
            Message::AiRoutingSuggest => {
                if self.ai_routing_pending {
                    return Task::none();
                }
                let text = self.ai_routing_input.trim().to_string();
                if text.is_empty() {
                    self.toast("Опишите задачу для ИИ-помощника");
                    return Task::none();
                }
                self.ai_routing_pending = true;
                self.ai_routing_preview = None;
                self.ai_routing_status = Some(("Подбор маршрутов…".into(), true));
                self.backend.send(Command::AiSuggestRouting(text));
                Task::none()
            }
            Message::AiRepairService => {
                if self.ai_routing_pending {
                    return Task::none();
                }
                let text = if self.ai_routing_input.trim().is_empty() {
                    "Проверь доступность YouTube, Discord и Telegram и предложи исправление маршрутизации".to_string()
                } else {
                    format!(
                        "Починить доступ к сервису: {}",
                        self.ai_routing_input.trim()
                    )
                };
                self.ai_routing_pending = true;
                self.ai_routing_preview = None;
                self.ai_routing_status = Some(("Диагностика и подбор исправления…".into(), true));
                self.backend.send(Command::AiSuggestRouting(text));
                Task::none()
            }
            Message::AiApplyRoutingPreview => {
                if let Some(preview) = self.ai_routing_preview.take() {
                    self.ai_routing_status = Some(("Применение маршрутов…".into(), true));
                    self.backend.send(Command::AiApplyRouting(preview));
                }
                Task::none()
            }
            Message::AiDismissRoutingPreview => {
                self.ai_routing_preview = None;
                self.ai_routing_status = None;
                Task::none()
            }
            Message::AiTrainDpi => {
                if self.ai_dpi_running {
                    return Task::none();
                }
                self.ai_dpi_running = true;
                self.ai_dpi_status = Some((
                    "ИИ анализирует телеметрию и тестирует стратегии DPI…".into(),
                    true,
                ));
                self.backend.send(Command::AiTrainDpi);
                self.toast("ИИ-тренер DPI запущен");
                Task::none()
            }
            Message::AiDiagnose => {
                if self.ai_diag_running {
                    return Task::none();
                }
                self.ai_diag_running = true;
                self.ai_diag_result = None;
                self.backend.send(Command::AiDiagnose);
                self.toast("ИИ-доктор сети собирает диагностику…");
                Task::none()
            }
            Message::Editor(kind, action) => {
                let is_edit = action.is_edit();
                self.editor_mut(kind).perform(action);
                if is_edit {
                    self.dirty_editors.insert(kind);
                    if kind == EditorKind::Dpi {
                        let raw = self.dpi_editor.text();
                        self.dpi_parse_cache = DpiStrategy::parse(&raw).map(|s| s.summary());
                    } else if kind == EditorKind::Auto {
                        self.auto_count_cache = clean_lines(&self.auto.text()).len();
                    }
                }
                Task::none()
            }
            Message::SaveRules => {
                if !self.save_rules() {
                    return Task::none();
                }
                self.auto_count_cache = clean_lines(&self.auto.text()).len();
                self.backend.send(Command::ReloadRules);
                self.backend
                    .send(Command::UpdateConfig(self.config.clone()));
                self.push_cloud_if_enabled();
                Task::none()
            }
            Message::ClearAutoList => {
                self.dirty_editors.remove(&EditorKind::Auto);
                self.auto = editor_content("");
                self.auto_count_cache = 0;
                self.backend.send(Command::ClearAutoList);
                Task::none()
            }
            Message::OpenProcessPicker => {
                self.proc_selected = clean_lines(&self.apps.text())
                    .into_iter()
                    .map(|s| s.to_ascii_lowercase())
                    .collect();
                self.proc_search.clear();
                self.proc_modal_open = true;
                self.last_anim_frame = Some(Instant::now());
                Task::perform(
                    async {
                        tokio::task::spawn_blocking(list_running_processes)
                            .await
                            .unwrap_or_default()
                    },
                    Message::ProcessesLoaded,
                )
            }
            Message::RefreshProcessPicker => Task::perform(
                async {
                    tokio::task::spawn_blocking(list_running_processes)
                        .await
                        .unwrap_or_default()
                },
                Message::ProcessesLoaded,
            ),
            Message::ProcessesLoaded(list) => {
                self.proc_list = list;
                Task::none()
            }
            Message::ProcessSearchChanged(q) => {
                self.proc_search = q;
                Task::none()
            }
            Message::ProcessToggle(name, checked) => {
                let lower = name.to_ascii_lowercase();
                if checked {
                    self.proc_selected.insert(lower);
                } else {
                    self.proc_selected.remove(&lower);
                }
                Task::none()
            }
            Message::ApplyProcessPicker => {
                let mut sorted: Vec<String> = self.proc_selected.iter().cloned().collect();
                sorted.sort();
                self.apps = editor_content(&sorted.join("\n"));
                self.dirty_editors.remove(&EditorKind::Apps);
                self.config.apps = sorted;
                self.save_config();
                self.backend
                    .send(Command::UpdateConfig(self.config.clone()));
                self.push_cloud_if_enabled();
                self.proc_modal_open = false;
                self.toast(format!("Выбрано процессов: {}", self.config.apps.len()));
                Task::none()
            }
            Message::CloseProcessPicker => {
                self.proc_modal_open = false;
                self.last_anim_frame = Some(Instant::now());
                Task::none()
            }
            Message::DpiPreset(index) => {
                if let Some((label, preset)) = DPI_PRESETS.get(index).copied() {
                    self.dpi_editor = editor_content(preset);
                    self.dirty_editors.insert(EditorKind::Dpi);
                    self.dpi_preset = index;
                    self.dpi_parse_cache = DpiStrategy::parse(preset).map(|s| s.summary());
                    self.toast(format!("Шаблон: {label}"));
                }
                self.dpi_presets_open = false;
                self.last_anim_frame = Some(Instant::now());
                Task::none()
            }
            Message::ToggleDpiPresets => {
                self.dpi_presets_open = !self.dpi_presets_open;
                self.last_anim_frame = Some(Instant::now());
                Task::none()
            }
            Message::PasteDpiConfig => iced::clipboard::read().map(Message::DpiClipboardLoaded),
            Message::DpiClipboardLoaded(maybe) => {
                match maybe {
                    Some(txt) if !txt.trim().is_empty() => {
                        self.dpi_editor = editor_content(&txt);
                        self.dirty_editors.insert(EditorKind::Dpi);
                        self.dpi_parse_cache = DpiStrategy::parse(&txt).map(|s| s.summary());
                        self.toast("Конфиг вставлен из буфера обмена");
                    }
                    _ => self.toast("Буфер обмена пуст"),
                }
                Task::none()
            }
            Message::CopyDpiConfig => {
                let txt = self.dpi_editor.text();
                self.toast("Конфиг скопирован");
                iced::clipboard::write(txt)
            }
            Message::SaveDpiConfig => {
                if self.ai_dpi_running {
                    self.toast("Дождитесь завершения ИИ-тренера DPI");
                    return Task::none();
                }
                let raw = self.dpi_editor.text();
                match DpiStrategy::parse(&raw) {
                    Ok(_) => {
                        if let Err(error) =
                            write_private_atomic(&self.dir.join(DPI_CONFIG_FILE), raw.as_bytes())
                        {
                            self.logs
                                .log(format!("[UI] ошибка записи dpi-config.lua: {error}"));
                            self.toast(format!("Ошибка сохранения конфига DPI: {error}"));
                            return Task::none();
                        }
                        self.config.stream_a_args = raw;
                        self.dirty_editors.remove(&EditorKind::Dpi);
                        self.save_config();
                        self.backend
                            .send(Command::UpdateConfig(self.config.clone()));
                        self.push_cloud_if_enabled();
                        self.toast("Конфиг DPI сохранён и применён");
                    }
                    Err(err) => {
                        self.toast(format!("Ошибка конфига: {err}"));
                    }
                }
                Task::none()
            }
            Message::Connect => {
                if !self.warp_active
                    && matches!(
                        self.status.state,
                        EngineState::Connected | EngineState::Connecting
                    )
                {
                    return Task::none();
                }
                self.flush_dirty_saves();
                if let Some(profile) = &self.profile {
                    self.warp_active = false;
                    self.warp_busy = false;
                    self.warp_error = None;
                    self.backend.send(Command::Connect {
                        profile: Box::new(profile.clone()),
                        config: self.config.clone(),
                    });
                    self.status.state = EngineState::Connecting;
                    self.toast("Подключение…");
                } else {
                    self.import_open = true;
                    self.toast("Сначала импортируйте zguard://");
                }
                Task::none()
            }
            Message::Disconnect => {
                if self.ai_dpi_running {
                    self.ai_dpi_running = false;
                    self.ai_dpi_status = Some(("ИИ-тренер DPI отменён".into(), false));
                }
                self.warp_active = false;
                self.warp_busy = false;
                self.warp_trace_info = None;
                self.warp_speed_mbps = None;
                self.backend.send(Command::Disconnect);
                Task::none()
            }
            Message::WarpToggle => {
                if self.warp_busy {
                    return Task::none();
                }
                let active_conn = self.warp_active
                    && matches!(
                        self.status.state,
                        EngineState::Connected | EngineState::Connecting
                    );
                if active_conn {
                    self.warp_active = false;
                    self.warp_error = None;
                    self.backend.send(Command::Disconnect);
                } else {
                    self.connect_warp();
                }
                Task::none()
            }
            Message::WarpRoutingMode(mode) => {
                let normalized = if mode == "electrovelik" {
                    "electrovelik"
                } else {
                    "full"
                };
                if self.prefs.warp_routing_mode != normalized {
                    self.prefs.warp_routing_mode = normalized.to_string();
                    self.last_anim_frame = Some(Instant::now());
                    self.save_prefs_preserve_inputs();
                    if self.warp_active && matches!(self.status.state, EngineState::Connected) {
                        self.connect_warp();
                    }
                }
                Task::none()
            }
            Message::WarpToggleAdvanced => {
                self.warp_advanced_open = !self.warp_advanced_open;
                Task::none()
            }
            Message::WarpEndpointChanged(val) => {
                self.prefs.warp_endpoint_override = val;
                self.prefs_dirty_at = Some(Instant::now());
                Task::none()
            }
            Message::WarpEndpointPreset(val) => {
                self.prefs.warp_endpoint_override = val;
                self.save_prefs_preserve_inputs();
                if self.warp_active && matches!(self.status.state, EngineState::Connected) {
                    self.connect_warp();
                }
                Task::none()
            }
            Message::WarpScanStart => {
                if self.warp_scanning || self.warp_busy {
                    return Task::none();
                }
                if let Some(profile) = self.warp_profile.clone() {
                    self.warp_scanning = true;
                    self.warp_error = None;
                    self.backend.send(Command::ScanWarp {
                        profile: Box::new(profile),
                        use_reserved: self.prefs.warp_use_reserved,
                    });
                    self.toast("Проверка эндпоинтов WARP…");
                } else {
                    self.toast("Сначала нажмите «Включить Easy», чтобы зарегистрировать WARP");
                }
                Task::none()
            }
            Message::WarpProbeTrace => {
                if self.warp_trace_loading
                    || !self.warp_active
                    || !matches!(self.status.state, EngineState::Connected)
                {
                    return Task::none();
                }
                self.warp_trace_loading = true;
                self.backend.send(Command::ProbeWarpTrace);
                Task::none()
            }
            Message::WarpProbeSpeed => {
                if self.warp_speed_loading
                    || !self.warp_active
                    || !matches!(self.status.state, EngineState::Connected)
                {
                    return Task::none();
                }
                self.warp_speed_loading = true;
                self.backend.send(Command::ProbeWarpSpeed);
                Task::none()
            }
            Message::WarpDnsChanged(val) => {
                self.prefs.warp_dns = val;
                self.prefs_dirty_at = Some(Instant::now());
                Task::none()
            }
            Message::WarpSmartDnsToggle(val) => {
                self.prefs.warp_smart_dns_enabled = val;
                self.save_prefs_preserve_inputs();
                if self.warp_active && matches!(self.status.state, EngineState::Connected) {
                    self.connect_warp();
                }
                Task::none()
            }
            Message::WarpSmartDnsChanged(val) => {
                self.prefs.warp_smart_dns = val;
                self.prefs_dirty_at = Some(Instant::now());
                Task::none()
            }
            Message::WarpSmartDnsPreset(val) => {
                self.prefs.warp_smart_dns = val;
                self.prefs.warp_smart_dns_enabled = true;
                self.save_prefs_preserve_inputs();
                if self.warp_active && matches!(self.status.state, EngineState::Connected) {
                    self.connect_warp();
                }
                Task::none()
            }
            Message::WarpMtuPicked(mtu) => {
                let normalized = match mtu {
                    1360 => 1360,
                    1420 => 1420,
                    _ => 1280,
                };
                if self.prefs.warp_mtu != normalized {
                    self.prefs.warp_mtu = normalized;
                    self.save_prefs_preserve_inputs();
                    if self.warp_active && matches!(self.status.state, EngineState::Connected) {
                        self.connect_warp();
                    }
                }
                Task::none()
            }
            Message::WarpUseReserved(val) => {
                self.prefs.warp_use_reserved = val;
                self.save_prefs_preserve_inputs();
                Task::none()
            }
            Message::WarpSaveSettings => {
                let raw_ep = self.prefs.warp_endpoint_override.trim().to_string();
                if !raw_ep.is_empty() {
                    match zguard_core::warp::normalize_warp_endpoint(&raw_ep) {
                        Ok(norm) => self.prefs.warp_endpoint_override = norm,
                        Err(err) => {
                            self.warp_error = Some(format!("Некорректный endpoint: {err}"));
                            self.toast(format!("Некорректный endpoint: {err}"));
                            return Task::none();
                        }
                    }
                }
                self.prefs.normalize();
                self.save_prefs();
                self.warp_error = None;
                self.toast("Настройки WARP сохранены");
                Task::none()
            }
            Message::WarpRegenerate => {
                if self.warp_busy {
                    return Task::none();
                }
                let reconnect = self.warp_active
                    && matches!(
                        self.status.state,
                        EngineState::Connected | EngineState::Connecting
                    );
                self.warp_busy = true;
                self.warp_error = None;
                let connect_after = reconnect.then(|| Box::new(self.build_warp_params()));
                self.backend.send(Command::RegisterWarp { connect_after });
                Task::none()
            }
            Message::WarpDeleteProfile => {
                if self.warp_busy {
                    return Task::none();
                }
                if self.warp_active {
                    self.warp_active = false;
                    self.backend.send(Command::Disconnect);
                }
                if let Err(err) = crate::warp_store::delete_warp_profile(&self.dir) {
                    self.warp_error = Some(format!("Не удалось удалить профиль: {err}"));
                    self.toast(format!("Ошибка удаления WARP: {err}"));
                } else {
                    self.warp_profile = None;
                    self.warp_error = None;
                    self.toast("Профиль WARP удалён");
                }
                Task::none()
            }
            Message::OpenPanel => {
                self.app_menu_open = false;
                let server_ip = self
                    .profile
                    .as_ref()
                    .and_then(|p| p.wg.server_ip.trim().parse::<Ipv4Addr>().ok())
                    .unwrap_or(Ipv4Addr::new(10, 66, 66, 1));
                let panel_port = self
                    .profile
                    .as_ref()
                    .and_then(|p| extract_panel_port(&p.routing.lists_url))
                    .unwrap_or(8080);
                open_external(&format!("http://{server_ip}:{panel_port}"));
                Task::none()
            }
            Message::OpenConfigFolder => {
                self.app_menu_open = false;
                open_external(&self.dir.display().to_string());
                Task::none()
            }
            Message::ImportOpen => {
                self.app_menu_open = false;
                self.import_open = true;
                self.last_anim_frame = Some(Instant::now());
                Task::none()
            }
            Message::ImportCancel => {
                self.import_open = false;
                self.import_link.clear();
                self.last_anim_frame = Some(Instant::now());
                Task::none()
            }
            Message::ImportChanged(value) => {
                self.import_link = value;
                Task::none()
            }
            Message::ImportSubmit => match Profile::decode_link(&self.import_link) {
                Ok(profile) => {
                    if let Err(error) = profile.save(self.dir.join("profile.json")) {
                        self.toast(format!("Ошибка сохранения: {error}"));
                        return Task::none();
                    }
                    let name = profile.name.clone();
                    let was_active = matches!(
                        self.status.state,
                        EngineState::Connected | EngineState::Connecting
                    );
                    self.profile = Some(profile.clone());
                    self.import_open = false;
                    self.import_link.clear();
                    self.logs.log(format!("[UI] импортирован профиль {name}"));
                    if was_active {
                        self.flush_dirty_saves();
                        if self.ai_dpi_running {
                            self.ai_dpi_running = false;
                            self.ai_dpi_status = Some(("ИИ-тренер DPI отменён".into(), false));
                        }
                        self.backend.send(Command::Connect {
                            profile: Box::new(profile),
                            config: self.config.clone(),
                        });
                        self.status.state = EngineState::Connecting;
                        self.toast(format!("Профиль загружен: {name} — переподключение…"));
                    } else {
                        self.toast(format!("Профиль загружен: {name}"));
                    }
                    Task::none()
                }
                Err(error) => {
                    self.toast(format!("Некорректная ссылка: {error}"));
                    Task::none()
                }
            },
            Message::SetScale(scale) => {
                self.prefs.ui_scale = scale;
                self.save_prefs();
                self.last_anim_frame = Some(Instant::now());
                Task::none()
            }
            Message::SetFontOffset(offset) => {
                self.prefs.font_offset = offset;
                self.save_prefs();
                self.last_anim_frame = Some(Instant::now());
                Task::none()
            }
            Message::SetFontFamily(family) => {
                self.prefs.font_family = family.to_string();
                self.save_prefs();
                self.last_anim_frame = Some(Instant::now());
                Task::none()
            }
            Message::SetAutoConnect(v) => {
                self.prefs.auto_connect = v;
                self.save_prefs();
                Task::none()
            }
            Message::SetStartMinimized(v) => {
                self.prefs.start_minimized = v;
                self.save_prefs();
                Task::none()
            }
            Message::SetMinimizeToTray(v) => {
                self.prefs.minimize_to_tray = v;
                self.save_prefs();
                Task::none()
            }
            Message::SetHideProfileDetails(v) => {
                self.prefs.hide_profile_details = v;
                self.save_prefs();
                Task::none()
            }
            Message::HideDohNotice => {
                self.prefs.hide_doh_notice = true;
                self.save_prefs();
                Task::none()
            }
            Message::SetShowDohNotice(v) => {
                self.prefs.hide_doh_notice = !v;
                self.save_prefs();
                Task::none()
            }
            Message::ResetUiPrefs => {
                let ai_config = self.prefs.ai_config.clone();
                let use_vps_ai_sync = self.prefs.use_vps_ai_sync;
                self.prefs = UiPrefs::default();
                self.prefs.ai_config = ai_config;
                self.prefs.use_vps_ai_sync = use_vps_ai_sync;
                self.ai_prompt_editors = ai_prompt_editors_from(&self.prefs.ai_config);
                self.save_prefs();
                self.last_anim_frame = Some(Instant::now());
                self.toast("Настройки интерфейса сброшены");
                Task::none()
            }
            Message::ToggleAppMenu => {
                self.app_menu_open = !self.app_menu_open;
                self.last_anim_frame = Some(Instant::now());
                Task::none()
            }
            Message::CloseAppMenu => {
                self.app_menu_open = false;
                self.last_anim_frame = Some(Instant::now());
                Task::none()
            }
            Message::CheckUpdates => {
                self.app_menu_open = false;
                if self.update_checking {
                    return Task::none();
                }
                self.update_checking = true;
                self.center_notice = None;
                Task::perform(check_latest_release(), Message::UpdateChecked)
            }
            Message::UpdateChecked(result) => {
                self.update_checking = false;
                self.center_notice = Some(match result {
                    Ok(Some(version)) => CenterNotice {
                        title: "Доступно обновление".into(),
                        detail: format!(
                            "Версия v{version} уже опубликована на GitHub.\nУстановлена v{}.",
                            env!("CARGO_PKG_VERSION")
                        ),
                        url: Some(UPDATE_URL.into()),
                    },
                    Ok(None) => CenterNotice {
                        title: "Обновлений нет".into(),
                        detail: format!(
                            "Установлена последняя версия v{}.",
                            env!("CARGO_PKG_VERSION")
                        ),
                        url: None,
                    },
                    Err(error) => CenterNotice {
                        title: "Не удалось проверить обновления".into(),
                        detail: error,
                        url: None,
                    },
                });
                Task::none()
            }
            Message::CloseUpdateNotice => {
                self.center_notice = None;
                Task::none()
            }
            Message::OpenUpdatesPage => {
                open_external(UPDATE_URL);
                self.center_notice = None;
                Task::none()
            }
            Message::TrayShow => {
                self.is_minimized = false;
                self.is_maximized = false;
                self.window_hidden = false;
                let target = Size::new(
                    self.last_good_size.width.max(960.0),
                    self.last_good_size.height.max(660.0),
                );
                match self.window_id {
                    Some(id) => Task::batch([
                        window::minimize(id, false),
                        window::set_mode(id, Mode::Windowed),
                        window::resize(id, target),
                        window::gain_focus(id),
                    ]),
                    None => window::oldest().map(Message::WindowId),
                }
            }
            Message::TrayConnect => self.update(Message::Connect),
            Message::TrayDisconnect => self.update(Message::Disconnect),
            Message::TrayQuit => {
                if self.quitting {
                    return Task::none();
                }
                self.quitting = true;
                self.flush_dirty_saves();
                let (tx, rx) = std::sync::mpsc::channel();
                self.backend.send(Command::Shutdown(tx));
                Task::perform(
                    async move {
                        let _ = tokio::task::spawn_blocking(move || {
                            let _ = rx.recv_timeout(Duration::from_secs(12));
                        })
                        .await;
                    },
                    |_| Message::QuitNow,
                )
            }
            Message::QuitNow => {
                self.flush_dirty_saves();
                self.tray = None;
                std::process::exit(0)
            }
        }
    }

    fn navigate_tab(&mut self, tab: Tab, record: bool) {
        self.app_menu_open = false;
        self.dpi_presets_open = false;
        if self.tab == tab {
            return;
        }
        self.tab_dir = if tab_index(tab) >= tab_index(self.tab) {
            1.0
        } else {
            -1.0
        };
        self.tab = tab;
        self.tab_anim = 0.0;
        self.last_anim_frame = Some(Instant::now());
        if tab == Tab::Config && self.config_sub == ConfigSubTab::ProfileAndLogs {
            self.refresh_logs_cache();
        }
        if record {
            self.tab_history.truncate(self.tab_history_idx + 1);
            self.tab_history.push(tab);
            self.tab_history_idx = self.tab_history.len().saturating_sub(1);
        }
    }

    fn editor_mut(&mut self, kind: EditorKind) -> &mut text_editor::Content {
        match kind {
            EditorKind::Vpn => &mut self.vpn,
            EditorKind::Direct => &mut self.direct,
            EditorKind::Smart => &mut self.smart,
            EditorKind::Auto => &mut self.auto,
            EditorKind::Subnets => &mut self.subnets,
            EditorKind::Apps => &mut self.apps,
            EditorKind::Dpi => &mut self.dpi_editor,
        }
    }

    fn reload_editors_from_disk(&mut self) {
        self.reload_editors_from_disk_quiet();
        self.toast("Списки синхронизированы с сервером");
    }

    fn reload_editors_from_disk_quiet(&mut self) {
        if !self.dirty_editors.contains(&EditorKind::Vpn) {
            let vpn_text =
                std::fs::read_to_string(self.dir.join("vpn-domains.txt")).unwrap_or_default();
            if self.vpn.text() != vpn_text {
                self.vpn = editor_content(&vpn_text);
            }
        }
        if !self.dirty_editors.contains(&EditorKind::Direct) {
            let direct_text =
                std::fs::read_to_string(self.dir.join("direct-dpi.txt")).unwrap_or_default();
            if self.direct.text() != direct_text {
                self.direct = editor_content(&direct_text);
            }
        }
        if !self.dirty_editors.contains(&EditorKind::Smart) {
            let smart_text =
                std::fs::read_to_string(self.dir.join("smart-dns-domains.txt")).unwrap_or_default();
            if self.smart.text() != smart_text {
                self.smart = editor_content(&smart_text);
            }
        }
        if !self.dirty_editors.contains(&EditorKind::Auto) {
            let auto_text =
                std::fs::read_to_string(self.dir.join("autohostlist.txt")).unwrap_or_default();
            if self.auto.text() != auto_text {
                self.auto = editor_content(&auto_text);
            }
        }
        if let Ok(cfg) = AppConfig::load(self.dir.join("app-config.json")) {
            if !self.dirty_editors.contains(&EditorKind::Subnets) {
                let subnets_text = cfg.subnets.join("\n");
                if self.subnets.text() != subnets_text {
                    self.subnets = editor_content(&subnets_text);
                }
                self.config.subnets = cfg.subnets;
            }
            if !self.dirty_editors.contains(&EditorKind::Apps) {
                let apps_text = cfg.apps.join("\n");
                if self.apps.text() != apps_text {
                    self.apps = editor_content(&apps_text);
                }
                self.config.apps = cfg.apps;
            }
        }
        if !self.ai_dpi_running && !self.dirty_editors.contains(&EditorKind::Dpi) {
            let dpi_text = ensure_dpi_config_file(&self.dir);
            if self.dpi_editor.text() != dpi_text {
                self.dpi_editor = editor_content(&dpi_text);
            }
            self.config.stream_a_args = dpi_text.clone();
            self.dpi_parse_cache = DpiStrategy::parse(&dpi_text).map(|s| s.summary());
        }
        self.auto_count_cache = clean_lines(&self.auto.text()).len();
    }

    fn save_rules(&mut self) -> bool {
        let vpn = clean_lines(&self.vpn.text());
        let direct = clean_lines(&self.direct.text());
        let smart = clean_lines(&self.smart.text());
        let auto = clean_lines(&self.auto.text());
        let subnets = clean_lines(&self.subnets.text());
        let apps = clean_lines(&self.apps.text());

        for (file, lines) in [
            ("vpn-domains.txt", &vpn),
            ("direct-dpi.txt", &direct),
            ("smart-dns-domains.txt", &smart),
            ("autohostlist.txt", &auto),
        ] {
            if let Err(error) = write_lines(&self.dir.join(file), lines) {
                self.logs.log(format!("[UI] ошибка записи {file}: {error}"));
                self.toast(format!("Ошибка сохранения {file}: {error}"));
                return false;
            }
        }
        self.config.subnets = subnets;
        self.config.apps = apps;
        self.config.smart_dns = self.smart_dns.trim().to_string();
        self.config_dirty_at = None;
        self.config.normalize();
        if let Err(error) = self.config.save(self.dir.join("app-config.json")) {
            self.logs
                .log(format!("[UI] ошибка записи app-config.json: {error}"));
            self.toast(format!("Ошибка сохранения настроек: {error}"));
            return false;
        }
        self.logs.log("[UI] списки и правила сохранены");
        self.toast("Правила сохранены");
        self.dirty_editors.retain(|k| *k == EditorKind::Dpi);
        true
    }

    fn push_cloud_if_enabled(&self) {
        if !self.config.cloud_sync {
            return;
        }
        let Some(profile) = &self.profile else {
            return;
        };
        let url = profile.routing.lists_url.trim();
        if url.is_empty() {
            return;
        }
        let read_disk_lines = |name: &str| -> Vec<String> {
            let raw = std::fs::read_to_string(self.dir.join(name)).unwrap_or_default();
            clean_lines(&raw)
        };
        let dpi_disk = std::fs::read_to_string(self.dir.join(DPI_CONFIG_FILE)).unwrap_or_default();
        let dpi_config = if !dpi_disk.trim().is_empty() && DpiStrategy::parse(&dpi_disk).is_ok() {
            dpi_disk
        } else if !self.config.stream_a_args.trim().is_empty()
            && DpiStrategy::parse(&self.config.stream_a_args).is_ok()
        {
            self.config.stream_a_args.clone()
        } else {
            String::new()
        };
        let bundle = CloudBundle {
            vpn: read_disk_lines("vpn-domains.txt"),
            direct: read_disk_lines("direct-dpi.txt"),
            smart: read_disk_lines("smart-dns-domains.txt"),
            auto: read_disk_lines("autohostlist.txt"),
            subnets: self.config.subnets.clone(),
            apps: self.config.apps.clone(),
            dpi_config,
            ai_config: None,
        };
        self.backend.send(Command::PushCloud {
            lists_url: url.to_string(),
            bundle,
        });
    }

    fn save_config(&mut self) {
        self.config_dirty_at = None;
        self.config.normalize();
        let _ = self.config.save(self.dir.join("app-config.json"));
    }

    fn save_prefs(&mut self) {
        self.prefs_dirty_at = None;
        self.prefs.normalize();
        self.prefs
            .save_with_lists(&self.dir.join("ui-prefs.json"), &self.dir);
    }

    fn save_prefs_preserve_inputs(&mut self) {
        self.prefs_dirty_at = None;
        let mut to_save = self.prefs.clone();
        to_save.normalize();
        to_save.save_with_lists(&self.dir.join("ui-prefs.json"), &self.dir);
    }

    fn mark_ai_prefs_dirty(&mut self) {
        self.prefs_dirty_at = Some(Instant::now());
        let mut cfg = self.prefs.ai_config.clone();
        cfg.normalize();
        self.backend.send(Command::UpdateAiConfig {
            config: cfg,
            use_vps_ai_sync: self.prefs.use_vps_ai_sync,
        });
    }

    fn flush_dirty_if_due(&mut self) {
        const DEBOUNCE: Duration = Duration::from_millis(450);
        if self
            .prefs_dirty_at
            .is_some_and(|at| at.elapsed() >= DEBOUNCE)
        {
            self.save_prefs_preserve_inputs();
        }
        if self
            .config_dirty_at
            .is_some_and(|at| at.elapsed() >= DEBOUNCE)
        {
            self.save_config();
            self.backend
                .send(Command::UpdateConfig(self.config.clone()));
        }
    }

    fn flush_dirty_saves(&mut self) {
        if self.prefs_dirty_at.is_some() {
            self.save_prefs();
        }
        if self.config_dirty_at.is_some() {
            self.save_config();
        }
    }

    fn update_ai_prefs(&mut self) {
        self.save_prefs();
        self.backend.send(Command::UpdateAiConfig {
            config: self.prefs.ai_config.clone(),
            use_vps_ai_sync: self.prefs.use_vps_ai_sync,
        });
    }

    fn toast(&mut self, message: impl Into<String>) {
        let message = message.into();
        self.toast_last = message.clone();
        if self.toast.is_none() {
            self.toast_anim = 0.0;
        }
        self.toast = Some((message, Instant::now()));
        self.last_anim_frame = Some(Instant::now());
    }

    pub(super) fn refresh_logs_cache(&mut self) {
        let all = self.logs.snapshot();
        let len = all.len();
        let first_line = all.first().cloned().unwrap_or_default();
        let last_line = all.last().cloned().unwrap_or_default();
        if self.logs_cache_source != self.log_source
            || self.logs_cache_len != len
            || self.logs_cache_first_line != first_line
            || self.logs_cache_last_line != last_line
        {
            let filtered: Vec<&str> = match self.log_source {
                LogSource::Service => all.iter().map(String::as_str).collect(),
                LogSource::StreamA => all
                    .iter()
                    .map(String::as_str)
                    .filter(|l| {
                        l.contains("[DPI]") || l.contains("[AUTO]") || l.contains("Stream A")
                    })
                    .collect(),
                LogSource::StreamB => all
                    .iter()
                    .map(String::as_str)
                    .filter(|l| {
                        l.contains("[TUN]")
                            || l.contains("[ROUTE]")
                            || l.contains("[DNS]")
                            || l.contains("[SMART DNS]")
                            || l.contains("[APPS]")
                            || l.contains("[POWER]")
                    })
                    .collect(),
            };
            self.logs_cache_text = if filtered.is_empty() {
                "Записей пока нет".to_string()
            } else {
                filtered.join("\n")
            };
            self.logs_cache_source = self.log_source;
            self.logs_cache_len = len;
            self.logs_cache_first_line = first_line;
            self.logs_cache_last_line = last_line;
        }
    }
    fn build_warp_params(&self) -> crate::backend::WarpConnectParams {
        let ep = self.prefs.warp_endpoint_override.trim();
        let endpoint_override = (!ep.is_empty()).then(|| ep.to_string());
        let dns = {
            let trimmed = self.prefs.warp_dns.trim();
            if trimmed.parse::<Ipv4Addr>().is_ok() {
                trimmed.to_string()
            } else {
                "1.1.1.1".to_string()
            }
        };
        crate::backend::WarpConnectParams {
            profile: self
                .warp_profile
                .clone()
                .unwrap_or_else(|| zguard_core::warp::WarpProfile {
                    device_id: String::new(),
                    access_token: String::new(),
                    private_key: String::new(),
                    peer_public_key: String::new(),
                    endpoint: String::new(),
                    address_v4: String::new(),
                    address_v6: String::new(),
                    reserved: [0; 3],
                    created_at: String::new(),
                }),
            endpoint_override,
            routing_mode: self.prefs.warp_routing_mode.clone(),
            vpn_dns: dns,
            smart_dns_enabled: self.prefs.warp_smart_dns_enabled,
            smart_dns: self.prefs.warp_smart_dns.clone(),
            mtu: self.prefs.warp_mtu,
            use_reserved: self.prefs.warp_use_reserved,
            config: self.config.clone(),
        }
    }

    fn connect_warp(&mut self) {
        let raw_ep = self.prefs.warp_endpoint_override.trim().to_string();
        if !raw_ep.is_empty() {
            if let Err(err) = zguard_core::warp::normalize_warp_endpoint(&raw_ep) {
                self.warp_error = Some(format!("Некорректный endpoint: {err}"));
                self.toast(format!("Некорректный endpoint: {err}"));
                return;
            }
        }
        self.warp_error = None;
        self.warp_active = true;
        let params = self.build_warp_params();
        if self.warp_profile.is_some() {
            self.warp_busy = false;
            self.backend.send(Command::ConnectWarp(Box::new(params)));
        } else {
            self.warp_busy = true;
            self.backend.send(Command::RegisterWarp {
                connect_after: Some(Box::new(params)),
            });
        }
    }
}

fn step_toward(current: f32, target: f32, factor: f32) -> f32 {
    let next = current + (target - current) * factor.clamp(0.0, 1.0);
    if (target - next).abs() < 0.002 {
        target
    } else {
        next
    }
}

fn tab_index(t: Tab) -> i32 {
    match t {
        Tab::Connection => 0,
        Tab::Easy => 1,
        Tab::Routing => 2,
        Tab::Config => 3,
        Tab::Settings => 4,
        Tab::Ai => 5,
    }
}

fn log_source_index(src: LogSource) -> i32 {
    match src {
        LogSource::Service => 0,
        LogSource::StreamA => 1,
        LogSource::StreamB => 2,
    }
}

pub(super) fn load_editor(dir: &Path, name: &str) -> text_editor::Content {
    let text = std::fs::read_to_string(dir.join(name)).unwrap_or_default();
    editor_content(&text)
}

pub(super) fn editor_content(text: &str) -> text_editor::Content {
    text_editor::Content::with_text(text)
}

pub(super) fn clean_lines(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_string)
        .collect()
}

pub(super) fn ai_prompt_editors_from(cfg: &AiConfig) -> [text_editor::Content; 4] {
    [
        editor_content(&cfg.prompts.tail_resolver),
        editor_content(&cfg.prompts.dpi_trainer),
        editor_content(&cfg.prompts.routing_assistant),
        editor_content(&cfg.prompts.network_doctor),
    ]
}

pub(super) fn sync_ai_prefs_from_vps(prefs: &mut UiPrefs, dir: &Path) -> bool {
    let Ok(mut synced) = zguard_core::load_ai_config(dir) else {
        return false;
    };
    if !prefs.should_apply_vps_ai(&synced) {
        return false;
    }
    synced.normalize();
    synced.enabled = prefs.ai_config.enabled;
    prefs.ai_config = synced;
    true
}

fn ai_prompt_mut(cfg: &mut AiConfig, index: usize) -> &mut String {
    match index {
        0 => &mut cfg.prompts.tail_resolver,
        1 => &mut cfg.prompts.dpi_trainer,
        2 => &mut cfg.prompts.routing_assistant,
        _ => &mut cfg.prompts.network_doctor,
    }
}

fn write_lines(path: &Path, lines: &[String]) -> std::io::Result<()> {
    let mut value = lines.join("\n");
    if !value.is_empty() {
        value.push('\n');
    }
    write_private_atomic(path, value.as_bytes())
}

async fn check_latest_release() -> Result<Option<String>, String> {
    #[derive(serde::Deserialize)]
    struct Release {
        tag_name: String,
    }

    let client = reqwest::Client::builder()
        .user_agent(concat!("Z-Guard/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(12))
        .build()
        .map_err(|error| format!("Не удалось создать HTTP-клиент: {error}"))?;

    let response = client
        .get("https://api.github.com/repos/wcatox/z-guard/releases/latest")
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|error| format!("Сетевая ошибка: {error}"))?;

    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !response.status().is_success() {
        return Err(format!(
            "GitHub ответил кодом {}.",
            response.status().as_u16()
        ));
    }

    let release: Release = response
        .json()
        .await
        .map_err(|error| format!("Ответ GitHub не удалось разобрать: {error}"))?;
    let latest = release
        .tag_name
        .trim()
        .trim_start_matches('v')
        .trim_start_matches('V')
        .to_string();

    Ok(if version_is_newer(&latest, env!("CARGO_PKG_VERSION")) {
        Some(latest)
    } else {
        None
    })
}

fn version_is_newer(candidate: &str, current: &str) -> bool {
    fn split_semver(version: &str) -> (Vec<u64>, Option<&str>) {
        let no_build = version.trim().split('+').next().unwrap_or("");
        let (core, pre) = match no_build.split_once('-') {
            Some((c, p)) if !p.is_empty() => (c, Some(p)),
            _ => (no_build, None),
        };
        let nums = core
            .split('.')
            .filter(|p| !p.is_empty())
            .map(|part| part.parse::<u64>().unwrap_or(0))
            .collect();
        (nums, pre)
    }

    let (cand_nums, cand_pre) = split_semver(candidate);
    let (curr_nums, curr_pre) = split_semver(current);
    if cand_nums.is_empty() {
        return false;
    }
    for index in 0..cand_nums.len().max(curr_nums.len()) {
        let left = cand_nums.get(index).copied().unwrap_or(0);
        let right = curr_nums.get(index).copied().unwrap_or(0);
        if left != right {
            return left > right;
        }
    }
    match (cand_pre, curr_pre) {
        (None, Some(_)) => true,
        (Some(_), None) | (None, None) => false,
        (Some(a), Some(b)) => {
            let mut a_it = a.split('.');
            let mut b_it = b.split('.');
            loop {
                match (a_it.next(), b_it.next()) {
                    (Some(ap), Some(bp)) if ap == bp => continue,
                    (Some(ap), Some(bp)) => {
                        return match (ap.parse::<u64>(), bp.parse::<u64>()) {
                            (Ok(an), Ok(bn)) => an > bn,
                            _ => ap > bp,
                        };
                    }
                    (Some(_), None) => return true,
                    (None, _) => return false,
                }
            }
        }
    }
}

#[cfg(windows)]
fn system_root() -> PathBuf {
    std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
}

#[cfg(windows)]
fn open_external(target: &str) {
    use std::os::windows::process::CommandExt;
    let trimmed = target.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return;
    }
    let is_http = trimmed.starts_with("http://") || trimmed.starts_with("https://");
    let is_existing_dir = Path::new(trimmed).is_dir();
    if !is_http && !is_existing_dir {
        return;
    }
    // Prefer explorer.exe (full path) so URLs/folders delegate through the non-elevated shell.
    let explorer = system_root().join("explorer.exe");
    if ProcessCommand::new(explorer).arg(trimmed).spawn().is_ok() {
        return;
    }
    let rundll = system_root().join("System32").join("rundll32.exe");
    let _ = ProcessCommand::new(rundll)
        .args(["url.dll,FileProtocolHandler", trimmed])
        .creation_flags(CREATE_NO_WINDOW)
        .spawn();
}

#[cfg(not(windows))]
fn open_external(_target: &str) {}

#[cfg(test)]
mod tests {
    use super::version_is_newer;

    #[test]
    fn detects_newer_release_tags() {
        assert!(version_is_newer("1.3.0", "1.2.0"));
        assert!(version_is_newer("1.2.1", "1.2.0"));
        assert!(version_is_newer("2.0", "1.9.9"));
        assert!(!version_is_newer("1.2.0", "1.2.0"));
        assert!(!version_is_newer("1.1.9", "1.2.0"));
        assert!(!version_is_newer("", "1.2.0"));
        assert!(version_is_newer("2.5.1", "2.5.1-rc.1"));
        assert!(!version_is_newer("2.5.1-rc.1", "2.5.1"));
        assert!(version_is_newer("2.5.1-rc.10", "2.5.1-rc.2"));
        assert!(!version_is_newer("2.5.1+build2", "2.5.1+build1"));
    }
}
