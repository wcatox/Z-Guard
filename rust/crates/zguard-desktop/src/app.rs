//! Native Z-Guard desktop UI (iced 0.14).

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Command as ProcessCommand;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use iced::widget::text_editor;
use iced::widget::{
    button, checkbox, column, container, mouse_area, opaque, pick_list, row, scrollable, stack,
    text, text_editor as editor, text_input, Space,
};
use iced::window::{self, Direction, Event as WindowEvent, Mode};
use iced::{Center, Color, Element, Fill, Padding, Shrink, Size, Subscription, Task, Theme};
use tray_icon::menu::{Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem};
use tray_icon::{TrayIcon, TrayIconBuilder};

use zguard_core::LogBuffer;
use zguard_dpi::{
    DpiStrategy, DEFAULT_DPI_CONFIG_LUA, DPI_CONFIG_FILE, PRESET_AGGRESSIVE_LUA, PRESET_RAW_CLI,
    PRESET_SOFT_SPLIT_LUA,
};
use zguard_proto::{AppConfig, CloudBundle, Profile};
use zguard_windows::{list_running_processes, RunningProcess};

use crate::backend::{ensure_dpi_config_file, Backend, BackendEvent, Command, EngineState, Status};
use crate::icons::{self, Icon};
use crate::prefs::UiPrefs;
use crate::theme;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const MIN_WIN_W: f32 = 780.0;
const MIN_WIN_H: f32 = 540.0;

pub fn run() -> iced::Result {
    let settings = window::Settings {
        size: Size::new(1160.0, 780.0),
        min_size: Some(Size::new(MIN_WIN_W, MIN_WIN_H)),
        decorations: false,
        exit_on_close_request: false,
        icon: icons::window_icon(),
        ..window::Settings::default()
    };

    iced::application(App::new, App::update, App::view)
        .theme(App::theme)
        .subscription(App::subscription)
        .title("Z-Guard")
        .window(settings)
        .run()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Connection,
    Routing,
    Config,
    Settings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConfigSubTab {
    ProfileAndLogs,
    DpiConfig,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LogSource {
    Service,
    StreamA,
    StreamB,
}

#[derive(Debug, Clone, Copy)]
enum EditorKind {
    Vpn,
    Direct,
    Smart,
    Auto,
    Subnets,
    Apps,
    Dpi,
}

#[derive(Debug, Clone)]
enum Message {
    Tick,
    Frame(Instant),
    WindowEvent(window::Id, WindowEvent),
    ResolveWindowState(window::Id, Option<bool>),
    HealCollapsedWindow(window::Id, Size),
    WindowId(Option<window::Id>),
    DragWindow,
    ResizeWindow(Direction),
    MinimizeWindow,
    ToggleMaximize,
    CloseWindow,
    ToggleSidebar,
    Tab(Tab),
    ConfigSubTab(ConfigSubTab),
    LogSource(LogSource),
    CopyLogs,
    ClearLogs,
    ModeChanged(&'static str),
    SmartModeChanged(&'static str),
    CloudSync(bool),
    SmartDnsChanged(String),
    SmartPreset(String),
    CheckSmartDns,
    CheckYoutube,
    Editor(EditorKind, text_editor::Action),
    SaveRules,
    ClearAutoList,
    OpenProcessPicker,
    RefreshProcessPicker,
    ProcessesLoaded(Vec<RunningProcess>),
    ProcessSearchChanged(String),
    ProcessToggle(String, bool),
    ApplyProcessPicker,
    CloseProcessPicker,
    DpiPreset(&'static str),
    PasteDpiConfig,
    DpiClipboardLoaded(Option<String>),
    CopyDpiConfig,
    SaveDpiConfig,
    Connect,
    Disconnect,
    OpenPanel,
    OpenConfigFolder,
    ImportOpen,
    ImportCancel,
    ImportChanged(String),
    ImportSubmit,
    SetScale(f32),
    SetFontOffset(i8),
    SetFontFamily(&'static str),
    SetAutoConnect(bool),
    SetStartMinimized(bool),
    SetMinimizeToTray(bool),
    ResetUiPrefs,
    TrayShow,
    TrayConnect,
    TrayDisconnect,
    TrayQuit,
    QuitNow,
}

struct TrayIds {
    show: MenuId,
    connect: MenuId,
    disconnect: MenuId,
    quit: MenuId,
}

pub struct App {
    tab: Tab,
    config_sub: ConfigSubTab,
    log_source: LogSource,
    dir: PathBuf,
    profile: Option<Profile>,
    config: AppConfig,
    prefs: UiPrefs,
    vpn: text_editor::Content,
    direct: text_editor::Content,
    smart: text_editor::Content,
    auto: text_editor::Content,
    subnets: text_editor::Content,
    apps: text_editor::Content,
    dpi_editor: text_editor::Content,
    smart_dns: String,
    import_open: bool,
    import_link: String,
    proc_modal_open: bool,
    proc_list: Vec<RunningProcess>,
    proc_selected: HashSet<String>,
    proc_search: String,
    toast: Option<(String, Instant)>,
    toast_anim: f32,
    sidebar_anim: f32,
    tab_anim: f32,
    last_anim_frame: Option<Instant>,
    status: Status,
    logs: Arc<LogBuffer>,
    backend: Backend,
    tray: Option<TrayIcon>,
    tray_ids: Option<TrayIds>,
    last_tray_state: EngineState,
    window_id: Option<window::Id>,
    window_size: Size,
    last_good_size: Size,
    is_maximized: bool,
    is_minimized: bool,
    last_resize_fix: Option<Instant>,
    last_wall: SystemTime,
    last_mono: Instant,
}

impl App {
    fn new() -> (Self, Task<Message>) {
        let dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let profile = Profile::load(dir.join("profile.json")).ok();
        let mut config = AppConfig::load(dir.join("app-config.json")).unwrap_or_default();
        config.normalize();
        let prefs = UiPrefs::load(&dir.join("ui-prefs.json"));
        let logs = Arc::new(LogBuffer::new(250));
        let dpi_text = ensure_dpi_config_file(&dir);
        let backend = Backend::spawn(dir.clone(), logs.clone());
        let (tray, tray_ids) = build_tray();
        if tray.is_none() {
            logs.log("[UI] системный трей недоступен");
        }

        let init_sidebar = if prefs.sidebar_open { 1.0 } else { 0.0 };
        let auto_connect = prefs.auto_connect;

        let mut app = Self {
            tab: Tab::Connection,
            config_sub: ConfigSubTab::ProfileAndLogs,
            log_source: LogSource::Service,
            vpn: load_editor(&dir, "vpn-domains.txt"),
            direct: load_editor(&dir, "direct-dpi.txt"),
            smart: load_editor(&dir, "smart-dns-domains.txt"),
            auto: load_editor(&dir, "autohostlist.txt"),
            subnets: editor_content(&config.subnets.join("\n")),
            apps: editor_content(&config.apps.join("\n")),
            dpi_editor: editor_content(&dpi_text),
            smart_dns: config.smart_dns.clone(),
            import_open: false,
            import_link: String::new(),
            proc_modal_open: false,
            proc_list: Vec::new(),
            proc_selected: HashSet::new(),
            proc_search: String::new(),
            toast: None,
            toast_anim: 0.0,
            sidebar_anim: init_sidebar,
            tab_anim: 1.0,
            last_anim_frame: None,
            status: Status {
                state: EngineState::Disconnected,
                ping_ms: None,
                stream_a: false,
                stream_b: false,
                routes: 0,
                endpoint: String::new(),
                tun_ip: String::new(),
                auto_count: 0,
            },
            logs,
            backend,
            tray,
            tray_ids,
            last_tray_state: EngineState::Disconnected,
            window_id: None,
            window_size: Size::new(1160.0, 780.0),
            last_good_size: Size::new(1160.0, 780.0),
            is_maximized: false,
            is_minimized: false,
            last_resize_fix: None,
            last_wall: SystemTime::now(),
            last_mono: Instant::now(),
            prefs,
            config,
            profile,
            dir,
        };

        if auto_connect {
            if let Some(p) = &app.profile {
                app.backend.send(Command::Connect {
                    profile: Box::new(p.clone()),
                    config: app.config.clone(),
                });
                app.status.state = EngineState::Connecting;
            }
        }

        (app, window::oldest().map(Message::WindowId))
    }

    fn theme(&self) -> Theme {
        Theme::custom(
            "Z-Guard".to_string(),
            iced::theme::Palette {
                background: theme::bg(),
                text: theme::t1(),
                primary: theme::green(),
                success: theme::green(),
                warning: theme::warn(),
                danger: theme::err(),
            },
        )
    }

    fn is_animating(&self) -> bool {
        let sidebar_target = if self.prefs.sidebar_open { 1.0 } else { 0.0 };
        let toast_target = if self.toast.is_some() { 1.0 } else { 0.0 };
        (self.sidebar_anim - sidebar_target).abs() > 0.002
            || (self.toast_anim - toast_target).abs() > 0.002
            || (self.tab_anim - 1.0).abs() > 0.002
    }

    fn subscription(&self) -> Subscription<Message> {
        let mut subs = vec![
            window::events().map(|(id, ev)| Message::WindowEvent(id, ev)),
            iced::time::every(Duration::from_millis(250)).map(|_| Message::Tick),
        ];
        if self.is_animating() {
            subs.push(window::frames().map(Message::Frame));
        }
        Subscription::batch(subs)
    }

    fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::Frame(now) => {
                let dt = self
                    .last_anim_frame
                    .map(|prev| now.duration_since(prev).as_secs_f32().clamp(0.001, 0.05))
                    .unwrap_or(0.016);
                self.last_anim_frame = Some(now);

                let speed = 1.0 - (-16.0 * dt).exp();
                let sidebar_target = if self.prefs.sidebar_open { 1.0 } else { 0.0 };
                self.sidebar_anim = step_toward(self.sidebar_anim, sidebar_target, speed);

                let toast_target = if self.toast.is_some() { 1.0 } else { 0.0 };
                self.toast_anim = step_toward(self.toast_anim, toast_target, speed);

                self.tab_anim = step_toward(self.tab_anim, 1.0, speed);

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
                            if status.state != self.last_tray_state {
                                self.last_tray_state = status.state.clone();
                                if let Some(tray) = &self.tray {
                                    let _ =
                                        tray.set_icon(Some(icons::tray_icon_for(&status.state)));
                                }
                            }
                            self.status = status;
                        }
                        BackendEvent::Notice(msg) => self.toast(msg),
                        BackendEvent::AutoListUpdated(text) => {
                            self.auto = editor_content(&text);
                        }
                        BackendEvent::AppAutoAdded(exe) => {
                            if !self
                                .config
                                .apps
                                .iter()
                                .any(|a| a.eq_ignore_ascii_case(&exe))
                            {
                                self.config.apps.push(exe.clone());
                                self.config.apps.sort();
                                self.config.apps.dedup();
                                self.save_config();
                                self.apps = editor_content(&self.config.apps.join("\n"));
                            }
                            self.toast(format!(
                                "{exe} заблокирован — добавлен в Приложения (.exe)"
                            ));
                        }
                        BackendEvent::ListsSynced => self.reload_editors_from_disk(),
                    }
                }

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
                if wall_secs > mono_secs.saturating_add(8) {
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
                if min == Some(true) {
                    self.is_minimized = true;
                    Task::none()
                } else {
                    self.is_minimized = false;
                    window::size(id).map(move |sz| Message::HealCollapsedWindow(id, sz))
                }
            }
            Message::HealCollapsedWindow(id, sz) => {
                if sz.width < MIN_WIN_W - 20.0 || sz.height < MIN_WIN_H - 20.0 {
                    let target = Size::new(
                        self.last_good_size.width.max(960.0),
                        self.last_good_size.height.max(660.0),
                    );
                    self.window_size = target;
                    self.is_maximized = false;
                    self.logs.log("[UI] восстановлена геометрия окна после сна");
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
                    if self.prefs.start_minimized {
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
                if self.prefs.minimize_to_tray {
                    if let Some(id) = self.window_id {
                        self.toast("Свёрнуто в трей");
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
                if self.tab != tab {
                    self.tab = tab;
                    self.tab_anim = 0.0;
                    self.last_anim_frame = Some(Instant::now());
                }
                Task::none()
            }
            Message::ConfigSubTab(sub) => {
                self.config_sub = sub;
                Task::none()
            }
            Message::LogSource(src) => {
                self.log_source = src;
                Task::none()
            }
            Message::CopyLogs => {
                let text = self.filtered_logs();
                self.toast("Журнал скопирован");
                iced::clipboard::write(text)
            }
            Message::ClearLogs => {
                self.logs.clear();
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
                Task::none()
            }
            Message::CloudSync(value) => {
                self.config.cloud_sync = value;
                self.save_config();
                Task::none()
            }
            Message::SmartDnsChanged(value) => {
                self.smart_dns = value.clone();
                self.config.smart_dns = value;
                self.save_config();
                Task::none()
            }
            Message::SmartPreset(preset) => {
                self.smart_dns = preset.clone();
                self.config.smart_dns = preset;
                self.save_config();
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
            Message::Editor(kind, action) => {
                self.editor_mut(kind).perform(action);
                Task::none()
            }
            Message::SaveRules => {
                self.save_rules();
                self.backend.send(Command::ReloadRules);
                self.backend
                    .send(Command::UpdateConfig(self.config.clone()));
                self.push_cloud_if_enabled();
                Task::none()
            }
            Message::ClearAutoList => {
                self.auto = editor_content("");
                let _ = std::fs::write(self.dir.join("autohostlist.txt"), "");
                self.backend.send(Command::ReloadRules);
                self.push_cloud_if_enabled();
                self.toast("Автосписок очищен");
                Task::none()
            }
            Message::OpenProcessPicker => {
                self.proc_selected = clean_lines(&self.apps.text())
                    .into_iter()
                    .map(|s| s.to_ascii_lowercase())
                    .collect();
                self.proc_search.clear();
                self.proc_modal_open = true;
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
                Task::none()
            }
            Message::DpiPreset(preset) => {
                self.dpi_editor = editor_content(preset);
                self.toast("Загружен шаблон конфига");
                Task::none()
            }
            Message::PasteDpiConfig => iced::clipboard::read().map(Message::DpiClipboardLoaded),
            Message::DpiClipboardLoaded(maybe) => {
                match maybe {
                    Some(txt) if !txt.trim().is_empty() => {
                        self.dpi_editor = editor_content(&txt);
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
                let raw = self.dpi_editor.text();
                match DpiStrategy::parse(&raw) {
                    Ok(_) => {
                        let _ = std::fs::write(self.dir.join(DPI_CONFIG_FILE), &raw);
                        self.config.stream_a_args = raw;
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
                if let Some(profile) = &self.profile {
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
                self.backend.send(Command::Disconnect);
                Task::none()
            }
            Message::OpenPanel => {
                let server_ip = self
                    .profile
                    .as_ref()
                    .map(|p| p.wg.server_ip.as_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("10.66.66.1");
                open_external(&format!("http://{server_ip}:8080"));
                Task::none()
            }
            Message::OpenConfigFolder => {
                open_external(&self.dir.display().to_string());
                Task::none()
            }
            Message::ImportOpen => {
                self.import_open = true;
                Task::none()
            }
            Message::ImportCancel => {
                self.import_open = false;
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
                    self.profile = Some(profile);
                    self.import_open = false;
                    self.import_link.clear();
                    self.logs.log(format!("[UI] импортирован профиль {name}"));
                    self.toast(format!("Профиль загружен: {name}"));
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
                Task::none()
            }
            Message::SetFontOffset(offset) => {
                self.prefs.font_offset = offset;
                self.save_prefs();
                Task::none()
            }
            Message::SetFontFamily(family) => {
                self.prefs.font_family = family.to_string();
                self.save_prefs();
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
            Message::ResetUiPrefs => {
                self.prefs = UiPrefs::default();
                self.save_prefs();
                self.last_anim_frame = Some(Instant::now());
                self.toast("Настройки интерфейса сброшены");
                Task::none()
            }
            Message::TrayShow => {
                self.is_minimized = false;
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
                let (tx, rx) = std::sync::mpsc::channel();
                self.backend.send(Command::Shutdown(tx));
                Task::perform(
                    async move {
                        let _ = tokio::task::spawn_blocking(move || {
                            let _ = rx.recv_timeout(Duration::from_secs(4));
                        })
                        .await;
                    },
                    |_| Message::QuitNow,
                )
            }
            Message::QuitNow => std::process::exit(0),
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
        self.vpn = load_editor(&self.dir, "vpn-domains.txt");
        self.direct = load_editor(&self.dir, "direct-dpi.txt");
        self.smart = load_editor(&self.dir, "smart-dns-domains.txt");
        self.auto = load_editor(&self.dir, "autohostlist.txt");
        if let Ok(cfg) = AppConfig::load(self.dir.join("app-config.json")) {
            self.subnets = editor_content(&cfg.subnets.join("\n"));
            self.apps = editor_content(&cfg.apps.join("\n"));
            self.config.subnets = cfg.subnets;
            self.config.apps = cfg.apps;
        }
        let dpi_text = ensure_dpi_config_file(&self.dir);
        self.dpi_editor = editor_content(&dpi_text);
        self.toast("Списки синхронизированы с сервером");
    }

    fn save_rules(&mut self) {
        let vpn = clean_lines(&self.vpn.text());
        let direct = clean_lines(&self.direct.text());
        let smart = clean_lines(&self.smart.text());
        let auto = clean_lines(&self.auto.text());
        let subnets = clean_lines(&self.subnets.text());
        let apps = clean_lines(&self.apps.text());

        let _ = write_lines(&self.dir.join("vpn-domains.txt"), &vpn);
        let _ = write_lines(&self.dir.join("direct-dpi.txt"), &direct);
        let _ = write_lines(&self.dir.join("smart-dns-domains.txt"), &smart);
        let _ = write_lines(&self.dir.join("autohostlist.txt"), &auto);
        self.config.subnets = subnets;
        self.config.apps = apps;
        self.config.smart_dns = self.smart_dns.trim().to_string();
        self.save_config();
        self.logs.log("[UI] списки и правила сохранены");
        self.toast("Правила сохранены");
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
        let bundle = CloudBundle {
            vpn: clean_lines(&self.vpn.text()),
            direct: clean_lines(&self.direct.text()),
            smart: clean_lines(&self.smart.text()),
            auto: clean_lines(&self.auto.text()),
            subnets: clean_lines(&self.subnets.text()),
            apps: clean_lines(&self.apps.text()),
            dpi_config: self.dpi_editor.text(),
        };
        self.backend.send(Command::PushCloud {
            lists_url: url.to_string(),
            bundle,
        });
    }

    fn save_config(&mut self) {
        self.config.normalize();
        let _ = self.config.save(self.dir.join("app-config.json"));
    }

    fn save_prefs(&mut self) {
        self.prefs.normalize();
        self.prefs.save(&self.dir.join("ui-prefs.json"));
    }

    fn toast(&mut self, message: impl Into<String>) {
        self.toast = Some((message.into(), Instant::now()));
        self.last_anim_frame = Some(Instant::now());
    }

    fn filtered_logs(&self) -> String {
        let all = self.logs.snapshot();
        let filtered: Vec<String> = match self.log_source {
            LogSource::Service => all,
            LogSource::StreamA => all
                .into_iter()
                .filter(|l| l.contains("[DPI]") || l.contains("[AUTO]") || l.contains("Stream A"))
                .collect(),
            LogSource::StreamB => all
                .into_iter()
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
        if filtered.is_empty() {
            "Записей пока нет".to_string()
        } else {
            filtered.join("\n")
        }
    }

    fn view(&self) -> Element<'_, Message> {
        let p = &self.prefs;
        let titlebar = self.view_titlebar();

        let eased_sidebar = ease_out_cubic(self.sidebar_anim);
        let full_sidebar_w = p.px(236.0);
        let current_sidebar_w = (full_sidebar_w * eased_sidebar).round();

        let sidebar_el: Element<'_, Message> = if current_sidebar_w > 1.0 {
            container(self.view_sidebar(full_sidebar_w))
                .width(current_sidebar_w)
                .height(Fill)
                .clip(true)
                .style(theme::sidebar)
                .into()
        } else {
            Space::new().width(0).into()
        };

        let body = match self.tab {
            Tab::Connection => self.view_connection(),
            Tab::Routing => self.view_routing(),
            Tab::Config => self.view_config(),
            Tab::Settings => self.view_settings(),
        };

        let slide_top = ((1.0 - ease_out_cubic(self.tab_anim)) * p.px(8.0)).round();
        let main_pad = p.px(24.0);
        let main_area = container(column![Space::new().height(slide_top), body].spacing(0))
            .width(Fill)
            .height(Fill)
            .padding(main_pad)
            .clip(true);

        let shell_col = column![
            titlebar,
            row![sidebar_el, main_area].width(Fill).height(Fill)
        ]
        .width(Fill)
        .height(Fill);

        let shell_with_toast: Element<'_, Message> =
            if self.toast.is_some() || self.toast_anim > 0.02 {
                let toast_msg = self
                    .toast
                    .as_ref()
                    .map(|(m, _)| m.clone())
                    .unwrap_or_default();
                let toast_el = self.view_toast(toast_msg);
                let overlay = container(
                    column![
                        Space::new().height(Fill),
                        row![Space::new().width(Fill), toast_el].padding(Padding {
                            top: 0.0,
                            right: p.px(20.0),
                            bottom: p.px(20.0),
                            left: 0.0,
                        }),
                    ]
                    .width(Fill)
                    .height(Fill),
                )
                .width(Fill)
                .height(Fill);
                stack![shell_col, overlay].into()
            } else {
                shell_col.into()
            };

        let framed = container(shell_with_toast)
            .width(Fill)
            .height(Fill)
            .style(theme::window_shell);

        let with_resize = if self.is_maximized {
            framed.into()
        } else {
            add_resize_handles(framed.into())
        };

        let base: Element<'_, Message> = container(with_resize)
            .width(Fill)
            .height(Fill)
            .style(move |_| container::Style {
                text_color: Some(theme::t1()),
                ..container::Style::default()
            })
            .into();

        if self.import_open {
            modal(base, self.view_import(), Message::ImportCancel)
        } else if self.proc_modal_open {
            modal(
                base,
                self.view_process_picker(),
                Message::CloseProcessPicker,
            )
        } else {
            base
        }
    }

    fn view_titlebar(&self) -> Element<'_, Message> {
        let p = &self.prefs;
        let font = p.ui_font();
        let connected = matches!(self.status.state, EngineState::Connected);

        let sidebar_btn = button(icons::render(
            Icon::Sidebar,
            p.px(16.0),
            if p.sidebar_open {
                theme::t1()
            } else {
                theme::t2()
            },
        ))
        .padding(p.px(6.0))
        .style(theme::chrome_btn(false))
        .on_press(Message::ToggleSidebar);

        let brand = row![
            icons::render(Icon::Brand, p.px(20.0), Color::WHITE),
            text("Z-Guard").font(font).size(p.font(13.0)),
            container(
                text(concat!("v", env!("CARGO_PKG_VERSION")))
                    .font(font)
                    .size(p.font(10.0))
                    .style(theme::muted)
            )
            .padding([p.px(1.5), p.px(6.0)])
            .style(theme::pill(false)),
        ]
        .spacing(p.px(8.0))
        .align_y(Center);

        let drag_zone = mouse_area(
            row![
                Space::new().width(p.px(10.0)),
                brand,
                Space::new().width(Fill)
            ]
            .height(Fill)
            .align_y(Center),
        )
        .on_press(Message::DragWindow);

        let max_icon = if self.is_maximized {
            Icon::WinRestore
        } else {
            Icon::WinMax
        };

        let win_controls = row![
            button(icons::render(Icon::WinMin, p.px(12.0), theme::t2()))
                .padding([p.px(10.0), p.px(13.0)])
                .style(theme::chrome_btn(false))
                .on_press(Message::MinimizeWindow),
            button(icons::render(max_icon, p.px(12.0), theme::t2()))
                .padding([p.px(10.0), p.px(13.0)])
                .style(theme::chrome_btn(false))
                .on_press(Message::ToggleMaximize),
            button(icons::render(Icon::WinClose, p.px(12.0), theme::t2()))
                .padding([p.px(10.0), p.px(14.0)])
                .style(theme::chrome_btn(true))
                .on_press(Message::CloseWindow),
        ]
        .spacing(0)
        .align_y(Center);

        container(
            row![sidebar_btn, drag_zone, win_controls]
                .padding(Padding {
                    top: 0.0,
                    right: 0.0,
                    bottom: 0.0,
                    left: p.px(8.0),
                })
                .height(Fill)
                .align_y(Center),
        )
        .width(Fill)
        .height(p.px(38.0))
        .style(theme::titlebar(connected))
        .into()
    }

    fn view_sidebar(&self, width: f32) -> Element<'_, Message> {
        let p = &self.prefs;
        let font = p.ui_font();
        let connected = matches!(self.status.state, EngineState::Connected);

        let nav = column![
            text("УПРАВЛЕНИЕ")
                .font(font)
                .size(p.font(10.0))
                .style(theme::subtle),
            Space::new().height(p.px(4.0)),
            self.nav_item("Подключение", Icon::Power, Tab::Connection),
            self.nav_item("Маршрутизация", Icon::Route, Tab::Routing),
            self.nav_item("Конфигурация", Icon::Terminal, Tab::Config),
            self.nav_item("Настройки", Icon::Settings, Tab::Settings),
        ]
        .spacing(p.px(4.0));

        let status_card = container(
            column![
                row![
                    status_dot(&self.status.state, p.px(7.0)),
                    text(status_label(&self.status.state))
                        .font(font)
                        .size(p.font(12.0)),
                ]
                .spacing(p.px(8.0))
                .align_y(Center),
                text(profile_label(self.profile.as_ref()))
                    .font(font)
                    .size(p.font(11.0))
                    .style(theme::muted),
            ]
            .spacing(p.px(3.0)),
        )
        .width(Fill)
        .padding([p.px(10.0), p.px(12.0)])
        .style(if connected {
            theme::panel_active
        } else {
            theme::panel
        });

        let footer = column![
            status_card,
            Space::new().height(p.px(6.0)),
            container(Space::new().width(Fill).height(1.0)).style(theme::divider),
            Space::new().height(p.px(4.0)),
            self.sidebar_action("Панель сервера", Icon::Server, Message::OpenPanel),
            self.sidebar_action("Импорт профиля", Icon::Link, Message::ImportOpen),
        ]
        .spacing(p.px(4.0));

        container(
            column![nav, Space::new().height(Fill), footer]
                .width(Fill)
                .height(Fill),
        )
        .width(width)
        .height(Fill)
        .padding([p.px(16.0), p.px(14.0)])
        .into()
    }

    fn nav_item<'a>(&'a self, label: &'a str, icon: Icon, tab: Tab) -> Element<'a, Message> {
        let p = &self.prefs;
        let font = p.ui_font();
        let active = self.tab == tab;
        let fg = if active { theme::t1() } else { theme::t2() };
        let vein = container(Space::new().width(p.px(3.0)).height(p.px(16.0)))
            .style(theme::green_vein(active));

        button(
            row![
                vein,
                icons::render(icon, p.px(15.0), if active { theme::green() } else { fg }),
                text(label).font(font).size(p.font(13.0)),
            ]
            .spacing(p.px(9.0))
            .align_y(Center),
        )
        .width(Fill)
        .padding([p.px(9.0), p.px(10.0)])
        .style(theme::nav_btn(active))
        .on_press(Message::Tab(tab))
        .into()
    }

    fn sidebar_action<'a>(
        &'a self,
        label: &'a str,
        icon: Icon,
        msg: Message,
    ) -> Element<'a, Message> {
        let p = &self.prefs;
        let font = p.ui_font();
        button(
            row![
                icons::render(icon, p.px(15.0), theme::t2()),
                text(label).font(font).size(p.font(12.5)),
            ]
            .spacing(p.px(9.0))
            .align_y(Center),
        )
        .width(Fill)
        .padding([p.px(8.0), p.px(10.0)])
        .style(theme::nav_btn(false))
        .on_press(msg)
        .into()
    }

    fn view_connection(&self) -> Element<'_, Message> {
        let p = &self.prefs;
        let font = p.ui_font();
        let state = &self.status.state;
        let connected = matches!(state, EngineState::Connected);
        let connecting = matches!(state, EngineState::Connecting);
        let profile = self.profile.as_ref();

        let name = profile.map(|pr| pr.name.as_str()).unwrap_or("Нет профиля");
        let endpoint = if !self.status.endpoint.is_empty() {
            self.status.endpoint.clone()
        } else {
            profile
                .map(|pr| format!("{}:{}", pr.endpoint, pr.port))
                .unwrap_or_else(|| "Импортируйте zguard://".into())
        };
        let wg_addr = if !self.status.tun_ip.is_empty() {
            self.status.tun_ip.clone()
        } else {
            profile
                .map(|pr| pr.wg.address.clone())
                .unwrap_or_else(|| "—".into())
        };
        let transport_short = profile
            .map(|pr| match pr.transport_kind() {
                zguard_proto::Transport::IcmpCgnat => "ICMP + wgobfs",
                zguard_proto::Transport::UdpWgobfs => "UDP + wgobfs",
            })
            .unwrap_or("—");

        let split = self.config.routing_mode != "full";
        let mode_toggle = container(
            row![
                button(
                    text("Раздельная маршрутизация")
                        .font(font)
                        .size(p.font(12.0))
                )
                .padding([p.px(6.0), p.px(12.0)])
                .style(theme::seg_btn(split))
                .on_press(Message::ModeChanged("Раздельная")),
                button(text("Весь трафик").font(font).size(p.font(12.0)))
                    .padding([p.px(6.0), p.px(12.0)])
                    .style(theme::seg_btn(!split))
                    .on_press(Message::ModeChanged("Полная")),
            ]
            .spacing(p.px(3.0)),
        )
        .padding(p.px(3.0))
        .style(theme::segmented_wrap);

        let top_bar = row![
            text("Подключение").font(font).size(p.font(21.0)),
            Space::new().width(Fill),
            mode_toggle,
        ]
        .align_y(Center)
        .spacing(p.px(12.0));

        let hero_left = column![
            row![
                status_dot(state, p.px(9.0)),
                text(status_label(state)).font(font).size(p.font(22.0)),
            ]
            .spacing(p.px(10.0))
            .align_y(Center),
            text(format!("{name} · {endpoint} · {wg_addr}"))
                .font(font)
                .size(p.font(12.5))
                .style(theme::muted)
                .wrapping(text::Wrapping::WordOrGlyph),
        ]
        .width(Fill)
        .spacing(p.px(6.0));

        let action_btn = button(
            text(if connected {
                "Отключить"
            } else if connecting {
                "Подключение…"
            } else {
                "Подключить"
            })
            .font(font)
            .size(p.font(13.5)),
        )
        .padding([p.px(11.0), p.px(22.0)])
        .style(if connected {
            theme::danger_btn
        } else {
            theme::primary_btn
        })
        .on_press(if connected || connecting {
            Message::Disconnect
        } else {
            Message::Connect
        });

        let hero_right = row![
            kv(
                "Задержка",
                self.status
                    .ping_ms
                    .map(|v| format!("{v} мс"))
                    .unwrap_or_else(|| "—".into()),
                p,
            ),
            kv("Маршруты", self.status.routes.to_string(), p),
            container(Space::new().width(1.0).height(p.px(32.0))).style(theme::divider),
            action_btn,
        ]
        .width(Shrink)
        .spacing(p.px(18.0))
        .align_y(Center);

        let hero = container(
            row![hero_left, hero_right]
                .spacing(p.px(20.0))
                .align_y(Center),
        )
        .width(Fill)
        .padding(p.px(22.0))
        .clip(true)
        .style(if connected {
            theme::panel_active
        } else {
            theme::panel
        });

        let smart_label = if self.smart_dns.trim().is_empty() {
            "Smart DNS: выкл".to_string()
        } else {
            format!("Smart: {}", self.smart_dns.trim())
        };

        let lane_b_left = column![
            row![
                status_dot_value(self.status.stream_b, p.px(8.0)),
                text("Туннель WireGuard").font(font).size(p.font(14.0)),
                pill_text(transport_short, false, p),
            ]
            .spacing(p.px(8.0))
            .align_y(Center),
            text("Домены с геоограничениями, выбранные процессы и пользовательские подсети")
                .font(font)
                .size(p.font(12.0))
                .style(theme::muted)
                .wrapping(text::Wrapping::WordOrGlyph),
            row![
                pill_text("DNS 127.0.0.1", self.status.stream_b, p),
                pill_text(smart_label, false, p),
            ]
            .spacing(p.px(6.0))
            .align_y(Center),
        ]
        .width(Fill)
        .spacing(p.px(6.0));

        let yt_text = if split {
            "YouTube: через туннель"
        } else {
            "YouTube: проверить"
        };
        let lane_b = container(
            row![
                lane_b_left,
                button(text(yt_text).font(font).size(p.font(12.0)))
                    .padding([p.px(8.0), p.px(14.0)])
                    .style(theme::quiet_btn)
                    .on_press(Message::CheckYoutube),
            ]
            .spacing(p.px(18.0))
            .align_y(Center),
        )
        .width(Fill)
        .padding([p.px(16.0), p.px(18.0)])
        .clip(true);

        let lane_a_left = column![
            row![
                status_dot_value(self.status.stream_a, p.px(8.0)),
                text("Прямой канал с DPI-обходом")
                    .font(font)
                    .size(p.font(14.0)),
                pill_text("zapret2", self.status.stream_a, p),
                pill_text(format!("автосписок: {}", self.status.auto_count), false, p),
            ]
            .spacing(p.px(8.0))
            .align_y(Center),
            text("Игры, российские сервисы и прямой обход DPI без туннелирования")
                .font(font)
                .size(p.font(12.0))
                .style(theme::muted)
                .wrapping(text::Wrapping::WordOrGlyph),
        ]
        .width(Fill)
        .spacing(p.px(5.0));

        let lane_a = container(
            row![
                lane_a_left,
                button(text("Правила").font(font).size(p.font(12.0)))
                    .padding([p.px(8.0), p.px(14.0)])
                    .style(theme::quiet_btn)
                    .on_press(Message::Tab(Tab::Routing)),
            ]
            .spacing(p.px(18.0))
            .align_y(Center),
        )
        .width(Fill)
        .padding([p.px(16.0), p.px(18.0)])
        .clip(true);

        let lanes_card = container(
            column![
                lane_b,
                container(Space::new().width(Fill).height(1.0)).style(theme::divider),
                lane_a,
            ]
            .spacing(0),
        )
        .width(Fill)
        .clip(true)
        .style(theme::panel);

        let mut content = column![
            top_bar,
            hero,
            text("Активные каналы трафика")
                .font(font)
                .size(p.font(12.5))
                .style(theme::muted),
            lanes_card,
        ]
        .spacing(p.px(14.0));

        if let EngineState::Error(error) = state {
            content = content.push(
                container(
                    text(error.clone())
                        .font(font)
                        .size(p.font(12.0))
                        .wrapping(text::Wrapping::WordOrGlyph),
                )
                .width(Fill)
                .padding(p.px(12.0))
                .style(theme::error_box),
            );
        }

        scrollable(content).height(Fill).into()
    }

    fn view_routing(&self) -> Element<'_, Message> {
        let p = &self.prefs;
        let font = p.ui_font();
        let stack_columns = p.ui_scale >= 1.15 || self.window_size.width < 1040.0;

        let header = row![
            text("Маршрутизация").font(font).size(p.font(21.0)),
            Space::new().width(Fill),
            checkbox(self.config.cloud_sync)
                .label("Синхронизация с сервером")
                .size(p.px(16.0))
                .text_size(p.font(12.5))
                .style(theme::green_checkbox)
                .on_toggle(Message::CloudSync),
            button(text("Сохранить").font(font).size(p.font(12.5)))
                .padding([p.px(8.0), p.px(16.0)])
                .style(theme::primary_btn)
                .on_press(Message::SaveRules),
        ]
        .align_y(Center)
        .spacing(p.px(12.0));

        let smart_presets = column![
            row![
                self.preset_btn("Выкл", ""),
                self.preset_btn("dns.malw.link", "dns.malw.link"),
            ]
            .spacing(p.px(6.0)),
            row![
                self.preset_btn("dns.comss.one", "dns.comss.one"),
                self.preset_btn("xbox-dns.ru", "xbox-dns.ru"),
            ]
            .spacing(p.px(6.0)),
        ]
        .spacing(p.px(6.0))
        .width(Fill);

        let smart_left = container(
            column![
                row![
                    text_input("dns.example | https://... | 1.2.3.4", &self.smart_dns)
                        .font(font)
                        .size(p.font(12.5))
                        .padding(p.px(8.0))
                        .style(theme::dark_input)
                        .on_input(Message::SmartDnsChanged)
                        .width(Fill),
                    button(text("Проверить").font(font).size(p.font(12.0)))
                        .padding([p.px(8.0), p.px(12.0)])
                        .style(theme::secondary_btn)
                        .on_press(Message::CheckSmartDns),
                ]
                .spacing(p.px(8.0))
                .align_y(Center),
                pick_list(
                    ["Только для Smart-списка", "Весь трафик"],
                    Some(if self.config.smart_dns_mode == "all" {
                        "Весь трафик"
                    } else {
                        "Только для Smart-списка"
                    }),
                    Message::SmartModeChanged,
                )
                .font(font)
                .text_size(p.font(12.5))
                .padding(p.px(8.0))
                .style(theme::dark_pick_list)
                .width(Fill),
                smart_presets,
            ]
            .spacing(p.px(10.0)),
        )
        .width(Fill)
        .clip(true);

        let smart_right = container(
            column![
                row![
                    text("Домены через Smart DNS")
                        .font(font)
                        .size(p.font(13.0))
                        .width(Fill)
                        .wrapping(text::Wrapping::WordOrGlyph),
                    pill_text("smart-dns-domains.txt", false, p),
                ]
                .spacing(p.px(8.0))
                .align_y(Center),
                text("Приоритет выше VPN и исключений .ru")
                    .font(font)
                    .size(p.font(11.0))
                    .style(theme::subtle),
                editor(&self.smart)
                    .height(p.px(155.0))
                    .size(p.font(12.5))
                    .font(iced::Font::MONOSPACE)
                    .style(theme::dark_editor)
                    .on_action(|action| Message::Editor(EditorKind::Smart, action)),
            ]
            .spacing(p.px(6.0)),
        )
        .width(Fill)
        .clip(true);

        let smart_body: Element<'_, Message> = if stack_columns {
            column![smart_left, smart_right].spacing(p.px(14.0)).into()
        } else {
            row![smart_left, smart_right].spacing(p.px(18.0)).into()
        };

        let smart_panel = container(
            column![
                row![
                    text("Персональный / Smart DNS").font(font).size(p.font(14.5)),
                    pill_text("DoT · DoH · IP", false, p),
                ]
                .spacing(p.px(10.0))
                .align_y(Center),
                text("Подменяет IP для выбранных сервисов (AI Studio, Gemini) на SNI-прокси в обход блокировки IP сервера")
                    .font(font)
                    .size(p.font(12.0))
                    .style(theme::muted)
                    .wrapping(text::Wrapping::WordOrGlyph),
                smart_body,
            ]
            .spacing(p.px(10.0)),
        )
        .width(Fill)
        .padding(p.px(18.0))
        .clip(true)
        .style(theme::panel);

        let vpn_panel = self.editor_panel(
            "Домены через туннель",
            "vpn-domains.txt",
            EditorKind::Vpn,
            &self.vpn,
            None,
        );
        let direct_panel = self.editor_panel(
            "Прямой DPI-обход",
            "direct-dpi.txt",
            EditorKind::Direct,
            &self.direct,
            None,
        );

        let auto_count = clean_lines(&self.auto.text()).len();
        let auto_extra: Element<'_, Message> = row![
            pill_text(format!("{auto_count} записей"), auto_count > 0, p),
            button(
                row![
                    icons::render(Icon::Trash, p.px(12.0), Color::from_rgb8(248, 175, 175)),
                    text("Очистить").font(font).size(p.font(11.5)),
                ]
                .spacing(p.px(5.0))
                .align_y(Center),
            )
            .padding([p.px(4.0), p.px(9.0)])
            .style(theme::danger_btn)
            .on_press(Message::ClearAutoList),
        ]
        .spacing(p.px(6.0))
        .align_y(Center)
        .into();

        let auto_panel = self.editor_panel(
            "Autohostlist (авто-WireGuard)",
            "autohostlist.txt",
            EditorKind::Auto,
            &self.auto,
            Some(auto_extra),
        );
        let subnet_panel = self.editor_panel(
            "Подсети (CIDR)",
            "по одной на строку",
            EditorKind::Subnets,
            &self.subnets,
            None,
        );

        let apps_extra: Element<'_, Message> =
            button(text("Выбрать процессы").font(font).size(p.font(11.5)))
                .padding([p.px(5.0), p.px(11.0)])
                .style(theme::secondary_btn)
                .on_press(Message::OpenProcessPicker)
                .into();
        let apps_panel = self.editor_panel(
            "Приложения (.exe) через WireGuard",
            "имена процессов",
            EditorKind::Apps,
            &self.apps,
            Some(apps_extra),
        );

        let doh_notice = container(
            column![
                row![
                    pill_text("Важно", true, p),
                    text("Отключите «Безопасный DNS (DoH)» в браузере")
                        .font(font)
                        .size(p.font(13.0)),
                ]
                .spacing(p.px(8.0))
                .align_y(Center),
                text("При включённом DoH браузер обходит системный DNS 127.0.0.1:53, и доменная split-маршрутизация работает неточно. Заблокированные IP и не-браузерные приложения (например Telegram.exe) при сбоях добавляются в WireGuard автоматически.")
                    .font(font)
                    .size(p.font(12.0))
                    .style(theme::muted)
                    .wrapping(text::Wrapping::WordOrGlyph),
            ]
            .spacing(p.px(6.0)),
        )
        .width(Fill)
        .padding(p.px(14.0))
        .clip(true)
        .style(theme::panel);

        let mut list_blocks = column![doh_notice, smart_panel].spacing(p.px(14.0));
        if stack_columns {
            list_blocks = list_blocks
                .push(vpn_panel)
                .push(direct_panel)
                .push(auto_panel)
                .push(subnet_panel)
                .push(apps_panel);
        } else {
            list_blocks = list_blocks
                .push(row![vpn_panel, direct_panel].spacing(p.px(14.0)))
                .push(row![auto_panel, subnet_panel].spacing(p.px(14.0)))
                .push(apps_panel);
        }

        let scroll_content = container(list_blocks).padding(Padding {
            top: 0.0,
            right: p.px(6.0),
            bottom: 0.0,
            left: 0.0,
        });

        column![header, scrollable(scroll_content).height(Fill)]
            .spacing(p.px(14.0))
            .height(Fill)
            .into()
    }

    fn preset_btn<'a>(&'a self, label: &'a str, target: &'a str) -> Element<'a, Message> {
        let p = &self.prefs;
        let font = p.ui_font();
        let active = self.smart_dns.trim() == target;
        button(
            container(text(label).font(font).size(p.font(11.5)))
                .width(Fill)
                .align_x(Center),
        )
        .width(Fill)
        .padding([p.px(6.0), p.px(8.0)])
        .style(theme::seg_btn(active))
        .on_press(Message::SmartPreset(target.to_string()))
        .into()
    }

    fn view_config(&self) -> Element<'_, Message> {
        let p = &self.prefs;
        let font = p.ui_font();

        let sub_tabs = container(
            row![
                button(text("Профиль и журнал").font(font).size(p.font(12.0)))
                    .padding([p.px(6.0), p.px(12.0)])
                    .style(theme::seg_btn(
                        self.config_sub == ConfigSubTab::ProfileAndLogs
                    ))
                    .on_press(Message::ConfigSubTab(ConfigSubTab::ProfileAndLogs)),
                button(
                    text("Конфиг DPI (zapret2 / Lua)")
                        .font(font)
                        .size(p.font(12.0))
                )
                .padding([p.px(6.0), p.px(12.0)])
                .style(theme::seg_btn(self.config_sub == ConfigSubTab::DpiConfig))
                .on_press(Message::ConfigSubTab(ConfigSubTab::DpiConfig)),
            ]
            .spacing(p.px(3.0)),
        )
        .padding(p.px(3.0))
        .style(theme::segmented_wrap);

        let header = row![
            text("Конфигурация").font(font).size(p.font(21.0)),
            Space::new().width(Fill),
            sub_tabs,
            button(text("Импорт zguard://").font(font).size(p.font(12.0)))
                .padding([p.px(7.0), p.px(14.0)])
                .style(theme::primary_btn)
                .on_press(Message::ImportOpen),
        ]
        .spacing(p.px(10.0))
        .align_y(Center);

        if self.config_sub == ConfigSubTab::DpiConfig {
            return column![header, self.view_dpi_editor()]
                .spacing(p.px(14.0))
                .height(Fill)
                .into();
        }

        let profile = self.profile.as_ref();
        let profile_panel = container(
            column![
                text("Профиль подключения").font(font).size(p.font(14.0)),
                kv_row(
                    "Название",
                    profile.map(|pr| pr.name.clone()).unwrap_or_else(|| "Не загружен".into()),
                    p,
                ),
                kv_row(
                    "Сервер",
                    profile
                        .map(|pr| format!("{}:{}", pr.endpoint, pr.port))
                        .unwrap_or_else(|| "—".into()),
                    p,
                ),
                kv_row(
                    "WireGuard адрес",
                    profile
                        .map(|pr| format!("{} → {}", pr.wg.address, pr.wg.server_ip))
                        .unwrap_or_else(|| "—".into()),
                    p,
                ),
                kv_row(
                    "MTU / Keepalive",
                    profile
                        .map(|pr| format!("{} / {} с", pr.wg.mtu, pr.wg.keepalive))
                        .unwrap_or_else(|| "—".into()),
                    p,
                ),
                text("Ключи, эндпоинт, MTU и Keepalive выдаются сервером в zguard:// и жёстко связаны с wg0.conf / обфускатором — ручное изменение не требуется.")
                    .font(font)
                    .size(p.font(11.0))
                    .style(theme::subtle)
                    .wrapping(text::Wrapping::WordOrGlyph),
            ]
            .spacing(p.px(8.0)),
        )
        .width(Fill)
        .padding(p.px(18.0))
        .clip(true)
        .style(theme::panel);

        let log_tabs = container(
            row![
                log_tab_btn("Служба", LogSource::Service, self.log_source, p),
                log_tab_btn("Поток А", LogSource::StreamA, self.log_source, p),
                log_tab_btn("Поток Б", LogSource::StreamB, self.log_source, p),
            ]
            .spacing(p.px(2.0)),
        )
        .padding(p.px(2.0))
        .style(theme::segmented_wrap);

        let logs_panel = container(
            column![
                row![
                    text("Журнал событий").font(font).size(p.font(14.0)),
                    Space::new().width(Fill),
                    log_tabs,
                    button(
                        row![
                            icons::render(Icon::Copy, p.px(13.0), theme::t2()),
                            text("Копировать").font(font).size(p.font(11.5)),
                        ]
                        .spacing(p.px(5.0))
                        .align_y(Center),
                    )
                    .padding([p.px(6.0), p.px(10.0)])
                    .style(theme::quiet_btn)
                    .on_press(Message::CopyLogs),
                    button(icons::render(Icon::Trash, p.px(13.0), theme::t2()))
                        .padding([p.px(6.0), p.px(9.0)])
                        .style(theme::quiet_btn)
                        .on_press(Message::ClearLogs),
                ]
                .spacing(p.px(8.0))
                .align_y(Center),
                scrollable(
                    container(
                        text(self.filtered_logs())
                            .font(iced::Font::MONOSPACE)
                            .size(p.font(12.0))
                            .wrapping(text::Wrapping::WordOrGlyph),
                    )
                    .width(Fill)
                    .padding(p.px(12.0))
                    .style(theme::log_box)
                )
                .height(Fill),
            ]
            .spacing(p.px(10.0)),
        )
        .width(Fill)
        .height(Fill)
        .padding(p.px(18.0))
        .clip(true)
        .style(theme::panel);

        column![header, profile_panel, logs_panel]
            .spacing(p.px(14.0))
            .height(Fill)
            .into()
    }

    fn view_dpi_editor(&self) -> Element<'_, Message> {
        let p = &self.prefs;
        let font = p.ui_font();
        let raw = self.dpi_editor.text();
        let parsed = DpiStrategy::parse(&raw);

        let presets = row![
            dpi_preset_btn("Стандартный Lua", DEFAULT_DPI_CONFIG_LUA, p),
            dpi_preset_btn("Усиленный (ТСПУ)", PRESET_AGGRESSIVE_LUA, p),
            dpi_preset_btn("Мягкий split", PRESET_SOFT_SPLIT_LUA, p),
            dpi_preset_btn("Флаги zapret2", PRESET_RAW_CLI, p),
            Space::new().width(Fill),
            button(text("Вставить из буфера").font(font).size(p.font(11.5)))
                .padding([p.px(6.0), p.px(11.0)])
                .style(theme::secondary_btn)
                .on_press(Message::PasteDpiConfig),
            button(
                row![
                    icons::render(Icon::Copy, p.px(12.5), theme::t2()),
                    text("Копировать").font(font).size(p.font(11.5)),
                ]
                .spacing(p.px(5.0))
                .align_y(Center),
            )
            .padding([p.px(6.0), p.px(11.0)])
            .style(theme::quiet_btn)
            .on_press(Message::CopyDpiConfig),
        ]
        .spacing(p.px(8.0))
        .align_y(Center);

        let status_bar: Element<'_, Message> = match &parsed {
            Ok(strat) => container(
                row![
                    icons::render(Icon::Check, p.px(14.0), theme::green()),
                    text(strat.summary())
                        .font(font)
                        .size(p.font(12.0))
                        .style(|_: &iced::Theme| iced::widget::text::Style {
                            color: Some(theme::green())
                        }),
                ]
                .spacing(p.px(8.0))
                .align_y(Center),
            )
            .width(Fill)
            .padding([p.px(8.0), p.px(12.0)])
            .style(theme::panel_active)
            .into(),
            Err(err) => container(text(err.clone()).font(font).size(p.font(12.0)))
                .width(Fill)
                .padding([p.px(8.0), p.px(12.0)])
                .style(theme::error_box)
                .into(),
        };

        let mut apply_btn = button(text("Сохранить и применить").font(font).size(p.font(12.5)))
            .padding([p.px(8.0), p.px(16.0)])
            .style(theme::primary_btn);
        if parsed.is_ok() {
            apply_btn = apply_btn.on_press(Message::SaveDpiConfig);
        }

        container(
            column![
                row![
                    column![
                        text("Редактор конфигурации DPI (dpi-config.lua)").font(font).size(p.font(14.5)),
                        text("Поддерживает Lua-таблицы Z-Guard и прямые аргументы zapret2 / winws2 из сообщества. Применяется горячо без разрыва WG.")
                            .font(font)
                            .size(p.font(11.5))
                            .style(theme::muted)
                            .wrapping(text::Wrapping::WordOrGlyph),
                    ]
                    .width(Fill)
                    .spacing(p.px(2.0)),
                    apply_btn,
                ]
                .spacing(p.px(12.0))
                .align_y(Center),
                presets,
                status_bar,
                editor(&self.dpi_editor)
                    .height(Fill)
                    .size(p.font(12.5))
                    .font(iced::Font::MONOSPACE)
                    .style(theme::dark_editor)
                    .on_action(|action| Message::Editor(EditorKind::Dpi, action)),
            ]
            .spacing(p.px(10.0)),
        )
        .width(Fill)
        .height(Fill)
        .padding(p.px(18.0))
        .clip(true)
        .style(theme::panel)
        .into()
    }

    fn view_settings(&self) -> Element<'_, Message> {
        let p = &self.prefs;
        let font = p.ui_font();

        let header = row![
            text("Настройки").font(font).size(p.font(21.0)),
            Space::new().width(Fill),
            button(
                row![
                    icons::render(Icon::Refresh, p.px(13.0), theme::t2()),
                    text("Сбросить UI").font(font).size(p.font(12.0)),
                ]
                .spacing(p.px(6.0))
                .align_y(Center),
            )
            .padding([p.px(7.0), p.px(12.0)])
            .style(theme::quiet_btn)
            .on_press(Message::ResetUiPrefs),
        ]
        .align_y(Center);

        let scale_row = container(
            row![
                scale_btn("90%", 0.90, p),
                scale_btn("100%", 1.00, p),
                scale_btn("115%", 1.15, p),
                scale_btn("130%", 1.30, p),
            ]
            .spacing(p.px(4.0)),
        )
        .padding(p.px(3.0))
        .style(theme::segmented_wrap);

        let font_step = container(
            row![
                font_btn("-2", -2, p),
                font_btn("0", 0, p),
                font_btn("+2", 2, p),
                font_btn("+4", 4, p),
                font_btn("+6", 6, p),
            ]
            .spacing(p.px(4.0)),
        )
        .padding(p.px(3.0))
        .style(theme::segmented_wrap);

        let font_family_row = container(
            row![
                button(text("Системный").font(font).size(p.font(12.0)))
                    .padding([p.px(6.0), p.px(12.0)])
                    .style(theme::seg_btn(p.font_family != "mono"))
                    .on_press(Message::SetFontFamily("sans")),
                button(text("Моноширинный").font(font).size(p.font(12.0)))
                    .padding([p.px(6.0), p.px(12.0)])
                    .style(theme::seg_btn(p.font_family == "mono"))
                    .on_press(Message::SetFontFamily("mono")),
            ]
            .spacing(p.px(4.0)),
        )
        .padding(p.px(3.0))
        .style(theme::segmented_wrap);

        let appearance_panel = container(
            column![
                text("Внешний вид").font(font).size(p.font(14.5)),
                setting_row(
                    "Масштаб интерфейса",
                    "Увеличивает отступы, кнопки и панели",
                    scale_row,
                    p
                ),
                container(Space::new().width(Fill).height(1.0)).style(theme::divider),
                setting_row(
                    "Размер шрифта",
                    "Дополнительное смещение размера текста",
                    font_step,
                    p
                ),
                container(Space::new().width(Fill).height(1.0)).style(theme::divider),
                setting_row(
                    "Шрифт интерфейса",
                    "Основная гарнитура текста",
                    font_family_row,
                    p
                ),
            ]
            .spacing(p.px(12.0)),
        )
        .width(Fill)
        .padding(p.px(18.0))
        .clip(true)
        .style(theme::panel);

        let behavior_panel = container(
            column![
                text("Поведение и система").font(font).size(p.font(14.5)),
                checkbox(p.auto_connect)
                    .label("Автоматически подключаться при запуске")
                    .size(p.px(16.0))
                    .text_size(p.font(13.0))
                    .style(theme::green_checkbox)
                    .on_toggle(Message::SetAutoConnect),
                checkbox(p.start_minimized)
                    .label("Запускать свёрнутым в системный трей")
                    .size(p.px(16.0))
                    .text_size(p.font(13.0))
                    .style(theme::green_checkbox)
                    .on_toggle(Message::SetStartMinimized),
                checkbox(p.minimize_to_tray)
                    .label("Сворачивать в трей при нажатии на крестик")
                    .size(p.px(16.0))
                    .text_size(p.font(13.0))
                    .style(theme::green_checkbox)
                    .on_toggle(Message::SetMinimizeToTray),
                container(Space::new().width(Fill).height(1.0)).style(theme::divider),
                row![
                    column![
                        text("Рабочая папка и списки").font(font).size(p.font(13.0)),
                        text(self.dir.display().to_string())
                            .font(iced::Font::MONOSPACE)
                            .size(p.font(11.0))
                            .style(theme::muted)
                            .wrapping(text::Wrapping::WordOrGlyph),
                    ]
                    .width(Fill)
                    .spacing(p.px(2.0)),
                    button(text("Открыть папку").font(font).size(p.font(12.0)))
                        .padding([p.px(8.0), p.px(14.0)])
                        .style(theme::secondary_btn)
                        .on_press(Message::OpenConfigFolder),
                ]
                .spacing(p.px(12.0))
                .align_y(Center),
            ]
            .spacing(p.px(12.0)),
        )
        .width(Fill)
        .padding(p.px(18.0))
        .clip(true)
        .style(theme::panel);

        scrollable(
            column![header, appearance_panel, behavior_panel]
                .spacing(p.px(14.0))
                .padding(Padding {
                    top: 0.0,
                    right: p.px(6.0),
                    bottom: 0.0,
                    left: 0.0,
                }),
        )
        .height(Fill)
        .into()
    }

    fn editor_panel<'a>(
        &'a self,
        title: &'a str,
        badge: &'a str,
        kind: EditorKind,
        content: &'a text_editor::Content,
        extra: Option<Element<'a, Message>>,
    ) -> Element<'a, Message> {
        let p = &self.prefs;
        let font = p.ui_font();
        let mut head = row![
            text(title)
                .font(font)
                .size(p.font(13.5))
                .width(Fill)
                .wrapping(text::Wrapping::WordOrGlyph),
            pill_text(badge, false, p),
        ]
        .spacing(p.px(8.0))
        .align_y(Center);
        if let Some(el) = extra {
            head = head.push(el);
        }

        container(
            column![
                head,
                editor(content)
                    .height(p.px(138.0))
                    .size(p.font(12.5))
                    .font(iced::Font::MONOSPACE)
                    .style(theme::dark_editor)
                    .on_action(move |action| Message::Editor(kind, action)),
            ]
            .spacing(p.px(8.0)),
        )
        .padding(p.px(16.0))
        .width(Fill)
        .clip(true)
        .style(theme::panel)
        .into()
    }

    fn view_process_picker(&self) -> Element<'_, Message> {
        let p = &self.prefs;
        let font = p.ui_font();
        let query = self.proc_search.trim().to_ascii_lowercase();

        let mut list_col = column![].spacing(p.px(4.0));
        let mut shown = 0usize;
        for proc in &self.proc_list {
            if !query.is_empty() && !proc.exe.to_ascii_lowercase().contains(&query) {
                continue;
            }
            shown += 1;
            let checked = self.proc_selected.contains(&proc.exe.to_ascii_lowercase());
            let name_for_toggle = proc.exe.clone();
            let count = proc.pids;
            let row_item = container(
                row![
                    checkbox(checked)
                        .label(proc.exe.clone())
                        .size(p.px(16.0))
                        .text_size(p.font(13.0))
                        .style(theme::green_checkbox)
                        .on_toggle(move |v| Message::ProcessToggle(name_for_toggle.clone(), v))
                        .width(Fill),
                    pill_text(format!("{count} PID"), checked, p),
                ]
                .spacing(p.px(8.0))
                .align_y(Center),
            )
            .width(Fill)
            .padding([p.px(6.0), p.px(10.0)])
            .style(if checked {
                theme::panel_active
            } else {
                theme::panel
            });
            list_col = list_col.push(row_item);
        }

        if shown == 0 {
            list_col = list_col.push(
                text("Процессы не найдены")
                    .font(font)
                    .size(p.font(12.5))
                    .style(theme::muted),
            );
        }

        container(
            column![
                row![
                    text("Выбор процессов (Диспетчер задач)")
                        .font(font)
                        .size(p.font(16.5)),
                    Space::new().width(Fill),
                    text(format!("Выбрано: {}", self.proc_selected.len()))
                        .font(font)
                        .size(p.font(12.0))
                        .style(|_: &iced::Theme| iced::widget::text::Style {
                            color: Some(theme::green())
                        }),
                    button(icons::render(Icon::Refresh, p.px(14.0), theme::t2()))
                        .padding(p.px(6.0))
                        .style(theme::quiet_btn)
                        .on_press(Message::RefreshProcessPicker),
                ]
                .spacing(p.px(10.0))
                .align_y(Center),
                text_input(
                    "Поиск процесса (например: chrome.exe, discord.exe, steam.exe)…",
                    &self.proc_search
                )
                .font(font)
                .size(p.font(13.0))
                .padding(p.px(9.0))
                .style(theme::dark_input)
                .on_input(Message::ProcessSearchChanged),
                scrollable(list_col).height(p.px(340.0)),
                row![
                    Space::new().width(Fill),
                    button(text("Отмена").font(font).size(p.font(12.5)))
                        .padding([p.px(8.0), p.px(14.0)])
                        .style(theme::quiet_btn)
                        .on_press(Message::CloseProcessPicker),
                    button(text("Применить").font(font).size(p.font(12.5)))
                        .padding([p.px(8.0), p.px(16.0)])
                        .style(theme::primary_btn)
                        .on_press(Message::ApplyProcessPicker),
                ]
                .spacing(p.px(8.0)),
            ]
            .spacing(p.px(12.0)),
        )
        .width(p.px(560.0))
        .padding(p.px(20.0))
        .clip(true)
        .style(theme::panel_active)
        .into()
    }

    fn view_import(&self) -> Element<'_, Message> {
        let p = &self.prefs;
        let font = p.ui_font();
        container(
            column![
                row![
                    icons::render(Icon::Brand, p.px(22.0), Color::WHITE),
                    text("Импорт профиля zguard://")
                        .font(font)
                        .size(p.font(17.0)),
                ]
                .spacing(p.px(10.0))
                .align_y(Center),
                text("Вставьте ссылку, выданную панелью управления Z-Guard.")
                    .font(font)
                    .size(p.font(12.5))
                    .style(theme::muted)
                    .wrapping(text::Wrapping::WordOrGlyph),
                text_input("zguard://...", &self.import_link)
                    .font(font)
                    .size(p.font(13.0))
                    .padding(p.px(10.0))
                    .style(theme::dark_input)
                    .on_input(Message::ImportChanged)
                    .on_submit(Message::ImportSubmit),
                row![
                    Space::new().width(Fill),
                    button(text("Отмена").font(font).size(p.font(12.5)))
                        .padding([p.px(8.0), p.px(14.0)])
                        .style(theme::quiet_btn)
                        .on_press(Message::ImportCancel),
                    button(text("Импортировать").font(font).size(p.font(12.5)))
                        .padding([p.px(8.0), p.px(16.0)])
                        .style(theme::primary_btn)
                        .on_press(Message::ImportSubmit),
                ]
                .spacing(p.px(8.0)),
            ]
            .spacing(p.px(14.0)),
        )
        .width(p.px(540.0))
        .padding(p.px(22.0))
        .clip(true)
        .style(theme::panel_active)
        .into()
    }

    fn view_toast(&self, message: String) -> Element<'_, Message> {
        let p = &self.prefs;
        let font = p.ui_font();
        let offset = ((1.0 - ease_out_cubic(self.toast_anim)) * p.px(10.0)).round();
        column![
            container(
                row![
                    icons::render(Icon::Check, p.px(14.0), theme::green()),
                    text(message).font(font).size(p.font(12.5)),
                ]
                .spacing(p.px(8.0))
                .align_y(Center),
            )
            .padding([p.px(9.0), p.px(14.0)])
            .style(theme::toast_box),
            Space::new().height(offset),
        ]
        .into()
    }
}

fn pill_text(label: impl Into<String>, active: bool, p: &UiPrefs) -> Element<'static, Message> {
    container(
        text(label.into())
            .font(p.ui_font())
            .size(p.font(10.5))
            .style(theme::muted),
    )
    .padding([p.px(2.0), p.px(7.0)])
    .style(theme::pill(active))
    .into()
}

fn dpi_preset_btn<'a>(label: &'a str, preset: &'static str, p: &UiPrefs) -> Element<'a, Message> {
    button(text(label).font(p.ui_font()).size(p.font(11.5)))
        .padding([p.px(6.0), p.px(10.0)])
        .style(theme::quiet_btn)
        .on_press(Message::DpiPreset(preset))
        .into()
}

fn add_resize_handles(content: Element<'_, Message>) -> Element<'_, Message> {
    let edge = 4.0;
    let corner = 8.0;

    let top = row![
        mouse_area(Space::new().width(corner).height(edge))
            .on_press(Message::ResizeWindow(Direction::NorthWest)),
        mouse_area(Space::new().width(Fill).height(edge))
            .on_press(Message::ResizeWindow(Direction::North)),
        mouse_area(Space::new().width(corner).height(edge))
            .on_press(Message::ResizeWindow(Direction::NorthEast)),
    ];
    let bottom = row![
        mouse_area(Space::new().width(corner).height(edge))
            .on_press(Message::ResizeWindow(Direction::SouthWest)),
        mouse_area(Space::new().width(Fill).height(edge))
            .on_press(Message::ResizeWindow(Direction::South)),
        mouse_area(Space::new().width(corner).height(edge))
            .on_press(Message::ResizeWindow(Direction::SouthEast)),
    ];
    let middle = row![
        mouse_area(Space::new().width(edge).height(Fill))
            .on_press(Message::ResizeWindow(Direction::West)),
        Space::new().width(Fill).height(Fill),
        mouse_area(Space::new().width(edge).height(Fill))
            .on_press(Message::ResizeWindow(Direction::East)),
    ];

    let handles = column![top, middle.height(Fill), bottom]
        .width(Fill)
        .height(Fill);

    stack![content, handles].into()
}

fn modal<'a>(
    base: Element<'a, Message>,
    content: Element<'a, Message>,
    on_backdrop: Message,
) -> Element<'a, Message> {
    stack![
        base,
        opaque(
            mouse_area(
                iced::widget::center(opaque(content)).style(|_| container::Style {
                    background: Some(Color::from_rgba(0.0, 0.0, 0.0, 0.68).into()),
                    ..container::Style::default()
                })
            )
            .on_press(on_backdrop)
        )
    ]
    .into()
}

fn setting_row<'a>(
    title: &'a str,
    subtitle: &'a str,
    control: impl Into<Element<'a, Message>>,
    p: &UiPrefs,
) -> Element<'a, Message> {
    let font = p.ui_font();
    row![
        column![
            text(title).font(font).size(p.font(13.0)),
            text(subtitle)
                .font(font)
                .size(p.font(11.5))
                .style(theme::muted)
                .wrapping(text::Wrapping::WordOrGlyph),
        ]
        .width(Fill)
        .spacing(p.px(2.0)),
        control.into(),
    ]
    .spacing(p.px(14.0))
    .align_y(Center)
    .into()
}

fn scale_btn<'a>(label: &'a str, value: f32, p: &UiPrefs) -> Element<'a, Message> {
    let active = (p.ui_scale - value).abs() < 0.02;
    button(text(label).font(p.ui_font()).size(p.font(12.0)))
        .padding([p.px(6.0), p.px(10.0)])
        .style(theme::seg_btn(active))
        .on_press(Message::SetScale(value))
        .into()
}

fn font_btn<'a>(label: &'a str, value: i8, p: &UiPrefs) -> Element<'a, Message> {
    let active = p.font_offset == value;
    button(text(label).font(p.ui_font()).size(p.font(12.0)))
        .padding([p.px(6.0), p.px(10.0)])
        .style(theme::seg_btn(active))
        .on_press(Message::SetFontOffset(value))
        .into()
}

fn log_tab_btn<'a>(
    label: &'a str,
    src: LogSource,
    current: LogSource,
    p: &UiPrefs,
) -> Element<'a, Message> {
    button(text(label).font(p.ui_font()).size(p.font(11.5)))
        .padding([p.px(5.0), p.px(10.0)])
        .style(theme::seg_btn(src == current))
        .on_press(Message::LogSource(src))
        .into()
}

fn kv<'a>(label: &'a str, value: String, p: &UiPrefs) -> Element<'a, Message> {
    let font = p.ui_font();
    column![
        text(label)
            .font(font)
            .size(p.font(11.0))
            .style(theme::muted),
        text(value).font(font).size(p.font(15.0)),
    ]
    .spacing(p.px(2.0))
    .into()
}

fn kv_row<'a>(label: &'a str, value: String, p: &UiPrefs) -> Element<'a, Message> {
    let font = p.ui_font();
    row![
        text(label)
            .font(font)
            .size(p.font(12.5))
            .style(theme::muted),
        Space::new().width(Fill),
        text(value).font(font).size(p.font(12.5)),
    ]
    .into()
}

fn status_dot(state: &EngineState, size: f32) -> Element<'static, Message> {
    let color = match state {
        EngineState::Connected => theme::green(),
        EngineState::Connecting => theme::warn(),
        EngineState::Error(_) => theme::err(),
        EngineState::Disconnected => theme::t3(),
    };
    container(text(""))
        .width(size)
        .height(size)
        .style(move |_| container::Style {
            background: Some(color.into()),
            border: iced::Border::default().rounded(size * 0.5),
            ..container::Style::default()
        })
        .into()
}

fn status_dot_value(up: bool, size: f32) -> Element<'static, Message> {
    let color = if up { theme::green() } else { theme::t3() };
    container(text(""))
        .width(size)
        .height(size)
        .style(move |_| container::Style {
            background: Some(color.into()),
            border: iced::Border::default().rounded(size * 0.5),
            ..container::Style::default()
        })
        .into()
}

fn step_toward(current: f32, target: f32, factor: f32) -> f32 {
    let next = current + (target - current) * factor.clamp(0.0, 1.0);
    if (target - next).abs() < 0.002 {
        target
    } else {
        next
    }
}

fn ease_out_cubic(t: f32) -> f32 {
    let t = t.clamp(0.0, 1.0);
    1.0 - (1.0 - t).powi(3)
}

fn status_label(state: &EngineState) -> &'static str {
    match state {
        EngineState::Disconnected => "Отключено",
        EngineState::Connecting => "Подключение…",
        EngineState::Connected => "Подключено",
        EngineState::Error(_) => "Ошибка",
    }
}

fn profile_label(profile: Option<&Profile>) -> String {
    profile
        .map(|pr| pr.name.clone())
        .unwrap_or_else(|| "Нет профиля".into())
}

fn load_editor(dir: &Path, name: &str) -> text_editor::Content {
    let text = std::fs::read_to_string(dir.join(name)).unwrap_or_default();
    editor_content(&text)
}

fn editor_content(text: &str) -> text_editor::Content {
    text_editor::Content::with_text(text)
}

fn clean_lines(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_string)
        .collect()
}

fn write_lines(path: &Path, lines: &[String]) -> std::io::Result<()> {
    let mut value = lines.join("\n");
    value.push('\n');
    std::fs::write(path, value)
}

fn open_external(target: &str) {
    use std::os::windows::process::CommandExt;
    let _ = ProcessCommand::new("rundll32")
        .args(["url.dll,FileProtocolHandler", target])
        .creation_flags(CREATE_NO_WINDOW)
        .spawn();
}

fn build_tray() -> (Option<TrayIcon>, Option<TrayIds>) {
    let menu = Menu::new();
    let show = MenuItem::new("Показать Z-Guard", true, None);
    let connect = MenuItem::new("Подключить", true, None);
    let disconnect = MenuItem::new("Отключить", true, None);
    let quit = MenuItem::new("Выход", true, None);
    let _ = menu.append(&show);
    let _ = menu.append(&PredefinedMenuItem::separator());
    let _ = menu.append(&connect);
    let _ = menu.append(&disconnect);
    let _ = menu.append(&PredefinedMenuItem::separator());
    let _ = menu.append(&quit);

    let ids = TrayIds {
        show: show.id().clone(),
        connect: connect.id().clone(),
        disconnect: disconnect.id().clone(),
        quit: quit.id().clone(),
    };

    let tray = TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_tooltip("Z-Guard")
        .with_icon(icons::tray_icon_for(&EngineState::Disconnected))
        .build()
        .ok();
    if tray.is_some() {
        (tray, Some(ids))
    } else {
        (None, None)
    }
}
