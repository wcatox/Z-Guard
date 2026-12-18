//! Native Z-Guard desktop UI (iced 0.14).

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Command as ProcessCommand;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use iced::widget::text_editor;
use iced::widget::{
    button, checkbox, column, container, mouse_area, pick_list, row, scrollable, stack, text,
    text_editor as editor, text_input, Space,
};
use iced::window::{self, Direction, Event as WindowEvent, Mode};
use iced::{
    Center, Color, Element, Fill, Left, Padding, Shrink, Size, Subscription, Task, Theme, Top,
};
use tray_icon::menu::{Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem};
use tray_icon::{TrayIcon, TrayIconBuilder};

use zguard_core::ai::{NetworkDiagnosis, RoutingSuggestion, TailResolution};
use zguard_core::LogBuffer;
use zguard_dpi::{
    DpiStrategy, DEFAULT_DPI_CONFIG_LUA, DPI_CONFIG_FILE, PRESET_AGGRESSIVE_LUA, PRESET_RAW_CLI,
    PRESET_SOFT_SPLIT_LUA,
};
use zguard_proto::{AiConfig, AiPrompts, AiProvider, AppConfig, CloudBundle, Profile};
use zguard_windows::{list_running_processes, RunningProcess};

use crate::backend::{ensure_dpi_config_file, Backend, BackendEvent, Command, EngineState, Status};
use crate::icons::{self, Icon};
use crate::prefs::UiPrefs;
use crate::theme;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const MIN_WIN_W: f32 = 780.0;
const MIN_WIN_H: f32 = 540.0;
const UPDATE_URL: &str = "https://github.com/wcatox/z-guard/releases/latest";

const DPI_PRESETS: [(&str, &str); 4] = [
    ("Стандартный Lua", DEFAULT_DPI_CONFIG_LUA),
    ("Усиленный (ТСПУ)", PRESET_AGGRESSIVE_LUA),
    ("Мягкий split", PRESET_SOFT_SPLIT_LUA),
    ("Флаги zapret2", PRESET_RAW_CLI),
];

const AI_PROMPT_TABS: [&str; 4] = ["Хвосты", "DPI", "Маршруты", "Доктор"];

fn default_data_dir() -> PathBuf {
    let base = std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("LOCALAPPDATA").map(PathBuf::from))
        .or_else(|| {
            std::env::current_exe()
                .ok()
                .and_then(|exe| exe.parent().map(Path::to_path_buf))
        })
        .unwrap_or_else(|| PathBuf::from("."));
    let dir = base.join("Z-Guard");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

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
        .title("Z-Guard v2.5 — Z-Guardian")
        .window(settings)
        .run()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tab {
    Connection,
    Routing,
    Config,
    Settings,
    Ai,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConfigSubTab {
    ProfileAndLogs,
    DpiConfig,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LogSource {
    Service,
    StreamA,
    StreamB,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum EditorKind {
    Vpn,
    Direct,
    Smart,
    Auto,
    Subnets,
    Apps,
    Dpi,
}

#[derive(Debug, Clone)]
struct CenterNotice {
    title: String,
    detail: String,
    url: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) enum Message {
    Noop,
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
    NavBack,
    NavForward,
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
    AiEnabled(bool),
    AiUseVpsSync(bool),
    AiProviderPicked(String),
    AiApiKeyChanged(String),
    AiBaseUrlChanged(String),
    AiModelChanged(String),
    AiModelPicked(String),
    AiFetchModels,
    AiTest,
    AiPromptTab(usize),
    AiPromptEditor(usize, text_editor::Action),
    AiResetPrompts,
    AiTailInputChanged(String),
    AiTailResolve,
    AiApplyTailPreview,
    AiDismissTailPreview,
    AiRoutingInputChanged(String),
    AiRoutingSuggest,
    AiRepairService,
    AiApplyRoutingPreview,
    AiDismissRoutingPreview,
    AiTrainDpi,
    AiDiagnose,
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
    DpiPreset(usize),
    ToggleDpiPresets,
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
    SetHideProfileDetails(bool),
    HideDohNotice,
    SetShowDohNotice(bool),
    ToggleAppMenu,
    CloseAppMenu,
    CheckUpdates,
    UpdateChecked(Result<Option<String>, String>),
    CloseUpdateNotice,
    OpenUpdatesPage,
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
    tab_history: Vec<Tab>,
    tab_history_idx: usize,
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
    ai_prompt_tab: usize,
    ai_prompt_editors: [text_editor::Content; 4],
    ai_models: Vec<String>,
    ai_models_error: Option<String>,
    ai_test_result: Option<(String, bool)>,
    ai_tail_input: String,
    ai_tail_preview: Option<TailResolution>,
    ai_tail_status: Option<(String, bool)>,
    ai_tail_pending: bool,
    ai_routing_input: String,
    ai_routing_preview: Option<RoutingSuggestion>,
    ai_routing_status: Option<(String, bool)>,
    ai_routing_pending: bool,
    ai_dpi_status: Option<(String, bool)>,
    ai_dpi_running: bool,
    ai_diag_result: Option<Result<NetworkDiagnosis, String>>,
    ai_diag_running: bool,
    import_open: bool,
    import_link: String,
    proc_modal_open: bool,
    proc_list: Vec<RunningProcess>,
    proc_selected: HashSet<String>,
    proc_search: String,
    toast: Option<(String, Instant)>,
    toast_last: String,
    toast_anim: f32,
    sidebar_anim: f32,
    tab_anim: f32,
    tab_dir: f32,
    routing_seg_anim: f32,
    config_seg_anim: f32,
    log_seg_anim: f32,
    log_anim: f32,
    log_dir: f32,
    subtab_anim: f32,
    subtab_dir: f32,
    dpi_presets_open: bool,
    dpi_presets_anim: f32,
    dpi_preset: usize,
    app_menu_open: bool,
    app_menu_anim: f32,
    modal_anim: f32,
    update_checking: bool,
    center_notice: Option<CenterNotice>,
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
    window_hidden: bool,
    last_resize_fix: Option<Instant>,
    last_wall: SystemTime,
    last_mono: Instant,
    dpi_parse_cache: Result<String, String>,
    auto_count_cache: usize,
    logs_cache_source: LogSource,
    logs_cache_len: usize,
    logs_cache_last_line: String,
    logs_cache_text: String,
}

impl App {
    fn new() -> (Self, Task<Message>) {
        let dir = default_data_dir();
        let profile = Profile::load(dir.join("profile.json")).ok();
        let mut config = AppConfig::load(dir.join("app-config.json")).unwrap_or_default();
        config.normalize();
        let mut prefs = UiPrefs::load(&dir.join("ui-prefs.json"));
        sync_ai_prefs_from_vps(&mut prefs, &dir);
        let logs = Arc::new(LogBuffer::new(250));
        let dpi_text = ensure_dpi_config_file(&dir);
        let backend = Backend::spawn(dir.clone(), logs.clone());
        let (tray, tray_ids) = build_tray();
        if tray.is_none() {
            logs.log("[UI] системный трей недоступен");
        }

        let init_sidebar = if prefs.sidebar_open { 1.0 } else { 0.0 };
        let auto_connect = prefs.auto_connect;

        let auto_editor = load_editor(&dir, "autohostlist.txt");
        let auto_count_init = clean_lines(&auto_editor.text()).len();

        let mut app = Self {
            tab: Tab::Connection,
            tab_history: vec![Tab::Connection],
            tab_history_idx: 0,
            config_sub: ConfigSubTab::ProfileAndLogs,
            log_source: LogSource::Service,
            vpn: load_editor(&dir, "vpn-domains.txt"),
            direct: load_editor(&dir, "direct-dpi.txt"),
            smart: load_editor(&dir, "smart-dns-domains.txt"),
            auto: auto_editor,
            subnets: editor_content(&config.subnets.join("\n")),
            apps: editor_content(&config.apps.join("\n")),
            dpi_editor: editor_content(&dpi_text),
            smart_dns: config.smart_dns.clone(),
            ai_prompt_tab: 0,
            ai_prompt_editors: ai_prompt_editors_from(&prefs.ai_config),
            ai_models: Vec::new(),
            ai_models_error: None,
            ai_test_result: None,
            ai_tail_input: String::new(),
            ai_tail_preview: None,
            ai_tail_status: None,
            ai_tail_pending: false,
            ai_routing_input: String::new(),
            ai_routing_preview: None,
            ai_routing_status: None,
            ai_routing_pending: false,
            ai_dpi_status: None,
            ai_dpi_running: false,
            ai_diag_result: None,
            ai_diag_running: false,
            import_open: false,
            import_link: String::new(),
            proc_modal_open: false,
            proc_list: Vec::new(),
            proc_selected: HashSet::new(),
            proc_search: String::new(),
            toast: None,
            toast_last: String::new(),
            toast_anim: 0.0,
            sidebar_anim: init_sidebar,
            tab_anim: 1.0,
            tab_dir: 1.0,
            routing_seg_anim: if config.routing_mode == "full" {
                1.0
            } else {
                0.0
            },
            config_seg_anim: 0.0,
            log_seg_anim: 0.0,
            log_anim: 1.0,
            log_dir: 1.0,
            subtab_anim: 1.0,
            subtab_dir: 1.0,
            dpi_presets_open: false,
            dpi_presets_anim: 0.0,
            dpi_preset: 0,
            app_menu_open: false,
            app_menu_anim: 0.0,
            modal_anim: 0.0,
            update_checking: false,
            center_notice: None,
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
            window_hidden: false,
            last_resize_fix: None,
            last_wall: SystemTime::now(),
            last_mono: Instant::now(),
            prefs,
            config,
            profile,
            dir,
            dpi_parse_cache: DpiStrategy::parse(&dpi_text).map(|s| s.summary()),
            auto_count_cache: auto_count_init,
            logs_cache_source: LogSource::Service,
            logs_cache_len: usize::MAX,
            logs_cache_last_line: String::new(),
            logs_cache_text: String::new(),
        };
        app.refresh_logs_cache();
        app.backend.send(Command::UpdateAiConfig {
            config: app.prefs.ai_config.clone(),
            use_vps_ai_sync: app.prefs.use_vps_ai_sync,
        });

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
                primary: theme::brand(),
                success: theme::brand(),
                warning: theme::warn(),
                danger: theme::err(),
            },
        )
    }

    fn is_animating(&self) -> bool {
        let sidebar_target = if self.prefs.sidebar_open { 1.0 } else { 0.0 };
        let toast_target = if self.toast.is_some() { 1.0 } else { 0.0 };
        let dpi_target = if self.dpi_presets_open { 1.0 } else { 0.0 };
        let routing_target = if self.config.routing_mode == "full" {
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
        let menu_target = if self.app_menu_open { 1.0 } else { 0.0 };
        let modal_target = if self.import_open || self.proc_modal_open {
            1.0
        } else {
            0.0
        };
        (self.sidebar_anim - sidebar_target).abs() > 0.002
            || (self.toast_anim - toast_target).abs() > 0.002
            || (self.dpi_presets_anim - dpi_target).abs() > 0.002
            || (self.tab_anim - 1.0).abs() > 0.002
            || (self.routing_seg_anim - routing_target).abs() > 0.002
            || (self.config_seg_anim - config_target).abs() > 0.002
            || (self.log_seg_anim - log_target).abs() > 0.002
            || (self.subtab_anim - 1.0).abs() > 0.002
            || (self.log_anim - 1.0).abs() > 0.002
            || (self.app_menu_anim - menu_target).abs() > 0.002
            || (self.modal_anim - modal_target).abs() > 0.002
    }

    fn subscription(&self) -> Subscription<Message> {
        let mut subs = vec![
            window::events().map(|(id, ev)| Message::WindowEvent(id, ev)),
            iced::time::every(Duration::from_millis(250)).map(|_| Message::Tick),
        ];
        if self.is_animating() && !self.window_hidden {
            subs.push(window::frames().map(Message::Frame));
        }
        Subscription::batch(subs)
    }

    fn update(&mut self, message: Message) -> Task<Message> {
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
                            self.auto_count_cache = clean_lines(&text).len();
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
                        BackendEvent::ListsSynced => {
                            self.reload_editors_from_disk();
                            self.auto_count_cache = clean_lines(&self.auto.text()).len();
                            if sync_ai_prefs_from_vps(&mut self.prefs, &self.dir) {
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
                        BackendEvent::AiTestResult(result) => match result {
                            Ok(reply) => {
                                self.ai_test_result =
                                    Some((format!("Соединение OK: {reply}"), true));
                                self.toast(format!("ИИ: соединение OK ({reply})"));
                            }
                            Err(error) => {
                                self.ai_test_result = Some((error.clone(), false));
                                self.toast(format!("ИИ: {error}"));
                            }
                        },
                        BackendEvent::AiModelsLoaded(result) => match result {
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
                        },
                        BackendEvent::AiTailResult(result) => {
                            if self.ai_tail_pending {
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
                    }
                }

                if self.tab == Tab::Config && self.config_sub == ConfigSubTab::ProfileAndLogs {
                    self.refresh_logs_cache();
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
                    if self.prefs.start_minimized {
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
                if self.prefs.minimize_to_tray {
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
                        if !synced.api_key.trim().is_empty() {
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
            Message::AiProviderPicked(name) => {
                if let Some(provider) = AiProvider::all()
                    .iter()
                    .copied()
                    .find(|provider| provider.display_name() == name)
                {
                    let was_vps = self.prefs.use_vps_ai_sync;
                    self.prefs.set_ai_local();
                    self.prefs.ai_config.provider = provider;
                    self.prefs.ai_config.base_url = provider.default_base_url().to_string();
                    self.prefs.ai_config.model = provider.default_model().to_string();
                    self.ai_models.clear();
                    self.ai_models_error = None;
                    self.update_ai_prefs();
                    self.toast(if was_vps {
                        format!(
                            "Провайдер ИИ: {} (переключено в локальный режим)",
                            provider.display_name()
                        )
                    } else {
                        format!("Провайдер ИИ: {}", provider.display_name())
                    });
                }
                Task::none()
            }
            Message::AiApiKeyChanged(value) => {
                self.prefs.set_ai_local();
                self.prefs.ai_config.api_key = value;
                self.update_ai_prefs();
                Task::none()
            }
            Message::AiBaseUrlChanged(value) => {
                self.prefs.set_ai_local();
                self.prefs.ai_config.base_url = value;
                self.update_ai_prefs();
                Task::none()
            }
            Message::AiModelChanged(value) => {
                self.prefs.set_ai_local();
                self.prefs.ai_config.model = value;
                self.update_ai_prefs();
                Task::none()
            }
            Message::AiModelPicked(value) => {
                self.prefs.set_ai_local();
                self.prefs.ai_config.model = value;
                self.update_ai_prefs();
                Task::none()
            }
            Message::AiFetchModels => {
                self.ai_models_error = None;
                self.backend
                    .send(Command::AiFetchModels(self.prefs.ai_config.clone()));
                self.toast("Запрос списка моделей ИИ…");
                Task::none()
            }
            Message::AiTest => {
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
                    self.prefs.set_ai_local();
                    self.ai_prompt_editors[index].perform(action);
                    let text = self.ai_prompt_editors[index].text();
                    *ai_prompt_mut(&mut self.prefs.ai_config, index) = text;
                    self.update_ai_prefs();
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
                self.editor_mut(kind).perform(action);
                if kind == EditorKind::Dpi {
                    let raw = self.dpi_editor.text();
                    self.dpi_parse_cache = DpiStrategy::parse(&raw).map(|s| s.summary());
                } else if kind == EditorKind::Auto {
                    self.auto_count_cache = clean_lines(&self.auto.text()).len();
                }
                Task::none()
            }
            Message::SaveRules => {
                self.save_rules();
                self.auto_count_cache = clean_lines(&self.auto.text()).len();
                self.backend.send(Command::ReloadRules);
                self.backend
                    .send(Command::UpdateConfig(self.config.clone()));
                self.push_cloud_if_enabled();
                Task::none()
            }
            Message::ClearAutoList => {
                self.auto = editor_content("");
                self.auto_count_cache = 0;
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
                self.app_menu_open = false;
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
        let vpn_text =
            std::fs::read_to_string(self.dir.join("vpn-domains.txt")).unwrap_or_default();
        if self.vpn.text() != vpn_text {
            self.vpn = editor_content(&vpn_text);
        }
        let direct_text =
            std::fs::read_to_string(self.dir.join("direct-dpi.txt")).unwrap_or_default();
        if self.direct.text() != direct_text {
            self.direct = editor_content(&direct_text);
        }
        let smart_text =
            std::fs::read_to_string(self.dir.join("smart-dns-domains.txt")).unwrap_or_default();
        if self.smart.text() != smart_text {
            self.smart = editor_content(&smart_text);
        }
        let auto_text =
            std::fs::read_to_string(self.dir.join("autohostlist.txt")).unwrap_or_default();
        if self.auto.text() != auto_text {
            self.auto = editor_content(&auto_text);
        }
        if let Ok(cfg) = AppConfig::load(self.dir.join("app-config.json")) {
            let subnets_text = cfg.subnets.join("\n");
            if self.subnets.text() != subnets_text {
                self.subnets = editor_content(&subnets_text);
            }
            let apps_text = cfg.apps.join("\n");
            if self.apps.text() != apps_text {
                self.apps = editor_content(&apps_text);
            }
            self.config.subnets = cfg.subnets;
            self.config.apps = cfg.apps;
        }
        let dpi_text = ensure_dpi_config_file(&self.dir);
        if self.dpi_editor.text() != dpi_text {
            self.dpi_editor = editor_content(&dpi_text);
        }
        self.dpi_parse_cache = DpiStrategy::parse(&dpi_text).map(|s| s.summary());
        self.auto_count_cache = clean_lines(&self.auto.text()).len();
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
            ai_config: if self.prefs.use_vps_ai_sync {
                None
            } else {
                Some(self.prefs.ai_config.clone())
            },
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
        self.prefs
            .save_with_lists(&self.dir.join("ui-prefs.json"), &self.dir);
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

    fn refresh_logs_cache(&mut self) {
        let all = self.logs.snapshot();
        let len = all.len();
        let last_line = all.last().cloned().unwrap_or_default();
        if self.logs_cache_source != self.log_source
            || self.logs_cache_len != len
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
            self.logs_cache_last_line = last_line;
        }
    }

    fn view(&self) -> Element<'_, Message> {
        let p = &self.prefs;
        let titlebar = self.view_titlebar();

        let eased_sidebar = ease_out_cubic(self.sidebar_anim);
        let full_sidebar_w = p.px(232.0);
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
            Tab::Ai => self.view_ai(),
        };

        let slide_y = ((1.0 - ease_out_cubic(self.tab_anim)) * p.px(10.0) * self.tab_dir).round();
        let main_pad = p.px(24.0);
        let top_pad = if self.tab == Tab::Ai { 0.0 } else { main_pad };
        let main_padding = if slide_y >= 0.0 {
            Padding {
                top: top_pad + slide_y,
                right: main_pad,
                bottom: main_pad,
                left: main_pad,
            }
        } else {
            Padding {
                top: top_pad,
                right: main_pad,
                bottom: main_pad - slide_y,
                left: main_pad,
            }
        };
        let main_area = container(body)
            .width(Fill)
            .height(Fill)
            .padding(main_padding)
            .clip(true);

        let shell_col = column![
            titlebar,
            row![sidebar_el, main_area].width(Fill).height(Fill)
        ]
        .width(Fill)
        .height(Fill);

        let shell_with_toast: Element<'_, Message> =
            if self.toast.is_some() || self.toast_anim > 0.004 {
                let entering = self.toast.is_some();
                let eased = ease_out_cubic(self.toast_anim);
                let alpha = if entering {
                    eased.clamp(0.0, 1.0)
                } else {
                    self.toast_anim.clamp(0.0, 1.0)
                };
                let slide = if entering {
                    (1.0 - eased) * p.px(20.0)
                } else {
                    0.0
                };
                let toast_el = self.view_toast(self.toast_last.as_str(), alpha);
                let overlay = container(
                    column![
                        Space::new().height(Fill),
                        row![Space::new().width(Fill), toast_el].padding(Padding {
                            top: 0.0,
                            right: p.px(20.0),
                            bottom: (p.px(20.0) - slide).max(0.0),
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

        let has_modal = self.import_open || self.proc_modal_open;
        let mut layered: Element<'_, Message> = if self.import_open {
            modal(
                base,
                self.view_import(),
                self.modal_anim,
                p,
                Message::ImportCancel,
            )
        } else if self.proc_modal_open {
            modal(
                base,
                self.view_process_picker(),
                self.modal_anim,
                p,
                Message::CloseProcessPicker,
            )
        } else {
            base
        };

        if self.app_menu_open {
            layered = stack![layered, self.view_app_menu_overlay()].into();
        }

        if self.center_notice.is_some() {
            if has_modal {
                layered = stack![layered, self.view_center_notice()].into();
            } else {
                layered = modal(
                    layered,
                    self.view_center_notice(),
                    1.0,
                    p,
                    Message::CloseUpdateNotice,
                );
            }
        }

        layered
    }

    fn view_titlebar(&self) -> Element<'_, Message> {
        let p = &self.prefs;
        let can_back = self.tab_history_idx > 0;
        let can_forward = self.tab_history_idx + 1 < self.tab_history.len();

        let nav_back = titlebar_icon_button(Icon::ArrowLeft, can_back, Message::NavBack, p);
        let nav_forward =
            titlebar_icon_button(Icon::ArrowRight, can_forward, Message::NavForward, p);

        let sidebar_btn = button(
            container(icons::render(
                Icon::Sidebar,
                p.px(16.0),
                if p.sidebar_open {
                    theme::t1()
                } else {
                    theme::t2()
                },
            ))
            .width(Fill)
            .height(Fill)
            .align_x(Center)
            .align_y(Center),
        )
        .width(p.px(28.0))
        .height(p.px(40.0))
        .padding(0)
        .style(theme::chrome_btn(false))
        .on_press(Message::ToggleSidebar);

        let app_btn = button(
            container(
                row![
                    icons::render(Icon::BrandSimple, p.px(18.0), theme::t1()),
                    icons::render(Icon::ChevronDown, p.px(14.0), theme::t2()),
                ]
                .spacing(p.px(2.0))
                .align_y(Center),
            )
            .width(Fill)
            .height(Fill)
            .align_x(Center)
            .align_y(Center),
        )
        .width(p.px(38.0))
        .height(p.px(40.0))
        .padding(0)
        .style(theme::chrome_btn(false))
        .on_press(Message::ToggleAppMenu);

        let drag_zone = mouse_area(
            row![Space::new().width(Fill)]
                .width(Fill)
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
            button(
                container(icons::render(Icon::WinMin, p.px(12.0), theme::t2()))
                    .width(Fill)
                    .height(Fill)
                    .align_x(Center)
                    .align_y(Center)
            )
            .width(p.px(44.0))
            .height(p.px(40.0))
            .padding(0)
            .style(theme::chrome_btn(false))
            .on_press(Message::MinimizeWindow),
            button(
                container(icons::render(max_icon, p.px(12.0), theme::t2()))
                    .width(Fill)
                    .height(Fill)
                    .align_x(Center)
                    .align_y(Center)
            )
            .width(p.px(44.0))
            .height(p.px(40.0))
            .padding(0)
            .style(theme::chrome_btn(false))
            .on_press(Message::ToggleMaximize),
            button(
                container(icons::render(Icon::WinClose, p.px(12.0), theme::t2()))
                    .width(Fill)
                    .height(Fill)
                    .align_x(Center)
                    .align_y(Center)
            )
            .width(p.px(44.0))
            .height(p.px(40.0))
            .padding(0)
            .style(theme::chrome_btn(true))
            .on_press(Message::CloseWindow),
        ]
        .spacing(0)
        .align_y(Center);

        container(
            row![
                app_btn,
                sidebar_btn,
                nav_back,
                nav_forward,
                drag_zone,
                win_controls
            ]
            .spacing(p.px(2.0))
            .padding(Padding {
                top: 0.0,
                right: 0.0,
                bottom: 0.0,
                left: p.px(6.0),
            })
            .height(Fill)
            .align_y(Center),
        )
        .width(Fill)
        .height(p.px(40.0))
        .style(theme::titlebar)
        .into()
    }

    fn view_sidebar(&self, width: f32) -> Element<'_, Message> {
        let p = &self.prefs;
        let font = p.ui_font();

        let nav = column![
            container(
                text("Управление")
                    .font(font)
                    .size(p.font(12.0))
                    .style(theme::subtle)
            )
            .padding(Padding {
                top: 0.0,
                right: 0.0,
                bottom: 0.0,
                left: p.px(12.0)
            }),
            Space::new().height(p.px(4.0)),
            self.nav_item("Подключение", Icon::Power, Tab::Connection),
            self.nav_item("Маршрутизация", Icon::Route, Tab::Routing),
            self.nav_item("Конфигурация", Icon::Terminal, Tab::Config),
            self.nav_item("Настройки", Icon::Settings, Tab::Settings),
            self.nav_item("ИИ-агент", Icon::Spark, Tab::Ai),
        ]
        .spacing(p.px(4.0));

        let footer = column![
            container(
                row![
                    status_dot(&self.status.state, p.px(8.0)),
                    column![
                        text(if p.hide_profile_details {
                            "Профиль скрыт".to_string()
                        } else {
                            profile_label(self.profile.as_ref())
                        })
                        .font(font)
                        .size(p.font(13.0)),
                        text(status_label(&self.status.state))
                            .font(font)
                            .size(p.font(12.0))
                            .style(theme::subtle),
                    ]
                    .spacing(p.px(2.0))
                ]
                .spacing(p.px(8.0))
                .align_y(Center),
            )
            .width(Fill)
            .padding([p.px(8.0), p.px(12.0)]),
            Space::new().height(p.px(4.0)),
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
        .padding([p.px(16.0), p.px(12.0)])
        .into()
    }

    fn nav_item<'a>(&'a self, label: &'a str, icon: Icon, tab: Tab) -> Element<'a, Message> {
        let p = &self.prefs;
        let font = p.ui_font();
        let active = self.tab == tab;
        let fg = if active { theme::t1() } else { theme::t2() };

        button(
            row![
                icons::render(icon, p.px(16.0), fg),
                text(label).font(font).size(p.font(13.0)),
            ]
            .spacing(p.px(8.0))
            .align_y(Center),
        )
        .width(Fill)
        .padding([p.px(8.0), p.px(12.0)])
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
                icons::render(icon, p.px(16.0), theme::t2()),
                text(label).font(font).size(p.font(13.0)),
            ]
            .spacing(p.px(8.0))
            .align_y(Center),
        )
        .width(Fill)
        .padding([p.px(8.0), p.px(12.0)])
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
                        .size(p.font(13.0))
                )
                .padding([p.px(8.0), p.px(12.0)])
                .style(theme::seg_btn_anim(1.0 - self.routing_seg_anim))
                .on_press(Message::ModeChanged("Раздельная")),
                button(text("Весь трафик").font(font).size(p.font(13.0)))
                    .padding([p.px(8.0), p.px(12.0)])
                    .style(theme::seg_btn_anim(self.routing_seg_anim))
                    .on_press(Message::ModeChanged("Полная")),
            ]
            .spacing(p.px(4.0)),
        )
        .padding(p.px(4.0))
        .style(theme::segmented_wrap);

        let top_bar = row![
            text("Подключение").font(font).size(p.font(22.0)),
            Space::new().width(Fill),
            mode_toggle,
        ]
        .align_y(Center)
        .spacing(p.px(12.0));

        let hero_left = column![
            row![
                icons::render(status_tray_icon(state), p.px(22.0), Color::WHITE),
                text(status_label(state)).font(font).size(p.font(22.0)),
            ]
            .spacing(p.px(12.0))
            .align_y(Center),
            text(if p.hide_profile_details {
                "Данные профиля скрыты в настройках".to_string()
            } else {
                format!("{name}  ·  {endpoint}  ·  {wg_addr}")
            })
            .font(iced::Font::MONOSPACE)
            .size(p.font(12.0))
            .style(theme::muted)
            .wrapping(text::Wrapping::WordOrGlyph),
        ]
        .width(Fill)
        .spacing(p.px(8.0));

        let action_btn = button(
            text(if connected {
                "Отключить"
            } else if connecting {
                "Подключение…"
            } else {
                "Подключить"
            })
            .font(font)
            .size(p.font(13.0)),
        )
        .padding([p.px(12.0), p.px(20.0)])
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
        .spacing(p.px(20.0))
        .align_y(Center);

        let hero = container(
            row![hero_left, hero_right]
                .spacing(p.px(20.0))
                .align_y(Center),
        )
        .width(Fill)
        .padding(p.px(20.0))
        .clip(true)
        .style(theme::panel);

        let smart_label = if self.smart_dns.trim().is_empty() {
            "Smart DNS: выкл".to_string()
        } else {
            format!("Smart: {}", self.smart_dns.trim())
        };

        let lane_b_left = column![
            row![
                status_dot_value(self.status.stream_b, p.px(8.0)),
                text("Туннель WireGuard").font(font).size(p.font(14.0)),
            ]
            .spacing(p.px(8.0))
            .align_y(Center),
            text("Домены с геоограничениями, выбранные процессы и пользовательские подсети")
                .font(font)
                .size(p.font(12.0))
                .style(theme::muted)
                .wrapping(text::Wrapping::WordOrGlyph),
            row![text(format!(
                "{transport_short}  ·  DNS 127.0.0.1  ·  {smart_label}"
            ))
            .font(iced::Font::MONOSPACE)
            .size(p.font(12.0))
            .style(theme::subtle),]
            .spacing(p.px(4.0))
            .align_y(Center),
        ]
        .width(Fill)
        .spacing(p.px(4.0));

        let yt_text = if split {
            "YouTube: через туннель"
        } else {
            "YouTube: проверить"
        };
        let lane_b = container(
            row![
                lane_b_left,
                button(text(yt_text).font(font).size(p.font(13.0)))
                    .padding([p.px(8.0), p.px(12.0)])
                    .style(theme::quiet_btn)
                    .on_press(Message::CheckYoutube),
            ]
            .spacing(p.px(16.0))
            .align_y(Center),
        )
        .width(Fill)
        .padding([p.px(16.0), p.px(20.0)])
        .clip(true);

        let lane_a_left = column![
            row![
                status_dot_value(self.status.stream_a, p.px(8.0)),
                text("Прямой канал с DPI-обходом")
                    .font(font)
                    .size(p.font(14.0)),
            ]
            .spacing(p.px(8.0))
            .align_y(Center),
            text("Игры, российские сервисы и прямой обход DPI без туннелирования")
                .font(font)
                .size(p.font(12.0))
                .style(theme::muted)
                .wrapping(text::Wrapping::WordOrGlyph),
            row![text(format!(
                "zapret2  ·  Автосписок: {}",
                self.status.auto_count
            ))
            .font(iced::Font::MONOSPACE)
            .size(p.font(12.0))
            .style(theme::subtle),]
            .spacing(p.px(4.0))
            .align_y(Center),
        ]
        .width(Fill)
        .spacing(p.px(4.0));

        let lane_a = container(
            row![
                lane_a_left,
                button(text("Правила").font(font).size(p.font(13.0)))
                    .padding([p.px(8.0), p.px(12.0)])
                    .style(theme::quiet_btn)
                    .on_press(Message::Tab(Tab::Routing)),
            ]
            .spacing(p.px(16.0))
            .align_y(Center),
        )
        .width(Fill)
        .padding([p.px(16.0), p.px(20.0)])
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
                .size(p.font(13.0))
                .style(theme::muted),
            lanes_card,
        ]
        .spacing(p.px(16.0));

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

        scrollable(content)
            .id("connection_tab_scroll")
            .height(Fill)
            .into()
    }

    fn view_routing(&self) -> Element<'_, Message> {
        let p = &self.prefs;
        let font = p.ui_font();
        let stack_columns = p.ui_scale >= 1.15 || self.window_size.width < 1040.0;

        let header = row![
            text("Маршрутизация").font(font).size(p.font(22.0)),
            Space::new().width(Fill),
            checkbox(self.config.cloud_sync)
                .label("Синхронизация с сервером")
                .size(p.px(16.0))
                .text_size(p.font(13.0))
                .style(theme::brand_checkbox)
                .on_toggle(Message::CloudSync),
            button(text("Сохранить").font(font).size(p.font(13.0)))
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
            .spacing(p.px(8.0)),
            row![
                self.preset_btn("dns.comss.one", "dns.comss.one"),
                self.preset_btn("xbox-dns.ru", "xbox-dns.ru"),
            ]
            .spacing(p.px(8.0)),
        ]
        .spacing(p.px(8.0))
        .width(Fill);

        let smart_left = container(
            column![
                row![
                    text_input("dns.example | https://... | 1.2.3.4", &self.smart_dns)
                        .font(font)
                        .size(p.font(13.0))
                        .padding(p.px(8.0))
                        .style(theme::dark_input)
                        .on_input(Message::SmartDnsChanged)
                        .width(Fill),
                    button(text("Проверить").font(font).size(p.font(13.0)))
                        .padding([p.px(8.0), p.px(12.0)])
                        .style(theme::secondary_btn)
                        .on_press(Message::CheckSmartDns),
                ]
                .spacing(p.px(12.0))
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
                .text_size(p.font(13.0))
                .padding(p.px(8.0))
                .style(theme::dark_pick_list)
                .menu_style(theme::dark_menu)
                .width(Fill),
                smart_presets,
            ]
            .spacing(p.px(16.0)),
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
                    text("smart-dns-domains.txt")
                        .font(iced::Font::MONOSPACE)
                        .size(p.font(12.0))
                        .style(theme::subtle),
                ]
                .spacing(p.px(8.0))
                .align_y(Center),
                text("Приоритет выше VPN и исключений .ru")
                    .font(font)
                    .size(p.font(12.0))
                    .style(theme::subtle),
                editor(&self.smart)
                    .height(p.px(160.0))
                    .size(p.font(13.0))
                    .font(iced::Font::MONOSPACE)
                    .style(theme::dark_editor)
                    .on_action(|action| Message::Editor(EditorKind::Smart, action)),
            ]
            .spacing(p.px(8.0)),
        )
        .width(Fill)
        .clip(true);

        let smart_body: Element<'_, Message> = if stack_columns {
            column![smart_left, smart_right].spacing(p.px(16.0)).into()
        } else {
            row![smart_left, smart_right].spacing(p.px(16.0)).into()
        };

        let smart_panel = container(
            column![
                text("Персональный / Smart DNS").font(font).size(p.font(14.0)),
                text("DoT, DoH или IP — подменяет адрес для выбранных сервисов (AI Studio, Gemini) на SNI-прокси в обход блокировки IP сервера")
                    .font(font)
                    .size(p.font(12.0))
                    .style(theme::muted)
                    .wrapping(text::Wrapping::WordOrGlyph),
                smart_body,
            ]
            .spacing(p.px(12.0)),
        )
        .width(Fill)
        .padding(p.px(20.0))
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
            text(format!("{auto_count} записей"))
                .font(iced::Font::MONOSPACE)
                .size(p.font(12.0))
                .style(theme::subtle),
            button(text("Очистить").font(font).size(p.font(12.0)),)
                .padding([p.px(4.0), p.px(8.0)])
                .style(theme::danger_btn)
                .on_press(Message::ClearAutoList),
        ]
        .spacing(p.px(8.0))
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
            button(text("Выбрать процессы").font(font).size(p.font(12.0)))
                .padding([p.px(4.0), p.px(12.0)])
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
            row![
                icons::render(Icon::Alert, p.px(18.0), theme::warn()),
                column![
                    row![
                        text("Отключите «Безопасный DNS (DoH)» в браузере")
                            .font(font)
                            .size(p.font(13.0)),
                        Space::new().width(Fill),
                        button(icons::render(Icon::WinClose, p.px(12.0), theme::t2()))
                            .padding(p.px(4.0))
                            .style(theme::chrome_btn(false))
                            .on_press(Message::HideDohNotice),
                    ]
                    .spacing(p.px(8.0))
                    .align_y(Center),
                    text("При включённом DoH браузер обходит системный DNS 127.0.0.1:53, и доменная split-маршрутизация работает неточно. Заблокированные IP и не-браузерные приложения (например Telegram.exe) при сбоях добавляются в WireGuard автоматически.").font(font).size(p.font(12.0)).style(theme::muted).wrapping(text::Wrapping::WordOrGlyph),
                ]
                .width(Fill)
                .spacing(p.px(4.0)),
            ]
            .spacing(p.px(12.0))
            .align_y(Top),
        )
        .width(Fill)
        .padding(p.px(16.0))
        .clip(true)
        .style(theme::panel);

        let routing_status: Element<'_, Message> = match &self.ai_routing_status {
            Some((message, ok)) => ai_status_el(message.clone(), *ok, p),
            None => Space::new().height(0).into(),
        };
        let routing_preview: Element<'_, Message> =
            if let Some(suggestion) = &self.ai_routing_preview {
                let mut preview_col = column![text(suggestion.explanation.clone())
                    .font(font)
                    .size(p.font(12.0))
                    .style(theme::muted)
                    .wrapping(text::Wrapping::WordOrGlyph)]
                .spacing(p.px(6.0));
                for block in [
                    ai_changes_line("VPN", &suggestion.vpn_add, p),
                    ai_changes_line("Direct DPI", &suggestion.direct_add, p),
                    ai_changes_line("Smart DNS", &suggestion.smart_add, p),
                    ai_changes_line("Apps +", &suggestion.apps_add, p),
                    ai_changes_line("Apps −", &suggestion.apps_remove, p),
                ]
                .into_iter()
                .flatten()
                {
                    preview_col = preview_col.push(block);
                }
                preview_col = preview_col.push(
                    row![
                        button(text("Применить").font(font).size(p.font(12.0)))
                            .padding([p.px(6.0), p.px(12.0)])
                            .style(theme::primary_btn)
                            .on_press(Message::AiApplyRoutingPreview),
                        button(text("Скрыть").font(font).size(p.font(12.0)))
                            .padding([p.px(6.0), p.px(12.0)])
                            .style(theme::quiet_btn)
                            .on_press(Message::AiDismissRoutingPreview),
                    ]
                    .spacing(p.px(8.0))
                    .align_y(Center),
                );
                container(preview_col)
                    .width(Fill)
                    .padding(p.px(12.0))
                    .style(theme::log_box)
                    .into()
            } else {
                Space::new().height(0).into()
            };

        let ai_routing_panel = container(
            column![
                text("Умный ИИ-помощник").font(font).size(p.font(14.0)),
                text("Опишите задачу обычными словами: «YouTube через VPN», «Discord напрямую», «Добавь Telegram в туннель» — ИИ предложит изменения маршрутизации и приложений.")
                    .font(font)
                    .size(p.font(12.0))
                    .style(theme::muted)
                    .wrapping(text::Wrapping::WordOrGlyph),
                row![
                    text_input(
                        "Например: YouTube через VPN, Discord напрямую…",
                        &self.ai_routing_input
                    )
                    .font(font)
                    .size(p.font(13.0))
                    .padding(p.px(8.0))
                    .style(theme::dark_input)
                    .on_input(Message::AiRoutingInputChanged)
                    .on_submit(Message::AiRoutingSuggest)
                    .width(Fill),
                    button(text("Подобрать").font(font).size(p.font(12.0)))
                        .padding([p.px(8.0), p.px(12.0)])
                        .style(theme::secondary_btn)
                        .on_press(Message::AiRoutingSuggest),
                    button(text("Починить сервис").font(font).size(p.font(12.0)))
                        .padding([p.px(8.0), p.px(12.0)])
                        .style(theme::secondary_btn)
                        .on_press(Message::AiRepairService),
                ]
                .spacing(p.px(8.0))
                .align_y(Center),
                routing_status,
                routing_preview,
            ]
            .spacing(p.px(10.0)),
        )
        .width(Fill)
        .padding(p.px(20.0))
        .clip(true)
        .style(theme::panel);

        let tail_status: Element<'_, Message> = match &self.ai_tail_status {
            Some((message, ok)) => ai_status_el(message.clone(), *ok, p),
            None => Space::new().height(0).into(),
        };
        let tail_preview: Element<'_, Message> = if let Some(tail) = &self.ai_tail_preview {
            let dependencies = if tail.dependencies.is_empty() {
                "—".to_string()
            } else {
                tail.dependencies.join(", ")
            };
            let safe = if tail.safe_dependencies.is_empty() {
                "—".to_string()
            } else {
                tail.safe_dependencies.join(", ")
            };
            let blocked = if tail.blocked_root_cdns.is_empty() {
                "—".to_string()
            } else {
                tail.blocked_root_cdns.join(", ")
            };
            let can_apply =
                !tail.safe_dependencies.is_empty() && matches!(tail.verdict.trim(), "vpn" | "dpi");
            let mut apply_tail = button(text("Применить").font(font).size(p.font(12.0)))
                .padding([p.px(6.0), p.px(12.0)])
                .style(theme::primary_btn);
            if can_apply {
                apply_tail = apply_tail.on_press(Message::AiApplyTailPreview);
            }
            container(
                column![
                    text(format!(
                        "Сервис: {} · вердикт: {}",
                        tail.service, tail.verdict
                    ))
                    .font(font)
                    .size(p.font(13.0)),
                    text(format!("Причина: {}", tail.reason))
                        .font(font)
                        .size(p.font(12.0))
                        .style(theme::muted)
                        .wrapping(text::Wrapping::WordOrGlyph),
                    text(format!("Зависимости: {dependencies}"))
                        .font(iced::Font::MONOSPACE)
                        .size(p.font(12.0))
                        .style(theme::muted)
                        .wrapping(text::Wrapping::WordOrGlyph),
                    text(format!("Безопасные: {safe}"))
                        .font(iced::Font::MONOSPACE)
                        .size(p.font(12.0))
                        .style(theme::muted)
                        .wrapping(text::Wrapping::WordOrGlyph),
                    text(format!("Заблокированные root CDN: {blocked}"))
                        .font(iced::Font::MONOSPACE)
                        .size(p.font(12.0))
                        .style(theme::subtle)
                        .wrapping(text::Wrapping::WordOrGlyph),
                    row![
                        apply_tail,
                        button(text("Скрыть").font(font).size(p.font(12.0)))
                            .padding([p.px(6.0), p.px(12.0)])
                            .style(theme::quiet_btn)
                            .on_press(Message::AiDismissTailPreview),
                    ]
                    .spacing(p.px(8.0))
                    .align_y(Center),
                ]
                .spacing(p.px(6.0)),
            )
            .width(Fill)
            .padding(p.px(12.0))
            .style(theme::log_box)
            .into()
        } else {
            Space::new().height(0).into()
        };

        let ai_tail_panel = container(
            column![
                text("Хвосты сервисов (Tail Resolver)").font(font).size(p.font(14.0)),
                text("ИИ найдёт зависимые домены сервиса, отфильтрует корневые CDN и предложит добавить безопасные домены в VPN или прямой DPI-обход.")
                    .font(font)
                    .size(p.font(12.0))
                    .style(theme::muted)
                    .wrapping(text::Wrapping::WordOrGlyph),
                row![
                    text_input(
                        "rutracker.org, discord.com или запрос «как открыть сервис…»",
                        &self.ai_tail_input
                    )
                    .font(font)
                    .size(p.font(13.0))
                    .padding(p.px(8.0))
                    .style(theme::dark_input)
                    .on_input(Message::AiTailInputChanged)
                    .on_submit(Message::AiTailResolve)
                    .width(Fill),
                    button(text("Найти хвост").font(font).size(p.font(12.0)))
                        .padding([p.px(8.0), p.px(12.0)])
                        .style(theme::secondary_btn)
                        .on_press(Message::AiTailResolve),
                ]
                .spacing(p.px(8.0))
                .align_y(Center),
                tail_status,
                tail_preview,
            ]
            .spacing(p.px(10.0)),
        )
        .width(Fill)
        .padding(p.px(20.0))
        .clip(true)
        .style(theme::panel);

        let mut list_blocks = if p.hide_doh_notice {
            column![ai_routing_panel, ai_tail_panel, smart_panel]
        } else {
            column![ai_routing_panel, ai_tail_panel, doh_notice, smart_panel]
        }
        .spacing(p.px(16.0));
        if stack_columns {
            list_blocks = list_blocks
                .push(vpn_panel)
                .push(direct_panel)
                .push(auto_panel)
                .push(subnet_panel)
                .push(apps_panel);
        } else {
            list_blocks = list_blocks
                .push(row![vpn_panel, direct_panel].spacing(p.px(16.0)))
                .push(row![auto_panel, subnet_panel].spacing(p.px(16.0)))
                .push(apps_panel);
        }

        let scroll_content = container(list_blocks).padding(Padding {
            top: 0.0,
            right: p.px(8.0),
            bottom: 0.0,
            left: 0.0,
        });

        column![
            header,
            scrollable(scroll_content)
                .id("routing_tab_scroll")
                .height(Fill)
        ]
        .spacing(p.px(16.0))
        .height(Fill)
        .into()
    }

    fn preset_btn<'a>(&'a self, label: &'a str, target: &'a str) -> Element<'a, Message> {
        let p = &self.prefs;
        let font = p.ui_font();
        let active = self.smart_dns.trim() == target;
        button(
            container(text(label).font(font).size(p.font(12.0)))
                .width(Fill)
                .align_x(Center),
        )
        .width(Fill)
        .padding([p.px(8.0), p.px(8.0)])
        .style(theme::seg_btn(active))
        .on_press(Message::SmartPreset(target.to_string()))
        .into()
    }

    fn view_config(&self) -> Element<'_, Message> {
        let p = &self.prefs;
        let font = p.ui_font();

        let sub_tabs = container(
            row![
                button(text("Профиль и журнал").font(font).size(p.font(13.0)))
                    .padding([p.px(8.0), p.px(12.0)])
                    .style(theme::seg_btn_anim(1.0 - self.config_seg_anim))
                    .on_press(Message::ConfigSubTab(ConfigSubTab::ProfileAndLogs)),
                button(
                    text("Конфиг DPI (zapret2 / Lua)")
                        .font(font)
                        .size(p.font(13.0))
                )
                .padding([p.px(8.0), p.px(12.0)])
                .style(theme::seg_btn_anim(self.config_seg_anim))
                .on_press(Message::ConfigSubTab(ConfigSubTab::DpiConfig)),
            ]
            .spacing(p.px(4.0)),
        )
        .padding(p.px(4.0))
        .style(theme::segmented_wrap);

        let header = row![
            text("Конфигурация").font(font).size(p.font(22.0)),
            Space::new().width(Fill),
            sub_tabs,
            button(text("Импорт zguard://").font(font).size(p.font(13.0)))
                .padding([p.px(8.0), p.px(16.0)])
                .style(theme::primary_btn)
                .on_press(Message::ImportOpen),
        ]
        .spacing(p.px(12.0))
        .align_y(Center);

        let x_shift = ((1.0 - ease_out_cubic(self.subtab_anim)) * p.px(28.0)).round();
        let swipe_pad = if self.subtab_dir >= 0.0 {
            Padding {
                top: 0.0,
                right: 0.0,
                bottom: 0.0,
                left: x_shift,
            }
        } else {
            Padding {
                top: 0.0,
                right: x_shift,
                bottom: 0.0,
                left: 0.0,
            }
        };

        if self.config_sub == ConfigSubTab::DpiConfig {
            let content = container(self.view_dpi_editor())
                .width(Fill)
                .height(Fill)
                .padding(swipe_pad)
                .clip(true);
            return column![header, content]
                .spacing(p.px(16.0))
                .height(Fill)
                .into();
        }

        let profile = self.profile.as_ref();
        let profile_panel = container(
            column![
                text("Профиль подключения").font(font).size(p.font(14.0)),
                kv_row(
                    "Название",
                    if p.hide_profile_details {
                        "Скрыто".into()
                    } else {
                        profile.map(|pr| pr.name.clone()).unwrap_or_else(|| "Не загружен".into())
                    },
                    p,
                ),
                kv_row(
                    "Сервер",
                    if p.hide_profile_details {
                        "Скрыто".into()
                    } else {
                        profile
                            .map(|pr| format!("{}:{}", pr.endpoint, pr.port))
                            .unwrap_or_else(|| "—".into())
                    },
                    p,
                ),
                kv_row(
                    "WireGuard адрес",
                    if p.hide_profile_details {
                        "Скрыто".into()
                    } else {
                        profile
                            .map(|pr| format!("{} → {}", pr.wg.address, pr.wg.server_ip))
                            .unwrap_or_else(|| "—".into())
                    },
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
                    .size(p.font(12.0))
                    .style(theme::subtle)
                    .wrapping(text::Wrapping::WordOrGlyph),
            ]
            .spacing(p.px(8.0)),
        )
        .width(Fill)
        .padding(p.px(20.0))
        .clip(true)
        .style(theme::panel);

        let log_tabs = container(
            row![
                log_tab_btn(
                    "Служба",
                    LogSource::Service,
                    (1.0 - self.log_seg_anim).clamp(0.0, 1.0),
                    p,
                ),
                log_tab_btn(
                    "Поток А",
                    LogSource::StreamA,
                    (1.0 - (self.log_seg_anim - 1.0).abs()).clamp(0.0, 1.0),
                    p,
                ),
                log_tab_btn(
                    "Поток Б",
                    LogSource::StreamB,
                    (1.0 - (self.log_seg_anim - 2.0).abs()).clamp(0.0, 1.0),
                    p,
                ),
            ]
            .spacing(p.px(4.0)),
        )
        .padding(p.px(4.0))
        .style(theme::segmented_wrap);

        let log_shift = ((1.0 - ease_out_cubic(self.log_anim)) * p.px(18.0)).round();
        let log_pad = if self.log_dir >= 0.0 {
            Padding {
                top: 0.0,
                right: 0.0,
                bottom: 0.0,
                left: log_shift,
            }
        } else {
            Padding {
                top: 0.0,
                right: log_shift,
                bottom: 0.0,
                left: 0.0,
            }
        };

        let mut doctor_btn = button(text("ИИ-доктор сети").font(font).size(p.font(12.0)))
            .padding([p.px(4.0), p.px(12.0)])
            .style(theme::secondary_btn);
        if !self.ai_diag_running {
            doctor_btn = doctor_btn.on_press(Message::AiDiagnose);
        }
        let doctor_hint = if self.ai_diag_running {
            "Сбор диагностики сети…".to_string()
        } else {
            "Анализ адаптеров, DNS 127.0.0.1:53, ping 10.66.66.1 и журналов".to_string()
        };
        let doctor_row = row![
            doctor_btn,
            text(doctor_hint)
                .font(font)
                .size(p.font(12.0))
                .style(theme::subtle)
                .wrapping(text::Wrapping::WordOrGlyph),
        ]
        .spacing(p.px(12.0))
        .align_y(Center);

        let diag_card: Element<'_, Message> = match &self.ai_diag_result {
            Some(Ok(diag)) => {
                let (severity_label, severity_color) = match diag.severity.as_str() {
                    "ok" => ("OK", theme::t2()),
                    "warn" => ("Внимание", theme::warn()),
                    "error" => ("Ошибка", theme::err()),
                    other => (other, theme::t2()),
                };
                let mut diag_col = column![
                    row![
                        text("ИИ-доктор сети").font(font).size(p.font(13.0)),
                        text(severity_label)
                            .font(iced::Font::MONOSPACE)
                            .size(p.font(12.0))
                            .style(move |_: &Theme| text::Style {
                                color: Some(severity_color),
                            }),
                    ]
                    .spacing(p.px(8.0))
                    .align_y(Center),
                    text(diag.summary.clone())
                        .font(font)
                        .size(p.font(12.0))
                        .style(theme::muted)
                        .wrapping(text::Wrapping::WordOrGlyph),
                ]
                .spacing(p.px(6.0));
                if let Some(root) = &diag.root_cause {
                    diag_col = diag_col.push(
                        text(format!("Причина: {root}"))
                            .font(font)
                            .size(p.font(12.0))
                            .style(theme::muted)
                            .wrapping(text::Wrapping::WordOrGlyph),
                    );
                }
                if !diag.actions.is_empty() {
                    diag_col = diag_col.push(
                        text("Рекомендации:")
                            .font(font)
                            .size(p.font(12.0))
                            .style(theme::muted),
                    );
                    for action in &diag.actions {
                        diag_col = diag_col.push(
                            text(format!("• {action}"))
                                .font(font)
                                .size(p.font(12.0))
                                .style(theme::muted)
                                .wrapping(text::Wrapping::WordOrGlyph),
                        );
                    }
                }
                container(diag_col)
                    .width(Fill)
                    .padding(p.px(12.0))
                    .style(theme::log_box)
                    .into()
            }
            Some(Err(error)) => container(
                text(error.clone())
                    .font(font)
                    .size(p.font(12.0))
                    .wrapping(text::Wrapping::WordOrGlyph),
            )
            .width(Fill)
            .padding(p.px(12.0))
            .style(theme::error_box)
            .into(),
            None => Space::new().height(0).into(),
        };

        let logs_panel = container(
            column![
                row![
                    text("Журнал событий").font(font).size(p.font(14.0)),
                    Space::new().width(Fill),
                    log_tabs,
                    button(
                        row![
                            icons::render(Icon::Copy, p.px(14.0), theme::t2()),
                            text("Копировать").font(font).size(p.font(12.0)),
                        ]
                        .spacing(p.px(4.0))
                        .align_y(Center),
                    )
                    .padding([p.px(4.0), p.px(12.0)])
                    .style(theme::quiet_btn)
                    .on_press(Message::CopyLogs),
                    button(icons::render(Icon::Trash, p.px(14.0), theme::t2()))
                        .padding([p.px(4.0), p.px(8.0)])
                        .style(theme::quiet_btn)
                        .on_press(Message::ClearLogs),
                ]
                .spacing(p.px(8.0))
                .align_y(Center),
                doctor_row,
                diag_card,
                container(
                    scrollable(
                        container(
                            text(&self.logs_cache_text)
                                .font(iced::Font::MONOSPACE)
                                .size(p.font(12.0))
                                .wrapping(text::Wrapping::WordOrGlyph),
                        )
                        .width(Fill)
                        .padding(p.px(12.0))
                        .style(theme::log_box)
                    )
                    .height(Fill),
                )
                .width(Fill)
                .height(Fill)
                .padding(log_pad)
                .clip(true),
            ]
            .spacing(p.px(12.0)),
        )
        .width(Fill)
        .height(Fill)
        .padding(p.px(20.0))
        .clip(true)
        .style(theme::panel);

        let content = container(
            column![profile_panel, logs_panel]
                .spacing(p.px(16.0))
                .height(Fill),
        )
        .width(Fill)
        .height(Fill)
        .padding(swipe_pad)
        .clip(true);

        column![header, content]
            .spacing(p.px(16.0))
            .height(Fill)
            .into()
    }

    fn view_dpi_editor(&self) -> Element<'_, Message> {
        let p = &self.prefs;
        let font = p.ui_font();
        let parsed = &self.dpi_parse_cache;

        let active_preset = self.dpi_preset.min(DPI_PRESETS.len() - 1);
        let active_label = DPI_PRESETS[active_preset].0;
        let eased_presets = if self.dpi_presets_open {
            ease_out_cubic(self.dpi_presets_anim)
        } else {
            1.0 - ease_out_cubic(1.0 - self.dpi_presets_anim)
        };
        let arrow_rotation = std::f32::consts::PI * eased_presets;

        let preset_trigger = button(
            row![
                text(active_label).font(font).size(p.font(12.0)),
                icons::render_with(
                    Icon::ChevronLeft,
                    p.px(14.0),
                    theme::t2(),
                    1.0,
                    arrow_rotation,
                ),
            ]
            .spacing(p.px(6.0))
            .align_y(Center),
        )
        .padding([p.px(8.0), p.px(12.0)])
        .style(theme::secondary_btn)
        .on_press(Message::ToggleDpiPresets);

        let mut variants = row![].spacing(p.px(6.0));
        let mut variants_full_w = 0.0_f32;
        for (index, (label, _)) in DPI_PRESETS.iter().enumerate() {
            if index == active_preset {
                continue;
            }
            let width = preset_chip_width(label, p);
            variants_full_w += width + p.px(6.0);
            variants = variants.push(dpi_preset_chip(label, index, width, p));
        }
        let variants_w = variants_full_w * eased_presets;
        let variants_view: Element<'_, Message> = if eased_presets > 0.001 {
            container(variants.width(variants_full_w))
                .width(variants_w)
                .align_y(Center)
                .clip(true)
                .into()
        } else {
            Space::new().width(0).into()
        };

        let presets = row![
            preset_trigger,
            variants_view,
            Space::new().width(Fill),
            icon_action_btn(Icon::Paste, Message::PasteDpiConfig, p),
            icon_action_btn(Icon::Copy, Message::CopyDpiConfig, p),
        ]
        .spacing(p.px(6.0))
        .align_y(Center);

        let status_bar: Element<'_, Message> = match parsed {
            Ok(summary) => container(
                row![
                    icons::render(Icon::Check, p.px(14.0), theme::brand()),
                    text(summary.as_str())
                        .font(font)
                        .size(p.font(12.0))
                        .style(theme::muted),
                ]
                .spacing(p.px(8.0))
                .align_y(Center),
            )
            .width(Fill)
            .padding([p.px(8.0), p.px(12.0)])
            .style(theme::panel)
            .into(),
            Err(err) => container(text(err.clone()).font(font).size(p.font(12.0)))
                .width(Fill)
                .padding([p.px(8.0), p.px(12.0)])
                .style(theme::error_box)
                .into(),
        };

        let mut trainer_btn = button(
            text("ИИ-тренер стратегий (автотест + откат)")
                .font(font)
                .size(p.font(12.0)),
        )
        .padding([p.px(6.0), p.px(12.0)])
        .style(theme::secondary_btn);
        if !self.ai_dpi_running {
            trainer_btn = trainer_btn.on_press(Message::AiTrainDpi);
        }
        let trainer_status: Element<'_, Message> = match &self.ai_dpi_status {
            Some((message, ok)) => ai_status_el(message.clone(), *ok, p),
            None => Space::new().height(0).into(),
        };
        let ai_trainer_row = row![trainer_btn, container(trainer_status).width(Fill)]
            .spacing(p.px(12.0))
            .align_y(Center);

        let mut apply_btn = button(text("Сохранить и применить").font(font).size(p.font(13.0)))
            .padding([p.px(8.0), p.px(16.0)])
            .style(theme::primary_btn);
        if parsed.is_ok() {
            apply_btn = apply_btn.on_press(Message::SaveDpiConfig);
        }

        let editor_box = container(
            column![
                container(presets).padding([p.px(8.0), p.px(10.0)]),
                container(Space::new().width(Fill).height(1.0)).style(theme::divider),
                editor(&self.dpi_editor)
                    .height(Fill)
                    .size(p.font(13.0))
                    .font(iced::Font::MONOSPACE)
                    .style(theme::embedded_editor)
                    .on_action(|action| Message::Editor(EditorKind::Dpi, action)),
            ]
            .spacing(0),
        )
        .width(Fill)
        .height(Fill)
        .clip(true)
        .style(theme::editor_shell);

        container(
            column![
                row![
                    column![
                        text("Редактор конфигурации DPI (dpi-config.lua)").font(font).size(p.font(14.0)),
                        text("Поддерживает Lua-таблицы Z-Guard и прямые аргументы zapret2 / winws2 из сообщества. Применяется горячо без разрыва WG.")
                            .font(font)
                            .size(p.font(12.0))
                            .style(theme::muted)
                            .wrapping(text::Wrapping::WordOrGlyph),
                    ]
                    .width(Fill)
                    .spacing(p.px(4.0)),
                    apply_btn,
                ]
                .spacing(p.px(12.0))
                .align_y(Center),
                status_bar,
                ai_trainer_row,
                editor_box,
            ]
            .spacing(p.px(12.0)),
        )
        .width(Fill)
        .height(Fill)
        .padding(p.px(20.0))
        .clip(true)
        .style(theme::panel)
        .into()
    }

    fn view_settings(&self) -> Element<'_, Message> {
        let p = &self.prefs;
        let font = p.ui_font();

        let header = row![
            text("Настройки").font(font).size(p.font(22.0)),
            Space::new().width(Fill),
            button(
                row![
                    icons::render(Icon::Refresh, p.px(14.0), theme::t2()),
                    text("Сбросить UI").font(font).size(p.font(12.0)),
                ]
                .spacing(p.px(8.0))
                .align_y(Center),
            )
            .padding([p.px(8.0), p.px(12.0)])
            .style(theme::quiet_btn)
            .on_press(Message::ResetUiPrefs),
        ]
        .align_y(Center);

        let scale_control = settings_dropdown(
            format!("{:.0}%", p.ui_scale * 100.0),
            vec![
                "90%".to_string(),
                "100%".to_string(),
                "115%".to_string(),
                "130%".to_string(),
            ],
            p,
            |value| match value.as_str() {
                "90%" => Message::SetScale(0.90),
                "100%" => Message::SetScale(1.00),
                "115%" => Message::SetScale(1.15),
                "130%" => Message::SetScale(1.30),
                _ => Message::SetScale(1.00),
            },
        );

        let font_control = settings_dropdown(
            font_offset_label(p.font_offset),
            [-2_i8, 0, 2, 4, 6]
                .into_iter()
                .map(font_offset_label)
                .collect(),
            p,
            |value| match value.as_str() {
                "-2 px" => Message::SetFontOffset(-2),
                "0 px" => Message::SetFontOffset(0),
                "+2 px" => Message::SetFontOffset(2),
                "+4 px" => Message::SetFontOffset(4),
                "+6 px" => Message::SetFontOffset(6),
                _ => Message::SetFontOffset(0),
            },
        );

        let family_control = settings_dropdown(
            if p.font_family == "mono" {
                "Моноширинный".to_string()
            } else {
                "Системный".to_string()
            },
            vec!["Системный".to_string(), "Моноширинный".to_string()],
            p,
            |value| match value.as_str() {
                "Моноширинный" => Message::SetFontFamily("mono"),
                _ => Message::SetFontFamily("sans"),
            },
        );

        let appearance_panel = container(
            column![
                text("Внешний вид").font(font).size(p.font(14.0)),
                setting_row(
                    "Масштаб интерфейса",
                    "Увеличивает отступы, кнопки и панели",
                    scale_control,
                    p
                ),
                container(Space::new().width(Fill).height(1.0)).style(theme::divider),
                setting_row(
                    "Размер шрифта",
                    "Дополнительное смещение размера текста",
                    font_control,
                    p
                ),
                container(Space::new().width(Fill).height(1.0)).style(theme::divider),
                setting_row(
                    "Шрифт интерфейса",
                    "Основная гарнитура текста",
                    family_control,
                    p
                ),
            ]
            .spacing(p.px(12.0)),
        )
        .width(Fill)
        .padding(p.px(20.0))
        .clip(true)
        .style(theme::panel);

        let behavior_panel = container(
            column![
                text("Поведение и система").font(font).size(p.font(14.0)),
                checkbox(p.auto_connect)
                    .label("Автоматически подключаться при запуске")
                    .size(p.px(16.0))
                    .text_size(p.font(13.0))
                    .style(theme::brand_checkbox)
                    .on_toggle(Message::SetAutoConnect),
                checkbox(p.start_minimized)
                    .label("Запускать свёрнутым в системный трей")
                    .size(p.px(16.0))
                    .text_size(p.font(13.0))
                    .style(theme::brand_checkbox)
                    .on_toggle(Message::SetStartMinimized),
                checkbox(p.minimize_to_tray)
                    .label("Сворачивать в трей при нажатии на крестик")
                    .size(p.px(16.0))
                    .text_size(p.font(13.0))
                    .style(theme::brand_checkbox)
                    .on_toggle(Message::SetMinimizeToTray),
                checkbox(p.hide_profile_details)
                    .label("Скрывать адрес сервера и имя профиля на главном экране")
                    .size(p.px(16.0))
                    .text_size(p.font(13.0))
                    .style(theme::brand_checkbox)
                    .on_toggle(Message::SetHideProfileDetails),
                checkbox(!p.hide_doh_notice)
                    .label("Показывать подсказку про DoH в разделе «Маршрутизация»")
                    .size(p.px(16.0))
                    .text_size(p.font(13.0))
                    .style(theme::brand_checkbox)
                    .on_toggle(Message::SetShowDohNotice),
                container(Space::new().width(Fill).height(1.0)).style(theme::divider),
                row![
                    column![
                        text("Рабочая папка и списки").font(font).size(p.font(13.0)),
                        text(self.dir.display().to_string())
                            .font(iced::Font::MONOSPACE)
                            .size(p.font(12.0))
                            .style(theme::muted)
                            .wrapping(text::Wrapping::WordOrGlyph),
                    ]
                    .width(Fill)
                    .spacing(p.px(4.0)),
                    button(text("Открыть папку").font(font).size(p.font(13.0)))
                        .padding([p.px(8.0), p.px(16.0)])
                        .style(theme::secondary_btn)
                        .on_press(Message::OpenConfigFolder),
                ]
                .spacing(p.px(12.0))
                .align_y(Center),
            ]
            .spacing(p.px(12.0)),
        )
        .width(Fill)
        .padding(p.px(20.0))
        .clip(true)
        .style(theme::panel);

        scrollable(
            column![header, appearance_panel, behavior_panel]
                .spacing(p.px(16.0))
                .padding(Padding {
                    top: 0.0,
                    right: p.px(8.0),
                    bottom: 0.0,
                    left: 0.0,
                }),
        )
        .id("settings_tab_scroll")
        .height(Fill)
        .into()
    }

    fn view_ai(&self) -> Element<'_, Message> {
        crate::ai_view::view_ai(crate::ai_view::AiViewData {
            prefs: &self.prefs,
            models: &self.ai_models,
            models_error: self.ai_models_error.as_deref(),
            test_result: self.ai_test_result.as_ref(),
            prompt_tab: self.ai_prompt_tab,
            prompt_editors: &self.ai_prompt_editors,
        })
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
                .size(p.font(14.0))
                .width(Fill)
                .wrapping(text::Wrapping::WordOrGlyph),
            text(badge)
                .font(iced::Font::MONOSPACE)
                .size(p.font(12.0))
                .style(theme::subtle),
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
                    .height(p.px(140.0))
                    .size(p.font(13.0))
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
                        .style(theme::brand_checkbox)
                        .on_toggle(move |v| Message::ProcessToggle(name_for_toggle.clone(), v))
                        .width(Fill),
                    text(format!("{count} PID"))
                        .font(iced::Font::MONOSPACE)
                        .size(p.font(12.0))
                        .style(theme::subtle),
                ]
                .spacing(p.px(8.0))
                .align_y(Center),
            )
            .width(Fill)
            .padding([p.px(8.0), p.px(12.0)])
            .style(theme::row_item(checked));
            list_col = list_col.push(row_item);
        }

        if shown == 0 {
            list_col = list_col.push(
                text("Процессы не найдены")
                    .font(font)
                    .size(p.font(13.0))
                    .style(theme::muted),
            );
        }

        container(
            column![
                row![
                    text("Выбор процессов (Диспетчер задач)")
                        .font(font)
                        .size(p.font(16.0)),
                    Space::new().width(Fill),
                    text(format!("Выбрано: {}", self.proc_selected.len()))
                        .font(iced::Font::MONOSPACE)
                        .size(p.font(12.0))
                        .style(theme::muted),
                    button(icons::render(Icon::Refresh, p.px(14.0), theme::t2()))
                        .padding(p.px(8.0))
                        .style(theme::quiet_btn)
                        .on_press(Message::RefreshProcessPicker),
                ]
                .spacing(p.px(12.0))
                .align_y(Center),
                text_input(
                    "Поиск процесса (chrome.exe, discord.exe)",
                    &self.proc_search
                )
                .font(font)
                .size(p.font(13.0))
                .padding(p.px(8.0))
                .style(theme::dark_input)
                .on_input(Message::ProcessSearchChanged),
                scrollable(list_col).height(p.px(340.0)),
                row![
                    Space::new().width(Fill),
                    button(text("Отмена").font(font).size(p.font(13.0)))
                        .padding([p.px(8.0), p.px(16.0)])
                        .style(theme::quiet_btn)
                        .on_press(Message::CloseProcessPicker),
                    button(text("Применить").font(font).size(p.font(13.0)))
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
        .style(theme::modal_panel)
        .into()
    }

    fn view_import(&self) -> Element<'_, Message> {
        let p = &self.prefs;
        let font = p.ui_font();
        container(
            column![
                row![
                    icons::render(Icon::Brand, p.px(20.0), Color::WHITE),
                    text("Импорт профиля zguard://")
                        .font(font)
                        .size(p.font(16.0)),
                ]
                .spacing(p.px(12.0))
                .align_y(Center),
                text("Вставьте ссылку из панели управления Z-Guard")
                    .font(font)
                    .size(p.font(13.0))
                    .style(theme::muted)
                    .wrapping(text::Wrapping::WordOrGlyph),
                text_input("zguard://...", &self.import_link)
                    .font(font)
                    .size(p.font(13.0))
                    .padding(p.px(12.0))
                    .style(theme::dark_input)
                    .on_input(Message::ImportChanged)
                    .on_submit(Message::ImportSubmit),
                row![
                    Space::new().width(Fill),
                    button(text("Отмена").font(font).size(p.font(13.0)))
                        .padding([p.px(8.0), p.px(16.0)])
                        .style(theme::quiet_btn)
                        .on_press(Message::ImportCancel),
                    button(text("Импортировать").font(font).size(p.font(13.0)))
                        .padding([p.px(8.0), p.px(16.0)])
                        .style(theme::primary_btn)
                        .on_press(Message::ImportSubmit),
                ]
                .spacing(p.px(8.0)),
            ]
            .spacing(p.px(16.0)),
        )
        .width(p.px(544.0))
        .padding(p.px(20.0))
        .clip(true)
        .style(theme::modal_panel)
        .into()
    }

    fn view_app_menu_overlay(&self) -> Element<'_, Message> {
        let p = &self.prefs;
        let font = p.ui_font();
        let width = p.px(272.0);

        let menu_item = |label: &'static str, msg: Message| -> Element<'_, Message> {
            button(
                container(text(label).font(font).size(p.font(13.0)))
                    .width(Fill)
                    .align_x(Left),
            )
            .width(Fill)
            .padding([p.px(8.0), p.px(12.0)])
            .style(theme::menu_item(false))
            .on_press(msg)
            .into()
        };

        let version_row = row![
            text("Версия")
                .font(font)
                .size(p.font(12.0))
                .style(theme::muted),
            Space::new().width(Fill),
            text(format!("v{} · Z-Guardian", env!("CARGO_PKG_VERSION")))
                .font(iced::Font::MONOSPACE)
                .size(p.font(12.0)),
        ]
        .align_y(Center)
        .padding([p.px(6.0), p.px(12.0)]);

        let panel = container(
            column![
                menu_item("Открыть папку конфигурации", Message::OpenConfigFolder),
                menu_item("Импортировать профиль", Message::ImportOpen),
                menu_item("Настройки интерфейса", Message::Tab(Tab::Settings)),
                container(Space::new().width(Fill).height(1.0)).style(theme::divider),
                menu_item("Проверить обновления", Message::CheckUpdates),
                version_row,
                container(Space::new().width(Fill).height(1.0)).style(theme::divider),
                menu_item("Выход", Message::QuitNow),
            ]
            .spacing(p.px(2.0)),
        )
        .width(width)
        .padding(p.px(6.0))
        .style(theme::menu_panel);

        stack![
            mouse_area(container(Space::new().width(Fill).height(Fill)))
                .on_press(Message::CloseAppMenu),
            container(column![
                Space::new().height(
                    p.px(44.0) - ((1.0 - ease_out_cubic(self.app_menu_anim)) * p.px(8.0)).round()
                ),
                row![Space::new().width(p.px(8.0)), panel],
            ],)
            .width(Fill)
            .height(Fill),
        ]
        .into()
    }

    fn view_center_notice(&self) -> Element<'_, Message> {
        let Some(notice) = &self.center_notice else {
            return Space::new().height(0).into();
        };
        let p = &self.prefs;
        let font = p.ui_font();

        let mut actions = row![].spacing(p.px(8.0)).align_y(Center);
        if notice.url.is_some() {
            actions = actions.push(
                button(
                    text("Открыть страницу релиза")
                        .font(font)
                        .size(p.font(13.0)),
                )
                .padding([p.px(8.0), p.px(16.0)])
                .style(theme::primary_btn)
                .on_press(Message::OpenUpdatesPage),
            );
        }
        actions = actions.push(
            button(text("Закрыть").font(font).size(p.font(13.0)))
                .padding([p.px(8.0), p.px(16.0)])
                .style(theme::secondary_btn)
                .on_press(Message::CloseUpdateNotice),
        );

        container(
            column![
                text(notice.title.clone())
                    .font(font)
                    .size(p.font(16.0))
                    .wrapping(text::Wrapping::WordOrGlyph),
                text(notice.detail.clone())
                    .font(font)
                    .size(p.font(13.0))
                    .style(theme::muted)
                    .wrapping(text::Wrapping::WordOrGlyph),
                container(actions).width(Fill).align_x(iced::Right),
            ]
            .spacing(p.px(12.0)),
        )
        .width(p.px(400.0))
        .padding(p.px(20.0))
        .clip(true)
        .style(theme::modal_panel)
        .into()
    }

    fn view_toast<'a>(&'a self, message: &'a str, alpha: f32) -> Element<'a, Message> {
        let p = &self.prefs;
        let font = p.ui_font();
        let a = alpha.clamp(0.0, 1.0);
        container(
            row![
                icons::render_with(Icon::Check, p.px(15.0), theme::brand(), a, 0.0),
                text(message)
                    .font(font)
                    .size(p.font(13.0))
                    .style(move |_| text::Style {
                        color: Some(theme::with_alpha(theme::t1(), a)),
                    }),
            ]
            .spacing(p.px(8.0))
            .align_y(Center),
        )
        .padding([p.px(8.0), p.px(16.0)])
        .style(theme::toast_box(a))
        .into()
    }
}

fn preset_chip_width(label: &str, p: &UiPrefs) -> f32 {
    // Rough advance width of the UI font at the chip size; enough to keep
    // the label on a single line while the tile expands.
    let text_w = p.font(12.0) * 0.62 * label.chars().count() as f32;
    (text_w + p.px(28.0)).round()
}

fn dpi_preset_chip<'a>(
    label: &'a str,
    index: usize,
    width: f32,
    p: &UiPrefs,
) -> Element<'a, Message> {
    button(
        container(
            text(label)
                .font(p.ui_font())
                .size(p.font(12.0))
                .wrapping(text::Wrapping::None),
        )
        .width(Fill)
        .align_x(Center),
    )
    .width(width)
    .padding([p.px(8.0), p.px(0.0)])
    .style(theme::quiet_btn)
    .on_press(Message::DpiPreset(index))
    .into()
}

fn icon_action_btn<'a>(icon: Icon, msg: Message, p: &UiPrefs) -> Element<'a, Message> {
    let side = p.px(30.0);
    button(
        container(icons::render(icon, p.px(15.0), theme::t2()))
            .width(Fill)
            .height(Fill)
            .align_x(Center)
            .align_y(Center),
    )
    .width(side)
    .height(side)
    .padding(0)
    .style(theme::secondary_btn)
    .on_press(msg)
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
    anim: f32,
    p: &UiPrefs,
    on_backdrop: Message,
) -> Element<'a, Message> {
    let eased = ease_out_cubic(anim);
    let lift = ((1.0 - eased) * p.px(10.0)).round();
    let backdrop = mouse_area(
        container(Space::new().width(Fill).height(Fill))
            .width(Fill)
            .height(Fill)
            .style(move |_| container::Style {
                background: Some(Color::from_rgba(0.0, 0.0, 0.0, 0.68 * eased).into()),
                ..container::Style::default()
            }),
    )
    .on_press(on_backdrop);
    let dialog = iced::widget::center(
        column![
            Space::new().height(lift),
            mouse_area(content).on_press(Message::Noop),
        ]
        .spacing(0),
    );
    stack![base, backdrop, dialog].into()
}

fn font_offset_label(value: i8) -> String {
    if value == 0 {
        "0 px".to_string()
    } else {
        format!("{value:+} px")
    }
}

fn titlebar_icon_button<'a>(
    icon: Icon,
    enabled: bool,
    msg: Message,
    p: &UiPrefs,
) -> Element<'a, Message> {
    let color = if enabled { theme::t2() } else { theme::t3() };
    let btn = button(
        container(icons::render(icon, p.px(16.0), color))
            .width(Fill)
            .height(Fill)
            .align_x(Center)
            .align_y(Center),
    )
    .width(p.px(28.0))
    .height(p.px(40.0))
    .padding(0)
    .style(theme::chrome_btn(false));
    if enabled { btn.on_press(msg) } else { btn }.into()
}

fn settings_dropdown<'a>(
    selected: String,
    options: Vec<String>,
    p: &UiPrefs,
    on_select: impl Fn(String) -> Message + 'a,
) -> Element<'a, Message> {
    let font = p.ui_font();
    let max_len = options
        .iter()
        .map(|label| label.chars().count())
        .chain(std::iter::once(selected.chars().count()))
        .max()
        .unwrap_or(8);
    let width = (p.font(12.0) * 0.64 * max_len as f32 + p.px(52.0))
        .round()
        .max(p.px(104.0));

    pick_list(options, Some(selected), on_select)
        .font(font)
        .text_size(p.font(12.0))
        .padding([p.px(8.0), p.px(12.0)])
        .width(width)
        .style(theme::dark_pick_list)
        .menu_style(theme::dark_menu)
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
                .size(p.font(12.0))
                .style(theme::muted)
                .wrapping(text::Wrapping::WordOrGlyph),
        ]
        .width(Fill)
        .spacing(p.px(4.0)),
        control.into(),
    ]
    .spacing(p.px(16.0))
    .align_y(Top)
    .into()
}

fn log_tab_btn<'a>(
    label: &'a str,
    src: LogSource,
    weight: f32,
    p: &UiPrefs,
) -> Element<'a, Message> {
    button(text(label).font(p.ui_font()).size(p.font(12.0)))
        .padding([p.px(4.0), p.px(12.0)])
        .style(theme::seg_btn_anim(weight))
        .on_press(Message::LogSource(src))
        .into()
}

fn kv<'a>(label: &'a str, value: String, p: &UiPrefs) -> Element<'a, Message> {
    let font = p.ui_font();
    column![
        text(label)
            .font(font)
            .size(p.font(12.0))
            .style(theme::subtle),
        text(value).font(iced::Font::MONOSPACE).size(p.font(16.0)),
    ]
    .spacing(p.px(4.0))
    .into()
}

fn kv_row<'a>(label: &'a str, value: String, p: &UiPrefs) -> Element<'a, Message> {
    let font = p.ui_font();
    row![
        text(label)
            .font(font)
            .size(p.font(13.0))
            .style(theme::muted),
        Space::new().width(Fill),
        text(value).font(iced::Font::MONOSPACE).size(p.font(13.0)),
    ]
    .into()
}

fn status_tray_icon(state: &EngineState) -> Icon {
    match state {
        EngineState::Connected => Icon::TrayOn,
        EngineState::Connecting => Icon::TrayWait,
        EngineState::Disconnected | EngineState::Error(_) => Icon::TrayOff,
    }
}

fn status_dot(state: &EngineState, size: f32) -> Element<'static, Message> {
    let color = match state {
        EngineState::Connected => theme::brand(),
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
    let color = if up { theme::brand() } else { theme::t3() };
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

fn tab_index(t: Tab) -> i32 {
    match t {
        Tab::Connection => 0,
        Tab::Routing => 1,
        Tab::Config => 2,
        Tab::Settings => 3,
        Tab::Ai => 4,
    }
}

fn log_source_index(src: LogSource) -> i32 {
    match src {
        LogSource::Service => 0,
        LogSource::StreamA => 1,
        LogSource::StreamB => 2,
    }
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

fn ai_prompt_editors_from(cfg: &AiConfig) -> [text_editor::Content; 4] {
    [
        editor_content(&cfg.prompts.tail_resolver),
        editor_content(&cfg.prompts.dpi_trainer),
        editor_content(&cfg.prompts.routing_assistant),
        editor_content(&cfg.prompts.network_doctor),
    ]
}

fn sync_ai_prefs_from_vps(prefs: &mut UiPrefs, dir: &Path) -> bool {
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

fn ai_status_el(message: String, ok: bool, p: &UiPrefs) -> Element<'static, Message> {
    let font = p.ui_font();
    let size = p.font(12.0);
    if ok {
        text(message)
            .font(font)
            .size(size)
            .style(theme::muted)
            .wrapping(text::Wrapping::WordOrGlyph)
            .into()
    } else {
        text(message)
            .font(font)
            .size(size)
            .style(|_: &Theme| text::Style {
                color: Some(theme::err()),
            })
            .wrapping(text::Wrapping::WordOrGlyph)
            .into()
    }
}

fn ai_changes_line(
    label: &str,
    items: &[String],
    p: &UiPrefs,
) -> Option<Element<'static, Message>> {
    if items.is_empty() {
        return None;
    }
    let font = p.ui_font();
    let size = p.font(12.0);
    Some(
        text(format!("{label}: {}", items.join(", ")))
            .font(font)
            .size(size)
            .style(theme::muted)
            .wrapping(text::Wrapping::WordOrGlyph)
            .into(),
    )
}

fn write_lines(path: &Path, lines: &[String]) -> std::io::Result<()> {
    let mut value = lines.join("\n");
    value.push('\n');
    std::fs::write(path, value)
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
    fn parts(version: &str) -> Vec<u64> {
        version
            .split(['.', '-', '+'])
            .map(|part| part.parse::<u64>().unwrap_or(0))
            .collect()
    }

    let candidate = parts(candidate);
    let current = parts(current);
    for index in 0..candidate.len().max(current.len()) {
        let left = candidate.get(index).copied().unwrap_or(0);
        let right = current.get(index).copied().unwrap_or(0);
        if left != right {
            return left > right;
        }
    }
    false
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
    }
}
