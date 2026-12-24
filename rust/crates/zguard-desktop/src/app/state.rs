use std::path::{Path, PathBuf};
use std::time::Instant;

use iced::widget::text_editor;
use iced::window::{self, Direction, Event as WindowEvent};
use iced::Size;
use tray_icon::menu::{Menu, MenuId, MenuItem, PredefinedMenuItem};
use tray_icon::{TrayIcon, TrayIconBuilder};
use zguard_dpi::{
    DEFAULT_DPI_CONFIG_LUA, PRESET_AGGRESSIVE_LUA, PRESET_RAW_CLI, PRESET_SOFT_SPLIT_LUA,
};
use zguard_windows::RunningProcess;

use crate::backend::EngineState;
use crate::icons;

pub(super) const MIN_WIN_W: f32 = 780.0;
pub(super) const MIN_WIN_H: f32 = 540.0;
pub(super) const UPDATE_URL: &str = "https://github.com/wcatox/z-guard/releases/latest";

pub(super) const DPI_PRESETS: [(&str, &str); 4] = [
    ("Стандартный Lua", DEFAULT_DPI_CONFIG_LUA),
    ("Усиленный (ТСПУ)", PRESET_AGGRESSIVE_LUA),
    ("Мягкий split", PRESET_SOFT_SPLIT_LUA),
    ("Флаги zapret2", PRESET_RAW_CLI),
];

pub(super) const AI_PROMPT_TABS: [&str; 4] = ["Хвосты", "DPI", "Маршруты", "Доктор"];

pub(super) fn default_data_dir() -> PathBuf {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tab {
    Connection,
    Easy,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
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
pub(super) struct CenterNotice {
    pub(super) title: String,
    pub(super) detail: String,
    pub(super) url: Option<String>,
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
    AiAutoResolveTails(bool),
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
    WarpToggle,
    WarpRoutingMode(&'static str),
    WarpToggleAdvanced,
    WarpEndpointChanged(String),
    WarpEndpointPreset(String),
    WarpScanStart,
    WarpProbeTrace,
    WarpProbeSpeed,
    WarpDnsChanged(String),
    WarpSmartDnsToggle(bool),
    WarpSmartDnsChanged(String),
    WarpSmartDnsPreset(String),
    WarpMtuPicked(u16),
    WarpUseReserved(bool),
    WarpSaveSettings,
    WarpRegenerate,
    WarpDeleteProfile,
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

pub(super) struct TrayIds {
    pub(super) show: MenuId,
    pub(super) connect: MenuId,
    pub(super) disconnect: MenuId,
    pub(super) quit: MenuId,
}

pub(super) fn build_tray() -> (Option<TrayIcon>, Option<TrayIds>) {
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
