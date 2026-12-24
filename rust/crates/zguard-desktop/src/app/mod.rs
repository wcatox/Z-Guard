mod handlers;
mod state;
mod views;

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use state::EditorKind;

use iced::widget::{column, container, row, stack, text_editor, Space};
use iced::window;
use iced::{Element, Fill, Padding, Size, Subscription, Task, Theme};
use tray_icon::TrayIcon;
use zguard_core::ai::{NetworkDiagnosis, RoutingSuggestion, TailResolution};
use zguard_core::LogBuffer;
use zguard_dpi::DpiStrategy;
use zguard_proto::{AppConfig, Profile};
use zguard_windows::RunningProcess;

use crate::backend::{ensure_dpi_config_file, Backend, Command, EngineState, Status};
use crate::icons;
use crate::prefs::UiPrefs;
use crate::theme;

use handlers::{
    ai_prompt_editors_from, clean_lines, editor_content, load_editor, sync_ai_prefs_from_vps,
};
use state::{build_tray, default_data_dir, CenterNotice, TrayIds, MIN_WIN_H, MIN_WIN_W};
pub(crate) use state::{ConfigSubTab, LogSource, Message, Tab};
use views::modals::modal;
use views::widgets::{add_resize_handles, ease_out_cubic};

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
        .title(concat!(
            "Z-Guard v",
            env!("CARGO_PKG_VERSION"),
            " — Z-Guardian"
        ))
        .window(settings)
        .run()
}

pub struct App {
    tab: Tab,
    tab_history: Vec<Tab>,
    tab_history_idx: usize,
    config_sub: ConfigSubTab,
    log_source: LogSource,
    dir: PathBuf,
    profile: Option<Profile>,
    warp_profile: Option<zguard_core::warp::WarpProfile>,
    warp_active: bool,
    warp_busy: bool,
    warp_error: Option<String>,
    warp_advanced_open: bool,
    warp_seg_anim: f32,
    warp_scanning: bool,
    warp_scan_results: Vec<zguard_core::warp::WarpScanResult>,
    warp_trace_info: Option<zguard_core::warp::WarpTraceInfo>,
    warp_trace_loading: bool,
    warp_speed_mbps: Option<(f64, u64)>,
    warp_speed_loading: bool,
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
    ai_models_loading: bool,
    ai_test_result: Option<(String, bool)>,
    ai_test_running: bool,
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
    logs_cache_first_line: String,
    logs_cache_last_line: String,
    logs_cache_text: String,
    prefs_dirty_at: Option<Instant>,
    config_dirty_at: Option<Instant>,
    dirty_editors: HashSet<EditorKind>,
    quitting: bool,
}

impl App {
    fn new() -> (Self, Task<Message>) {
        let dir = default_data_dir();
        let profile = Profile::load(dir.join("profile.json")).ok();
        let warp_profile = crate::warp_store::load_warp_profile(&dir);
        let mut config = AppConfig::load(dir.join("app-config.json")).unwrap_or_default();
        config.normalize();
        let mut prefs = UiPrefs::load(&dir.join("ui-prefs.json"));
        sync_ai_prefs_from_vps(&mut prefs, &dir);
        let logs = Arc::new(LogBuffer::new(250));
        let dpi_path = dir.join(zguard_dpi::DPI_CONFIG_FILE);
        let dpi_text = if !dpi_path.exists()
            && !config.stream_a_args.trim().is_empty()
            && DpiStrategy::parse(&config.stream_a_args).is_ok()
        {
            let _ = crate::prefs::write_private_atomic(&dpi_path, config.stream_a_args.as_bytes());
            config.stream_a_args.clone()
        } else {
            let text = ensure_dpi_config_file(&dir);
            config.stream_a_args = text.clone();
            text
        };
        let backend = Backend::spawn(dir.clone(), logs.clone());
        #[cfg(windows)]
        win_shutdown::install(backend.command_sender());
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
            ai_models_loading: false,
            ai_test_result: None,
            ai_test_running: false,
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
            warp_seg_anim: if prefs.warp_routing_mode == "full" {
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
            warp_profile,
            warp_active: false,
            warp_busy: false,
            warp_error: None,
            warp_advanced_open: false,
            warp_scanning: false,
            warp_scan_results: Vec::new(),
            warp_trace_info: None,
            warp_trace_loading: false,
            warp_speed_mbps: None,
            warp_speed_loading: false,
            dir,
            dpi_parse_cache: DpiStrategy::parse(&dpi_text).map(|s| s.summary()),
            auto_count_cache: auto_count_init,
            logs_cache_source: LogSource::Service,
            logs_cache_len: usize::MAX,
            logs_cache_first_line: String::new(),
            logs_cache_last_line: String::new(),
            logs_cache_text: String::new(),
            prefs_dirty_at: None,
            config_dirty_at: None,
            dirty_editors: HashSet::new(),
            quitting: false,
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
            || (self.warp_seg_anim - warp_target).abs() > 0.002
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
            Tab::Easy => self.view_easy(),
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
            layered = modal(
                layered,
                self.view_center_notice(),
                1.0,
                p,
                Message::CloseUpdateNotice,
            );
        }

        layered
    }

    fn view_easy(&self) -> Element<'_, Message> {
        crate::easy_view::view_easy(crate::easy_view::EasyViewData {
            prefs: &self.prefs,
            status: &self.status,
            warp_active: self.warp_active,
            warp_profile: self.warp_profile.as_ref(),
            warp_busy: self.warp_busy,
            warp_error: self.warp_error.as_deref(),
            advanced_open: self.warp_advanced_open,
            endpoint_override: &self.prefs.warp_endpoint_override,
            routing_mode: &self.prefs.warp_routing_mode,
            dns_input: &self.prefs.warp_dns,
            smart_dns_enabled: self.prefs.warp_smart_dns_enabled,
            smart_dns_input: &self.prefs.warp_smart_dns,
            mtu: self.prefs.warp_mtu,
            use_reserved: self.prefs.warp_use_reserved,
            routing_seg_anim: self.warp_seg_anim,
            scanning: self.warp_scanning,
            scan_results: &self.warp_scan_results,
            trace_info: self.warp_trace_info.as_ref(),
            trace_loading: self.warp_trace_loading,
            speed_mbps: self.warp_speed_mbps,
            speed_loading: self.warp_speed_loading,
        })
    }

    fn view_ai(&self) -> Element<'_, Message> {
        crate::ai_view::view_ai(crate::ai_view::AiViewData {
            prefs: &self.prefs,
            models: &self.ai_models,
            models_error: self.ai_models_error.as_deref(),
            models_loading: self.ai_models_loading,
            test_result: self.ai_test_result.as_ref(),
            test_running: self.ai_test_running,
            prompt_tab: self.ai_prompt_tab,
            prompt_editors: &self.ai_prompt_editors,
        })
    }
}

#[cfg(windows)]
mod win_shutdown {
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::OnceLock;
    use std::time::Duration;

    use tokio::sync::mpsc::UnboundedSender;

    use crate::backend::Command;

    const WM_QUERYENDSESSION: u32 = 0x0011;
    const WM_ENDSESSION: u32 = 0x0016;
    const WS_OVERLAPPED: u32 = 0x0000_0000;

    static SHUTDOWN_TX: OnceLock<UnboundedSender<Command>> = OnceLock::new();
    static INSTALLED: AtomicBool = AtomicBool::new(false);
    static TRIGGERED: AtomicBool = AtomicBool::new(false);

    #[repr(C)]
    struct WndClassW {
        style: u32,
        lpfn_wnd_proc: Option<unsafe extern "system" fn(*mut c_void, u32, usize, isize) -> isize>,
        cb_cls_extra: i32,
        cb_wnd_extra: i32,
        h_instance: *mut c_void,
        h_icon: *mut c_void,
        h_cursor: *mut c_void,
        hbr_background: *mut c_void,
        lpsz_menu_name: *const u16,
        lpsz_class_name: *const u16,
    }

    #[repr(C)]
    struct WinMsg {
        hwnd: *mut c_void,
        message: u32,
        wparam: usize,
        lparam: isize,
        time: u32,
        pt_x: i32,
        pt_y: i32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetModuleHandleW(lp_module_name: *const u16) -> *mut c_void;
        fn SetConsoleCtrlHandler(
            handler_routine: Option<unsafe extern "system" fn(u32) -> i32>,
            add: i32,
        ) -> i32;
    }

    #[link(name = "user32")]
    extern "system" {
        fn RegisterClassW(lp_wnd_class: *const WndClassW) -> u16;
        fn CreateWindowExW(
            dw_ex_style: u32,
            lp_class_name: *const u16,
            lp_window_name: *const u16,
            dw_style: u32,
            x: i32,
            y: i32,
            n_width: i32,
            n_height: i32,
            h_wnd_parent: *mut c_void,
            h_menu: *mut c_void,
            h_instance: *mut c_void,
            lp_param: *mut c_void,
        ) -> *mut c_void;
        fn DefWindowProcW(hwnd: *mut c_void, msg: u32, wparam: usize, lparam: isize) -> isize;
        fn GetMessageW(
            lp_msg: *mut WinMsg,
            hwnd: *mut c_void,
            msg_filter_min: u32,
            msg_filter_max: u32,
        ) -> i32;
        fn TranslateMessage(lp_msg: *const WinMsg) -> i32;
        fn DispatchMessageW(lp_msg: *const WinMsg) -> isize;
    }

    fn trigger_shutdown() {
        if TRIGGERED
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        if let Some(cmd_tx) = SHUTDOWN_TX.get() {
            let (tx, rx) = std::sync::mpsc::channel();
            if cmd_tx.send(Command::Shutdown(tx)).is_ok() {
                let _ = rx.recv_timeout(Duration::from_secs(4));
            }
        }
    }

    unsafe extern "system" fn console_ctrl_handler(ctrl_type: u32) -> i32 {
        if matches!(ctrl_type, 0 | 2 | 5 | 6) {
            trigger_shutdown();
            return 1;
        }
        0
    }

    unsafe extern "system" fn wnd_proc(
        hwnd: *mut c_void,
        msg: u32,
        wparam: usize,
        lparam: isize,
    ) -> isize {
        match msg {
            WM_QUERYENDSESSION => 1,
            WM_ENDSESSION => {
                if wparam != 0 {
                    trigger_shutdown();
                }
                0
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }

    pub fn install(cmd_tx: UnboundedSender<Command>) {
        let _ = SHUTDOWN_TX.set(cmd_tx);
        if INSTALLED
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        unsafe {
            let _ = SetConsoleCtrlHandler(Some(console_ctrl_handler), 1);
        }
        let _ = std::thread::Builder::new()
            .name("zguard-win-shutdown".into())
            .spawn(|| unsafe {
                let class_name: Vec<u16> = "ZGuardShutdownWnd\0".encode_utf16().collect();
                let h_instance = GetModuleHandleW(std::ptr::null());
                let wc = WndClassW {
                    style: 0,
                    lpfn_wnd_proc: Some(wnd_proc),
                    cb_cls_extra: 0,
                    cb_wnd_extra: 0,
                    h_instance,
                    h_icon: std::ptr::null_mut(),
                    h_cursor: std::ptr::null_mut(),
                    hbr_background: std::ptr::null_mut(),
                    lpsz_menu_name: std::ptr::null(),
                    lpsz_class_name: class_name.as_ptr(),
                };
                if RegisterClassW(&wc) == 0 {
                    return;
                }
                // Hidden top-level window (NOT HWND_MESSAGE) so Windows delivers WM_ENDSESSION.
                let hwnd = CreateWindowExW(
                    0,
                    class_name.as_ptr(),
                    class_name.as_ptr(),
                    WS_OVERLAPPED,
                    0,
                    0,
                    0,
                    0,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    h_instance,
                    std::ptr::null_mut(),
                );
                if hwnd.is_null() {
                    return;
                }
                let mut msg = WinMsg {
                    hwnd: std::ptr::null_mut(),
                    message: 0,
                    wparam: 0,
                    lparam: 0,
                    time: 0,
                    pt_x: 0,
                    pt_y: 0,
                };
                while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            });
    }
}
