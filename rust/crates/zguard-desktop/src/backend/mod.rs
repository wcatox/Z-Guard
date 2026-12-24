//! Background engine: TUN + DNS + Smart DNS + cloud sync + Stream A DPI + per-app routes + autohostlist.

mod ai_ops;
mod probes;
mod session;
mod warp_ops;

pub(crate) use warp_ops::WarpConnectParams;

use std::collections::{HashSet, VecDeque};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use tokio::sync::mpsc as tokio_mpsc;

use zguard_core::ai::{DpiCandidate, NetworkDiagnosis, RoutingSuggestion, TailResolution};
use zguard_core::lists::{AUTO_FILE, DIRECT_FILE, SMART_FILE, VPN_FILE};
use zguard_core::sync::{CloudSync, AI_CONFIG_FILE};
use zguard_core::{is_unsafe_ip, parse_cidr, ListStore, LogBuffer, RoutingMode, SmartMode};
use zguard_dpi::{DpiStrategy, RawFailHook, DPI_CONFIG_FILE};
use zguard_proto::{AiConfig, AppConfig, CloudBundle, Profile};
use zguard_windows::{flush_dns, process_for_tcp_flow, remote_ips_for_apps, set_dns};

pub use ai_ops::ensure_dpi_config_file;

use ai_ops::{
    handle_ai_apply_routing, handle_ai_apply_tail, handle_ai_dpi_candidates, handle_ai_train_dpi,
    maybe_auto_resolve_tail, read_list_lines, resolve_use_vps_ai_sync, spawn_ai_diagnose,
    spawn_ai_fetch_models, spawn_ai_resolve_tail, spawn_ai_suggest_routing, spawn_ai_test,
};
use probes::{ping, probe_smart_dns, probe_youtube};
use session::{
    detect_lan_with_retry, recover_stale_dns_on_startup, restart_dpi, spawn_initial_ping,
    start_session_with_cancel, Session,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineState {
    Disconnected,
    Connecting,
    Connected,
    Error(String),
}

#[derive(Debug, Clone)]
pub struct Status {
    pub state: EngineState,
    pub ping_ms: Option<u64>,
    pub stream_a: bool,
    pub stream_b: bool,
    pub routes: usize,
    pub endpoint: String,
    pub tun_ip: String,
    pub auto_count: usize,
}

#[derive(Debug, Clone)]
pub enum BackendEvent {
    Status(Status),
    Notice(String),
    AutoListUpdated(String),
    AutoListCleared,
    AppAutoAdded(String),
    ListsSynced,
    AiTestResult(Result<String, String>),
    AiModelsLoaded(Result<Vec<String>, String>),
    AiTailResult {
        manual: bool,
        result: Result<TailResolution, String>,
    },
    AiDpiResult(Result<String, String>),
    AiRoutingPreview(Result<RoutingSuggestion, String>),
    AiDiagResult(Result<NetworkDiagnosis, String>),
    AiListsApplied,
    WarpProfileUpdated(Box<zguard_core::warp::WarpProfile>),
    WarpError(String),
    WarpScanResults(Result<Vec<zguard_core::warp::WarpScanResult>, String>),
    WarpTraceUpdated(Result<zguard_core::warp::WarpTraceInfo, String>),
    WarpSpeedUpdated(Result<(f64, u64), String>),
}

pub enum Command {
    Connect {
        profile: Box<Profile>,
        config: AppConfig,
    },
    ConnectWarp(Box<WarpConnectParams>),
    RegisterWarp {
        connect_after: Option<Box<WarpConnectParams>>,
    },
    ScanWarp {
        profile: Box<zguard_core::warp::WarpProfile>,
        use_reserved: bool,
    },
    ProbeWarpTrace,
    ProbeWarpSpeed,
    Disconnect,
    ReloadRules,
    UpdateConfig(AppConfig),
    UpdateAiConfig {
        config: AiConfig,
        use_vps_ai_sync: bool,
    },
    AiTest(AiConfig),
    AiFetchModels(AiConfig),
    AiResolveTail(String),
    AiApplyTail(TailResolution),
    ClearAutoList,
    AiTrainDpi,
    AiDpiCandidates {
        session_id: u64,
        result: Result<Vec<DpiCandidate>, String>,
    },
    AiSuggestRouting(String),
    AiApplyRouting(RoutingSuggestion),
    AiDiagnose,
    AutoAddApp {
        exe: String,
        reason: String,
    },
    PushCloud {
        lists_url: String,
        bundle: CloudBundle,
    },
    ProbeSmartDns(String),
    ProbeYoutube,
    PingSample(Option<u64>),
    Shutdown(Sender<()>),
}

pub struct Backend {
    commands: tokio_mpsc::UnboundedSender<Command>,
    events: Receiver<BackendEvent>,
}

impl Backend {
    pub fn spawn(lists_dir: PathBuf, logs: Arc<LogBuffer>) -> Self {
        let (commands, command_rx) = tokio_mpsc::unbounded_channel();
        let (events, event_rx) = mpsc::channel();
        let cmd_tx = commands.clone();
        std::thread::Builder::new()
            .name("zguard-engine".into())
            .spawn(move || {
                let runtime = tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .build()
                    .expect("tokio runtime");
                runtime.block_on(run_loop(cmd_tx, command_rx, events, lists_dir, logs));
            })
            .expect("spawn engine thread");
        Self {
            commands,
            events: event_rx,
        }
    }

    pub fn send(&self, command: Command) {
        let _ = self.commands.send(command);
    }

    pub fn try_event(&self) -> Option<BackendEvent> {
        self.events.try_recv().ok()
    }

    pub fn command_sender(&self) -> tokio_mpsc::UnboundedSender<Command> {
        self.commands.clone()
    }
}

pub(super) enum PendingInterrupt {
    Disconnect,
    Shutdown(Sender<()>),
}

/// Отпечаток содержимого списков и `ai-config.json` — чтобы не слать
/// `ListsSynced`, когда файлы фактически не изменились.
pub(super) fn lists_state_fingerprint(dir: &Path) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    for name in [
        VPN_FILE,
        DIRECT_FILE,
        SMART_FILE,
        AUTO_FILE,
        DPI_CONFIG_FILE,
        AI_CONFIG_FILE,
        "app-config.json",
    ] {
        let bytes = std::fs::read(dir.join(name)).unwrap_or_default();
        bytes.hash(&mut hasher);
    }
    hasher.finish()
}

pub(super) fn safe_route_cidr(
    vps_ip: Ipv4Addr,
    addr: Ipv4Addr,
    prefix: u8,
) -> Option<(Ipv4Addr, u8)> {
    if !(8..=32).contains(&prefix) {
        return None;
    }
    let mask: u32 = u32::MAX.checked_shl(u32::from(32 - prefix)).unwrap_or(0);
    let start = u32::from(addr) & mask;
    let end = start | !mask;
    let vps = u32::from(vps_ip);
    if vps >= start && vps <= end {
        return None;
    }
    const RESERVED: &[(u32, u8)] = &[
        (u32::from_be_bytes([0, 0, 0, 0]), 8),
        (u32::from_be_bytes([10, 0, 0, 0]), 8),
        (u32::from_be_bytes([100, 64, 0, 0]), 10),
        (u32::from_be_bytes([127, 0, 0, 0]), 8),
        (u32::from_be_bytes([169, 254, 0, 0]), 16),
        (u32::from_be_bytes([172, 16, 0, 0]), 12),
        (u32::from_be_bytes([192, 168, 0, 0]), 16),
        (u32::from_be_bytes([224, 0, 0, 0]), 4),
        (u32::from_be_bytes([240, 0, 0, 0]), 4),
    ];
    for &(r_base, r_pref) in RESERVED {
        let r_mask = u32::MAX.checked_shl(u32::from(32 - r_pref)).unwrap_or(0);
        let r_start = r_base & r_mask;
        let r_end = r_start | !r_mask;
        if start <= r_end && r_start <= end {
            return None;
        }
    }
    let network = Ipv4Addr::from(start);
    if is_unsafe_ip(vps_ip, network) {
        return None;
    }
    Some((network, prefix))
}

pub(crate) fn extract_panel_port(lists_url: &str) -> Option<u16> {
    let trimmed = lists_url.trim();
    let rest = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))?;
    let authority = rest
        .split('/')
        .next()?
        .split('?')
        .next()?
        .split('#')
        .next()?;
    let host_port = authority.rsplit('@').next()?;
    let port_str = if let Some(after_bracket) = host_port.strip_prefix('[') {
        let (_host, tail) = after_bracket.split_once(']')?;
        tail.strip_prefix(':')?
    } else {
        host_port.rsplit_once(':')?.1
    };
    let port = port_str.parse::<u16>().ok()?;
    (port > 0).then_some(port)
}

fn is_auto_app_eligible(exe: &str) -> bool {
    let lower = exe.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    !matches!(
        lower.as_str(),
        "chrome.exe"
            | "msedge.exe"
            | "firefox.exe"
            | "opera.exe"
            | "opera_gx.exe"
            | "yandex.exe"
            | "browser.exe"
            | "brave.exe"
            | "vivaldi.exe"
            | "arc.exe"
            | "waterfox.exe"
            | "librewolf.exe"
            | "tor.exe"
            | "system"
            | "svchost.exe"
            | "services.exe"
            | "lsass.exe"
            | "wininit.exe"
            | "explorer.exe"
            | "searchhost.exe"
            | "msmpeng.exe"
            | "smartscreen.exe"
            | "runtimebroker.exe"
            | "backgroundtaskhost.exe"
            | "taskhostw.exe"
            | "onedrive.exe"
            | "z-guard.exe"
            | "steam.exe"
            | "steamwebhelper.exe"
            | "epicgameslauncher.exe"
            | "qbittorrent.exe"
            | "utorrent.exe"
            | "transmission-qt.exe"
            | "cs2.exe"
            | "dota2.exe"
    )
}

pub(super) fn raw_fail_hook(cmd_tx: &tokio_mpsc::UnboundedSender<Command>) -> RawFailHook {
    let tx = cmd_tx.clone();
    Arc::new(move |local_port, remote_ip, remote_port, reason| {
        if let Some(exe) = process_for_tcp_flow(local_port, remote_ip, remote_port) {
            if is_auto_app_eligible(&exe) {
                let _ = tx.send(Command::AutoAddApp {
                    exe,
                    reason: reason.to_string(),
                });
            }
        }
    })
}

fn build_local_bundle(dir: &Path, config: &AppConfig) -> CloudBundle {
    let read_lines = |name: &str| -> Vec<String> {
        std::fs::read_to_string(dir.join(name))
            .unwrap_or_default()
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(str::to_string)
            .collect()
    };
    CloudBundle {
        vpn: read_lines(VPN_FILE),
        direct: read_lines(DIRECT_FILE),
        smart: read_lines(SMART_FILE),
        auto: read_lines(AUTO_FILE),
        subnets: config.subnets.clone(),
        apps: config.apps.clone(),
        dpi_config: std::fs::read_to_string(dir.join(DPI_CONFIG_FILE)).unwrap_or_default(),
        ai_config: None,
    }
}

pub(super) fn push_cloud_soon(
    dir: &Path,
    config: &AppConfig,
    lists: &Arc<ListStore>,
    lists_url: &str,
    logs: &Arc<LogBuffer>,
) {
    if !config.cloud_sync || lists_url.trim().is_empty() {
        return;
    }
    let _ = lists.flush_auto();
    let bundle = build_local_bundle(dir, config);
    let sync = CloudSync::new(
        lists_url.to_string(),
        dir.to_path_buf(),
        lists.clone(),
        logs.clone(),
    );
    tokio::spawn(async move {
        let _ = sync.push_bundle(&bundle).await;
    });
}

fn disconnected_status() -> Status {
    Status {
        state: EngineState::Disconnected,
        ping_ms: None,
        stream_a: false,
        stream_b: false,
        routes: 0,
        endpoint: String::new(),
        tun_ip: String::new(),
        auto_count: 0,
    }
}

fn discard_session_deferred(deferred: &mut VecDeque<Command>, events: &Sender<BackendEvent>) {
    deferred.retain(|cmd| match cmd {
        Command::AiDpiCandidates { .. } => {
            let _ = events.send(BackendEvent::AiDpiResult(Err(
                "Обучение DPI отменено при отключении".into(),
            )));
            false
        }
        Command::ReloadRules
        | Command::AiTrainDpi
        | Command::AutoAddApp { .. }
        | Command::PingSample(_) => false,
        _ => true,
    });
}

fn reconnect_backoff(attempt: u32) -> Duration {
    match attempt {
        0 | 1 => Duration::from_secs(10),
        2 => Duration::from_secs(20),
        3 => Duration::from_secs(40),
        _ => Duration::from_secs(60),
    }
}

async fn sync_split_routes_on_config_change(
    s: &mut Session,
    old_subnets: &[String],
    old_apps: &[String],
) {
    if s.routing != RoutingMode::Split {
        return;
    }
    let old_nets: HashSet<(Ipv4Addr, u8)> = old_subnets
        .iter()
        .filter_map(|entry| parse_cidr(entry))
        .filter_map(|net| safe_route_cidr(s.vps_ip, net.addr(), net.prefix_len()))
        .collect();
    let new_nets: HashSet<(Ipv4Addr, u8)> = s
        .config
        .subnets
        .iter()
        .filter_map(|entry| parse_cidr(entry))
        .filter_map(|net| safe_route_cidr(s.vps_ip, net.addr(), net.prefix_len()))
        .collect();
    for &(network, prefix) in old_nets.difference(&new_nets) {
        s.tunnel.routes().remove_tun(network, prefix, "subnet");
    }
    for &(network, prefix) in new_nets.difference(&old_nets) {
        s.tunnel.routes().add_tun(network, prefix, "subnet");
    }

    let apps_removed = old_apps
        .iter()
        .any(|a| !s.config.apps.iter().any(|b| b.eq_ignore_ascii_case(a)));
    if apps_removed {
        let keep_ips: HashSet<Ipv4Addr> = if s.config.apps.is_empty() {
            HashSet::new()
        } else {
            let remaining = s.config.apps.clone();
            tokio::task::spawn_blocking(move || remote_ips_for_apps(&remaining))
                .await
                .unwrap_or_default()
                .into_iter()
                .collect()
        };
        let snap = s.lists.snapshot();
        let old_seen = std::mem::take(&mut s.app_ips_seen);
        for ip in old_seen {
            if keep_ips.contains(&ip) {
                s.app_ips_seen.insert(ip);
                continue;
            }
            let protected_by_dns = s
                .ip_cache
                .lookup(ip)
                .is_some_and(|dom| snap.is_vpn(&dom, s.routing));
            if !snap.has_auto_ip(ip) && !protected_by_dns {
                s.tunnel.routes().remove_tun(ip, 32, "app");
            }
        }
    }
}

async fn run_loop(
    cmd_tx: tokio_mpsc::UnboundedSender<Command>,
    mut commands: tokio_mpsc::UnboundedReceiver<Command>,
    events: Sender<BackendEvent>,
    lists_dir: PathBuf,
    logs: Arc<LogBuffer>,
) {
    let _ = ensure_dpi_config_file(&lists_dir);
    recover_stale_dns_on_startup(&lists_dir, &logs, &events).await;
    let mut session: Option<Session> = None;
    let mut desired: Option<(Profile, AppConfig)> = None;
    let mut deferred_cmds: VecDeque<Command> = VecDeque::new();
    let mut ticker = tokio::time::interval(Duration::from_secs(2));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut tick_count: u64 = 0;
    let mut last_failover: Option<Instant> = None;
    let mut ai_prefs: Option<(AiConfig, bool)> = None;
    let mut ai_tail_seen: HashSet<String> = read_list_lines(&lists_dir.join(AUTO_FILE))
        .into_iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let mut ai_tail_last: Option<Instant> = None;
    let mut ai_tail_pending_retry = false;
    let mut ai_dpi_in_flight = false;
    let mut session_id: u64 = 0;
    let mut recently_auto_added: std::collections::HashMap<String, Instant> =
        std::collections::HashMap::new();
    let mut reconnect_retries: u32 = 0;
    let mut next_reconnect_at: Option<Instant> = None;

    let mut last_wall = SystemTime::now();
    let mut last_mono = Instant::now();

    loop {
        let has_deferred = !deferred_cmds.is_empty();
        tokio::select! {
            command = async {
                if has_deferred {
                    deferred_cmds.pop_front()
                } else {
                    commands.recv().await
                }
            } => {
                let Some(command) = command else {
                    break;
                };
                match command {
                    Command::Connect { profile, config } => {
                        if let Some(old) = session.take() {
                            old.stop().await;
                        }
                        session_id = session_id.wrapping_add(1);
                        last_failover = None;
                        reconnect_retries = 0;
                        next_reconnect_at = None;
                        if ai_dpi_in_flight {
                            ai_dpi_in_flight = false;
                            let _ = events.send(BackendEvent::AiDpiResult(Err(
                                "ИИ-тренер DPI отменён: переподключение".into(),
                            )));
                        }
                        let profile_val = *profile;
                        desired = Some((profile_val.clone(), config.clone()));
                        let endpoint = format!("{}:{}", profile_val.endpoint, profile_val.port);
                        let _ = events.send(BackendEvent::Status(Status {
                            state: EngineState::Connecting,
                            ping_ms: None,
                            stream_a: false,
                            stream_b: false,
                            routes: 0,
                            endpoint: endpoint.clone(),
                            tun_ip: profile_val.wg.address.clone(),
                            auto_count: 0,
                        }));
                        let (connect_res, interrupt) = start_session_with_cancel(
                            profile_val,
                            config,
                            lists_dir.clone(),
                            resolve_use_vps_ai_sync(&ai_prefs, &lists_dir),
                            cmd_tx.clone(),
                            logs.clone(),
                            &mut commands,
                            &mut deferred_cmds,
                        )
                        .await;
                        if let Some(intr) = interrupt {
                            if let Ok(session_value) = connect_res {
                                session_value.stop().await;
                            }
                            match intr {
                                PendingInterrupt::Disconnect => {
                                    desired = None;
                                    last_failover = None;
                                    reconnect_retries = 0;
                                    next_reconnect_at = None;
                                    ai_dpi_in_flight = false;
                                    discard_session_deferred(&mut deferred_cmds, &events);
                                    let _ = events.send(BackendEvent::Status(disconnected_status()));
                                    continue;
                                }
                                PendingInterrupt::Shutdown(done) => {
                                    let _ = done.send(());
                                    break;
                                }
                            }
                        }
                        match connect_res {
                            Ok(session_value) => {
                                let status = session_value.status();
                                spawn_initial_ping(&session_value, &cmd_tx);
                                session = Some(session_value);
                                last_wall = SystemTime::now();
                                last_mono = Instant::now();
                                tick_count = 0;
                                let _ = events.send(BackendEvent::Status(status));
                            }
                            Err(error) => {
                                logs.log(format!("[ENGINE] ошибка подключения: {error:#}"));
                                let diag = error.to_string();
                                let _ = events.send(BackendEvent::Notice(diag));
                                let _ = events.send(BackendEvent::Status(Status {
                                    state: EngineState::Error(error.to_string()),
                                    ping_ms: None,
                                    stream_a: false,
                                    stream_b: false,
                                    routes: 0,
                                    endpoint,
                                    tun_ip: String::new(),
                                    auto_count: 0,
                                }));
                            }
                        }
                    }
                    Command::ConnectWarp(params) => {
                        if let Some(old) = session.take() {
                            old.stop().await;
                        }
                        session_id = session_id.wrapping_add(1);
                        desired = None;
                        last_failover = None;
                        reconnect_retries = 0;
                        next_reconnect_at = None;
                        if ai_dpi_in_flight {
                            ai_dpi_in_flight = false;
                            let _ = events.send(BackendEvent::AiDpiResult(Err(
                                "ИИ-тренер DPI отменён: переключение на WARP".into(),
                            )));
                        }
                        let ep_label = params
                            .endpoint_override
                            .as_deref()
                            .filter(|s| !s.trim().is_empty())
                            .map(|s| format!("WARP {}", s.trim()))
                            .unwrap_or_else(|| "WARP (авто)".to_string());
                        let tun_ip = params.profile.address_v4.clone();
                        let _ = events.send(BackendEvent::Status(Status {
                            state: EngineState::Connecting,
                            ping_ms: None,
                            stream_a: false,
                            stream_b: false,
                            routes: 0,
                            endpoint: ep_label.clone(),
                            tun_ip: tun_ip.clone(),
                            auto_count: 0,
                        }));
                        let (connect_res, interrupt) = warp_ops::start_warp_session_with_cancel(
                            *params,
                            lists_dir.clone(),
                            cmd_tx.clone(),
                            logs.clone(),
                            &mut commands,
                            &mut deferred_cmds,
                        )
                        .await;
                        if let Some(intr) = interrupt {
                            if let Ok(session_value) = connect_res {
                                session_value.stop().await;
                            }
                            match intr {
                                PendingInterrupt::Disconnect => {
                                    discard_session_deferred(&mut deferred_cmds, &events);
                                    let _ = events.send(BackendEvent::Status(disconnected_status()));
                                    continue;
                                }
                                PendingInterrupt::Shutdown(done) => {
                                    let _ = done.send(());
                                    break;
                                }
                            }
                        }
                        match connect_res {
                            Ok(session_value) => {
                                let status = session_value.status();
                                spawn_initial_ping(&session_value, &cmd_tx);
                                session = Some(session_value);
                                last_wall = SystemTime::now();
                                last_mono = Instant::now();
                                tick_count = 0;
                                let _ = events.send(BackendEvent::Status(status));
                            }
                            Err(error) => {
                                logs.log(format!("[WARP] ошибка подключения: {error:#}"));
                                let diag = error.to_string();
                                let _ = events.send(BackendEvent::WarpError(diag.clone()));
                                let _ = events.send(BackendEvent::Status(Status {
                                    state: EngineState::Error(diag),
                                    ping_ms: None,
                                    stream_a: false,
                                    stream_b: false,
                                    routes: 0,
                                    endpoint: ep_label,
                                    tun_ip: String::new(),
                                    auto_count: 0,
                                }));
                            }
                        }
                    }
                    Command::RegisterWarp { connect_after } => {
                        warp_ops::spawn_warp_register(
                            events.clone(),
                            lists_dir.clone(),
                            logs.clone(),
                            connect_after.map(|b| *b),
                            cmd_tx.clone(),
                        );
                    }
                    Command::ScanWarp {
                        profile,
                        use_reserved,
                    } => {
                        warp_ops::spawn_warp_scan(
                            events.clone(),
                            *profile,
                            use_reserved,
                            logs.clone(),
                        );
                    }
                    Command::ProbeWarpTrace => {
                        warp_ops::spawn_warp_trace(events.clone(), logs.clone());
                    }
                    Command::ProbeWarpSpeed => {
                        warp_ops::spawn_warp_speed(events.clone(), logs.clone());
                    }
                    Command::Disconnect => {
                        session_id = session_id.wrapping_add(1);
                        desired = None;
                        last_failover = None;
                        reconnect_retries = 0;
                        next_reconnect_at = None;
                        if ai_dpi_in_flight {
                            ai_dpi_in_flight = false;
                            let _ = events.send(BackendEvent::AiDpiResult(Err(
                                "ИИ-тренер DPI отменён: отключение".into(),
                            )));
                        }
                        discard_session_deferred(&mut deferred_cmds, &events);
                        if let Some(session_value) = session.take() {
                            session_value.stop().await;
                        }
                        let _ = events.send(BackendEvent::Status(disconnected_status()));
                    }
                    Command::ReloadRules => {
                        if let Some(session_value) = session.as_mut() {
                            let snap = session_value.lists.reload();
                            session_value.last_sync_gen = session_value.lists.sync_generation();
                            session_value.last_lists_fingerprint =
                                lists_state_fingerprint(session_value.lists.dir());
                            if session_value.routing == RoutingMode::Split {
                                for &ip in &snap.auto_ips {
                                    if !is_unsafe_ip(session_value.vps_ip, ip) {
                                        session_value.tunnel.routes().add_tun(ip, 32, "auto-ip");
                                    }
                                }
                            }
                            flush_dns();
                            logs.log(format!(
                                "[LISTS] правила обновлены (vpn={}, direct={}, smart={}, auto={})",
                                snap.vpn.len(),
                                snap.direct.len(),
                                snap.smart.len(),
                                snap.auto_count(),
                            ));
                            let _ = events.send(BackendEvent::Status(session_value.status()));
                        }
                    }
                    Command::ClearAutoList => {
                        let res = if let Some(s) = session.as_ref() {
                            s.lists.clear_auto()
                        } else {
                            ListStore::new(&lists_dir).and_then(|s| s.clear_auto())
                        };
                        match res {
                            Ok(()) => {
                                ai_tail_seen.clear();
                                if let Some(s) = session.as_mut() {
                                    s.last_sync_gen = s.lists.sync_generation();
                                    s.last_auto_gen = s.lists.auto_generation();
                                    s.last_lists_fingerprint =
                                        lists_state_fingerprint(s.lists.dir());
                                    flush_dns();
                                    let _ = events.send(BackendEvent::Status(s.status()));
                                }
                                let _ = events.send(BackendEvent::AutoListUpdated(String::new()));
                                let _ = events.send(BackendEvent::AutoListCleared);
                                let _ = events.send(BackendEvent::Notice("Автосписок очищен".into()));
                            }
                            Err(error) => {
                                logs.log(format!("[LISTS] ошибка очистки автосписка: {error}"));
                                let _ = events.send(BackendEvent::Notice(format!(
                                    "Не удалось очистить автосписок: {error}"
                                )));
                            }
                        }
                    }
                    Command::UpdateConfig(mut new_cfg) => {
                        recently_auto_added.retain(|_, at| at.elapsed() < Duration::from_secs(3));
                        for exe in recently_auto_added.keys() {
                            if !new_cfg.apps.iter().any(|a| a.eq_ignore_ascii_case(exe)) {
                                new_cfg.apps.push(exe.clone());
                            }
                        }
                        if !recently_auto_added.is_empty() {
                            new_cfg.apps.sort();
                            new_cfg.apps.dedup();
                        }
                        if let Some((_, ref mut cfg)) = desired {
                            *cfg = new_cfg.clone();
                        }
                        if let Some(s) = session.as_mut() {
                            let routing_changed = s.config.routing_mode != new_cfg.routing_mode;
                            let smart_changed = s.config.smart_dns != new_cfg.smart_dns
                                || s.config.smart_dns_mode != new_cfg.smart_dns_mode;
                            let cloud_sync_changed = s.config.cloud_sync != new_cfg.cloud_sync;
                            let strategy_changed = s.config.stream_a_args != new_cfg.stream_a_args;

                            let old_subnets = s.config.subnets.clone();
                            let old_apps = s.config.apps.clone();
                            s.config = new_cfg.clone();
                            if !routing_changed {
                                sync_split_routes_on_config_change(s, &old_subnets, &old_apps)
                                    .await;
                            }

                            if smart_changed && !routing_changed {
                                s.dns_config.smart_dns_mode =
                                    SmartMode::from_config(&new_cfg.smart_dns_mode);
                                s.dns_config.smart_dns = (!new_cfg.smart_dns.trim().is_empty())
                                    .then(|| new_cfg.smart_dns.trim().to_string());
                                s.dns.set_config(s.dns_config.clone());
                                flush_dns();
                                logs.log(format!(
                                    "[DNS] Smart DNS обновлён без разрыва туннеля (mode={:?}, target={})",
                                    s.dns_config.smart_dns_mode,
                                    s.dns_config.smart_dns.as_deref().unwrap_or("off")
                                ));
                            }

                            if cloud_sync_changed && !routing_changed {
                                s.restart_cloud(&lists_dir, &logs);
                            }

                            if strategy_changed
                                && !routing_changed
                                && s.routing == RoutingMode::Split
                                && !ai_dpi_in_flight
                            {
                                let strategy_text = if new_cfg.stream_a_args.trim().is_empty() {
                                    ensure_dpi_config_file(&lists_dir)
                                } else {
                                    new_cfg.stream_a_args.clone()
                                };
                                let label = DpiStrategy::parse(&strategy_text)
                                    .map(|st| st.summary())
                                    .unwrap_or_default();
                                match restart_dpi(s, &strategy_text, &lists_dir, &cmd_tx, &logs, label) {
                                    Ok(()) => logs.log("[DPI] конфиг применён без разрыва туннеля"),
                                    Err(error) => {
                                        logs.log(format!("[DPI] ошибка перезапуска: {error:#}"));
                                        let _ = events.send(BackendEvent::Notice(format!("DPI ошибка: {error}")));
                                    }
                                }
                            }

                            if routing_changed {
                                if let Some((prof, cfg)) = desired.clone() {
                                    logs.log("[ENGINE] переподключение для смены режима маршрутизации…");
                                    session_id = session_id.wrapping_add(1);
                                    if ai_dpi_in_flight {
                                        ai_dpi_in_flight = false;
                                        let _ = events.send(BackendEvent::AiDpiResult(Err(
                                            "ИИ-тренер DPI отменён: смена маршрутизации".into(),
                                        )));
                                    }
                                    if let Some(old) = session.take() {
                                        old.stop().await;
                                    }
                                    let endpoint = format!("{}:{}", prof.endpoint, prof.port);
                                    let tun_ip = prof.wg.address.clone();
                                    let _ = events.send(BackendEvent::Status(Status {
                                        state: EngineState::Connecting,
                                        ping_ms: None,
                                        stream_a: false,
                                        stream_b: false,
                                        routes: 0,
                                        endpoint: endpoint.clone(),
                                        tun_ip: tun_ip.clone(),
                                        auto_count: 0,
                                    }));
                                    let (reconnect_res, interrupt) = start_session_with_cancel(
                                        prof,
                                        cfg,
                                        lists_dir.clone(),
                                        resolve_use_vps_ai_sync(&ai_prefs, &lists_dir),
                                        cmd_tx.clone(),
                                        logs.clone(),
                                        &mut commands,
                                        &mut deferred_cmds,
                                    )
                                    .await;
                                    if let Some(intr) = interrupt {
                                        if let Ok(new_s) = reconnect_res {
                                            new_s.stop().await;
                                        }
                                        match intr {
                                            PendingInterrupt::Disconnect => {
                                                desired = None;
                                                last_failover = None;
                                                reconnect_retries = 0;
                                                next_reconnect_at = None;
                                                ai_dpi_in_flight = false;
                                                discard_session_deferred(&mut deferred_cmds, &events);
                                                let _ = events.send(BackendEvent::Status(disconnected_status()));
                                                continue;
                                            }
                                            PendingInterrupt::Shutdown(done) => {
                                                let _ = done.send(());
                                                break;
                                            }
                                        }
                                    }
                                    match reconnect_res {
                                        Ok(new_s) => {
                                            let st = new_s.status();
                                            spawn_initial_ping(&new_s, &cmd_tx);
                                            session = Some(new_s);
                                            last_wall = SystemTime::now();
                                            last_mono = Instant::now();
                                            tick_count = 0;
                                            let _ = events.send(BackendEvent::Status(st));
                                            continue;
                                        }
                                        Err(error) => {
                                            logs.log(format!("[ENGINE] переподключение не удалось: {error:#}"));
                                            let diag = error.to_string();
                                            let _ = events.send(BackendEvent::Notice(diag));
                                            let _ = events.send(BackendEvent::Status(Status {
                                                state: EngineState::Error(error.to_string()),
                                                ping_ms: None,
                                                stream_a: false,
                                                stream_b: false,
                                                routes: 0,
                                                endpoint,
                                                tun_ip,
                                                auto_count: 0,
                                            }));
                                            if desired.is_some() {
                                                reconnect_retries = 1;
                                                next_reconnect_at =
                                                    Some(Instant::now() + reconnect_backoff(1));
                                            }
                                        }
                                    }
                                }
                            }

                            if let Some(s) = &session {
                                let _ = events.send(BackendEvent::Status(s.status()));
                            }
                        }
                    }
                    Command::UpdateAiConfig {
                        config,
                        use_vps_ai_sync,
                    } => {
                        let mut cfg = config;
                        cfg.normalize();
                        ai_prefs = Some((cfg, use_vps_ai_sync));
                        if let Some(s) = session.as_mut() {
                            if s.use_vps_ai_sync != use_vps_ai_sync {
                                s.use_vps_ai_sync = use_vps_ai_sync;
                                s.restart_cloud(&lists_dir, &logs);
                            }
                        }
                    }
                    Command::AiTest(config) => {
                        spawn_ai_test(config, &ai_prefs, &lists_dir, &events, &logs);
                    }
                    Command::AiFetchModels(config) => {
                        spawn_ai_fetch_models(config, &ai_prefs, &lists_dir, &events, &logs);
                    }
                    Command::AiResolveTail(query) => {
                        spawn_ai_resolve_tail(query, &ai_prefs, &lists_dir, &events, &logs);
                    }
                    Command::AiApplyTail(tail) => {
                        handle_ai_apply_tail(
                            &tail,
                            &lists_dir,
                            session.as_ref(),
                            &cmd_tx,
                            &events,
                            &logs,
                        );
                    }
                    Command::AiTrainDpi => {
                        if ai_dpi_in_flight {
                            logs.log("[AI] ИИ-тренер DPI уже выполняется — повторный запуск пропущен");
                            continue;
                        }
                        if handle_ai_train_dpi(
                            session.as_ref(),
                            session_id,
                            &ai_prefs,
                            &lists_dir,
                            &cmd_tx,
                            &events,
                            &logs,
                        ) {
                            ai_dpi_in_flight = true;
                        }
                    }
                    Command::AiDpiCandidates {
                        session_id: req_sid,
                        result,
                    } => {
                        if req_sid != session_id {
                            logs.log("[AI] устаревшие кандидаты DPI от предыдущей сессии отброшены");
                            continue;
                        }
                        ai_dpi_in_flight = false;
                        if let Some(intr) = handle_ai_dpi_candidates(
                            result,
                            &mut session,
                            &mut desired,
                            &lists_dir,
                            &cmd_tx,
                            &events,
                            &logs,
                            &mut commands,
                            &mut deferred_cmds,
                        )
                        .await
                        {
                            match intr {
                                PendingInterrupt::Disconnect => {
                                    desired = None;
                                    last_failover = None;
                                    reconnect_retries = 0;
                                    next_reconnect_at = None;
                                    discard_session_deferred(&mut deferred_cmds, &events);
                                    let _ = events.send(BackendEvent::Status(disconnected_status()));
                                    continue;
                                }
                                PendingInterrupt::Shutdown(done) => {
                                    let _ = done.send(());
                                    break;
                                }
                            }
                        }
                        last_wall = SystemTime::now();
                        last_mono = Instant::now();
                    }
                    Command::AiSuggestRouting(text) => {
                        spawn_ai_suggest_routing(
                            text,
                            session.as_ref(),
                            &ai_prefs,
                            &lists_dir,
                            &events,
                            &logs,
                        );
                    }
                    Command::AiApplyRouting(suggestion) => {
                        let old_apps = session
                            .as_ref()
                            .map(|s| s.config.apps.clone())
                            .unwrap_or_default();
                        handle_ai_apply_routing(
                            &suggestion,
                            &lists_dir,
                            &mut session,
                            &mut desired,
                            &cmd_tx,
                            &events,
                            &logs,
                        );
                        if let Some(s) = session.as_mut() {
                            if s.config.apps != old_apps {
                                let subnets = s.config.subnets.clone();
                                sync_split_routes_on_config_change(s, &subnets, &old_apps).await;
                            }
                        }
                    }
                    Command::AiDiagnose => {
                        spawn_ai_diagnose(
                            session.as_ref(),
                            desired.as_ref(),
                            &ai_prefs,
                            &lists_dir,
                            &events,
                            &logs,
                        );
                    }
                    Command::AutoAddApp { exe, reason } => {
                        let exe = exe.trim().to_ascii_lowercase();
                        if exe.is_empty() {
                            continue;
                        }
                        if let Some(s) = session.as_mut() {
                            if s.routing == RoutingMode::Split
                                && !s.config.apps.iter().any(|a| a.eq_ignore_ascii_case(&exe))
                            {
                                s.config.apps.push(exe.clone());
                                s.config.apps.sort();
                                s.config.apps.dedup();
                                recently_auto_added.insert(exe.clone(), Instant::now());
                                if let Some((_, ref mut cfg)) = desired {
                                    cfg.apps = s.config.apps.clone();
                                }
                                let target_apps = vec![exe.clone()];
                                let vps_ip = s.vps_ip;
                                if let Ok(ips) =
                                    tokio::task::spawn_blocking(move || remote_ips_for_apps(&target_apps))
                                        .await
                                {
                                    for ip in ips {
                                        if !is_unsafe_ip(vps_ip, ip) && s.app_ips_seen.insert(ip) {
                                            s.tunnel.routes().add_tun(ip, 32, "app");
                                        }
                                    }
                                }
                                logs.log(format!(
                                    "[AUTO-APP] +{exe} ({reason}) → Приложения (.exe)"
                                ));
                                let _ = events.send(BackendEvent::AppAutoAdded(exe));
                                push_cloud_soon(&lists_dir, &s.config, &s.lists, &s.lists_url, &logs);
                            }
                        }
                    }
                    Command::PushCloud { lists_url, bundle } => {
                        let url = lists_url.trim().to_string();
                        if !url.is_empty() {
                            let dir = lists_dir.clone();
                            let logs_c = logs.clone();
                            let events_c = events.clone();
                            let lists_c = match session.as_ref().map(|s| s.lists.clone()) {
                                Some(store) => store,
                                None => match ListStore::new(&dir) {
                                    Ok(store) => Arc::new(store),
                                    Err(error) => {
                                        logs_c.log(format!("[CLOUD SYNC] открытие списков: {error:#}"));
                                        let _ = events_c.send(BackendEvent::Notice(format!(
                                            "Синхронизация: {error}"
                                        )));
                                        continue;
                                    }
                                },
                            };
                            tokio::spawn(async move {
                                let sync = CloudSync::new(url, dir, lists_c, logs_c.clone());
                                if let Err(error) = sync.push_bundle(&bundle).await {
                                    logs_c.log(format!("[CLOUD SYNC] отправка: {error:#}"));
                                    let _ = events_c.send(BackendEvent::Notice(format!("Синхронизация: {error}")));
                                } else {
                                    logs_c.log("[CLOUD SYNC] списки и конфиг отправлены на панель");
                                }
                            });
                        }
                    }
                    Command::ProbeSmartDns(target) => {
                        let events = events.clone();
                        let logs = logs.clone();
                        tokio::spawn(async move {
                            let msg = probe_smart_dns(&target).await;
                            logs.log(format!("[SMART DNS] проверка {target}: {msg}"));
                            let _ = events.send(BackendEvent::Notice(msg));
                        });
                    }
                    Command::PingSample(p) => {
                        if let Some(s) = session.as_mut() {
                            if s.ping_ms.is_none() || p.is_some() {
                                s.ping_ms = p;
                            }
                            if let Some(ms) = p {
                                s.last_ping_ok_ms = Some(ms);
                                s.fail_streak = 0;
                            }
                            let _ = events.send(BackendEvent::Status(s.status()));
                        }
                    }
                    Command::ProbeYoutube => {
                        let events = events.clone();
                        let logs = logs.clone();
                        tokio::spawn(async move {
                            let msg = probe_youtube().await;
                            logs.log(format!("[DIAG] {msg}"));
                            let _ = events.send(BackendEvent::Notice(msg));
                        });
                    }
                    Command::Shutdown(done) => {
                        if let Some(session_value) = session.take() {
                            session_value.stop().await;
                        }
                        let _ = done.send(());
                        break;
                    }
                }
            }
            _ = ticker.tick(), if !has_deferred && (session.is_some() || next_reconnect_at.is_some()) => {
                if session.is_none() {
                    if next_reconnect_at.is_some_and(|when| Instant::now() >= when) {
                        next_reconnect_at = None;
                        if let Some((prof, cfg)) = desired.clone() {
                            let attempt = reconnect_retries.max(1);
                            logs.log(format!(
                                "[WATCHDOG] повторное переподключение (попытка #{attempt})…"
                            ));
                            let endpoint = format!("{}:{}", prof.endpoint, prof.port);
                            let tun_ip = prof.wg.address.clone();
                            let _ = events.send(BackendEvent::Status(Status {
                                state: EngineState::Connecting,
                                ping_ms: None,
                                stream_a: false,
                                stream_b: false,
                                routes: 0,
                                endpoint: endpoint.clone(),
                                tun_ip: tun_ip.clone(),
                                auto_count: 0,
                            }));
                            let (retry_res, interrupt) = start_session_with_cancel(
                                prof,
                                cfg,
                                lists_dir.clone(),
                                resolve_use_vps_ai_sync(&ai_prefs, &lists_dir),
                                cmd_tx.clone(),
                                logs.clone(),
                                &mut commands,
                                &mut deferred_cmds,
                            )
                            .await;
                            if let Some(intr) = interrupt {
                                if let Ok(new_session) = retry_res {
                                    new_session.stop().await;
                                }
                                match intr {
                                    PendingInterrupt::Disconnect => {
                                        desired = None;
                                        last_failover = None;
                                        reconnect_retries = 0;
                                        next_reconnect_at = None;
                                        ai_dpi_in_flight = false;
                                        discard_session_deferred(&mut deferred_cmds, &events);
                                        let _ = events.send(BackendEvent::Status(disconnected_status()));
                                        continue;
                                    }
                                    PendingInterrupt::Shutdown(done) => {
                                        let _ = done.send(());
                                        break;
                                    }
                                }
                            }
                            match retry_res {
                                Ok(new_session) => {
                                    let st = new_session.status();
                                    spawn_initial_ping(&new_session, &cmd_tx);
                                    session = Some(new_session);
                                    reconnect_retries = 0;
                                    next_reconnect_at = None;
                                    last_wall = SystemTime::now();
                                    last_mono = Instant::now();
                                    tick_count = 0;
                                    let _ = events.send(BackendEvent::Status(st));
                                    let _ = events.send(BackendEvent::Notice(
                                        "Соединение автоматически восстановлено".into(),
                                    ));
                                }
                                Err(error) => {
                                    logs.log(format!(
                                        "[WATCHDOG] попытка #{attempt} не удалась: {error:#}"
                                    ));
                                    let _ = events.send(BackendEvent::Status(Status {
                                        state: EngineState::Error(error.to_string()),
                                        ping_ms: None,
                                        stream_a: false,
                                        stream_b: false,
                                        routes: 0,
                                        endpoint,
                                        tun_ip,
                                        auto_count: 0,
                                    }));
                                    if desired.is_some() {
                                        let next_attempt = attempt.saturating_add(1);
                                        let delay = reconnect_backoff(next_attempt);
                                        reconnect_retries = next_attempt;
                                        next_reconnect_at = Some(Instant::now() + delay);
                                        logs.log(format!(
                                            "[WATCHDOG] следующая попытка #{next_attempt} через {} с…",
                                            delay.as_secs()
                                        ));
                                    } else {
                                        reconnect_retries = 0;
                                        next_reconnect_at = None;
                                    }
                                }
                            }
                        } else {
                            reconnect_retries = 0;
                        }
                    }
                    continue;
                }
                tick_count = tick_count.wrapping_add(1);
                let now_wall = SystemTime::now();
                let now_mono = Instant::now();
                let mono_secs = now_mono.duration_since(last_mono).as_secs();
                let wall_secs = now_wall.duration_since(last_wall).map(|d| d.as_secs()).unwrap_or(0);
                last_wall = now_wall;
                last_mono = now_mono;

                let woke_from_sleep = wall_secs > mono_secs.saturating_add(10) || mono_secs > 15;

                if woke_from_sleep {
                    let gap_secs = wall_secs.max(mono_secs);
                    logs.log(format!(
                        "[POWER] обнаружен выход из сна (+{gap_secs}с) — проверка сети и туннеля…"
                    ));
                    let _ = events.send(BackendEvent::Notice("Выход из сна: восстановление сети…".into()));

                    tokio::time::sleep(Duration::from_millis(1200)).await;
                    let current_lan = detect_lan_with_retry().await;

                    let mut need_rebuild = false;
                    if let Some(session_value) = session.as_mut() {
                        let lan_changed = current_lan.as_ref().is_some_and(|(name, gw, idx, _)| {
                            *name != session_value.lan_name
                                || *gw != session_value.lan_gateway
                                || *idx != session_value.lan_if_index
                        });

                        if lan_changed {
                            logs.log("[POWER] изменился сетевой адаптер/шлюз после сна");
                            need_rebuild = true;
                        } else {
                            let lan_for_dns = session_value.lan_name.clone();
                            let dns_res = tokio::task::spawn_blocking(move || {
                                set_dns(&lan_for_dns, "127.0.0.1")
                            })
                            .await;
                            match dns_res {
                                Ok(Ok(())) => flush_dns(),
                                Ok(Err(error)) => logs.log(format!("[POWER] set_dns после сна: {error:#}")),
                                Err(error) => logs.log(format!("[POWER] set_dns task после сна: {error}")),
                            }

                            if let Err(error) = session_value.tunnel.force_handshake().await {
                                logs.log(format!("[POWER] handshake после сна не прошёл: {error:#}"));
                                need_rebuild = true;
                            } else {
                                session_value.ping_ms =
                                    ping(session_value.ping_server, session_value.ping_port).await;
                                session_value.fail_streak = 0;
                                if session_value.ping_ms.is_none() {
                                    need_rebuild = true;
                                }
                            }
                        }
                    }

                    if need_rebuild {
                        if let Some((prof, cfg)) = desired.clone() {
                            session_id = session_id.wrapping_add(1);
                            if ai_dpi_in_flight {
                                ai_dpi_in_flight = false;
                                let _ = events.send(BackendEvent::AiDpiResult(Err(
                                    "ИИ-тренер DPI отменён: выход из сна".into(),
                                )));
                            }
                            if let Some(old) = session.take() {
                                old.stop().await;
                            }
                            let endpoint = format!("{}:{}", prof.endpoint, prof.port);
                            let _ = events.send(BackendEvent::Status(Status {
                                state: EngineState::Connecting,
                                ping_ms: None,
                                stream_a: false,
                                stream_b: false,
                                routes: 0,
                                endpoint: endpoint.clone(),
                                tun_ip: prof.wg.address.clone(),
                                auto_count: 0,
                            }));
                            tokio::time::sleep(Duration::from_millis(700)).await;
                            let (sleep_res, interrupt) = start_session_with_cancel(
                                prof,
                                cfg,
                                lists_dir.clone(),
                                resolve_use_vps_ai_sync(&ai_prefs, &lists_dir),
                                cmd_tx.clone(),
                                logs.clone(),
                                &mut commands,
                                &mut deferred_cmds,
                            )
                            .await;
                            if let Some(intr) = interrupt {
                                if let Ok(new_session) = sleep_res {
                                    new_session.stop().await;
                                }
                                match intr {
                                    PendingInterrupt::Disconnect => {
                                        desired = None;
                                        last_failover = None;
                                        reconnect_retries = 0;
                                        next_reconnect_at = None;
                                        ai_dpi_in_flight = false;
                                        discard_session_deferred(&mut deferred_cmds, &events);
                                        let _ = events.send(BackendEvent::Status(disconnected_status()));
                                        continue;
                                    }
                                    PendingInterrupt::Shutdown(done) => {
                                        let _ = done.send(());
                                        break;
                                    }
                                }
                            }
                            match sleep_res {
                                Ok(new_session) => {
                                    let st = new_session.status();
                                    spawn_initial_ping(&new_session, &cmd_tx);
                                    session = Some(new_session);
                                    reconnect_retries = 0;
                                    next_reconnect_at = None;
                                    tick_count = 0;
                                    let _ = events.send(BackendEvent::Status(st));
                                    let _ = events.send(BackendEvent::Notice(
                                        "Туннель переподключён после сна".into(),
                                    ));
                                }
                                Err(error) => {
                                    logs.log(format!("[POWER] переподключение не удалось: {error:#}"));
                                    let diag = error.to_string();
                                    let _ = events.send(BackendEvent::Notice(diag));
                                    let _ = events.send(BackendEvent::Status(Status {
                                        state: EngineState::Error(format!("После сна: {error}")),
                                        ping_ms: None,
                                        stream_a: false,
                                        stream_b: false,
                                        routes: 0,
                                        endpoint: String::new(),
                                        tun_ip: String::new(),
                                        auto_count: 0,
                                    }));
                                    if desired.is_some() {
                                        reconnect_retries = 1;
                                        next_reconnect_at =
                                            Some(Instant::now() + reconnect_backoff(1));
                                    }
                                }
                            }
                        }
                    } else if let Some(session_value) = &session {
                        logs.log("[POWER] DNS и туннель восстановлены");
                        let _ = events.send(BackendEvent::Status(session_value.status()));
                        let _ = events.send(BackendEvent::Notice(
                            "Соединение восстановлено после сна".into(),
                        ));
                    }
                    last_wall = SystemTime::now();
                    last_mono = Instant::now();
                    continue;
                }

                // Периодическая маршрутизация выбранных процессов (.exe) в WireGuard
                if let Some(s) = session.as_mut() {
                    if s.routing == RoutingMode::Split && !s.config.apps.is_empty() {
                        let apps = s.config.apps.clone();
                        let vps_ip = s.vps_ip;
                        if let Ok(ips) = tokio::task::spawn_blocking(move || remote_ips_for_apps(&apps)).await {
                            let mut added_now = 0usize;
                            for ip in ips {
                                if !is_unsafe_ip(vps_ip, ip) && s.app_ips_seen.insert(ip) {
                                    s.tunnel.routes().add_tun(ip, 32, "app");
                                    added_now += 1;
                                }
                            }
                            if added_now > 0 {
                                logs.log(format!("[APPS] добавлено маршрутов приложений: +{added_now}"));
                            }
                        }
                    }

                    // Отслеживаем автодобавления в autohostlist.txt и внешние cloud-sync обновления
                    let auto_gen = s.lists.auto_generation();
                    if auto_gen != s.last_auto_gen {
                        s.last_auto_gen = auto_gen;
                        let _ = s.lists.flush_auto();
                        flush_dns();
                        let auto_text = std::fs::read_to_string(lists_dir.join(AUTO_FILE)).unwrap_or_default();
                        let _ = events.send(BackendEvent::AutoListUpdated(auto_text));
                        let _ = events.send(BackendEvent::Notice(
                            "Автосписок обновлён — домен переведён в WireGuard".into(),
                        ));
                        ai_tail_pending_retry = maybe_auto_resolve_tail(
                            &lists_dir,
                            &ai_prefs,
                            &mut ai_tail_seen,
                            &mut ai_tail_last,
                            &cmd_tx,
                            &events,
                            &logs,
                        );
                        push_cloud_soon(&lists_dir, &s.config, &s.lists, &s.lists_url, &logs);
                    } else if ai_tail_pending_retry {
                        ai_tail_pending_retry = maybe_auto_resolve_tail(
                            &lists_dir,
                            &ai_prefs,
                            &mut ai_tail_seen,
                            &mut ai_tail_last,
                            &cmd_tx,
                            &events,
                            &logs,
                        );
                    }

                    let sync_gen = s.lists.sync_generation();
                    if sync_gen != s.last_sync_gen {
                        s.last_sync_gen = sync_gen;
                        let fingerprint = lists_state_fingerprint(s.lists.dir());
                        if fingerprint != s.last_lists_fingerprint {
                            s.last_lists_fingerprint = fingerprint;
                            if s.routing == RoutingMode::Split {
                                for &ip in &s.lists.snapshot().auto_ips {
                                    if !is_unsafe_ip(s.vps_ip, ip) {
                                        s.tunnel.routes().add_tun(ip, 32, "auto-ip");
                                    }
                                }
                            }
                            if let Ok(mut disk_cfg) = AppConfig::load(lists_dir.join("app-config.json")) {
                                disk_cfg.normalize();
                                if disk_cfg.subnets != s.config.subnets || disk_cfg.apps != s.config.apps {
                                    let old_subnets = s.config.subnets.clone();
                                    let old_apps = s.config.apps.clone();
                                    s.config.subnets = disk_cfg.subnets.clone();
                                    s.config.apps = disk_cfg.apps.clone();
                                    if let Some((_, ref mut d_cfg)) = desired {
                                        d_cfg.subnets = disk_cfg.subnets;
                                        d_cfg.apps = disk_cfg.apps;
                                    }
                                    sync_split_routes_on_config_change(s, &old_subnets, &old_apps)
                                        .await;
                                }
                            }
                            if s.routing == RoutingMode::Split && !ai_dpi_in_flight {
                                if let Ok(disk_dpi) = std::fs::read_to_string(lists_dir.join(DPI_CONFIG_FILE)) {
                                    if !disk_dpi.trim().is_empty() && disk_dpi != s.config.stream_a_args {
                                        if let Ok(strategy) = DpiStrategy::parse(&disk_dpi) {
                                            match restart_dpi(
                                                s,
                                                &disk_dpi,
                                                &lists_dir,
                                                &cmd_tx,
                                                &logs,
                                                strategy.summary(),
                                            ) {
                                                Ok(()) => {
                                                    s.config.stream_a_args = disk_dpi.clone();
                                                    if let Some((_, ref mut d_cfg)) = desired {
                                                        d_cfg.stream_a_args = disk_dpi;
                                                    }
                                                    logs.log("[CLOUD SYNC] dpi-config.lua применён горячо");
                                                }
                                                Err(error) => {
                                                    logs.log(format!(
                                                        "[CLOUD SYNC] ошибка перезапуска DPI: {error:#}"
                                                    ));
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            flush_dns();
                            let _ = events.send(BackendEvent::ListsSynced);
                        }
                    }
                }

                // Регулярная проверка пинга до сервера (~раз в 6 секунд)
                if tick_count.is_multiple_of(3) {
                    let mut should_recover = false;
                    if let Some(session_value) = session.as_mut() {
                        let p = ping(session_value.ping_server, session_value.ping_port).await;
                        session_value.ping_ms = p;
                        if let Some(ms) = p {
                            if let Some(prev) = session_value.last_ping_ok_ms {
                                session_value.ping_jitter_ms = Some(ms.abs_diff(prev));
                            }
                            session_value.last_ping_ok_ms = Some(ms);
                            session_value.fail_streak = 0;
                        } else {
                            session_value.fail_streak = session_value.fail_streak.saturating_add(1);
                            if session_value.fail_streak == 2 {
                                let jitter = session_value
                                    .ping_jitter_ms
                                    .map(|j| format!(", джиттер {j} мс"))
                                    .unwrap_or_default();
                                logs.log(format!(
                                    "[PING] потеря пакетов: 2 пропущенных пинга подряд{jitter} — проверка туннеля…"
                                ));
                            }
                            if session_value.fail_streak == 3 {
                                if session_value.tunnel.force_handshake().await.is_ok() {
                                    let retry =
                                        ping(session_value.ping_server, session_value.ping_port)
                                            .await;
                                    session_value.ping_ms = retry;
                                    if let Some(ms) = retry {
                                        if let Some(prev) = session_value.last_ping_ok_ms {
                                            session_value.ping_jitter_ms = Some(ms.abs_diff(prev));
                                        }
                                        session_value.last_ping_ok_ms = Some(ms);
                                        session_value.fail_streak = 0;
                                    } else {
                                        should_recover = true;
                                    }
                                } else {
                                    should_recover = true;
                                }
                            } else if session_value.fail_streak > 3 {
                                should_recover = true;
                            }
                        }
                    }

                    if should_recover {
                        if let Some((prof, cfg)) = desired.clone() {
                            let failover = prof.failover;
                            let cooldown_ok = last_failover
                                .is_none_or(|t| t.elapsed() >= Duration::from_secs(45));
                            if cooldown_ok {
                                if failover {
                                    logs.log(
                                        "[WATCHDOG] связь потеряна — авто failover (alt_port/ICMP)…",
                                    );
                                    let _ = events.send(BackendEvent::Notice(
                                        "Связь прервалась — автоматическое переподключение (failover)…"
                                            .into(),
                                    ));
                                } else {
                                    logs.log(
                                        "[WATCHDOG] потеряна связь с сервером — перезапуск сессии…",
                                    );
                                }
                                last_failover = Some(Instant::now());
                                session_id = session_id.wrapping_add(1);
                                if ai_dpi_in_flight {
                                    ai_dpi_in_flight = false;
                                    let _ = events.send(BackendEvent::AiDpiResult(Err(
                                        "ИИ-тренер DPI отменён: автопереподключение".into(),
                                    )));
                                }
                                let endpoint = format!("{}:{}", prof.endpoint, prof.port);
                                let tun_ip = prof.wg.address.clone();
                                let _ = events.send(BackendEvent::Status(Status {
                                    state: EngineState::Connecting,
                                    ping_ms: None,
                                    stream_a: false,
                                    stream_b: false,
                                    routes: 0,
                                    endpoint: endpoint.clone(),
                                    tun_ip: tun_ip.clone(),
                                    auto_count: 0,
                                }));
                                if let Some(old) = session.take() {
                                    old.stop().await;
                                }
                                tokio::time::sleep(Duration::from_millis(600)).await;
                                let (wd_res, interrupt) = start_session_with_cancel(
                                    prof,
                                    cfg,
                                    lists_dir.clone(),
                                    resolve_use_vps_ai_sync(&ai_prefs, &lists_dir),
                                    cmd_tx.clone(),
                                    logs.clone(),
                                    &mut commands,
                                    &mut deferred_cmds,
                                )
                                .await;
                                if let Some(intr) = interrupt {
                                    if let Ok(new_session) = wd_res {
                                        new_session.stop().await;
                                    }
                                    match intr {
                                        PendingInterrupt::Disconnect => {
                                            desired = None;
                                            last_failover = None;
                                            reconnect_retries = 0;
                                            next_reconnect_at = None;
                                            ai_dpi_in_flight = false;
                                            discard_session_deferred(&mut deferred_cmds, &events);
                                            let _ = events.send(BackendEvent::Status(disconnected_status()));
                                            continue;
                                        }
                                        PendingInterrupt::Shutdown(done) => {
                                            let _ = done.send(());
                                            break;
                                        }
                                    }
                                }
                                match wd_res {
                                    Ok(new_session) => {
                                        let st = new_session.status();
                                        spawn_initial_ping(&new_session, &cmd_tx);
                                        session = Some(new_session);
                                        reconnect_retries = 0;
                                        next_reconnect_at = None;
                                        last_wall = SystemTime::now();
                                        last_mono = Instant::now();
                                        tick_count = 0;
                                        let _ = events.send(BackendEvent::Status(st));
                                        let notice = if failover {
                                            "Соединение восстановлено (failover)".to_string()
                                        } else {
                                            "Соединение автоматически восстановлено".to_string()
                                        };
                                        let _ = events.send(BackendEvent::Notice(notice));
                                        continue;
                                    }
                                    Err(error) => {
                                        logs.log(format!("[WATCHDOG] перезапуск не удался: {error:#}"));
                                        let diag = error.to_string();
                                        let _ = events.send(BackendEvent::Notice(diag));
                                        let _ = events.send(BackendEvent::Status(Status {
                                            state: EngineState::Error(error.to_string()),
                                            ping_ms: None,
                                            stream_a: false,
                                            stream_b: false,
                                            routes: 0,
                                            endpoint,
                                            tun_ip,
                                            auto_count: 0,
                                        }));
                                        if desired.is_some() {
                                            reconnect_retries = 1;
                                            next_reconnect_at =
                                                Some(Instant::now() + reconnect_backoff(1));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                if let Some(session_value) = &session {
                    let _ = events.send(BackendEvent::Status(session_value.status()));
                }
                // Refresh sleep-detection baselines at the end of the tick so slow
                // watchdog pings / handshakes do not trigger false sleep recovery.
                last_wall = SystemTime::now();
                last_mono = Instant::now();
            }
        }
    }

    if let Some(session_value) = session.take() {
        session_value.stop().await;
    }
}

#[cfg(test)]
mod tests {
    use super::ai_ops::benchmark_targets;
    use super::session::{build_transport_attempts, output_has_loopback_dns};
    use super::*;
    use zguard_core::TransportMode;

    #[test]
    fn extract_panel_port_parses_custom_ports() {
        assert_eq!(
            extract_panel_port("http://10.66.66.1:9090/sub/abc123"),
            Some(9090)
        );
        assert_eq!(
            extract_panel_port("https://panel.example.com:8443/sub/tok"),
            Some(8443)
        );
        assert_eq!(
            extract_panel_port("http://10.66.66.1:9090#frag"),
            Some(9090)
        );
        assert_eq!(extract_panel_port("http://10.66.66.1/sub/tok"), None);
        assert_eq!(extract_panel_port(""), None);
    }

    #[test]
    fn probe_is_better_requires_nonzero_successes() {
        use super::probes::{probe_is_better, ProbeSummary};
        let baseline = ProbeSummary {
            successes: 0,
            targets: 2,
            bytes: 0,
            avg_latency_ms: 0,
        };
        let bogus = ProbeSummary {
            successes: 0,
            targets: 2,
            bytes: 4096,
            avg_latency_ms: 20,
        };
        assert!(!probe_is_better(&bogus, &baseline));

        let good = ProbeSummary {
            successes: 1,
            targets: 2,
            bytes: 1024,
            avg_latency_ms: 120,
        };
        assert!(probe_is_better(&good, &baseline));
    }

    #[test]
    fn ai_ops_rejects_control_chars_and_path_traversal() {
        use super::ai_ops::{is_valid_app_exe, is_valid_list_entry};
        assert!(is_valid_list_entry("example.com"));
        assert!(!is_valid_list_entry("example.com\nevil.com"));
        assert!(!is_valid_list_entry("bad domain"));
        assert!(is_valid_app_exe("Telegram.exe"));
        assert!(!is_valid_app_exe("..\\evil.exe"));
        assert!(!is_valid_app_exe("foo/bar.exe"));
    }

    #[test]
    fn reconnect_backoff_caps_at_60s() {
        assert_eq!(reconnect_backoff(1), Duration::from_secs(10));
        assert_eq!(reconnect_backoff(2), Duration::from_secs(20));
        assert_eq!(reconnect_backoff(3), Duration::from_secs(40));
        assert_eq!(reconnect_backoff(4), Duration::from_secs(60));
        assert_eq!(reconnect_backoff(99), Duration::from_secs(60));
    }

    #[test]
    fn benchmark_targets_skips_vpn_domains() {
        let dir = std::env::temp_dir().join(format!("zguard-bench-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(VPN_FILE), "youtube.com\ndiscord.com\n").unwrap();
        std::fs::write(dir.join(DIRECT_FILE), "youtube.com\nexample.org\n").unwrap();
        let targets = benchmark_targets(&dir);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(targets.iter().any(|t| t == "example.org"));
        assert!(!targets.iter().any(|t| t == "youtube.com"));
        assert!(!targets.iter().any(|t| t == "discord.com"));
    }

    #[test]
    fn safe_route_cidr_blocks_overlap_and_normalizes_host_bits() {
        let vps = Ipv4Addr::new(203, 0, 113, 10);
        assert_eq!(
            safe_route_cidr(vps, Ipv4Addr::new(162, 159, 128, 7), 17),
            Some((Ipv4Addr::new(162, 159, 128, 0), 17))
        );
        assert_eq!(safe_route_cidr(vps, Ipv4Addr::new(128, 0, 0, 0), 1), None);
        assert_eq!(safe_route_cidr(vps, Ipv4Addr::new(172, 0, 0, 0), 8), None);
        assert_eq!(
            safe_route_cidr(vps, Ipv4Addr::new(203, 0, 113, 0), 24),
            None
        );
    }

    #[test]
    fn transport_attempts_include_reverse_icmp_to_udp_failover() {
        let mut p = Profile {
            transport: "icmp".into(),
            port: 51820,
            alt_port: 443,
            failover: true,
            ..Default::default()
        };
        let attempts = build_transport_attempts(&p);
        assert_eq!(attempts.len(), 3);
        assert_eq!(attempts[0].mode, TransportMode::IcmpCgnat);
        assert_eq!(attempts[1].mode, TransportMode::UdpWgobfs);
        assert_eq!(attempts[1].port, 51820);
        assert_eq!(attempts[2].mode, TransportMode::UdpWgobfs);
        assert_eq!(attempts[2].port, 443);

        p.failover = false;
        let no_failover = build_transport_attempts(&p);
        assert_eq!(no_failover.len(), 1);
        assert_eq!(no_failover[0].mode, TransportMode::IcmpCgnat);
    }

    #[test]
    fn output_has_loopback_dns_matches_exact_token() {
        assert!(output_has_loopback_dns(
            "Статически настроенные DNS-серверы:    127.0.0.1\n"
        ));
        assert!(output_has_loopback_dns("DNS:127.0.0.1"));
        assert!(!output_has_loopback_dns("DNS-серверы: 192.168.1.1\n"));
        assert!(!output_has_loopback_dns("DNS-серверы: 127.0.0.10\n"));
    }
}
