//! Background engine: TUN + DNS + Smart DNS + cloud sync + Stream A DPI + per-app routes + autohostlist.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context, Result};
use tokio::net::TcpStream;
use tokio::sync::{mpsc as tokio_mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use zguard_core::dns::{build_a_query, extract_a_answers, SmartResolver};
use zguard_core::lists::{AUTO_FILE, DIRECT_FILE, SMART_FILE, VPN_FILE};
use zguard_core::sync::CloudSync;
use zguard_core::{
    is_unsafe_ip, parse_cidr, DnsConfig, DnsMetrics, DnsProxy, ListStore, LogBuffer, RoutingMode,
    SmartMode, TransportMode,
};
use zguard_dpi::{DpiConfig, DpiEngine, RawFailHook, DEFAULT_DPI_CONFIG_LUA, DPI_CONFIG_FILE};
use zguard_proto::{AppConfig, CloudBundle, Profile};
use zguard_windows::tun::detect_lan;
use zguard_windows::{flush_dns, restore_dns, set_dns, start_tunnel, WindowsTunnel};
use zguard_windows::{process_for_tcp_flow, remote_ips_for_apps};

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
    AppAutoAdded(String),
    ListsSynced,
}

pub enum Command {
    Connect {
        profile: Box<Profile>,
        config: AppConfig,
    },
    Disconnect,
    ReloadRules,
    UpdateConfig(AppConfig),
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
                    .worker_threads(2)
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
}

pub fn ensure_dpi_config_file(dir: &Path) -> String {
    let path = dir.join(DPI_CONFIG_FILE);
    match std::fs::read_to_string(&path) {
        Ok(text) if !text.trim().is_empty() => text,
        _ => {
            let _ = std::fs::write(&path, DEFAULT_DPI_CONFIG_LUA);
            DEFAULT_DPI_CONFIG_LUA.to_string()
        }
    }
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

fn raw_fail_hook(cmd_tx: &tokio_mpsc::UnboundedSender<Command>) -> RawFailHook {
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

async fn run_loop(
    cmd_tx: tokio_mpsc::UnboundedSender<Command>,
    mut commands: tokio_mpsc::UnboundedReceiver<Command>,
    events: Sender<BackendEvent>,
    lists_dir: PathBuf,
    logs: Arc<LogBuffer>,
) {
    let _ = ensure_dpi_config_file(&lists_dir);
    let mut session: Option<Session> = None;
    let mut desired: Option<(Profile, AppConfig)> = None;
    let mut ticker = tokio::time::interval(Duration::from_secs(2));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut tick_count: u64 = 0;

    let mut last_wall = SystemTime::now();
    let mut last_mono = Instant::now();

    loop {
        tokio::select! {
            command = commands.recv() => {
                let Some(command) = command else {
                    break;
                };
                match command {
                    Command::Connect { profile, config } => {
                        if let Some(old) = session.take() {
                            old.stop().await;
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
                        match Session::start(profile_val, config, lists_dir.clone(), cmd_tx.clone(), logs.clone()).await {
                            Ok(session_value) => {
                                let status = session_value.status();
                                if let Some(srv) = session_value.ping_server {
                                    let tx = cmd_tx.clone();
                                    tokio::spawn(async move {
                                        tokio::time::sleep(Duration::from_millis(350)).await;
                                        let _ = tx.send(Command::PingSample(ping(Some(srv)).await));
                                    });
                                }
                                session = Some(session_value);
                                last_wall = SystemTime::now();
                                last_mono = Instant::now();
                                tick_count = 0;
                                let _ = events.send(BackendEvent::Status(status));
                            }
                            Err(error) => {
                                logs.log(format!("[ENGINE] ошибка подключения: {error:#}"));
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
                    Command::Disconnect => {
                        desired = None;
                        if let Some(session_value) = session.take() {
                            session_value.stop().await;
                        }
                        let _ = events.send(BackendEvent::Status(disconnected_status()));
                    }
                    Command::ReloadRules => {
                        if let Some(session_value) = &session {
                            let snap = session_value.lists.reload();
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
                    Command::UpdateConfig(new_cfg) => {
                        if let Some((_, ref mut cfg)) = desired {
                            *cfg = new_cfg.clone();
                        }
                        if let Some(s) = session.as_mut() {
                            let mode_changed = s.config.routing_mode != new_cfg.routing_mode
                                || s.config.smart_dns != new_cfg.smart_dns
                                || s.config.smart_dns_mode != new_cfg.smart_dns_mode;
                            let strategy_changed = s.config.stream_a_args != new_cfg.stream_a_args;

                            s.config = new_cfg.clone();
                            s.app_ips_seen.clear();
                            if s.routing == RoutingMode::Split {
                                for entry in &new_cfg.subnets {
                                    if let Some(net) = parse_cidr(entry) {
                                        if !is_unsafe_ip(s.vps_ip, net.addr()) {
                                            s.tunnel.routes().add_tun(net.network(), net.prefix_len(), "subnet");
                                        }
                                    }
                                }
                            }

                            if strategy_changed && s.routing == RoutingMode::Split {
                                if let Some(mut old_dpi) = s.dpi.take() {
                                    old_dpi.stop();
                                }
                                let strategy_text = if new_cfg.stream_a_args.trim().is_empty() {
                                    ensure_dpi_config_file(&lists_dir)
                                } else {
                                    new_cfg.stream_a_args.clone()
                                };
                                match DpiEngine::start(
                                    DpiConfig {
                                        wg_if_index: s.tunnel.if_index,
                                        vps_ip: s.vps_ip,
                                        lists_dir: lists_dir.clone(),
                                        strategy_text,
                                        list_store: Some(s.lists.clone()),
                                        routes: Some(s.tunnel.routes()),
                                        ip_cache: Some(s.ip_cache.clone()),
                                        on_raw_fail: Some(raw_fail_hook(&cmd_tx)),
                                    },
                                    logs.clone(),
                                ) {
                                    Ok(engine) => {
                                        s.dpi = Some(engine);
                                        logs.log("[DPI] конфиг применён без разрыва туннеля");
                                    }
                                    Err(error) => {
                                        logs.log(format!("[DPI] ошибка перезапуска: {error:#}"));
                                        let _ = events.send(BackendEvent::Notice(format!("DPI ошибка: {error}")));
                                    }
                                }
                            }

                            if mode_changed {
                                if let Some((prof, cfg)) = desired.clone() {
                                    logs.log("[ENGINE] переподключение для смены режима/Smart DNS…");
                                    if let Some(old) = session.take() {
                                        old.stop().await;
                                    }
                                    let endpoint = format!("{}:{}", prof.endpoint, prof.port);
                                    let tun_ip = prof.wg.address.clone();
                                    match Session::start(prof, cfg, lists_dir.clone(), cmd_tx.clone(), logs.clone()).await {
                                        Ok(new_s) => {
                                            let st = new_s.status();
                                            session = Some(new_s);
                                            let _ = events.send(BackendEvent::Status(st));
                                            continue;
                                        }
                                        Err(error) => {
                                            logs.log(format!("[ENGINE] переподключение не удалось: {error:#}"));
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
                                        }
                                    }
                                }
                            }

                            if let Some(s) = &session {
                                let _ = events.send(BackendEvent::Status(s.status()));
                            }
                        }
                    }
                    Command::AutoAddApp { exe, reason } => {
                        if let Some(s) = session.as_mut() {
                            if s.routing == RoutingMode::Split
                                && !s.config.apps.iter().any(|a| a.eq_ignore_ascii_case(&exe))
                            {
                                s.config.apps.push(exe.clone());
                                s.config.apps.sort();
                                s.config.apps.dedup();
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
                                if s.config.cloud_sync && !s.lists_url.trim().is_empty() {
                                    let bundle = build_local_bundle(&lists_dir, &s.config);
                                    let sync = CloudSync::new(
                                        s.lists_url.clone(),
                                        lists_dir.clone(),
                                        s.lists.clone(),
                                        logs.clone(),
                                    );
                                    tokio::spawn(async move {
                                        let _ = sync.push_bundle(&bundle).await;
                                    });
                                }
                            }
                        }
                    }
                    Command::PushCloud { lists_url, bundle } => {
                        let url = lists_url.trim().to_string();
                        if !url.is_empty() {
                            let dir = lists_dir.clone();
                            let logs_c = logs.clone();
                            let events_c = events.clone();
                            let lists_c = session
                                .as_ref()
                                .map(|s| s.lists.clone())
                                .unwrap_or_else(|| Arc::new(ListStore::new(&dir).expect("lists")));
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
            _ = ticker.tick(), if session.is_some() => {
                tick_count = tick_count.wrapping_add(1);
                let now_wall = SystemTime::now();
                let now_mono = Instant::now();
                let mono_secs = now_mono.duration_since(last_mono).as_secs();
                let wall_secs = now_wall.duration_since(last_wall).map(|d| d.as_secs()).unwrap_or(0);
                last_wall = now_wall;
                last_mono = now_mono;

                let woke_from_sleep = wall_secs > mono_secs.saturating_add(10);

                if woke_from_sleep {
                    logs.log(format!(
                        "[POWER] обнаружен выход из сна (+{wall_secs}с) — проверка сети и туннеля…"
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
                            if let Err(error) = set_dns(&session_value.lan_name, "127.0.0.1") {
                                logs.log(format!("[POWER] set_dns после сна: {error:#}"));
                            } else {
                                flush_dns();
                            }

                            if let Err(error) = session_value.tunnel.force_handshake().await {
                                logs.log(format!("[POWER] handshake после сна не прошёл: {error:#}"));
                                need_rebuild = true;
                            } else {
                                session_value.ping_ms = ping(session_value.ping_server).await;
                                session_value.fail_streak = 0;
                                if session_value.ping_ms.is_none() {
                                    need_rebuild = true;
                                }
                            }
                        }
                    }

                    if need_rebuild {
                        if let Some((prof, cfg)) = desired.clone() {
                            if let Some(old) = session.take() {
                                old.stop().await;
                            }
                            let _ = events.send(BackendEvent::Status(Status {
                                state: EngineState::Connecting,
                                ping_ms: None,
                                stream_a: false,
                                stream_b: false,
                                routes: 0,
                                endpoint: format!("{}:{}", prof.endpoint, prof.port),
                                tun_ip: prof.wg.address.clone(),
                                auto_count: 0,
                            }));
                            tokio::time::sleep(Duration::from_millis(700)).await;
                            match Session::start(prof, cfg, lists_dir.clone(), cmd_tx.clone(), logs.clone()).await {
                                Ok(new_session) => {
                                    let st = new_session.status();
                                    session = Some(new_session);
                                    let _ = events.send(BackendEvent::Status(st));
                                    let _ = events.send(BackendEvent::Notice(
                                        "Туннель переподключён после сна".into(),
                                    ));
                                }
                                Err(error) => {
                                    logs.log(format!("[POWER] переподключение не удалось: {error:#}"));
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
                        flush_dns();
                        let auto_text = std::fs::read_to_string(lists_dir.join(AUTO_FILE)).unwrap_or_default();
                        let _ = events.send(BackendEvent::AutoListUpdated(auto_text));
                        let _ = events.send(BackendEvent::Notice(
                            "Автосписок обновлён — домен переведён в WireGuard".into(),
                        ));
                        if s.config.cloud_sync && !s.lists_url.trim().is_empty() {
                            let bundle = build_local_bundle(&lists_dir, &s.config);
                            let sync = CloudSync::new(
                                s.lists_url.clone(),
                                lists_dir.clone(),
                                s.lists.clone(),
                                logs.clone(),
                            );
                            tokio::spawn(async move {
                                let _ = sync.push_bundle(&bundle).await;
                            });
                        }
                    }

                    let sync_gen = s.lists.sync_generation();
                    if sync_gen != s.last_sync_gen {
                        s.last_sync_gen = sync_gen;
                        let _ = events.send(BackendEvent::ListsSynced);
                    }
                }

                // Регулярная проверка пинга до сервера (~раз в 6 секунд)
                if tick_count.is_multiple_of(3) {
                    let mut should_recover = false;
                    if let Some(session_value) = session.as_mut() {
                        let p = ping(session_value.ping_server).await;
                        session_value.ping_ms = p;
                        if p.is_some() {
                            session_value.fail_streak = 0;
                        } else {
                            session_value.fail_streak = session_value.fail_streak.saturating_add(1);
                            if session_value.fail_streak >= 3 {
                                if session_value.tunnel.force_handshake().await.is_ok() {
                                    session_value.ping_ms = ping(session_value.ping_server).await;
                                    if session_value.ping_ms.is_some() {
                                        session_value.fail_streak = 0;
                                    } else {
                                        should_recover = true;
                                    }
                                } else {
                                    should_recover = true;
                                }
                            }
                        }
                    }

                    if should_recover {
                        if let Some((prof, cfg)) = desired.clone() {
                            logs.log("[WATCHDOG] потеряна связь с сервером — перезапуск сессии…");
                            if let Some(old) = session.take() {
                                old.stop().await;
                            }
                            tokio::time::sleep(Duration::from_millis(600)).await;
                            let endpoint = format!("{}:{}", prof.endpoint, prof.port);
                            let tun_ip = prof.wg.address.clone();
                            match Session::start(prof, cfg, lists_dir.clone(), cmd_tx.clone(), logs.clone()).await {
                                Ok(new_session) => {
                                    let st = new_session.status();
                                    session = Some(new_session);
                                    let _ = events.send(BackendEvent::Status(st));
                                    let _ = events.send(BackendEvent::Notice(
                                        "Соединение автоматически восстановлено".into(),
                                    ));
                                    continue;
                                }
                                Err(error) => {
                                    logs.log(format!("[WATCHDOG] перезапуск не удался: {error:#}"));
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
                                }
                            }
                        }
                    }
                }

                if let Some(session_value) = &session {
                    let _ = events.send(BackendEvent::Status(session_value.status()));
                }
            }
        }
    }

    if let Some(session_value) = session.take() {
        session_value.stop().await;
    }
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
    }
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

async fn detect_lan_with_retry() -> Option<(String, Ipv4Addr, u32, Option<Ipv4Addr>)> {
    for _ in 0..4 {
        if let Ok(Ok(info)) = tokio::task::spawn_blocking(detect_lan).await {
            return Some(info);
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    None
}

async fn probe_smart_dns(target: &str) -> String {
    let target = target.trim();
    if target.is_empty() {
        return "Укажите адрес Smart DNS".into();
    }
    let resolver = match SmartResolver::new() {
        Ok(r) => r,
        Err(e) => return format!("Ошибка TLS: {e}"),
    };
    let query = build_a_query("aistudio.google.com");
    let upstreams: [SocketAddr; 2] = [
        "77.88.8.8:53".parse().expect("valid static addr"),
        "1.1.1.1:53".parse().expect("valid static addr"),
    ];
    let started = Instant::now();
    match resolver
        .forward_smart(target, &query, false, &upstreams)
        .await
    {
        Ok(resp) => {
            let ips = extract_a_answers(&resp);
            let ms = started.elapsed().as_millis();
            if let Some(first) = ips.first() {
                format!("Smart DNS OK: aistudio.google.com → {first} ({ms} мс)")
            } else {
                format!("Smart DNS ответил без A-записи ({ms} мс)")
            }
        }
        Err(error) => format!("Ошибка Smart DNS: {error}"),
    }
}

async fn probe_youtube() -> String {
    let started = Instant::now();
    match timeout(
        Duration::from_secs(3),
        tokio::net::lookup_host(("youtube.com", 443)),
    )
    .await
    {
        Ok(Ok(mut addrs)) => {
            if let Some(addr) = addrs.find(SocketAddr::is_ipv4) {
                match timeout(Duration::from_secs(3), TcpStream::connect(addr)).await {
                    Ok(Ok(_)) => {
                        let ms = started.elapsed().as_millis();
                        format!("YouTube доступен: {} ({ms} мс)", addr.ip())
                    }
                    Ok(Err(e)) => format!("YouTube TCP ошибка ({}): {e}", addr.ip()),
                    Err(_) => format!("YouTube таймаут TCP ({})", addr.ip()),
                }
            } else {
                "YouTube: IPv4 адрес не найден".into()
            }
        }
        Ok(Err(e)) => format!("YouTube DNS ошибка: {e}"),
        Err(_) => "YouTube: таймаут DNS".into(),
    }
}

struct Session {
    tunnel: WindowsTunnel,
    dpi: Option<DpiEngine>,
    lists: Arc<ListStore>,
    ip_cache: Arc<zguard_core::DnsIpCache>,
    dns_tasks: Vec<JoinHandle<()>>,
    cloud: Option<JoinHandle<()>>,
    stop: watch::Sender<bool>,
    routing: RoutingMode,
    config: AppConfig,
    lists_url: String,
    vps_ip: Ipv4Addr,
    app_ips_seen: HashSet<Ipv4Addr>,
    last_auto_gen: u64,
    last_sync_gen: u64,
    lan_name: String,
    lan_gateway: Ipv4Addr,
    lan_if_index: u32,
    ping_server: Option<Ipv4Addr>,
    ping_ms: Option<u64>,
    fail_streak: u32,
    endpoint: String,
    tun_ip: String,
}

impl Session {
    async fn start(
        profile: Profile,
        config: AppConfig,
        lists_dir: PathBuf,
        cmd_tx: tokio_mpsc::UnboundedSender<Command>,
        logs: Arc<LogBuffer>,
    ) -> Result<Self> {
        let routing = RoutingMode::from_config(&config.routing_mode);
        let transport = match profile.transport_kind() {
            zguard_proto::Transport::UdpWgobfs => TransportMode::UdpWgobfs,
            zguard_proto::Transport::IcmpCgnat => TransportMode::IcmpCgnat,
        };

        let tunnel = start_tunnel(&profile, transport, routing, logs.clone()).await?;
        let lan_if_index = tunnel.lan_if_index;
        let lists = Arc::new(ListStore::new(&lists_dir)?);
        let (stop, stop_rx) = watch::channel(false);

        let vps_ip = profile
            .endpoint
            .parse::<Ipv4Addr>()
            .unwrap_or(Ipv4Addr::UNSPECIFIED);

        if routing == RoutingMode::Split {
            for entry in &config.subnets {
                if let Some(net) = parse_cidr(entry) {
                    if !is_unsafe_ip(vps_ip, net.addr()) {
                        tunnel
                            .routes()
                            .add_tun(net.network(), net.prefix_len(), "subnet");
                    }
                }
            }
            for &ip in &lists.snapshot().auto_ips {
                if !is_unsafe_ip(vps_ip, ip) {
                    tunnel.routes().add_tun(ip, 32, "auto-ip");
                }
            }
        }

        let vpn_dns = parse_dns(&profile.routing.vpn_dns)
            .unwrap_or_else(|| SocketAddr::from(([1, 1, 1, 1], 53)));
        let direct_ip = tunnel.lan_dns.unwrap_or(tunnel.lan_gateway);
        let direct_dns = SocketAddr::new(IpAddr::V4(direct_ip), 53);
        logs.log(format!("[DNS] direct={direct_dns} vpn={vpn_dns}"));

        let mut dns_config = DnsConfig::new(vpn_dns, direct_dns, vps_ip);
        dns_config.routing_mode = routing;
        dns_config.smart_dns_mode = SmartMode::from_config(&config.smart_dns_mode);
        dns_config.smart_dns =
            (!config.smart_dns.trim().is_empty()).then(|| config.smart_dns.trim().to_string());

        let dns = Arc::new(DnsProxy::new(
            dns_config,
            lists.clone(),
            tunnel.routes(),
            logs.clone(),
            Arc::new(DnsMetrics::default()),
        )?);
        let ip_cache = dns.ip_cache();

        let dns_addr = SocketAddr::from(([127, 0, 0, 1], 53));
        let udp_socket = match DnsProxy::bind_udp(dns_addr).await {
            Ok(socket) => socket,
            Err(error) => {
                tunnel.stop().await;
                return Err(error).context("bind local DNS UDP 127.0.0.1:53");
            }
        };
        let tcp_listener = match DnsProxy::bind_tcp(dns_addr).await {
            Ok(listener) => listener,
            Err(error) => {
                drop(udp_socket);
                tunnel.stop().await;
                return Err(error).context("bind local DNS TCP 127.0.0.1:53");
            }
        };

        let mut dns_tasks = Vec::new();
        let udp_stop = stop_rx.clone();
        let tcp_stop = stop_rx.clone();
        dns_tasks.push(tokio::spawn({
            let dns = dns.clone();
            let logs = logs.clone();
            async move {
                if let Err(error) = dns.serve_udp_socket(udp_socket, udp_stop).await {
                    logs.log(format!("[DNS] UDP stopped: {error}"));
                }
            }
        }));
        dns_tasks.push(tokio::spawn({
            let dns = dns.clone();
            let logs = logs.clone();
            async move {
                if let Err(error) = dns.serve_tcp_listener(tcp_listener, tcp_stop).await {
                    logs.log(format!("[DNS] TCP stopped: {error}"));
                }
            }
        }));

        if let Err(error) = set_dns(&tunnel.lan_name, "127.0.0.1") {
            logs.log(format!("[DNS] set system DNS failed: {error:#}"));
        } else {
            flush_dns();
        }

        let cloud = if config.cloud_sync && !profile.routing.lists_url.trim().is_empty() {
            let sync = Arc::new(
                CloudSync::new(
                    profile.routing.lists_url.clone(),
                    lists_dir.clone(),
                    lists.clone(),
                    logs.clone(),
                )
                .with_dpi_default(DEFAULT_DPI_CONFIG_LUA),
            );
            let cloud_stop = stop_rx.clone();
            Some(tokio::spawn(async move { sync.run(cloud_stop).await }))
        } else {
            None
        };

        let strategy_text = if config.stream_a_args.trim().is_empty()
            || !lists_dir.join(DPI_CONFIG_FILE).exists()
        {
            ensure_dpi_config_file(&lists_dir)
        } else {
            std::fs::read_to_string(lists_dir.join(DPI_CONFIG_FILE))
                .unwrap_or_else(|_| config.stream_a_args.clone())
        };

        let dpi = if routing == RoutingMode::Split {
            match DpiEngine::start(
                DpiConfig {
                    wg_if_index: tunnel.if_index,
                    vps_ip,
                    lists_dir,
                    strategy_text,
                    list_store: Some(lists.clone()),
                    routes: Some(tunnel.routes()),
                    ip_cache: Some(ip_cache.clone()),
                    on_raw_fail: Some(raw_fail_hook(&cmd_tx)),
                },
                logs.clone(),
            ) {
                Ok(engine) => Some(engine),
                Err(error) => {
                    logs.log(format!("[DPI] Stream A disabled: {error:#}"));
                    None
                }
            }
        } else {
            None
        };

        let ping_server = profile.wg.server_ip.parse().ok();
        let ping_ms = None;
        logs.log("[ENGINE] connected");
        let lan_name = tunnel.lan_name.clone();
        let lan_gateway = tunnel.lan_gateway;
        let last_auto_gen = lists.auto_generation();
        let last_sync_gen = lists.sync_generation();

        Ok(Self {
            tunnel,
            dpi,
            lists,
            ip_cache,
            dns_tasks,
            cloud,
            stop,
            routing,
            lists_url: profile.routing.lists_url.clone(),
            config,
            vps_ip,
            app_ips_seen: HashSet::new(),
            last_auto_gen,
            last_sync_gen,
            lan_name,
            lan_gateway,
            lan_if_index,
            ping_server,
            ping_ms,
            fail_streak: 0,
            endpoint: format!("{}:{}", profile.endpoint, profile.port),
            tun_ip: profile.wg.address,
        })
    }

    fn status(&self) -> Status {
        let auto_count = self.lists.snapshot().auto_count();
        Status {
            state: EngineState::Connected,
            ping_ms: self.ping_ms,
            stream_a: self.dpi.is_some(),
            stream_b: true,
            routes: self.tunnel.routes().count(),
            endpoint: self.endpoint.clone(),
            tun_ip: self.tun_ip.clone(),
            auto_count,
        }
    }

    async fn stop(self) {
        let _ = self.stop.send(true);
        for task in self.dns_tasks {
            let _ = timeout(Duration::from_secs(1), task).await;
        }
        if let Some(task) = self.cloud {
            let _ = timeout(Duration::from_secs(1), task).await;
        }
        if let Some(mut dpi) = self.dpi {
            dpi.stop();
        }
        if !self.lan_name.is_empty() {
            let _ = restore_dns(&self.lan_name);
        }
        self.tunnel.stop().await;
    }
}

fn parse_dns(value: &str) -> Option<SocketAddr> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    if value.parse::<SocketAddr>().is_ok() {
        return value.parse().ok();
    }
    format!("{value}:53").parse().ok()
}

async fn ping(server: Option<Ipv4Addr>) -> Option<u64> {
    let server = server?;
    let started = Instant::now();
    match timeout(
        Duration::from_millis(1500),
        TcpStream::connect(SocketAddr::new(server.into(), 8080)),
    )
    .await
    {
        Ok(Ok(_)) => Some(started.elapsed().as_millis() as u64),
        _ => None,
    }
}
