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

use zguard_core::ai::{
    diagnose_network, list_ai_models, resolve_tail, suggest_dpi_candidates, suggest_routing,
    test_ai_connection, AdapterInfo, DnsBindInfo, DpiCandidate, DpiTelemetryLog,
    NetworkDiagSnapshot, NetworkDiagnosis, PingInfo, RoutingSuggestion, TailResolution,
};
use zguard_core::dns::{build_a_query, extract_a_answers, SmartResolver};
use zguard_core::lists::{AUTO_FILE, DIRECT_FILE, SMART_FILE, VPN_FILE};
use zguard_core::sync::{CloudSync, AI_CONFIG_FILE};
use zguard_core::{
    is_unsafe_ip, load_ai_config, parse_cidr, DnsConfig, DnsMetrics, DnsProxy, ListStore,
    LogBuffer, RoutingMode, SmartMode, TransportMode,
};
use zguard_dpi::{
    DpiConfig, DpiEngine, DpiStrategy, RawFailHook, DEFAULT_DPI_CONFIG_LUA, DPI_CONFIG_FILE,
};
use zguard_proto::{AiConfig, AppConfig, CloudBundle, Profile, Transport};
use zguard_windows::tun::detect_lan;
use zguard_windows::{
    flush_dns, list_running_processes, restore_dns_or_static, set_dns, start_tunnel,
    start_tunnel_with_options, WindowsTunnel,
};
use zguard_windows::{process_for_tcp_flow, remote_ips_for_apps};

use crate::prefs::UiPrefs;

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
    AiTestResult(Result<String, String>),
    AiModelsLoaded(Result<Vec<String>, String>),
    AiTailResult(Result<TailResolution, String>),
    AiDpiResult(Result<String, String>),
    AiRoutingPreview(Result<RoutingSuggestion, String>),
    AiDiagResult(Result<NetworkDiagnosis, String>),
    AiListsApplied,
}

pub enum Command {
    Connect {
        profile: Box<Profile>,
        config: AppConfig,
    },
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
    AiTrainDpi,
    AiDpiCandidates(Result<Vec<DpiCandidate>, String>),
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

fn read_list_lines(path: &Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_string)
        .collect()
}

fn append_unique_lines(path: &Path, lines: &[String]) -> Result<usize> {
    let raw = std::fs::read_to_string(path).unwrap_or_default();
    let mut existing = read_list_lines(path);
    let mut added_lines = Vec::new();
    for line in lines {
        let normalized = line.trim().to_ascii_lowercase();
        if normalized.is_empty() || normalized.starts_with('#') {
            continue;
        }
        if !existing
            .iter()
            .any(|item| item.eq_ignore_ascii_case(&normalized))
        {
            existing.push(normalized.clone());
            added_lines.push(normalized);
        }
    }
    if !added_lines.is_empty() {
        let mut out = raw;
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        for line in &added_lines {
            out.push_str(line);
            out.push('\n');
        }
        std::fs::write(path, out).with_context(|| format!("write {}", path.display()))?;
    }
    Ok(added_lines.len())
}

fn apply_tail_resolution(dir: &Path, tail: &TailResolution) -> Result<usize> {
    let target = match tail.verdict.trim().to_ascii_lowercase().as_str() {
        "vpn" => VPN_FILE,
        "dpi" => DIRECT_FILE,
        _ => return Ok(0),
    };
    append_unique_lines(&dir.join(target), &tail.safe_dependencies)
}

fn apply_routing_suggestion(dir: &Path, suggestion: &RoutingSuggestion) -> Result<usize> {
    let mut changed = 0usize;
    let (safe_vpn, _) = zguard_core::filter_safe_tail_domains(&suggestion.vpn_add);
    let (safe_smart, _) = zguard_core::filter_safe_tail_domains(&suggestion.smart_add);
    changed += append_unique_lines(&dir.join(VPN_FILE), &safe_vpn)?;
    changed += append_unique_lines(&dir.join(DIRECT_FILE), &suggestion.direct_add)?;
    changed += append_unique_lines(&dir.join(SMART_FILE), &safe_smart)?;
    if !suggestion.apps_add.is_empty() || !suggestion.apps_remove.is_empty() {
        let cfg_path = dir.join("app-config.json");
        let mut cfg = AppConfig::load(&cfg_path).unwrap_or_default();
        let before = cfg.apps.clone();
        for exe in &suggestion.apps_remove {
            cfg.apps.retain(|a| !a.eq_ignore_ascii_case(exe.trim()));
        }
        for exe in &suggestion.apps_add {
            let mut value = exe.trim().to_ascii_lowercase();
            if value.is_empty() {
                continue;
            }
            if !value.ends_with(".exe") {
                value.push_str(".exe");
            }
            if !cfg.apps.iter().any(|a| a.eq_ignore_ascii_case(&value)) {
                cfg.apps.push(value);
            }
        }
        cfg.apps.sort();
        cfg.apps.dedup();
        if cfg.apps != before {
            cfg.save(&cfg_path)?;
            changed += 1;
        }
    }
    Ok(changed)
}

fn effective_ai_config(local: &Option<(AiConfig, bool)>, dir: &Path) -> Option<AiConfig> {
    let (cfg, use_vps) = match local {
        Some((cfg, use_vps)) => (cfg.clone(), *use_vps),
        None => {
            let prefs = UiPrefs::load(&dir.join("ui-prefs.json"));
            (prefs.ai_config, prefs.use_vps_ai_sync)
        }
    };
    let mut resolved = cfg;
    resolved.normalize();
    if use_vps {
        if let Ok(mut synced) = load_ai_config(dir) {
            if !synced.api_key.trim().is_empty() {
                synced.normalize();
                synced.enabled = resolved.enabled;
                return Some(synced);
            }
        }
    }
    Some(resolved)
}

/// Конфиг из UI имеет приоритет; disk `ai-config.json` подмешивается только
/// если ключ пуст И включена синхронизация с панелью.
fn resolve_ui_ai_config(
    mut config: AiConfig,
    ai_prefs: &Option<(AiConfig, bool)>,
    dir: &Path,
) -> AiConfig {
    let use_vps = ai_prefs
        .as_ref()
        .map(|(_, use_vps)| *use_vps)
        .unwrap_or_else(|| UiPrefs::load(&dir.join("ui-prefs.json")).use_vps_ai_sync);
    if config.api_key.trim().is_empty() && use_vps {
        if let Ok(synced) = load_ai_config(dir) {
            if !synced.api_key.trim().is_empty() {
                config = synced;
            }
        }
    }
    config.normalize();
    config
}

/// Отпечаток содержимого списков и `ai-config.json` — чтобы не слать
/// `ListsSynced`, когда файлы фактически не изменились.
fn lists_state_fingerprint(dir: &Path) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    for name in [
        VPN_FILE,
        DIRECT_FILE,
        SMART_FILE,
        AUTO_FILE,
        DPI_CONFIG_FILE,
        AI_CONFIG_FILE,
    ] {
        let bytes = std::fs::read(dir.join(name)).unwrap_or_default();
        bytes.hash(&mut hasher);
    }
    hasher.finish()
}

fn benchmark_targets(dir: &Path) -> Vec<String> {
    let mut targets: Vec<String> = read_list_lines(&dir.join(DIRECT_FILE))
        .into_iter()
        .filter(|d| {
            d.contains('.')
                && !d.contains('*')
                && !d.contains('/')
                && !d.ends_with(".ru")
                && !d.ends_with(".su")
                && !d.ends_with(".by")
                && !d.ends_with(".kz")
        })
        .take(2)
        .collect();
    for fallback in ["youtube.com", "discord.com"] {
        if targets.len() >= 2 {
            break;
        }
        if !targets.iter().any(|t| t.eq_ignore_ascii_case(fallback)) {
            targets.push(fallback.to_string());
        }
    }
    targets
}

#[derive(Debug, Clone, Copy, Default)]
struct ProbeSummary {
    successes: u32,
    targets: u32,
    bytes: u64,
    avg_latency_ms: u64,
}

fn build_tls_client_hello(sni: &str) -> Vec<u8> {
    let sni_bytes = sni.as_bytes();
    let mut exts = Vec::with_capacity(128 + sni_bytes.len());
    // SNI extension (0x0000)
    if !sni_bytes.is_empty() && sni_bytes.len() <= 253 {
        let name_len = sni_bytes.len() as u16;
        let list_len = name_len + 3;
        let ext_len = list_len + 2;
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&ext_len.to_be_bytes());
        exts.extend_from_slice(&list_len.to_be_bytes());
        exts.push(0x00);
        exts.extend_from_slice(&name_len.to_be_bytes());
        exts.extend_from_slice(sni_bytes);
    }
    // supported_versions (TLS 1.3 + TLS 1.2)
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03]);
    // supported_groups (x25519)
    exts.extend_from_slice(&[0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1d]);
    // signature_algorithms
    exts.extend_from_slice(&[0x00, 0x0d, 0x00, 0x06, 0x00, 0x04, 0x04, 0x03, 0x08, 0x04]);
    // key_share (dummy x25519 public key)
    exts.extend_from_slice(&[0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20]);
    exts.extend_from_slice(&[0x42u8; 32]);

    let mut body = Vec::with_capacity(64 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy_version
    body.extend_from_slice(&[0x5au8; 32]); // random
    body.push(0x00); // session_id_len = 0
                     // cipher_suites (3 standard suites)
    body.extend_from_slice(&[0x00, 0x06, 0x13, 0x01, 0xc0, 0x2f, 0xc0, 0x2b]);
    body.extend_from_slice(&[0x01, 0x00]); // compression_methods = [null]
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let hs_len = body.len();
    let rec_len = hs_len + 4;
    let mut pkt = Vec::with_capacity(5 + rec_len);
    pkt.extend_from_slice(&[0x16, 0x03, 0x01]);
    pkt.extend_from_slice(&(rec_len as u16).to_be_bytes());
    pkt.push(0x01); // ClientHello
    pkt.push(((hs_len >> 16) & 0xff) as u8);
    pkt.push(((hs_len >> 8) & 0xff) as u8);
    pkt.push((hs_len & 0xff) as u8);
    pkt.extend_from_slice(&body);
    pkt
}

async fn direct_tls_probe(host: &str) -> (bool, u64, u64) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let started = Instant::now();
    let lookup = timeout(Duration::from_secs(2), tokio::net::lookup_host((host, 443))).await;
    let Ok(Ok(addrs)) = lookup else {
        return (false, started.elapsed().as_millis() as u64, 0);
    };
    let Some(addr) = addrs.into_iter().find(SocketAddr::is_ipv4) else {
        return (false, started.elapsed().as_millis() as u64, 0);
    };
    let Ok(Ok(mut stream)) = timeout(Duration::from_secs(3), TcpStream::connect(addr)).await else {
        return (false, started.elapsed().as_millis() as u64, 0);
    };
    let latency = started.elapsed().as_millis() as u64;
    let client_hello = build_tls_client_hello(host);
    let io = timeout(Duration::from_millis(1500), async {
        stream.write_all(&client_hello).await?;
        stream.flush().await?;
        let mut total = 0u64;
        let mut buf = [0u8; 4096];
        loop {
            match stream.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    total += n as u64;
                    if total >= 16_384 {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        Ok::<u64, std::io::Error>(total)
    })
    .await;
    let bytes = match io {
        Ok(Ok(n)) => n,
        _ => 0,
    };
    (bytes > 0, latency, bytes)
}

async fn run_dpi_benchmark(targets: &[String]) -> ProbeSummary {
    let mut summary = ProbeSummary {
        successes: 0,
        targets: targets.len() as u32,
        bytes: 0,
        avg_latency_ms: 0,
    };
    let mut total_latency = 0u64;
    for host in targets {
        let (ok, latency, bytes) = direct_tls_probe(host).await;
        if ok {
            summary.successes += 1;
            total_latency += latency;
        }
        summary.bytes += bytes;
    }
    summary.avg_latency_ms = if summary.successes > 0 {
        total_latency / u64::from(summary.successes)
    } else {
        0
    };
    summary
}

fn probe_is_better(candidate: &ProbeSummary, baseline: &ProbeSummary) -> bool {
    if candidate.successes != baseline.successes {
        return candidate.successes > baseline.successes;
    }
    if candidate.bytes > baseline.bytes {
        let baseline_lat = baseline.avg_latency_ms.max(50);
        return candidate.avg_latency_ms <= baseline_lat.saturating_mul(3) + 250;
    }
    candidate.successes > 0
        && candidate.bytes >= baseline.bytes
        && candidate.avg_latency_ms.saturating_add(50) < baseline.avg_latency_ms
}

fn restart_dpi(
    s: &mut Session,
    strategy_text: &str,
    lists_dir: &Path,
    cmd_tx: &tokio_mpsc::UnboundedSender<Command>,
    logs: &Arc<LogBuffer>,
    label: String,
) -> Result<()> {
    if let Some(mut old) = s.dpi.take() {
        old.stop();
    }
    let engine = DpiEngine::start(
        DpiConfig {
            wg_if_index: s.tunnel.if_index,
            vps_ip: s.vps_ip,
            lists_dir: lists_dir.to_path_buf(),
            strategy_text: strategy_text.to_string(),
            list_store: Some(s.lists.clone()),
            routes: Some(s.tunnel.routes()),
            ip_cache: Some(s.ip_cache.clone()),
            on_raw_fail: Some(raw_fail_hook(cmd_tx)),
            telemetry: Some(s.telemetry.clone()),
            current_strategy_label: label,
        },
        logs.clone(),
    )?;
    s.dpi = Some(engine);
    Ok(())
}

fn sanitized_log_tail(logs: &LogBuffer) -> String {
    let lines = logs.snapshot();
    let start = lines.len().saturating_sub(30);
    let joined = lines[start..].join("\n");
    DpiTelemetryLog::redact_secrets(&joined)
        .chars()
        .take(4000)
        .collect()
}

fn collect_adapters() -> Vec<AdapterInfo> {
    let script = r#"$items = @(); Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | ForEach-Object { $a = $_; $ips = @(Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue); $routes = @(Get-NetRoute -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue); $dns = @((Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses); $ip = if ($ips.Count -gt 0) { [string]$ips[0].IPAddress } else { '' }; if ($ip) { $items += [pscustomobject]@{ name = [string]$a.Name; ip = $ip; gateway = if ($routes.Count -gt 0) { [string]$routes[0].NextHop } else { $null }; mtu = [int]$a.MtuSize; dns_servers = @($dns) } } }; if ($items.Count -eq 0) { '[]' } else { ConvertTo-Json -InputObject @($items) -Compress }"#;
    let mut command = std::process::Command::new("powershell.exe");
    command.args([
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        script,
    ]);
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000);
    }
    let Ok(out) = command.output() else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let value: serde_json::Value = match serde_json::from_str(trimmed) {
        Ok(value) => value,
        Err(_) => return Vec::new(),
    };
    let items = match value {
        serde_json::Value::Array(items) => items,
        serde_json::Value::Object(_) => vec![value],
        _ => return Vec::new(),
    };
    items
        .into_iter()
        .filter_map(|item| {
            let name = item["name"].as_str()?.to_string();
            let ip = item["ip"].as_str().unwrap_or("").to_string();
            if ip.is_empty() {
                return None;
            }
            let gateway = item["gateway"]
                .as_str()
                .filter(|s| !s.is_empty() && *s != "0.0.0.0")
                .map(str::to_string);
            let mtu = item["mtu"].as_u64().unwrap_or(1500) as u16;
            let dns_servers = item["dns_servers"]
                .as_array()
                .map(|servers| {
                    servers
                        .iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            Some(AdapterInfo {
                name,
                ip,
                gateway,
                mtu,
                dns_servers,
            })
        })
        .collect()
}

fn detect_conflicting_tuns(adapters: &[AdapterInfo]) -> Vec<String> {
    let suspicious_names = [
        "tun",
        "wintun",
        "wireguard",
        "openvpn",
        "amnezia",
        "outline",
        "sing-box",
        "singbox",
        "clash",
        "v2ray",
        "nekoray",
        "hiddify",
        "tailscale",
        "zerotier",
        "radmin",
        "warp",
    ];
    let mut conflicts = Vec::new();
    for adapter in adapters {
        let lower = adapter.name.to_ascii_lowercase();
        if lower.contains("z-guard") || lower.contains("zguard") || lower == "wg0" {
            continue;
        }
        let ip = adapter.ip.as_str();
        let special_ip = ip.starts_with("198.18.")
            || ip.starts_with("172.18.")
            || ip.starts_with("172.19.")
            || ip.starts_with("100.64.")
            || ip.starts_with("100.100.");
        let suspicious_name = suspicious_names.iter().any(|n| lower.contains(n));
        if special_ip || suspicious_name {
            conflicts.push(format!("{} ({})", adapter.name, adapter.ip));
        }
    }
    conflicts
}

async fn probe_local_dns() -> DnsBindInfo {
    let addr = SocketAddr::from(([127, 0, 0, 1], 53));
    let query = build_a_query("example.com");
    let socket = match tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await {
        Ok(socket) => socket,
        Err(error) => {
            return DnsBindInfo {
                port: 53,
                success: false,
                error: Some(format!("не удалось открыть UDP-сокет: {error}")),
            };
        }
    };
    if let Err(error) = socket.send_to(&query, addr).await {
        return DnsBindInfo {
            port: 53,
            success: false,
            error: Some(format!("отправка DNS-запроса на 127.0.0.1:53: {error}")),
        };
    }
    let mut buf = [0u8; 512];
    match timeout(Duration::from_millis(700), socket.recv_from(&mut buf)).await {
        Ok(Ok((n, _))) if n > 0 => DnsBindInfo {
            port: 53,
            success: true,
            error: None,
        },
        Ok(Ok(_)) => DnsBindInfo {
            port: 53,
            success: false,
            error: Some("пустой ответ DNS 127.0.0.1:53".into()),
        },
        Ok(Err(error)) => DnsBindInfo {
            port: 53,
            success: false,
            error: Some(format!("ошибка приёма DNS: {error}")),
        },
        Err(_) => DnsBindInfo {
            port: 53,
            success: false,
            error: Some("таймаут DNS 127.0.0.1:53 (прокси не отвечает)".into()),
        },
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
    let mut last_failover: Option<Instant> = None;
    let mut ai_prefs: Option<(AiConfig, bool)> = None;
    let mut ai_tail_seen: HashSet<String> = read_list_lines(&lists_dir.join(AUTO_FILE))
        .into_iter()
        .collect();
    let mut ai_tail_last: Option<Instant> = None;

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
                        last_failover = None;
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
                    Command::Disconnect => {
                        desired = None;
                        last_failover = None;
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
                    }
                    Command::AiTest(config) => {
                        let events_c = events.clone();
                        let logs_c = logs.clone();
                        let resolved = resolve_ui_ai_config(config, &ai_prefs, &lists_dir);
                        tokio::spawn(async move {
                            let result = test_ai_connection(&resolved)
                                .await
                                .map_err(|error| format!("{error:#}"));
                            match &result {
                                Ok(reply) => logs_c.log(format!("[AI] тест соединения OK: {reply}")),
                                Err(error) => logs_c.log(format!("[AI] тест соединения: {error}")),
                            }
                            let _ = events_c.send(BackendEvent::AiTestResult(result));
                        });
                    }
                    Command::AiFetchModels(config) => {
                        let events_c = events.clone();
                        let logs_c = logs.clone();
                        let resolved = resolve_ui_ai_config(config, &ai_prefs, &lists_dir);
                        tokio::spawn(async move {
                            let result = list_ai_models(&resolved)
                                .await
                                .map_err(|error| format!("{error:#}"));
                            match &result {
                                Ok(models) => {
                                    logs_c.log(format!("[AI] моделей получено: {}", models.len()))
                                }
                                Err(error) => logs_c.log(format!("[AI] список моделей: {error}")),
                            }
                            let _ = events_c.send(BackendEvent::AiModelsLoaded(result));
                        });
                    }
                    Command::AiResolveTail(query) => {
                        let events_c = events.clone();
                        let logs_c = logs.clone();
                        let resolved = effective_ai_config(&ai_prefs, &lists_dir);
                        let existing_vpn = read_list_lines(&lists_dir.join(VPN_FILE));
                        let existing_direct = read_list_lines(&lists_dir.join(DIRECT_FILE));
                        tokio::spawn(async move {
                            let Some(mut cfg) = resolved else {
                                let _ = events_c.send(BackendEvent::AiTailResult(Err(
                                    "ИИ не настроен".into(),
                                )));
                                return;
                            };
                            cfg.normalize();
                            if cfg.api_key.trim().is_empty() {
                                let _ = events_c.send(BackendEvent::AiTailResult(Err(
                                    "Не задан API-ключ ИИ (Настройки → ИИ-агент)".into(),
                                )));
                                return;
                            }
                            let result = resolve_tail(&cfg, &query, &existing_vpn, &existing_direct)
                                .await
                                .map_err(|error| format!("{error:#}"));
                            if let Ok(ref res) = result {
                                logs_c.log(format!(
                                    "[AI] хвост {}: verdict={} deps={} safe={}",
                                    query,
                                    res.verdict,
                                    res.dependencies.len(),
                                    res.safe_dependencies.len()
                                ));
                            } else if let Err(ref error) = result {
                                logs_c.log(format!("[AI] хвост {query}: {error}"));
                            }
                            let _ = events_c.send(BackendEvent::AiTailResult(result));
                        });
                    }
                    Command::AiApplyTail(tail) => match apply_tail_resolution(&lists_dir, &tail) {
                        Ok(added) => {
                            let _ = cmd_tx.send(Command::ReloadRules);
                            let _ = events.send(BackendEvent::AiListsApplied);
                            let msg = if added == 0 {
                                format!("ИИ: хвост «{}» уже в списках", tail.service)
                            } else {
                                format!(
                                    "ИИ: добавлено {} доменов хвоста «{}» ({})",
                                    added, tail.service, tail.verdict
                                )
                            };
                            if added > 0 {
                                if let Some(s) = session.as_ref() {
                                    push_cloud_soon(
                                        &lists_dir,
                                        &s.config,
                                        &s.lists,
                                        &s.lists_url,
                                        &logs,
                                    );
                                }
                            }
                            logs.log(format!("[AI] {msg}"));
                            let _ = events.send(BackendEvent::Notice(msg));
                        }
                        Err(error) => {
                            logs.log(format!("[AI] применение хвоста: {error:#}"));
                            let _ = events.send(BackendEvent::Notice(format!(
                                "Ошибка применения ИИ: {error}"
                            )));
                        }
                    },
                    Command::AiTrainDpi => {
                        let Some(s) = session.as_ref() else {
                            let _ = events.send(BackendEvent::AiDpiResult(Err(
                                "ИИ-тренер DPI доступен только при активном подключении VPN".into(),
                            )));
                            continue;
                        };
                        if s.routing != RoutingMode::Split {
                            let _ = events.send(BackendEvent::AiDpiResult(Err(
                                "ИИ-тренер DPI работает только в режиме раздельной маршрутизации"
                                    .into(),
                            )));
                            continue;
                        }
                        let Some(mut cfg) = effective_ai_config(&ai_prefs, &lists_dir) else {
                            let _ = events.send(BackendEvent::AiDpiResult(Err(
                                "ИИ не настроен".into(),
                            )));
                            continue;
                        };
                        cfg.normalize();
                        if cfg.api_key.trim().is_empty() {
                            let _ = events.send(BackendEvent::AiDpiResult(Err(
                                "Не задан API-ключ ИИ (Настройки → ИИ-агент)".into(),
                            )));
                            continue;
                        }
                        let telemetry_events = s.telemetry.snapshot();
                        let current_strategy = std::fs::read_to_string(lists_dir.join(DPI_CONFIG_FILE))
                            .unwrap_or_else(|_| ensure_dpi_config_file(&lists_dir));
                        let logs_c = logs.clone();
                        let tx_c = cmd_tx.clone();
                        tokio::spawn(async move {
                            let result = suggest_dpi_candidates(
                                &cfg,
                                &telemetry_events,
                                &current_strategy,
                            )
                            .await
                            .map_err(|error| format!("{error:#}"));
                            match &result {
                                Ok(list) => logs_c.log(format!(
                                    "[AI] DPI-тренер предложил кандидатов: {}",
                                    list.len()
                                )),
                                Err(error) => logs_c.log(format!("[AI] DPI-тренер: {error}")),
                            }
                            let _ = tx_c.send(Command::AiDpiCandidates(result));
                        });
                    }
                    Command::AiDpiCandidates(result) => {
                        let candidates = match result {
                            Ok(list) => list,
                            Err(error) => {
                                let _ = events.send(BackendEvent::AiDpiResult(Err(error)));
                                continue;
                            }
                        };
                        let Some(s) = session.as_mut() else {
                            let _ = events.send(BackendEvent::AiDpiResult(Err(
                                "VPN отключён во время теста DPI".into(),
                            )));
                            continue;
                        };
                        if s.routing != RoutingMode::Split {
                            let _ = events.send(BackendEvent::AiDpiResult(Err(
                                "ИИ-тренер DPI работает только в режиме раздельной маршрутизации"
                                    .into(),
                            )));
                            continue;
                        }
                        let old_strategy = std::fs::read_to_string(lists_dir.join(DPI_CONFIG_FILE))
                            .unwrap_or_else(|_| ensure_dpi_config_file(&lists_dir));
                        let mut valid: Vec<(DpiCandidate, String)> = Vec::new();
                        for cand in candidates.into_iter().take(3) {
                            match DpiStrategy::parse(&cand.config) {
                                Ok(strategy) => valid.push((cand, strategy.summary())),
                                Err(error) => logs.log(format!(
                                    "[AI] кандидат DPI «{}» отклонён парсером: {error}",
                                    cand.label
                                )),
                            }
                        }
                        if valid.is_empty() {
                            let _ = events.send(BackendEvent::AiDpiResult(Err(
                                "ИИ не предложил валидных стратегий DPI".into(),
                            )));
                            continue;
                        }
                        let targets = benchmark_targets(&lists_dir);
                        logs.log(format!(
                            "[AI] DPI-бенчмарк целей: {}",
                            targets.join(", ")
                        ));
                        let baseline = run_dpi_benchmark(&targets).await;
                        logs.log(format!(
                            "[AI] DPI baseline: {}/{}, {} Б, {} мс",
                            baseline.successes,
                            baseline.targets,
                            baseline.bytes,
                            baseline.avg_latency_ms
                        ));
                        let mut best_idx: Option<usize> = None;
                        let mut best_probe = baseline;
                        let mut bench_lines: Vec<String> = Vec::new();
                        for (idx, (cand, label)) in valid.iter().enumerate() {
                            let cand_name = cand.label.clone();
                            if let Err(error) = restart_dpi(
                                s,
                                &cand.config,
                                &lists_dir,
                                &cmd_tx,
                                &logs,
                                label.clone(),
                            ) {
                                logs.log(format!(
                                    "[AI] DPI «{cand_name}» не запущен: {error:#}"
                                ));
                                bench_lines.push(format!("{cand_name}: ошибка запуска"));
                                continue;
                            }
                            let probe = run_dpi_benchmark(&targets).await;
                            let improved = probe_is_better(&probe, &best_probe);
                            logs.log(format!(
                                "[AI] DPI «{cand_name}» ({label}): {}/{}, {} Б, {} мс -> {}",
                                probe.successes,
                                probe.targets,
                                probe.bytes,
                                probe.avg_latency_ms,
                                if improved { "лучше" } else { "хуже" }
                            ));
                            bench_lines.push(format!(
                                "{cand_name}: {}/{} OK, {} Б, {} мс",
                                probe.successes, probe.targets, probe.bytes, probe.avg_latency_ms
                            ));
                            if improved {
                                best_idx = Some(idx);
                                best_probe = probe;
                            }
                        }
                        let mut rolled_back = false;
                        let outcome = if let Some(idx) = best_idx {
                            let cand = &valid[idx].0;
                            let label = &valid[idx].1;
                            match restart_dpi(
                                s,
                                &cand.config,
                                &lists_dir,
                                &cmd_tx,
                                &logs,
                                label.clone(),
                            ) {
                                Ok(()) => match std::fs::write(
                                    lists_dir.join(DPI_CONFIG_FILE),
                                    &cand.config,
                                ) {
                                    Ok(()) => {
                                        s.config.stream_a_args = cand.config.clone();
                                        if let Some((_, desired_cfg)) = desired.as_mut() {
                                            desired_cfg.stream_a_args = cand.config.clone();
                                        }
                                        Ok(format!(
                                            "ИИ-тренер DPI: применена стратегия «{}» ({}) — {}/{}, {} Б, {} мс. {}",
                                            cand.label,
                                            label,
                                            best_probe.successes,
                                            best_probe.targets,
                                            best_probe.bytes,
                                            best_probe.avg_latency_ms,
                                            bench_lines.join(" | ")
                                        ))
                                    }
                                    Err(error) => {
                                        let _ = restart_dpi(
                                            s,
                                            &old_strategy,
                                            &lists_dir,
                                            &cmd_tx,
                                            &logs,
                                            "rollback".into(),
                                        );
                                        rolled_back = true;
                                        Err(format!(
                                            "Не удалось сохранить dpi-config.lua: {error} — выполнен откат"
                                        ))
                                    }
                                },
                                Err(error) => {
                                    let _ = restart_dpi(
                                        s,
                                        &old_strategy,
                                        &lists_dir,
                                        &cmd_tx,
                                        &logs,
                                        "rollback".into(),
                                    );
                                    rolled_back = true;
                                    Err(format!(
                                        "Не удалось запустить лучшую стратегию: {error:#} — выполнен откат"
                                    ))
                                }
                            }
                        } else {
                            let rollback_started = Instant::now();
                            match restart_dpi(
                                s,
                                &old_strategy,
                                &lists_dir,
                                &cmd_tx,
                                &logs,
                                "rollback".into(),
                            ) {
                                Ok(()) => {
                                    rolled_back = true;
                                    Ok(format!(
                                        "ИИ-тренер DPI: улучшения нет, выполнен откат к исходной стратегии за {} мс. {}",
                                        rollback_started.elapsed().as_millis(),
                                        bench_lines.join(" | ")
                                    ))
                                }
                                Err(error) => {
                                    rolled_back = true;
                                    Err(format!(
                                        "ИИ-тренер DPI: улучшения нет, но откат не удался: {error:#}"
                                    ))
                                }
                            }
                        };
                        if rolled_back {
                            logs.log("[AI] DPI-тренер: выполнен откат стратегии");
                        }
                        let _ = events.send(BackendEvent::AiDpiResult(outcome));
                    }
                    Command::AiSuggestRouting(text) => {
                        let events_c = events.clone();
                        let logs_c = logs.clone();
                        let resolved = effective_ai_config(&ai_prefs, &lists_dir);
                        let existing_vpn = read_list_lines(&lists_dir.join(VPN_FILE));
                        let existing_direct = read_list_lines(&lists_dir.join(DIRECT_FILE));
                        let existing_apps = session
                            .as_ref()
                            .map(|s| s.config.apps.clone())
                            .unwrap_or_else(|| {
                                AppConfig::load(lists_dir.join("app-config.json"))
                                    .map(|cfg| cfg.apps)
                                    .unwrap_or_default()
                            });
                        tokio::spawn(async move {
                            let Some(mut cfg) = resolved else {
                                let _ = events_c.send(BackendEvent::AiRoutingPreview(Err(
                                    "ИИ не настроен".into(),
                                )));
                                return;
                            };
                            cfg.normalize();
                            if cfg.api_key.trim().is_empty() {
                                let _ = events_c.send(BackendEvent::AiRoutingPreview(Err(
                                    "Не задан API-ключ ИИ (Настройки → ИИ-агент)".into(),
                                )));
                                return;
                            }
                            let running = tokio::task::spawn_blocking(|| {
                                list_running_processes()
                                    .into_iter()
                                    .map(|p| p.exe)
                                    .collect::<Vec<_>>()
                            })
                            .await
                            .unwrap_or_default();
                            let result = suggest_routing(
                                &cfg,
                                &text,
                                &running,
                                &existing_vpn,
                                &existing_direct,
                                &existing_apps,
                            )
                            .await
                            .map_err(|error| format!("{error:#}"));
                            if let Ok(ref s) = result {
                                logs_c.log(format!(
                                    "[AI] маршруты: vpn+{} direct+{} smart+{} apps+{}/-{}",
                                    s.vpn_add.len(),
                                    s.direct_add.len(),
                                    s.smart_add.len(),
                                    s.apps_add.len(),
                                    s.apps_remove.len()
                                ));
                            } else if let Err(ref error) = result {
                                logs_c.log(format!("[AI] маршруты: {error}"));
                            }
                            let _ = events_c.send(BackendEvent::AiRoutingPreview(result));
                        });
                    }
                    Command::AiApplyRouting(suggestion) => {
                        match apply_routing_suggestion(&lists_dir, &suggestion) {
                            Ok(changed) => {
                                if let Some(s) = session.as_mut() {
                                    if let Ok(cfg) =
                                        AppConfig::load(lists_dir.join("app-config.json"))
                                    {
                                        s.config.apps = cfg.apps.clone();
                                        if let Some((_, ref mut desired_cfg)) = desired {
                                            desired_cfg.apps = cfg.apps;
                                        }
                                    }
                                }
                                if changed > 0 {
                                    if let Some(s) = session.as_ref() {
                                        push_cloud_soon(
                                            &lists_dir,
                                            &s.config,
                                            &s.lists,
                                            &s.lists_url,
                                            &logs,
                                        );
                                    }
                                }
                                let _ = cmd_tx.send(Command::ReloadRules);
                                let _ = events.send(BackendEvent::AiListsApplied);
                                let msg = format!(
                                    "ИИ: применено изменений маршрутизации: {changed}"
                                );
                                logs.log(format!("[AI] {msg}"));
                                let _ = events.send(BackendEvent::Notice(msg));
                            }
                            Err(error) => {
                                logs.log(format!("[AI] применение маршрутов: {error:#}"));
                                let _ = events.send(BackendEvent::Notice(format!(
                                    "Ошибка применения ИИ: {error}"
                                )));
                            }
                        }
                    }
                    Command::AiDiagnose => {
                        let events_c = events.clone();
                        let logs_c = logs.clone();
                        let resolved = effective_ai_config(&ai_prefs, &lists_dir);
                        let log_tail = sanitized_log_tail(&logs);
                        let (transport, alt_port, srv_ip) = desired
                            .as_ref()
                            .map(|(prof, _)| {
                                (
                                    match prof.transport_kind() {
                                        Transport::UdpWgobfs => "udp_wgobfs",
                                        Transport::IcmpCgnat => "icmp_cgnat",
                                    }
                                    .to_string(),
                                    prof.alt_port,
                                    prof.wg
                                        .server_ip
                                        .parse::<Ipv4Addr>()
                                        .unwrap_or(Ipv4Addr::new(10, 66, 66, 1)),
                                )
                            })
                            .unwrap_or_else(|| {
                                ("udp_wgobfs".to_string(), 0, Ipv4Addr::new(10, 66, 66, 1))
                            });
                        tokio::spawn(async move {
                            let Some(mut cfg) = resolved else {
                                let _ = events_c.send(BackendEvent::AiDiagResult(Err(
                                    "ИИ не настроен".into(),
                                )));
                                return;
                            };
                            cfg.normalize();
                            if cfg.api_key.trim().is_empty() {
                                let _ = events_c.send(BackendEvent::AiDiagResult(Err(
                                    "Не задан API-ключ ИИ (Настройки → ИИ-агент)".into(),
                                )));
                                return;
                            }
                            let adapters = tokio::task::spawn_blocking(collect_adapters)
                                .await
                                .unwrap_or_default();
                            let conflicting_tuns = detect_conflicting_tuns(&adapters);
                            let dns_bind = probe_local_dns().await;
                            let ping_10_66_66_1 = match ping(Some(srv_ip)).await {
                                Some(ms) => PingInfo {
                                    rtt_ms: Some(ms),
                                    success: true,
                                },
                                None => PingInfo {
                                    rtt_ms: None,
                                    success: false,
                                },
                            };
                            let snapshot = NetworkDiagSnapshot {
                                adapters,
                                conflicting_tuns,
                                dns_bind,
                                ping_10_66_66_1,
                                transport,
                                alt_port,
                                log_tail,
                            };
                            let result = diagnose_network(&cfg, &snapshot)
                                .await
                                .map_err(|error| format!("{error:#}"));
                            if let Ok(ref diag) = result {
                                logs_c.log(format!(
                                    "[AI] доктор сети: {} — {}",
                                    diag.severity, diag.summary
                                ));
                            } else if let Err(ref error) = result {
                                logs_c.log(format!("[AI] доктор сети: {error}"));
                            }
                            let _ = events_c.send(BackendEvent::AiDiagResult(result));
                        });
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
                        let lines: Vec<String> = read_list_lines(&lists_dir.join(AUTO_FILE));
                        let new_domains: Vec<String> = lines
                            .iter()
                            .filter(|domain| !ai_tail_seen.contains(*domain))
                            .cloned()
                            .collect();
                        for domain in &lines {
                            ai_tail_seen.insert(domain.clone());
                        }
                        if let Some(domain) = new_domains.into_iter().next() {
                            let cooldown_ok = ai_tail_last
                                .is_none_or(|last| last.elapsed() >= Duration::from_secs(10));
                            if cooldown_ok {
                                if let Some(mut cfg) = effective_ai_config(&ai_prefs, &lists_dir) {
                                    cfg.normalize();
                                    if cfg.enabled
                                        && cfg.auto_resolve_tails
                                        && !cfg.api_key.trim().is_empty()
                                    {
                                        ai_tail_last = Some(Instant::now());
                                        let events_c = events.clone();
                                        let logs_c = logs.clone();
                                        let tx_c = cmd_tx.clone();
                                        let existing_vpn = read_list_lines(&lists_dir.join(VPN_FILE));
                                        let existing_direct =
                                            read_list_lines(&lists_dir.join(DIRECT_FILE));
                                        tokio::spawn(async move {
                                            match resolve_tail(
                                                &cfg,
                                                &domain,
                                                &existing_vpn,
                                                &existing_direct,
                                            )
                                            .await
                                            {
                                                Ok(res) => {
                                                    logs_c.log(format!(
                                                        "[AI-AUTO] {} -> {} ({} доменов хвоста)",
                                                        domain,
                                                        res.verdict,
                                                        res.safe_dependencies.len()
                                                    ));
                                                    let _ = events_c
                                                        .send(BackendEvent::AiTailResult(Ok(res.clone())));
                                                    let _ = tx_c.send(Command::AiApplyTail(res));
                                                }
                                                Err(error) => {
                                                    logs_c.log(format!(
                                                        "[AI-AUTO] {domain}: {error:#}"
                                                    ));
                                                    let _ = events_c.send(
                                                        BackendEvent::AiTailResult(Err(format!(
                                                            "{error:#}"
                                                        ))),
                                                    );
                                                }
                                            }
                                        });
                                    }
                                }
                            }
                        }
                        push_cloud_soon(&lists_dir, &s.config, &s.lists, &s.lists_url, &logs);
                    }

                    let sync_gen = s.lists.sync_generation();
                    if sync_gen != s.last_sync_gen {
                        s.last_sync_gen = sync_gen;
                        let fingerprint = lists_state_fingerprint(s.lists.dir());
                        if fingerprint != s.last_lists_fingerprint {
                            s.last_lists_fingerprint = fingerprint;
                            let _ = events.send(BackendEvent::ListsSynced);
                        }
                    }
                }

                // Регулярная проверка пинга до сервера (~раз в 6 секунд)
                if tick_count.is_multiple_of(3) {
                    let mut should_recover = false;
                    if let Some(session_value) = session.as_mut() {
                        let p = ping(session_value.ping_server).await;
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
                                    let retry = ping(session_value.ping_server).await;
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
                                    }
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
        ai_config: None,
    }
}

fn push_cloud_soon(
    dir: &Path,
    config: &AppConfig,
    lists: &Arc<ListStore>,
    lists_url: &str,
    logs: &Arc<LogBuffer>,
) {
    if !config.cloud_sync || lists_url.trim().is_empty() {
        return;
    }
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
    telemetry: Arc<DpiTelemetryLog>,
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
    last_lists_fingerprint: u64,
    lan_name: String,
    lan_gateway: Ipv4Addr,
    lan_if_index: u32,
    original_static_dns: Vec<String>,
    ping_server: Option<Ipv4Addr>,
    ping_ms: Option<u64>,
    last_ping_ok_ms: Option<u64>,
    ping_jitter_ms: Option<u64>,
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
        let transport_kind = profile.transport_kind();
        let is_udp_mode = matches!(transport_kind, Transport::UdpWgobfs);
        let endpoint_host = profile.endpoint.clone();

        let (tunnel, connected_port, transport_mode) = if is_udp_mode {
            Self::try_connect_with_failover(&profile, routing, logs.clone()).await?
        } else {
            let tunnel =
                start_tunnel(&profile, TransportMode::IcmpCgnat, routing, logs.clone()).await?;
            (tunnel, 0, TransportMode::IcmpCgnat)
        };
        let used_icmp_failover = is_udp_mode && matches!(transport_mode, TransportMode::IcmpCgnat);

        let lan_if_index = tunnel.lan_if_index;
        let original_static_dns = tunnel.original_static_dns.clone();
        let lists = Arc::new(ListStore::new(&lists_dir)?);
        let (stop, stop_rx) = watch::channel(false);

        let vps_ip = tunnel.vps_ip;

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
        dns_config.tun_dns = profile
            .wg
            .server_ip
            .parse::<Ipv4Addr>()
            .ok()
            .map(|ip| SocketAddr::new(IpAddr::V4(ip), 53));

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

        let telemetry = Arc::new(DpiTelemetryLog::new());
        let strategy_label = DpiStrategy::parse(&strategy_text)
            .map(|strategy| strategy.summary())
            .unwrap_or_default();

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
                    telemetry: Some(telemetry.clone()),
                    current_strategy_label: strategy_label,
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
        let last_lists_fingerprint = lists_state_fingerprint(lists.dir());

        let actual_port = if connected_port == 0 {
            profile.port
        } else {
            connected_port
        };
        let actual_endpoint = if used_icmp_failover {
            format!("{endpoint_host} (ICMP)")
        } else {
            format!("{endpoint_host}:{actual_port}")
        };

        Ok(Self {
            tunnel,
            dpi,
            lists,
            ip_cache,
            telemetry,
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
            last_lists_fingerprint,
            lan_name,
            lan_gateway,
            lan_if_index,
            original_static_dns,
            ping_server,
            ping_ms,
            last_ping_ok_ms: None,
            ping_jitter_ms: None,
            fail_streak: 0,
            endpoint: actual_endpoint,
            tun_ip: profile.wg.address,
        })
    }

    async fn try_connect_with_failover(
        profile: &Profile,
        routing: RoutingMode,
        logs: Arc<LogBuffer>,
    ) -> Result<(WindowsTunnel, u16, TransportMode)> {
        let primary_port = profile.port;
        let alt_port = profile.alt_port;
        let failover = profile.failover;

        struct Attempt {
            port: u16,
            mode: TransportMode,
            label: &'static str,
        }

        let ports_to_try = {
            let mut attempts = Vec::new();
            attempts.push(Attempt {
                port: primary_port,
                mode: TransportMode::UdpWgobfs,
                label: "primary UDP",
            });
            if alt_port > 0 && alt_port != primary_port {
                attempts.push(Attempt {
                    port: alt_port,
                    mode: TransportMode::UdpWgobfs,
                    label: "alt_port UDP",
                });
            }
            if failover {
                attempts.push(Attempt {
                    port: 0,
                    mode: TransportMode::IcmpCgnat,
                    label: "ICMP/CGNAT fallback",
                });
            }
            attempts
        };

        let mut last_error = None;
        for attempt in &ports_to_try {
            let attempt_log = match attempt.mode {
                TransportMode::IcmpCgnat => {
                    "[ENGINE] UDP attempts failed -> trying ICMP/CGNAT fallback".to_string()
                }
                TransportMode::UdpWgobfs => {
                    format!("[ENGINE] trying {} port {}", attempt.label, attempt.port)
                }
            };
            logs.log(attempt_log);

            let timeout_dur = match attempt.mode {
                TransportMode::IcmpCgnat => Duration::from_secs(5),
                TransportMode::UdpWgobfs => Duration::from_millis(4_500),
            };

            let port_override = match attempt.mode {
                TransportMode::IcmpCgnat => None,
                TransportMode::UdpWgobfs => Some(attempt.port),
            };
            match start_tunnel_with_options(
                profile,
                attempt.mode,
                routing,
                logs.clone(),
                port_override,
                timeout_dur,
            )
            .await
            {
                Ok(tunnel) => {
                    let connected_port = match attempt.mode {
                        TransportMode::IcmpCgnat => 0,
                        TransportMode::UdpWgobfs => attempt.port,
                    };
                    let success_msg = match attempt.mode {
                        TransportMode::IcmpCgnat => {
                            "[ENGINE] connected via ICMP/CGNAT fallback".to_string()
                        }
                        TransportMode::UdpWgobfs => {
                            format!(
                                "[ENGINE] connected via {} port {}",
                                attempt.label, attempt.port
                            )
                        }
                    };
                    logs.log(success_msg);
                    return Ok((tunnel, connected_port, attempt.mode));
                }
                Err(error) => {
                    logs.log(format!("[ENGINE] {} failed: {error:#}", attempt.label));
                    last_error = Some(error);
                }
            }
        }

        let tried = ports_to_try
            .iter()
            .map(|attempt| match attempt.mode {
                TransportMode::IcmpCgnat => attempt.label.to_string(),
                TransportMode::UdpWgobfs => format!("{} port {}", attempt.label, attempt.port),
            })
            .collect::<Vec<_>>()
            .join(", ");
        let diagnostic = if failover {
            format!(
                "Не удалось подключиться через UDP/ICMP failover. Попробовано: {tried}. Проверьте UDP-порты на VPS, поддержку UDP+ICMP/CGNAT на сервере, секрет и firewall."
            )
        } else {
            format!(
                "Не удалось подключиться через UDP. Попробовано: {tried}. Проверьте UDP-порт {primary_port} на VPS, режим сервера UDP, секрет и firewall."
            )
        };
        let error = last_error.unwrap_or_else(|| anyhow::anyhow!("all transport attempts failed"));
        Err(error.context(diagnostic))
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
        for mut task in self.dns_tasks {
            if timeout(Duration::from_millis(300), &mut task)
                .await
                .is_err()
            {
                task.abort();
            }
        }
        if let Some(mut task) = self.cloud {
            if timeout(Duration::from_millis(300), &mut task)
                .await
                .is_err()
            {
                task.abort();
            }
        }
        if let Some(mut dpi) = self.dpi {
            dpi.stop();
        }
        if !self.lan_name.is_empty() {
            let _ = restore_dns_or_static(&self.lan_name, &self.original_static_dns);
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
