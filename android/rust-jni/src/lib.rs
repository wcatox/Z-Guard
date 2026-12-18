mod dns;
mod probe;
mod transport;

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use tokio::sync::Semaphore;

use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use gotatun::device::{Device, DeviceBuilder, Peer};
use gotatun::packet::{Ip, Packet, PacketBufPool};
use gotatun::tun::{IpRecv, IpSend, MtuWatcher};
use gotatun::x25519::{PublicKey, StaticSecret};
use jni::objects::{JClass, JObject, JString, JValue};
use jni::sys::{jboolean, jint, jlong, jstring};
use jni::JNIEnv;
use serde::{Deserialize, Serialize};
use tokio::io::unix::AsyncFd;
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch};
use tokio::time::timeout;
use zguard_core::ai::{
    diagnose_network, list_ai_models, resolve_tail, AdapterInfo, DnsBindInfo, DpiTelemetryLog,
    NetworkDiagSnapshot, PingInfo,
};
use zguard_core::dns::SmartResolver;
use zguard_core::lists::{is_auto_eligible, normalize_domain, DomainSet, ListStore};
use zguard_core::sync::{load_ai_config, save_ai_config, CloudSync};
use zguard_core::{LogBuffer, RoutingMode, TransportMode};
use zguard_proto::{AiConfig, AiPrompts, AiProvider, Profile, Transport};

use dns::{
    build_a_response, build_empty_noerror, extract_a_records, parse_question, wrap_ipv4_udp,
    FakeIpNat,
};
use probe::ProbeRelayHandle;
use transport::{ProtectFd, ProtectedObfsFactory};

const SMART_DNS_LISTEN_IP: Ipv4Addr = Ipv4Addr::new(10, 66, 66, 254);

static LAST_ERROR: OnceLock<Mutex<String>> = OnceLock::new();

/// ListStore of the live tunnel — auto-list edits from the UI reload the same instance.
static TUNNEL_STORE: RwLock<Option<Arc<ListStore>>> = RwLock::new(None);

fn set_last_error(msg: impl Into<String>) {
    let lock = LAST_ERROR.get_or_init(|| Mutex::new(String::new()));
    *lock.lock().unwrap_or_else(|e| e.into_inner()) = msg.into();
}

fn get_last_error() -> String {
    LAST_ERROR
        .get()
        .map(|m| m.lock().unwrap_or_else(|e| e.into_inner()).clone())
        .unwrap_or_default()
}

#[derive(Clone)]
struct AndroidTunTx {
    tx: mpsc::Sender<Vec<u8>>,
}

#[derive(Clone)]
struct AndroidTunRx {
    rx: Arc<tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>>,
    mtu: MtuWatcher,
}

impl IpSend for AndroidTunTx {
    async fn send(&mut self, packet: Packet<Ip>) -> io::Result<()> {
        let bytes = packet.into_bytes();
        self.tx
            .send(bytes.as_ref().to_vec())
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e))
    }
}

impl IpRecv for AndroidTunRx {
    async fn recv<'a>(
        &'a mut self,
        _pool: &mut PacketBufPool,
    ) -> io::Result<impl Iterator<Item = Packet<Ip>> + Send + 'a> {
        let bytes = self
            .rx
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "android tun closed"))?;
        let packet = Packet::copy_from(bytes.as_slice())
            .try_into_ip()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        Ok(std::iter::once(packet))
    }

    fn mtu(&self) -> MtuWatcher {
        self.mtu.clone()
    }
}

type AndroidDevice = Device<(ProtectedObfsFactory, AndroidTunTx, AndroidTunRx)>;

#[derive(Debug, Default, Deserialize)]
struct TunnelOptions {
    #[serde(default)]
    routing_mode: String,
    #[serde(default)]
    transport_override: String,
    #[serde(default)]
    smart_dns: String,
    #[serde(default)]
    vpn_dns: String,
    #[serde(default)]
    custom_vpn: String,
    #[serde(default)]
    custom_direct: String,
    #[serde(default = "default_true")]
    cloud_sync: bool,
    #[serde(default)]
    data_dir: String,
}

fn default_true() -> bool {
    true
}

struct TunnelHandle {
    runtime: Option<tokio::runtime::Runtime>,
    device: Option<AndroidDevice>,
    stop: watch::Sender<bool>,
    connected: Arc<AtomicBool>,
    ping_ms: Arc<AtomicI64>,
    rx_bytes: Arc<AtomicU64>,
    tx_bytes: Arc<AtomicU64>,
    logs: Arc<LogBuffer>,
    lists: Arc<ListStore>,
    nat: Arc<Mutex<FakeIpNat>>,
    synced_subnets: Arc<RwLock<Vec<String>>>,
}

#[derive(Serialize)]
struct ProfileSummary {
    ok: bool,
    name: String,
    endpoint: String,
    port: u16,
    transport: String,
    address: String,
    server_ip: String,
    vpn_dns: String,
    lists_url: String,
    routing_mode: String,
    mtu: u16,
}

#[derive(Serialize)]
struct StatusSnapshot {
    connected: bool,
    ping_ms: i64,
    rx_bytes: u64,
    tx_bytes: u64,
    fake_ips: usize,
    vpn_domains: usize,
    direct_domains: usize,
    smart_domains: usize,
    auto_domains: usize,
    sync_gen: u64,
    synced_subnets: Vec<String>,
    logs: String,
}

#[no_mangle]
pub extern "system" fn Java_ru_zguard_app_ZGuardNative_decodeProfile(
    mut env: JNIEnv,
    _class: JClass,
    link: JString,
) -> jstring {
    let raw: String = match env.get_string(&link) {
        Ok(s) => s.into(),
        Err(e) => {
            let json = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
            return env
                .new_string(json)
                .map(|s| s.into_raw())
                .unwrap_or(std::ptr::null_mut());
        }
    };
    let out = match Profile::decode_link(&raw) {
        Ok(p) => {
            let addr =
                p.wg.address
                    .split('/')
                    .next()
                    .unwrap_or("10.66.66.2")
                    .to_string();
            let transport = match p.transport_kind() {
                Transport::UdpWgobfs => "udp_wgobfs",
                Transport::IcmpCgnat => "icmp_cgnat",
            }
            .to_string();
            serde_json::to_string(&ProfileSummary {
                ok: true,
                name: if p.name.is_empty() {
                    "Z-Guard".into()
                } else {
                    p.name
                },
                endpoint: p.endpoint,
                port: p.port,
                transport,
                address: addr,
                server_ip: p.wg.server_ip,
                vpn_dns: p.routing.vpn_dns,
                lists_url: p.routing.lists_url,
                routing_mode: p.routing.mode,
                mtu: p.wg.mtu.clamp(1280, 1420),
            })
            .unwrap_or_else(|e| {
                serde_json::json!({"ok": false, "error": e.to_string()}).to_string()
            })
        }
        Err(e) => serde_json::json!({"ok": false, "error": e.to_string()}).to_string(),
    };
    env.new_string(out)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_ru_zguard_app_ZGuardNative_lastError(
    env: JNIEnv,
    _class: JClass,
) -> jstring {
    env.new_string(get_last_error())
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_ru_zguard_app_ZGuardNative_startTunnel(
    mut env: JNIEnv,
    _class: JClass,
    vpn_service: JObject,
    tun_fd: jint,
    link: JString,
    resolved_ip: JString,
    options_json: JString,
    autohostlist_enabled: jboolean,
) -> jlong {
    set_last_error("");
    let raw_link: String = match env.get_string(&link) {
        Ok(s) => s.into(),
        Err(e) => {
            set_last_error(format!("bad link: {e}"));
            return 0;
        }
    };
    let ip_hint: String = env
        .get_string(&resolved_ip)
        .map(Into::into)
        .unwrap_or_default();
    let opts_raw: String = env
        .get_string(&options_json)
        .map(Into::into)
        .unwrap_or_default();
    let opts: TunnelOptions = serde_json::from_str(&opts_raw).unwrap_or_default();

    let jvm = match env.get_java_vm() {
        Ok(vm) => Arc::new(vm),
        Err(e) => {
            set_last_error(format!("JavaVM: {e}"));
            return 0;
        }
    };
    let global_svc = match env.new_global_ref(&vpn_service) {
        Ok(r) => Arc::new(r),
        Err(e) => {
            set_last_error(format!("GlobalRef: {e}"));
            return 0;
        }
    };
    let protect: ProtectFd = Arc::new(move |fd: i32| -> bool {
        if fd < 0 {
            return false;
        }
        let Ok(mut env) = jvm.attach_current_thread() else {
            return false;
        };
        match env.call_method(global_svc.as_obj(), "protect", "(I)Z", &[JValue::Int(fd)]) {
            Ok(v) => v.z().unwrap_or(false),
            Err(_) => {
                let _ = env.exception_clear();
                false
            }
        }
    });

    match start_inner(
        tun_fd,
        &raw_link,
        &ip_hint,
        opts,
        autohostlist_enabled != 0,
        protect,
    ) {
        Ok(handle) => Box::into_raw(Box::new(handle)) as jlong,
        Err(e) => {
            set_last_error(format!("{e:#}"));
            0
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_ru_zguard_app_ZGuardNative_syncListsNow(
    mut env: JNIEnv,
    _class: JClass,
    lists_url: JString,
    data_dir: JString,
) -> jstring {
    let url: String = env
        .get_string(&lists_url)
        .map(Into::into)
        .unwrap_or_default();
    let dir: String = env
        .get_string(&data_dir)
        .map(Into::into)
        .unwrap_or_default();
    let res = sync_once_blocking(&url, &dir);
    let json = match res {
        Ok(v) => v.to_string(),
        Err(e) => serde_json::json!({ "ok": false, "error": format!("{e:#}") }).to_string(),
    };
    env.new_string(json)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_ru_zguard_app_ZGuardNative_getListsSummary(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
) -> jstring {
    let dir: String = env
        .get_string(&data_dir)
        .map(Into::into)
        .unwrap_or_default();
    let base = list_dir_from(&dir);
    let json = match ListStore::new(&base) {
        Ok(store) => {
            let snap = store.snapshot();
            let bundle_path = base.join("bundle-subnets.json");
            let subnets: Vec<String> = std::fs::read(&bundle_path)
                .ok()
                .and_then(|b| serde_json::from_slice(&b).ok())
                .unwrap_or_default();
            serde_json::json!({
                "ok": true,
                "vpn_domains": snap.vpn.len(),
                "direct_domains": snap.direct.len(),
                "smart_domains": snap.smart.len(),
                "auto_domains": snap.auto.len(),
                "subnets": subnets,
            })
            .to_string()
        }
        Err(e) => serde_json::json!({ "ok": false, "error": e.to_string() }).to_string(),
    };
    env.new_string(json)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

// ---------------------------------------------------------------------------
// autohostlist / list-file editing for the Kotlin UI
// ---------------------------------------------------------------------------

/// The live store if its dir matches, otherwise a fresh one on the same directory.
fn store_for(dir: &str) -> Arc<ListStore> {
    let base = list_dir_from(dir);
    if let Ok(guard) = TUNNEL_STORE.read() {
        if let Some(store) = guard.as_ref() {
            if store.dir() == base.as_path() {
                return store.clone();
            }
        }
    }
    let make = |d: &Path| ListStore::new(d).unwrap_or_else(|e| panic!("ListStore({d:?}): {e}"));
    Arc::new(match ListStore::new(&base) {
        Ok(s) => s,
        Err(_) => make(&std::env::temp_dir().join("zguard_lists")),
    })
}

fn read_list_lines(path: &Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(|l| {
            l.split('#')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase()
        })
        .filter(|l| !l.is_empty())
        .collect()
}

fn write_list_lines(path: &Path, lines: &[String]) -> std::io::Result<()> {
    let mut body = String::new();
    for l in lines {
        body.push_str(l);
        body.push('\n');
    }
    std::fs::write(path, body)
}

fn auto_domains_json(dir: &str) -> String {
    let base = list_dir_from(dir);
    let domains = read_list_lines(&base.join(zguard_core::lists::AUTO_FILE));
    serde_json::json!({ "ok": true, "count": domains.len(), "domains": domains }).to_string()
}

fn remove_auto_domain_impl(dir: &str, domain: &str) -> String {
    let domain = normalize_domain(domain);
    if domain.is_empty() {
        return serde_json::json!({ "ok": false, "error": "пустой домен" }).to_string();
    }
    let base = list_dir_from(dir);
    let path = base.join(zguard_core::lists::AUTO_FILE);
    let lines = read_list_lines(&path);
    let kept: Vec<String> = lines.iter().filter(|l| **l != domain).cloned().collect();
    if kept.len() == lines.len() {
        return serde_json::json!({ "ok": false, "error": format!("нет такого: {domain}") })
            .to_string();
    }
    match write_list_lines(&path, &kept) {
        Ok(()) => {
            store_for(dir).reload();
            serde_json::json!({ "ok": true, "count": kept.len() }).to_string()
        }
        Err(e) => serde_json::json!({ "ok": false, "error": e.to_string() }).to_string(),
    }
}

fn clear_auto_domains_impl(dir: &str) -> String {
    let base = list_dir_from(dir);
    let path = base.join(zguard_core::lists::AUTO_FILE);
    match write_list_lines(&path, &[]) {
        Ok(()) => {
            store_for(dir).reload();
            serde_json::json!({ "ok": true, "count": 0 }).to_string()
        }
        Err(e) => serde_json::json!({ "ok": false, "error": e.to_string() }).to_string(),
    }
}

/// Move `domain` out of `from_file` into `to_file` (both plain hostlist files).
fn move_domain_impl(dir: &str, domain: &str, from_file: &str, to_file: &str) -> String {
    let domain = normalize_domain(domain);
    if domain.is_empty() {
        return serde_json::json!({ "ok": false, "error": "пустой домен" }).to_string();
    }
    let base = list_dir_from(dir);
    let from_path = base.join(from_file);
    let to_path = base.join(to_file);

    let src = read_list_lines(&from_path);
    let kept: Vec<String> = src.iter().filter(|l| **l != domain).cloned().collect();
    if write_list_lines(&from_path, &kept).is_err() {
        return serde_json::json!({ "ok": false, "error": "не удалось перезаписать список" })
            .to_string();
    }

    let mut dst = read_list_lines(&to_path);
    if !dst.iter().any(|l| l == &domain) {
        dst.push(domain.clone());
    }
    if write_list_lines(&to_path, &dst).is_err() {
        let _ = write_list_lines(&from_path, &src);
        return serde_json::json!({ "ok": false, "error": "не удалось записать целевой список" })
            .to_string();
    }

    store_for(dir).reload();
    serde_json::json!({ "ok": true, "count": kept.len() }).to_string()
}

#[no_mangle]
pub extern "system" fn Java_ru_zguard_app_ZGuardNative_getAutoDomains(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
) -> jstring {
    let dir: String = env
        .get_string(&data_dir)
        .map(Into::into)
        .unwrap_or_default();
    let json = auto_domains_json(&dir);
    env.new_string(json)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_ru_zguard_app_ZGuardNative_clearAutoDomains(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
) -> jstring {
    let dir: String = env
        .get_string(&data_dir)
        .map(Into::into)
        .unwrap_or_default();
    let json = clear_auto_domains_impl(&dir);
    env.new_string(json)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_ru_zguard_app_ZGuardNative_removeAutoDomain(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
    domain: JString,
) -> jstring {
    let dir: String = env
        .get_string(&data_dir)
        .map(Into::into)
        .unwrap_or_default();
    let dom: String = env.get_string(&domain).map(Into::into).unwrap_or_default();
    let json = remove_auto_domain_impl(&dir, &dom);
    env.new_string(json)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_ru_zguard_app_ZGuardNative_moveAutoDomain(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
    domain: JString,
    target: JString,
) -> jstring {
    let dir: String = env
        .get_string(&data_dir)
        .map(Into::into)
        .unwrap_or_default();
    let dom: String = env.get_string(&domain).map(Into::into).unwrap_or_default();
    let target: String = env.get_string(&target).map(Into::into).unwrap_or_default();
    let json = match target.as_str() {
        "vpn" => move_domain_impl(
            &dir,
            &dom,
            zguard_core::lists::AUTO_FILE,
            zguard_core::lists::VPN_FILE,
        ),
        "direct" => move_domain_impl(
            &dir,
            &dom,
            zguard_core::lists::AUTO_FILE,
            zguard_core::lists::DIRECT_FILE,
        ),
        _ => serde_json::json!({ "ok": false, "error": format!("неизвестная цель: {target}") })
            .to_string(),
    };
    env.new_string(json)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_ru_zguard_app_ZGuardNative_pollState(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jstring {
    let snap = if handle == 0 {
        StatusSnapshot {
            connected: false,
            ping_ms: -1,
            rx_bytes: 0,
            tx_bytes: 0,
            fake_ips: 0,
            vpn_domains: 0,
            direct_domains: 0,
            smart_domains: 0,
            auto_domains: 0,
            sync_gen: 0,
            synced_subnets: Vec::new(),
            logs: String::new(),
        }
    } else {
        let h = unsafe { &*(handle as *const TunnelHandle) };
        let lines = h.logs.snapshot();
        let start = lines.len().saturating_sub(120);
        let lsnap = h.lists.snapshot();
        let fake_ips = h.nat.lock().map(|n| n.fake_count()).unwrap_or(0);
        let synced_subnets = h
            .synced_subnets
            .read()
            .map(|v| v.clone())
            .unwrap_or_default();
        StatusSnapshot {
            connected: h.connected.load(Ordering::Relaxed),
            ping_ms: h.ping_ms.load(Ordering::Relaxed),
            rx_bytes: h.rx_bytes.load(Ordering::Relaxed),
            tx_bytes: h.tx_bytes.load(Ordering::Relaxed),
            fake_ips,
            vpn_domains: lsnap.vpn.len(),
            direct_domains: lsnap.direct.len(),
            smart_domains: lsnap.smart.len(),
            auto_domains: lsnap.auto.len(),
            sync_gen: h.lists.sync_generation(),
            synced_subnets,
            logs: lines[start..].join("\n"),
        }
    };
    let json = serde_json::to_string(&snap).unwrap_or_default();
    env.new_string(json)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_ru_zguard_app_ZGuardNative_stopTunnel(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
) {
    if handle == 0 {
        return;
    }
    let mut boxed = unsafe { Box::from_raw(handle as *mut TunnelHandle) };
    boxed.connected.store(false, Ordering::Relaxed);
    let _ = boxed.stop.send(true);
    if let (Some(rt), Some(dev)) = (boxed.runtime.take(), boxed.device.take()) {
        rt.block_on(async move {
            let _ = timeout(Duration::from_secs(2), dev.stop()).await;
        });
        rt.shutdown_timeout(Duration::from_secs(1));
    }
}

// ===== AI JNI Functions =====
// Conversion between Kotlin (camelCase, flat prompts) and Rust (snake_case, nested prompts) formats

fn kotlin_ai_config_to_rust(kotlin_json: &str) -> Result<AiConfig> {
    let v: serde_json::Value =
        serde_json::from_str(kotlin_json).context("parse Kotlin AIConfig JSON")?;

    let enabled = v.get("enabled").and_then(|x| x.as_bool()).unwrap_or(false);
    let use_cloud_sync = v
        .get("useCloudSync")
        .and_then(|x| x.as_bool())
        .unwrap_or(true);
    let provider_str = v
        .get("provider")
        .and_then(|x| x.as_str())
        .unwrap_or("openrouter");
    let api_key = v
        .get("apiKey")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let base_url = v
        .get("baseUrl")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let model = v
        .get("model")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let temperature = v.get("temperature").and_then(|x| x.as_f64()).unwrap_or(0.2) as f32;
    let auto_resolve_tails = v
        .get("autoResolveTails")
        .and_then(|x| x.as_bool())
        .unwrap_or(false);

    let provider = AiProvider::all()
        .iter()
        .copied()
        .find(|p| p.as_str() == provider_str)
        .unwrap_or(AiProvider::default());

    let prompts = AiPrompts {
        tail_resolver: v
            .get("systemPromptTails")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        dpi_trainer: v
            .get("systemPromptDpi")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        routing_assistant: v
            .get("systemPromptRoutes")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        network_doctor: v
            .get("systemPromptDoctor")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
    };

    let mut cfg = AiConfig {
        enabled,
        provider,
        api_key,
        base_url,
        model,
        temperature,
        auto_resolve_tails,
        sync_with_panel: use_cloud_sync,
        prompts,
    };
    cfg.normalize();
    Ok(cfg)
}

fn rust_ai_config_to_kotlin(cfg: &AiConfig) -> serde_json::Value {
    let redacted = cfg.redacted();
    serde_json::json!({
        "enabled": redacted.enabled,
        "useCloudSync": redacted.sync_with_panel,
        "provider": redacted.provider.as_str(),
        "apiKey": redacted.api_key,
        "baseUrl": redacted.base_url,
        "model": redacted.model,
        "temperature": redacted.temperature,
        "autoResolveTails": redacted.auto_resolve_tails,
        "systemPromptTails": redacted.prompts.tail_resolver,
        "systemPromptDpi": redacted.prompts.dpi_trainer,
        "systemPromptRoutes": redacted.prompts.routing_assistant,
        "systemPromptDoctor": redacted.prompts.network_doctor,
    })
}

#[no_mangle]
pub extern "system" fn Java_ru_zguard_app_ZGuardNative_aiDefaultConfigJson(
    env: JNIEnv,
    _class: JClass,
) -> jstring {
    let default_cfg = AiConfig::default();
    let json = serde_json::to_string(&rust_ai_config_to_kotlin(&default_cfg))
        .unwrap_or_else(|e| serde_json::json!({"ok": false, "error": e.to_string()}).to_string());
    env.new_string(json)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_ru_zguard_app_ZGuardNative_aiGetConfig(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
) -> jstring {
    let dir: String = match env.get_string(&data_dir) {
        Ok(s) => s.into(),
        Err(e) => {
            let json = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
            return env
                .new_string(json)
                .map(|s| s.into_raw())
                .unwrap_or(std::ptr::null_mut());
        }
    };

    let base = list_dir_from(&dir);
    let json = match load_ai_config(&base) {
        Ok(cfg) => {
            let kotlin_json = rust_ai_config_to_kotlin(&cfg);
            serde_json::to_string(&kotlin_json).unwrap_or_else(|e| {
                serde_json::json!({"ok": false, "error": e.to_string()}).to_string()
            })
        }
        Err(_) => {
            let default_cfg = AiConfig::default();
            let kotlin_json = rust_ai_config_to_kotlin(&default_cfg);
            serde_json::to_string(&kotlin_json).unwrap_or_else(|e| {
                serde_json::json!({"ok": false, "error": e.to_string()}).to_string()
            })
        }
    };
    env.new_string(json)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_ru_zguard_app_ZGuardNative_aiSaveConfig(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
    cfg_json: JString,
) -> jstring {
    let dir: String = match env.get_string(&data_dir) {
        Ok(s) => s.into(),
        Err(e) => {
            let json = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
            return env
                .new_string(json)
                .map(|s| s.into_raw())
                .unwrap_or(std::ptr::null_mut());
        }
    };
    let cfg_str: String = match env.get_string(&cfg_json) {
        Ok(s) => s.into(),
        Err(e) => {
            let json = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
            return env
                .new_string(json)
                .map(|s| s.into_raw())
                .unwrap_or(std::ptr::null_mut());
        }
    };

    let base = list_dir_from(&dir);
    let json = match kotlin_ai_config_to_rust(&cfg_str) {
        Ok(mut cfg) => {
            if cfg.api_key.ends_with("****") {
                if let Ok(existing) = load_ai_config(&base) {
                    cfg.api_key = existing.api_key;
                } else {
                    cfg.api_key.clear();
                }
            }
            match save_ai_config(&base, &cfg) {
                Ok(()) => serde_json::json!({"ok": true}).to_string(),
                Err(e) => serde_json::json!({"ok": false, "error": e.to_string()}).to_string(),
            }
        }
        Err(e) => serde_json::json!({"ok": false, "error": e.to_string()}).to_string(),
    };
    env.new_string(json)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_ru_zguard_app_ZGuardNative_aiFetchModels(
    mut env: JNIEnv,
    _class: JClass,
    cfg_json: JString,
) -> jstring {
    let cfg_str: String = match env.get_string(&cfg_json) {
        Ok(s) => s.into(),
        Err(e) => {
            let json = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
            return env
                .new_string(json)
                .map(|s| s.into_raw())
                .unwrap_or(std::ptr::null_mut());
        }
    };

    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            let json = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
            return env
                .new_string(json)
                .map(|s| s.into_raw())
                .unwrap_or(std::ptr::null_mut());
        }
    };

    let json = rt.block_on(async move {
        match kotlin_ai_config_to_rust(&cfg_str) {
            Ok(cfg) => match list_ai_models(&cfg).await {
                Ok(models) => serde_json::json!({"ok": true, "models": models}).to_string(),
                Err(e) => serde_json::json!({"ok": false, "error": e.to_string()}).to_string(),
            },
            Err(e) => serde_json::json!({"ok": false, "error": e.to_string()}).to_string(),
        }
    });

    env.new_string(json)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "system" fn Java_ru_zguard_app_ZGuardNative_aiResolveTail(
    mut env: JNIEnv,
    _class: JClass,
    cfg_json: JString,
    query: JString,
    data_dir: JString,
) -> jstring {
    let cfg_str: String = match env.get_string(&cfg_json) {
        Ok(s) => s.into(),
        Err(e) => {
            let json = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
            return env
                .new_string(json)
                .map(|s| s.into_raw())
                .unwrap_or(std::ptr::null_mut());
        }
    };
    let query_str: String = match env.get_string(&query) {
        Ok(s) => s.into(),
        Err(e) => {
            let json = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
            return env
                .new_string(json)
                .map(|s| s.into_raw())
                .unwrap_or(std::ptr::null_mut());
        }
    };
    let dir: String = match env.get_string(&data_dir) {
        Ok(s) => s.into(),
        Err(e) => {
            let json = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
            return env
                .new_string(json)
                .map(|s| s.into_raw())
                .unwrap_or(std::ptr::null_mut());
        }
    };

    let base = list_dir_from(&dir);
    let lists = match ListStore::new(&base) {
        Ok(l) => l,
        Err(e) => {
            let json = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
            return env
                .new_string(json)
                .map(|s| s.into_raw())
                .unwrap_or(std::ptr::null_mut());
        }
    };

    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            let json = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
            return env
                .new_string(json)
                .map(|s| s.into_raw())
                .unwrap_or(std::ptr::null_mut());
        }
    };

    let json = rt.block_on(async move {
        let snap = lists.snapshot();
        let vpn_domains: Vec<String> = snap.vpn.iter().map(|s| s.to_string()).collect();
        let direct_domains: Vec<String> = snap.direct.iter().map(|s| s.to_string()).collect();

        match kotlin_ai_config_to_rust(&cfg_str) {
            Ok(cfg) => match resolve_tail(&cfg, &query_str, &vpn_domains, &direct_domains).await {
                Ok(res) => {
                    let action = match res.verdict.as_str() {
                        "junk" => "direct",
                        _ => "vpn",
                    };
                    let json_val = serde_json::json!({
                        "ok": true,
                        "service": res.service,
                        "verdict": res.verdict,
                        "domains": res.safe_dependencies,
                        "action": action,
                        "safe_dependencies": res.safe_dependencies,
                        "blocked_root_cdns": res.blocked_root_cdns,
                        "reason": res.reason,
                    });
                    json_val.to_string()
                }
                Err(e) => serde_json::json!({"ok": false, "error": e.to_string()}).to_string(),
            },
            Err(e) => serde_json::json!({"ok": false, "error": e.to_string()}).to_string(),
        }
    });

    env.new_string(json)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

fn parse_android_diag_snapshot(diag_str: &str) -> Result<NetworkDiagSnapshot> {
    if let Ok(snap) = serde_json::from_str::<NetworkDiagSnapshot>(diag_str) {
        return Ok(snap);
    }
    let v: serde_json::Value = serde_json::from_str(diag_str).context("parse diagJson JSON")?;
    let state = v.get("state").and_then(|x| x.as_str()).unwrap_or("unknown");
    let ping_ms = v.get("pingMs").and_then(|x| x.as_i64()).unwrap_or(-1);
    let rx_bytes = v.get("rxBytes").and_then(|x| x.as_u64()).unwrap_or(0);
    let tx_bytes = v.get("txBytes").and_then(|x| x.as_u64()).unwrap_or(0);
    let fake_ip = v.get("fakeIpCount").and_then(|x| x.as_u64()).unwrap_or(0);
    let vpn_cnt = v.get("vpnDomains").and_then(|x| x.as_u64()).unwrap_or(0);
    let direct_cnt = v.get("directDomains").and_then(|x| x.as_u64()).unwrap_or(0);
    let auto_cnt = v.get("autoDomains").and_then(|x| x.as_u64()).unwrap_or(0);
    let transport = v
        .get("transport")
        .and_then(|x| x.as_str())
        .unwrap_or("icmp_cgnat")
        .to_string();
    let routing_mode = v
        .get("routingMode")
        .and_then(|x| x.as_str())
        .unwrap_or("electrovelik");
    let raw_logs = v.get("logs").and_then(|x| x.as_str()).unwrap_or("");
    let redacted_logs = DpiTelemetryLog::redact_secrets(raw_logs);
    let summary_header = format!(
        "android state={state} routing={routing_mode} rx={rx_bytes} tx={tx_bytes} fake_ip={fake_ip} domains(vpn={vpn_cnt},direct={direct_cnt},auto={auto_cnt})\n"
    );
    Ok(NetworkDiagSnapshot {
        adapters: vec![AdapterInfo {
            name: "Android VpnService (tun0)".to_string(),
            ip: "10.66.66.x".to_string(),
            gateway: Some("10.66.66.1".to_string()),
            mtu: 1280,
            dns_servers: vec!["10.66.66.254".to_string()],
        }],
        conflicting_tuns: Vec::new(),
        dns_bind: DnsBindInfo {
            port: 53,
            success: state == "connected",
            error: None,
        },
        ping_10_66_66_1: PingInfo {
            rtt_ms: (ping_ms >= 0).then_some(ping_ms as u64),
            success: ping_ms >= 0 && state == "connected",
        },
        transport,
        alt_port: 0,
        log_tail: format!("{summary_header}{redacted_logs}"),
    })
}

#[no_mangle]
pub extern "system" fn Java_ru_zguard_app_ZGuardNative_aiDiagnose(
    mut env: JNIEnv,
    _class: JClass,
    cfg_json: JString,
    diag_json: JString,
) -> jstring {
    let cfg_str: String = match env.get_string(&cfg_json) {
        Ok(s) => s.into(),
        Err(e) => {
            let json = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
            return env
                .new_string(json)
                .map(|s| s.into_raw())
                .unwrap_or(std::ptr::null_mut());
        }
    };
    let diag_str: String = match env.get_string(&diag_json) {
        Ok(s) => s.into(),
        Err(e) => {
            let json = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
            return env
                .new_string(json)
                .map(|s| s.into_raw())
                .unwrap_or(std::ptr::null_mut());
        }
    };

    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            let json = serde_json::json!({"ok": false, "error": e.to_string()}).to_string();
            return env
                .new_string(json)
                .map(|s| s.into_raw())
                .unwrap_or(std::ptr::null_mut());
        }
    };

    let json = rt.block_on(async move {
        let snapshot: NetworkDiagSnapshot = match parse_android_diag_snapshot(&diag_str) {
            Ok(s) => s,
            Err(e) => {
                return serde_json::json!({"ok": false, "error": format!("parse diagJson: {e}")})
                    .to_string();
            }
        };

        match kotlin_ai_config_to_rust(&cfg_str) {
            Ok(cfg) => match diagnose_network(&cfg, &snapshot).await {
                Ok(res) => {
                    let severity = match res.severity.as_str() {
                        "ok" => "low",
                        "warn" => "medium",
                        "error" => "high",
                        other => other,
                    };
                    let json_val = serde_json::json!({
                        "ok": true,
                        "severity": severity,
                        "summary": res.summary,
                        "explanation": res.summary,
                        "root_cause": res.root_cause.unwrap_or_default(),
                        "actions": res.actions,
                    });
                    json_val.to_string()
                }
                Err(e) => serde_json::json!({"ok": false, "error": e.to_string()}).to_string(),
            },
            Err(e) => serde_json::json!({"ok": false, "error": e.to_string()}).to_string(),
        }
    });

    env.new_string(json)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

fn list_dir_from(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        PathBuf::from("/data/local/tmp/zguard_lists")
    } else {
        PathBuf::from(trimmed).join("zguard_lists")
    }
}

fn sync_once_blocking(lists_url: &str, data_dir: &str) -> Result<serde_json::Value> {
    let dir = list_dir_from(data_dir);
    let lists = Arc::new(ListStore::new(&dir)?);
    let logs = Arc::new(LogBuffer::new(32));
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let changed: bool = rt.block_on(async {
        let sync = CloudSync::new(lists_url, &dir, lists.clone(), logs);
        sync.sync_once().await
    })?;

    // Extract subnets from bundle.json if endpoint returned it directly
    let subnets = rt
        .block_on(fetch_bundle_subnets(lists_url))
        .unwrap_or_default();
    if !subnets.is_empty() {
        let _ = std::fs::write(
            dir.join("bundle-subnets.json"),
            serde_json::to_vec(&subnets).unwrap_or_default(),
        );
    }

    let snap = lists.snapshot();
    Ok(serde_json::json!({
        "ok": true,
        "changed": changed,
        "vpn_domains": snap.vpn.len(),
        "direct_domains": snap.direct.len(),
        "smart_domains": snap.smart.len(),
        "auto_domains": snap.auto.len(),
        "subnets": subnets,
    }))
}

async fn fetch_bundle_subnets(lists_url: &str) -> Result<Vec<String>> {
    let base = lists_url.trim().trim_end_matches('/');
    if base.is_empty() {
        return Ok(Vec::new());
    }
    let url = format!("{base}/bundle.json");
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| anyhow!("non-http"))?;
    let (host_port, path) = rest.split_once('/').unwrap_or((rest, ""));
    let path = format!("/{path}");
    let (host, port) = if let Some((h, p)) = host_port.rsplit_once(':') {
        (h, p.parse::<u16>().unwrap_or(80))
    } else {
        (host_port, 80)
    };
    let mut stream = timeout(Duration::from_secs(4), TcpStream::connect((host, port))).await??;
    let resp = timeout(
        Duration::from_secs(5),
        zguard_core::dns::http::request(
            &mut stream,
            "GET",
            &path,
            host_port,
            None,
            Some("application/json"),
            &[],
            4 * 1024 * 1024,
        ),
    )
    .await??;
    if resp.status != 200 {
        return Err(anyhow!("HTTP {}", resp.status));
    }
    let bundle = zguard_proto::CloudBundle::from_json(&resp.body)?;
    Ok(bundle.subnets)
}

fn start_inner(
    tun_fd: i32,
    raw_link: &str,
    ip_hint: &str,
    opts: TunnelOptions,
    autohostlist_enabled: bool,
    protect: ProtectFd,
) -> Result<TunnelHandle> {
    if tun_fd < 0 {
        return Err(anyhow!("invalid tun fd"));
    }
    let fd_valid = unsafe { libc::fcntl(tun_fd, libc::F_GETFD) } != -1;
    if !fd_valid {
        return Err(anyhow!("invalid tun fd: fcntl(F_GETFD) failed"));
    }
    let owned_fd = unsafe { OwnedFd::from_raw_fd(tun_fd) };
    let flags = unsafe { libc::fcntl(owned_fd.as_raw_fd(), libc::F_GETFL) };
    if flags >= 0 {
        unsafe {
            libc::fcntl(
                owned_fd.as_raw_fd(),
                libc::F_SETFL,
                flags | libc::O_NONBLOCK,
            )
        };
    }

    let profile = Profile::decode_link(raw_link).context("decode zguard:// link")?;
    let mode = match opts.transport_override.as_str() {
        "udp_wgobfs" => TransportMode::UdpWgobfs,
        "icmp_cgnat" => TransportMode::IcmpCgnat,
        _ => match profile.transport_kind() {
            Transport::UdpWgobfs => TransportMode::UdpWgobfs,
            Transport::IcmpCgnat => TransportMode::IcmpCgnat,
        },
    };
    let routing_mode = if opts.routing_mode == "full"
        || (opts.routing_mode.is_empty() && profile.routing.mode == "full")
    {
        RoutingMode::Full
    } else {
        RoutingMode::Split
    };
    // Прямой probe-релей имеет смысл только в Split-режиме с включённым автообучением.
    let auto_probe = autohostlist_enabled && routing_mode == RoutingMode::Split;

    let peer_ip: Ipv4Addr = ip_hint
        .trim()
        .parse()
        .ok()
        .or_else(|| profile.endpoint.parse().ok())
        .ok_or_else(|| anyhow!("cannot resolve endpoint '{}'", profile.endpoint))?;
    let peer_addr = SocketAddr::new(peer_ip.into(), profile.port);

    let client_secret = StaticSecret::from(decode_key(&profile.wg.client_priv)?);
    let server_pub = PublicKey::from(decode_key(&profile.wg.server_pub)?);
    let server_ip: Ipv4Addr = profile
        .wg
        .server_ip
        .parse()
        .unwrap_or(Ipv4Addr::new(10, 66, 66, 1));
    let vpn_dns_ip: Ipv4Addr = if !opts.vpn_dns.trim().is_empty() {
        opts.vpn_dns
            .trim()
            .parse()
            .unwrap_or(Ipv4Addr::new(1, 1, 1, 1))
    } else {
        profile
            .routing
            .vpn_dns
            .trim()
            .parse()
            .unwrap_or(Ipv4Addr::new(1, 1, 1, 1))
    };

    let list_dir = list_dir_from(&opts.data_dir);
    let lists = Arc::new(ListStore::new(&list_dir).context("init ListStore")?);
    if let Ok(mut w) = TUNNEL_STORE.write() {
        *w = Some(lists.clone());
    }
    let custom_vpn = Arc::new(DomainSet::from_text(&opts.custom_vpn));
    let custom_direct = Arc::new(DomainSet::from_text(&opts.custom_direct));
    let smart_dns_target = Arc::new(opts.smart_dns.trim().to_string());
    let smart_resolver = SmartResolver::new().ok().map(Arc::new);

    let cached_subnets: Vec<String> = std::fs::read(list_dir.join("bundle-subnets.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let synced_subnets = Arc::new(RwLock::new(cached_subnets));

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .context("tokio runtime")?;

    let logs = Arc::new(LogBuffer::new(300));
    logs.log(format!(
        "[Z-GUARD] старт {peer_addr} ({}) • режим={} • mtu={}",
        if mode == TransportMode::UdpWgobfs {
            "udp_wgobfs"
        } else {
            "icmp_cgnat"
        },
        if routing_mode == RoutingMode::Full {
            "Весь трафик"
        } else {
            "Умная"
        },
        profile.wg.mtu
    ));

    let (stop, mut stop_rx_r) = watch::channel(false);
    let mut stop_rx_w = stop.subscribe();
    let mut stop_rx_p = stop.subscribe();
    let stop_rx_s = stop.subscribe();
    let mut stop_rx_sub = stop.subscribe();
    let stop_rx_probe = stop.subscribe();

    let connected = Arc::new(AtomicBool::new(false));
    let ping_ms = Arc::new(AtomicI64::new(-1));
    let rx_bytes = Arc::new(AtomicU64::new(0));
    let tx_bytes = Arc::new(AtomicU64::new(0));
    let nat = Arc::new(Mutex::new(FakeIpNat::new()));
    let dns_semaphore = Arc::new(Semaphore::new(256));

    let (to_dev_tx, to_dev_rx) = mpsc::channel::<Vec<u8>>(256);
    let (from_dev_tx, mut from_dev_rx) = mpsc::channel::<Vec<u8>>(256);
    let (dns_reply_tx, mut dns_reply_rx) = mpsc::channel::<Vec<u8>>(256);

    let tun_tx = AndroidTunTx { tx: from_dev_tx };
    let tun_rx = AndroidTunRx {
        rx: Arc::new(tokio::sync::Mutex::new(to_dev_rx)),
        mtu: MtuWatcher::new(profile.wg.mtu.clamp(1280, 1420)),
    };

    let mut peer = Peer::new(server_pub)
        .with_endpoint(peer_addr)
        .with_allowed_ip("0.0.0.0/0".parse().context("AllowedIPs")?);
    peer.keepalive = Some(profile.wg.keepalive.max(1));

    let factory = ProtectedObfsFactory::new(
        mode,
        &profile.secret,
        peer_addr,
        protect.clone(),
        profile.obfs_data,
    )?;

    let connected_c = connected.clone();
    let ping_c = ping_ms.clone();
    let rx_c = rx_bytes.clone();
    let tx_c = tx_bytes.clone();
    let logs_c = logs.clone();
    let nat_r = nat.clone();
    let nat_w = nat.clone();
    let lists_r = lists.clone();
    let lists_s = lists.clone();
    let subnets_sub = synced_subnets.clone();
    let lists_url = profile.routing.lists_url.clone();
    let cloud_sync_enabled = opts.cloud_sync;
    let nat_probe = nat.clone();
    let lists_probe = lists.clone();
    let logs_probe = logs.clone();

    let _ = peer;
    let dns_semaphore_tun = dns_semaphore.clone();
    let device = runtime.block_on(async move {
        let current_mode = mode;
        let mut dev = None;
        let failover_enabled = profile.failover;
        let alt_port = profile.alt_port;
        let primary_port = profile.port;

        for attempt in 0..3 {
            let (try_mode, try_port, try_factory) = match attempt {
                0 => (current_mode, primary_port, factory.clone()),
                1 if failover_enabled
                    && alt_port > 0
                    && alt_port != primary_port
                    && current_mode == TransportMode::UdpWgobfs =>
                {
                    let alt_peer = SocketAddr::new(peer_ip.into(), alt_port);
                    let alt_factory = ProtectedObfsFactory::new(
                        TransportMode::UdpWgobfs,
                        &profile.secret,
                        alt_peer,
                        protect.clone(),
                        profile.obfs_data,
                    )?;
                    (TransportMode::UdpWgobfs, alt_port, alt_factory)
                }
                2 if failover_enabled && current_mode == TransportMode::UdpWgobfs => {
                    let icmp_peer = SocketAddr::new(peer_ip.into(), primary_port);
                    let icmp_factory = ProtectedObfsFactory::new(
                        TransportMode::IcmpCgnat,
                        &profile.secret,
                        icmp_peer,
                        protect.clone(),
                        profile.obfs_data,
                    )?;
                    (TransportMode::IcmpCgnat, primary_port, icmp_factory)
                }
                _ => break,
            };

            if attempt > 0 {
                logs_c.log(format!(
                    "[WG] failover attempt {}: mode={:?} port={}",
                    attempt + 1,
                    try_mode,
                    try_port
                ));
            }

            let mut attempt_peer = Peer::new(server_pub)
                .with_endpoint(SocketAddr::new(peer_ip.into(), try_port))
                .with_allowed_ip("0.0.0.0/0".parse()?);
            attempt_peer.keepalive = Some(profile.wg.keepalive.max(1));

            let d = DeviceBuilder::new()
                .with_udp(try_factory)
                .with_private_key(client_secret.clone())
                .with_peer(attempt_peer)
                .with_ip_pair(tun_tx.clone(), tun_rx.clone())
                .build()
                .await
                .context("gotatun build")?;

            let started = Instant::now();
            match timeout(Duration::from_secs(5), d.force_handshake(&server_pub)).await {
                Ok(Ok(())) => {
                    let rtt = started.elapsed().as_millis() as i64;
                    ping_c.store(rtt, Ordering::Relaxed);
                    logs_c.log(format!("[WG] handshake OK on {:?}:{} ({rtt} мс)", try_mode, try_port));
                    dev = Some(d);
                    break;
                }
                Ok(Err(e)) => {
                    let _ = timeout(Duration::from_secs(1), d.stop()).await;
                    logs_c.log(format!("[WG] handshake error on {:?}:{} — {}", try_mode, try_port, e));
                }
                Err(_) => {
                    let _ = timeout(Duration::from_secs(1), d.stop()).await;
                    logs_c.log(format!("[WG] handshake timeout on {:?}:{}", try_mode, try_port));
                }
            }
        }

        let Some(dev) = dev else {
            let err_msg = if mode == TransportMode::UdpWgobfs {
                format!("Тайм-аут UDP handshake ({peer_addr}) — проверьте UDP-порт или переключитесь на ICMP")
            } else {
                format!("Тайм-аут ICMP handshake ({peer_addr}) — проверьте ICMP-доступность")
            };
            return Err(anyhow!(err_msg));
        };

        if cloud_sync_enabled && !lists_url.trim().is_empty() {
            let sync = Arc::new(CloudSync::new(
                lists_url.clone(),
                list_dir.clone(),
                lists_s.clone(),
                logs_c.clone(),
            ));
            tokio::spawn(sync.run(stop_rx_s));

            let list_dir_b = list_dir.clone();
            let logs_b = logs_c.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(3)).await;
                loop {
                    if let Ok(sn) = fetch_bundle_subnets(&lists_url).await {
                        if !sn.is_empty() {
                            let changed = subnets_sub
                                .read()
                                .map(|cur| *cur != sn)
                                .unwrap_or(true);
                            if changed {
                                if let Ok(mut w) = subnets_sub.write() {
                                    *w = sn.clone();
                                }
                                let _ = std::fs::write(
                                    list_dir_b.join("bundle-subnets.json"),
                                    serde_json::to_vec(&sn).unwrap_or_default(),
                                );
                                logs_b.log(format!(
                                    "[CLOUD SYNC] Подгружено подсетей с панели: {}",
                                    sn.len()
                                ));
                            }
                        }
                    }
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_secs(45)) => {}
                        _ = stop_rx_sub.changed() => break,
                    }
                }
            });
        }

        // Прямой probe-релей + автообучение: 198.19.x.x-пакеты уходят в probe.rs,
        // его ответы пишутся в TUN мимо NAT (уже в fake-IP форме).
        let (relay_tx, mut relay_rx) = mpsc::channel::<Vec<u8>>(256);
        let relay: Option<ProbeRelayHandle> = if auto_probe {
            let h = probe::spawn(
                profile.wg.mtu.clamp(1280, 1420),
                true,
                relay_tx.clone(),
                nat_probe,
                lists_probe,
                logs_probe.clone(),
                protect.clone(),
                stop_rx_probe,
            );
            logs_probe.log("[AUTO-DPI] probe-релей запущен (198.19.0.0/16)");
            Some(h)
        } else {
            None
        };

        // SAFETY: owned_fd — единственный владелец TUN fd, не зарегистрирован в другом reactor.
        let tun_async = Arc::new(
            unsafe { AsyncFd::register(owned_fd) }
                .map_err(io::Error::from)
                .context("AsyncFd(tun)")?,
        );
        let tun_r = tun_async.clone();
        let tx_b = tx_c.clone();
        let logs_r = logs_c.clone();
        let relay_h = Arc::new(Mutex::new(relay));
        let relay_send = relay_h
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|h| h.tun_in.clone()));

        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                tokio::select! {
                    _ = stop_rx_r.changed() => break,
                    res = tun_r.readable() => {
                        let Ok(mut guard) = res else { break };
                        let mut drained = 0usize;
                        loop {
                            let r = guard.try_io(|inner| {
                                let fd = inner.get_ref().as_raw_fd();
                                let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
                                if n < 0 { Err(io::Error::last_os_error()) } else { Ok(n as usize) }
                            });
                            match r {
                                Ok(Ok(0)) => return,
                                Ok(Ok(n)) => {
                                    if n == 0 || n > buf.len() {
                                        if drained >= 128 { break; }
                                        continue;
                                    }
                                    drained += 1;
                                    if n >= 20 && (buf[0] >> 4) == 4 {
                                        let ihl = ((buf[0] & 0x0F) as usize) * 4;
                                        let dst = Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19]);
                                        if routing_mode == RoutingMode::Split
                                            && dst == SMART_DNS_LISTEN_IP
                                            && buf[9] == 17
                                            && ihl >= 20
                                            && n >= ihl + 8
                                        {
                                                let dport = u16::from_be_bytes([buf[ihl + 2], buf[ihl + 3]]);
                                                if dport == 53 {
                                                    let src = Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15]);
                                                    let sport = u16::from_be_bytes([buf[ihl], buf[ihl + 1]]);
                                                    let dns_req = buf[ihl + 8..n].to_vec();
                                                    let reply_tx = dns_reply_tx.clone();
                                                    let nat_d = nat_r.clone();
                                                    let lists_d = lists_r.clone();
                                                    let cv = custom_vpn.clone();
                                                    let cd = custom_direct.clone();
                                                    let protect_d = protect.clone();
                                                    let smart_t = smart_dns_target.clone();
                                                    let smart_res = smart_resolver.clone();
                                                    let logs_d = logs_r.clone();
                                                    let relay_d = relay_h.clone();
                                                    let auto_probe_d = auto_probe;
                                                    let sem = dns_semaphore_tun.clone();
                                                    tokio::spawn(async move {
                                                        let _permit = sem.acquire().await.ok();
                                                        if let Some(reply) = handle_dns_query(
                                                            &dns_req,
                                                            src,
                                                            sport,
                                                            vpn_dns_ip,
                                                            &lists_d,
                                                            &cv,
                                                            &cd,
                                                            &smart_t,
                                                            smart_res.as_deref(),
                                                            &nat_d,
                                                            &protect_d,
                                                            &logs_d,
                                                            &relay_d,
                                                            auto_probe_d,
                                                        )
                                                        .await
                                                        {
                                                            let _ = reply_tx.try_send(reply);
                                                        }
                                                    });
                                                if drained >= 128 { break; }
                                                continue;
                                            }
                                        }

                                        let is_active_probe = routing_mode == RoutingMode::Split
                                            && nat_r
                                                .lock()
                                                .map(|m| m.is_active_probe(dst))
                                                .unwrap_or(false);
                                        if is_active_probe {
                                            // Пакет на активный probe-пул 198.19.x.x:
                                            // терминацией занимается userspace-релей из probe.rs.
                                            if let Some(ref tx) = relay_send {
                                                let _ = tx.try_send(buf[..n].to_vec());
                                            }
                                            if drained >= 128 {
                                                break;
                                            }
                                            continue;
                                        }

                                        let mut pkt = buf[..n].to_vec();
                                        if routing_mode == RoutingMode::Split {
                                            let ok = nat_r
                                                .lock()
                                                .map(|mut m| m.rewrite_outbound(&mut pkt))
                                                .unwrap_or(true);
                                            if !ok {
                                                if drained >= 128 { break; }
                                                continue;
                                            }
                                        }
                                        tx_b.fetch_add(n as u64, Ordering::Relaxed);
                                        let _ = to_dev_tx.try_send(pkt);
                                    }
                                    if drained >= 128 {
                                        break;
                                    }
                                }
                                Ok(Err(e)) if e.kind() == io::ErrorKind::WouldBlock => break,
                                Ok(Err(e)) => {
                                    logs_r.log(format!("[TUN] read err: {e}"));
                                    return;
                                }
                                Err(_) => break,
                            }
                        }
                    }
                }
            }
        });

        let rx_b = rx_c.clone();
        let logs_w = logs_c.clone();
        tokio::spawn(async move {
            loop {
                let (mut pkt, from_tun_wg) = tokio::select! {
                    _ = stop_rx_w.changed() => break,
                    p = from_dev_rx.recv() => match p {
                        Some(p) => (p, true),
                        None => break,
                    },
                    d = dns_reply_rx.recv() => match d {
                        Some(d) => (d, false),
                        None => continue,
                    },
                    r = relay_rx.recv() => match r {
                        // Ответы probe-релея пишутся как есть: src уже = 198.19.x.x.
                        Some(p) => (p, false),
                        None => continue,
                    }
                };
                if from_tun_wg {
                    rx_b.fetch_add(pkt.len() as u64, Ordering::Relaxed);
                    if routing_mode == RoutingMode::Split {
                        if let Ok(mut m) = nat_w.lock() {
                            m.rewrite_inbound(&mut pkt);
                        }
                    }
                }
                loop {
                    let Ok(mut guard) = tun_async.writable().await else { return };
                    let r = guard.try_io(|inner| {
                        let fd = inner.get_ref().as_raw_fd();
                        let n = unsafe { libc::write(fd, pkt.as_ptr().cast(), pkt.len()) };
                        if n < 0 { Err(io::Error::last_os_error()) } else { Ok(n as usize) }
                    });
                    match r {
                        Ok(Ok(_)) => break,
                        Ok(Err(e)) if e.kind() == io::ErrorKind::WouldBlock => {}
                        Ok(Err(e)) => {
                            logs_w.log(format!("[TUN] write err: {e}"));
                            return;
                        }
                        Err(_) => {}
                    }
                }
            }
        });

        let ping_out = ping_c.clone();
        let panel = SocketAddr::new(server_ip.into(), 8080);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(5));
            loop {
                tokio::select! {
                    _ = stop_rx_p.changed() => break,
                    _ = ticker.tick() => {
                        let t0 = Instant::now();
                        if let Ok(Ok(_)) = timeout(Duration::from_secs(2), TcpStream::connect(panel)).await {
                            ping_out.store(t0.elapsed().as_millis() as i64, Ordering::Relaxed);
                        }
                    }
                }
            }
        });

        connected_c.store(true, Ordering::Relaxed);
        Ok::<AndroidDevice, anyhow::Error>(dev)
    })?;

    Ok(TunnelHandle {
        runtime: Some(runtime),
        device: Some(device),
        stop,
        connected,
        ping_ms,
        rx_bytes,
        tx_bytes,
        logs,
        lists,
        nat,
        synced_subnets,
    })
}

#[allow(clippy::too_many_arguments)]
async fn handle_dns_query(
    dns_req: &[u8],
    client_ip: Ipv4Addr,
    client_port: u16,
    vpn_dns: Ipv4Addr,
    lists: &ListStore,
    custom_vpn: &DomainSet,
    custom_direct: &DomainSet,
    smart_target: &str,
    smart_resolver: Option<&SmartResolver>,
    nat: &Mutex<FakeIpNat>,
    protect: &ProtectFd,
    _logs: &LogBuffer,
    relay: &Mutex<Option<ProbeRelayHandle>>,
    auto_probe: bool,
) -> Option<Vec<u8>> {
    let q = parse_question(dns_req)?;
    let lsnap = lists.snapshot();

    let is_direct = custom_direct.matches(&q.qname)
        || (!custom_vpn.matches(&q.qname)
            && !lsnap.auto.matches(&q.qname)
            && lsnap.direct.matches(&q.qname));
    let is_vpn = !is_direct
        && (custom_vpn.matches(&q.qname)
            || lsnap.vpn.matches(&q.qname)
            || lsnap.auto.matches(&q.qname));
    let is_smart =
        !is_vpn && !is_direct && !smart_target.is_empty() && lsnap.smart.matches(&q.qname);

    // Неизвестный иностранный домен: отдаём relay-адрес 198.19.x.x, чтобы TLS ClientHello
    // прошёл напрямую и AutoLearn увидел DPI-блок. known-direct/CIS/IP — мимо релей.
    let probe_eligible = auto_probe
        && !is_vpn
        && !is_direct
        && is_auto_eligible(&q.qname, &lsnap, Some(custom_direct));
    if probe_eligible && (q.qtype == 28 || q.qtype == 65) {
        // Probe-релей слушает только IPv4 — гасим AAAA и HTTPS/SVCB.
        return Some(wrap_ipv4_udp(
            SMART_DNS_LISTEN_IP,
            53,
            client_ip,
            client_port,
            &build_empty_noerror(dns_req, q.q_end),
        ));
    }

    let dns_resp = if is_vpn {
        if q.qtype == 28 || q.qtype == 65 {
            // Suppress AAAA and HTTPS/SVCB so Android/Chrome uses IPv4 Fake-IP immediately
            build_empty_noerror(dns_req, q.q_end)
        } else if q.qtype == 1 {
            // Query upstream DNS inside the WireGuard tunnel (vpn_dns/32 is routed via TUN)
            let raw = udp_query(SocketAddr::new(vpn_dns.into(), 53), dns_req, None).await?;
            let ips = extract_a_records(&raw);
            if let Some(&real_ip) = ips.first() {
                let fake_ip = nat.lock().ok()?.alloc_vpn_fake(real_ip, &q.qname);
                build_a_response(dns_req, q.q_end, fake_ip, 30)
            } else {
                raw
            }
        } else {
            udp_query(SocketAddr::new(vpn_dns.into(), 53), dns_req, None).await?
        }
    } else if is_smart {
        if let Some(resolver) = smart_resolver {
            let boot = [
                SocketAddr::from(([77, 88, 8, 8], 53)),
                SocketAddr::from(([8, 8, 8, 8], 53)),
            ];
            match resolver
                .forward_smart(smart_target, dns_req, false, &boot)
                .await
            {
                Ok(r) => r,
                Err(_) => {
                    udp_query(
                        SocketAddr::from(([77, 88, 8, 8], 53)),
                        dns_req,
                        Some(protect),
                    )
                    .await?
                }
            }
        } else {
            udp_query(
                SocketAddr::from(([77, 88, 8, 8], 53)),
                dns_req,
                Some(protect),
            )
            .await?
        }
    } else {
        // Direct: bypass TUN via protected socket.
        let raw = match udp_query(
            SocketAddr::from(([77, 88, 8, 8], 53)),
            dns_req,
            Some(protect),
        )
        .await
        {
            Some(r) => r,
            None => udp_query(SocketAddr::from(([8, 8, 8, 8], 53)), dns_req, Some(protect)).await?,
        };

        // Неизвестный иностранный хост → probe-пул 198.19.x.x: TLS/QUIC идёт через
        // userspace-релей, где AutoLearn ловит DPI-блок и учит домен в autohostlist.
        if probe_eligible && q.qtype == 1 {
            if let Some(&real_ip) = extract_a_records(&raw).first() {
                let alloc = {
                    let mut n = nat.lock().ok()?;
                    n.alloc_probe_fake(real_ip, &q.qname)
                };
                if let Some((fake_ip, evicted)) = alloc {
                    if let Some(h) = relay.lock().ok()?.as_ref() {
                        if let Some(old_fake) = evicted {
                            h.relay.unregister(old_fake);
                        }
                        h.relay.register(fake_ip);
                    }
                    return Some(wrap_ipv4_udp(
                        SMART_DNS_LISTEN_IP,
                        53,
                        client_ip,
                        client_port,
                        &build_a_response(dns_req, q.q_end, fake_ip, 30),
                    ));
                }
            }
        }
        return Some(wrap_ipv4_udp(
            SMART_DNS_LISTEN_IP,
            53,
            client_ip,
            client_port,
            &raw,
        ));
    };

    Some(wrap_ipv4_udp(
        SMART_DNS_LISTEN_IP,
        53,
        client_ip,
        client_port,
        &dns_resp,
    ))
}

async fn udp_query(
    upstream: SocketAddr,
    req: &[u8],
    protect: Option<&ProtectFd>,
) -> Option<Vec<u8>> {
    let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    if let Some(p) = protect {
        if !p(sock.as_raw_fd()) {
            return None;
        }
    }
    sock.send_to(req, upstream).await.ok()?;
    let mut buf = [0u8; 1500];
    let (n, _) = timeout(Duration::from_secs(3), sock.recv_from(&mut buf))
        .await
        .ok()?
        .ok()?;
    Some(buf[..n].to_vec())
}

fn decode_key(b64: &str) -> Result<[u8; 32]> {
    let bytes = STANDARD.decode(b64.trim()).context("base64 key")?;
    bytes
        .try_into()
        .map_err(|_| anyhow!("key must be 32 bytes"))
}
