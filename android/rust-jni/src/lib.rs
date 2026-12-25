mod ai_jni;
mod dns;
mod dns_handler;
mod lists_jni;
mod probe;
mod transport;
mod tunnel;
mod warp_jni;
mod warp_noise;

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::Duration;

use jni::objects::{JClass, JObject, JString, JValue};
use jni::sys::{jboolean, jint, jlong, jstring};
use jni::JNIEnv;
use serde::Serialize;
use tokio::sync::watch;
use tokio::time::timeout;
use zguard_core::lists::ListStore;
use zguard_proto::{Profile, Transport};

use transport::ProtectFd;
use tunnel::{start_inner, StatusSnapshot, TunnelHandle, TunnelOptions};

static LAST_ERROR: OnceLock<Mutex<String>> = OnceLock::new();
static LIFECYCLE_GEN: OnceLock<(AtomicU64, watch::Sender<u64>)> = OnceLock::new();

/// ListStore of the live tunnel — auto-list edits from the UI reload the same instance.
pub(crate) static TUNNEL_STORE: RwLock<Option<Arc<ListStore>>> = RwLock::new(None);

fn lifecycle_cell() -> &'static (AtomicU64, watch::Sender<u64>) {
    LIFECYCLE_GEN.get_or_init(|| {
        let (tx, _rx) = watch::channel(0u64);
        (AtomicU64::new(0), tx)
    })
}

pub(crate) fn advance_lifecycle_gen(gen: u64) -> u64 {
    let (atomic, tx) = lifecycle_cell();
    let mut cur = atomic.load(Ordering::Acquire);
    loop {
        if gen <= cur {
            return cur;
        }
        match atomic.compare_exchange_weak(cur, gen, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => {
                // `send` drops the update when no receiver is subscribed yet, leaving the
                // watch value at 0 and causing the next `wait_attempt_cancelled` to fire immediately.
                tx.send_replace(gen);
                return gen;
            }
            Err(actual) => cur = actual,
        }
    }
}

pub(crate) fn current_lifecycle_gen() -> u64 {
    lifecycle_cell().0.load(Ordering::Acquire)
}

pub(crate) fn subscribe_lifecycle_gen() -> watch::Receiver<u64> {
    lifecycle_cell().1.subscribe()
}

pub(crate) fn is_attempt_cancelled(attempt_gen: u64) -> bool {
    attempt_gen != 0 && current_lifecycle_gen() != attempt_gen
}

pub(crate) async fn wait_attempt_cancelled(rx: &mut watch::Receiver<u64>, attempt_gen: u64) {
    if attempt_gen == 0 {
        std::future::pending::<()>().await;
    }
    loop {
        if *rx.borrow_and_update() != attempt_gen {
            return;
        }
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

pub(crate) fn set_last_error(msg: impl Into<String>) {
    let lock = LAST_ERROR.get_or_init(|| Mutex::new(String::new()));
    *lock.lock().unwrap_or_else(|e| e.into_inner()) = msg.into();
}

pub(crate) fn get_last_error() -> String {
    LAST_ERROR
        .get()
        .map(|m| m.lock().unwrap_or_else(|e| e.into_inner()).clone())
        .unwrap_or_default()
}

pub(crate) fn jni_catch<T>(default: T, f: impl FnOnce() -> T) -> T {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(val) => val,
        Err(_) => {
            set_last_error("internal Rust panic in JNI");
            default
        }
    }
}

pub(crate) fn list_dir_from(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        PathBuf::from("/data/local/tmp/zguard_lists")
    } else {
        PathBuf::from(trimmed).join("zguard_lists")
    }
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

#[no_mangle]
pub extern "system" fn Java_ru_zguard_app_ZGuardNative_decodeProfile(
    mut env: JNIEnv,
    _class: JClass,
    link: JString,
) -> jstring {
    jni_catch(std::ptr::null_mut(), move || {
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
        let out = jni_catch(
            serde_json::json!({"ok": false, "error": "internal Rust panic"}).to_string(),
            || match Profile::decode_link(&raw) {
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
            },
        );
        env.new_string(out)
            .map(|s| s.into_raw())
            .unwrap_or(std::ptr::null_mut())
    })
}

#[no_mangle]
pub extern "system" fn Java_ru_zguard_app_ZGuardNative_lastError(
    env: JNIEnv,
    _class: JClass,
) -> jstring {
    jni_catch(std::ptr::null_mut(), move || {
        env.new_string(get_last_error())
            .map(|s| s.into_raw())
            .unwrap_or(std::ptr::null_mut())
    })
}

#[no_mangle]
pub extern "system" fn Java_ru_zguard_app_ZGuardNative_setLifecycleGen(
    _env: JNIEnv,
    _class: JClass,
    next_gen: jlong,
) -> jlong {
    jni_catch(0, move || {
        if next_gen > 0 {
            advance_lifecycle_gen(next_gen as u64) as jlong
        } else {
            current_lifecycle_gen() as jlong
        }
    })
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
    jni_catch(0, move || {
        set_last_error("");
        let close_raw = |fd: jint| {
            if fd >= 0 {
                unsafe {
                    libc::close(fd);
                }
            }
        };
        let raw_link: String = match env.get_string(&link) {
            Ok(s) => s.into(),
            Err(e) => {
                close_raw(tun_fd);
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
                close_raw(tun_fd);
                set_last_error(format!("JavaVM: {e}"));
                return 0;
            }
        };
        let global_svc = match env.new_global_ref(&vpn_service) {
            Ok(r) => Arc::new(r),
            Err(e) => {
                close_raw(tun_fd);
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
    })
}

#[no_mangle]
pub extern "system" fn Java_ru_zguard_app_ZGuardNative_pollState(
    env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jstring {
    jni_catch(std::ptr::null_mut(), move || {
        let json = jni_catch(String::new(), || {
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
                    endpoint: String::new(),
                    noise_mode: String::new(),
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
                let endpoint = h
                    .active_endpoint
                    .read()
                    .map(|v| v.clone())
                    .unwrap_or_default();
                let noise_mode = h.active_noise.read().map(|v| v.clone()).unwrap_or_default();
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
                    endpoint,
                    noise_mode,
                }
            };
            serde_json::to_string(&snap).unwrap_or_default()
        });
        env.new_string(json)
            .map(|s| s.into_raw())
            .unwrap_or(std::ptr::null_mut())
    })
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
    jni_catch((), || {
        let mut boxed = unsafe { Box::from_raw(handle as *mut TunnelHandle) };
        boxed.connected.store(false, Ordering::Relaxed);
        let _ = boxed.stop.send(true);
        if let Ok(mut guard) = TUNNEL_STORE.write() {
            if guard
                .as_ref()
                .is_some_and(|live| Arc::ptr_eq(live, &boxed.lists))
            {
                *guard = None;
            }
        }
        if let (Some(rt), Some(dev)) = (boxed.runtime.take(), boxed.device.take()) {
            rt.block_on(async move {
                let _ = timeout(Duration::from_secs(2), dev.stop()).await;
            });
            rt.shutdown_timeout(Duration::from_secs(1));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn lifecycle_gen_updates_without_prior_subscriber() {
        let base = current_lifecycle_gen() + 100;
        assert_eq!(advance_lifecycle_gen(base), base);
        let mut rx = subscribe_lifecycle_gen();
        assert!(!is_attempt_cancelled(base));
        assert!(
            timeout(
                Duration::from_millis(25),
                wait_attempt_cancelled(&mut rx, base)
            )
            .await
            .is_err(),
            "wait_attempt_cancelled must stay pending for the active generation"
        );
        assert_eq!(advance_lifecycle_gen(base + 1), base + 1);
        assert!(is_attempt_cancelled(base));
        assert!(
            timeout(
                Duration::from_millis(200),
                wait_attempt_cancelled(&mut rx, base)
            )
            .await
            .is_ok(),
            "wait_attempt_cancelled must resolve once a newer generation is sent"
        );
    }
}
