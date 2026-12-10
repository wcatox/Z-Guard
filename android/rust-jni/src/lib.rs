mod transport;

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use gotatun::device::{Device, DeviceBuilder, Peer};
use gotatun::packet::{Ip, Packet, PacketBufPool};
use gotatun::tun::{IpRecv, IpSend, MtuWatcher};
use gotatun::x25519::{PublicKey, StaticSecret};
use jni::objects::{JClass, JObject, JString, JValue};
use jni::sys::{jint, jlong, jstring};
use jni::JNIEnv;
use serde::Serialize;
use tokio::io::unix::AsyncFd;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio::time::timeout;
use zguard_core::{LogBuffer, TransportMode};
use zguard_proto::{Profile, Transport};

use transport::{ProtectFd, ProtectedObfsFactory};

static LAST_ERROR: OnceLock<Mutex<String>> = OnceLock::new();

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

struct AndroidTunRx {
    rx: mpsc::Receiver<Vec<u8>>,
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

struct TunnelHandle {
    runtime: Option<tokio::runtime::Runtime>,
    device: Option<AndroidDevice>,
    stop: watch::Sender<bool>,
    connected: Arc<AtomicBool>,
    ping_ms: Arc<AtomicI64>,
    rx_bytes: Arc<AtomicU64>,
    tx_bytes: Arc<AtomicU64>,
    logs: Arc<LogBuffer>,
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
    mtu: u16,
}

#[derive(Serialize)]
struct StatusSnapshot {
    connected: bool,
    ping_ms: i64,
    rx_bytes: u64,
    tx_bytes: u64,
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
            return env.new_string(json).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut());
        }
    };
    let out = match Profile::decode_link(&raw) {
        Ok(p) => {
            let addr = p.wg.address.split('/').next().unwrap_or("10.66.66.2").to_string();
            let transport = match p.transport_kind() {
                Transport::UdpWgobfs => "udp_wgobfs",
                Transport::IcmpCgnat => "icmp_cgnat",
            }
            .to_string();
            serde_json::to_string(&ProfileSummary {
                ok: true,
                name: if p.name.is_empty() { "Z-Guard".into() } else { p.name },
                endpoint: p.endpoint,
                port: p.port,
                transport,
                address: addr,
                server_ip: p.wg.server_ip,
                vpn_dns: p.routing.vpn_dns,
                mtu: p.wg.mtu.clamp(1280, 1420),
            })
            .unwrap_or_else(|e| serde_json::json!({"ok": false, "error": e.to_string()}).to_string())
        }
        Err(e) => serde_json::json!({"ok": false, "error": e.to_string()}).to_string(),
    };
    env.new_string(out).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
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

    match start_inner(tun_fd, &raw_link, &ip_hint, protect) {
        Ok(handle) => Box::into_raw(Box::new(handle)) as jlong,
        Err(e) => {
            set_last_error(format!("{e:#}"));
            0
        }
    }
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
            logs: String::new(),
        }
    } else {
        let h = unsafe { &*(handle as *const TunnelHandle) };
        let lines = h.logs.snapshot();
        let start = lines.len().saturating_sub(80);
        StatusSnapshot {
            connected: h.connected.load(Ordering::Relaxed),
            ping_ms: h.ping_ms.load(Ordering::Relaxed),
            rx_bytes: h.rx_bytes.load(Ordering::Relaxed),
            tx_bytes: h.tx_bytes.load(Ordering::Relaxed),
            logs: lines[start..].join("\n"),
        }
    };
    let json = serde_json::to_string(&snap).unwrap_or_default();
    env.new_string(json).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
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

fn start_inner(
    tun_fd: i32,
    raw_link: &str,
    ip_hint: &str,
    protect: ProtectFd,
) -> Result<TunnelHandle> {
    if tun_fd < 0 {
        return Err(anyhow!("invalid tun fd"));
    }
    let owned_fd = unsafe { OwnedFd::from_raw_fd(tun_fd) };
    let flags = unsafe { libc::fcntl(owned_fd.as_raw_fd(), libc::F_GETFL) };
    if flags >= 0 {
        unsafe { libc::fcntl(owned_fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) };
    }

    let profile = Profile::decode_link(raw_link).context("decode zguard:// link")?;
    let mode = match profile.transport_kind() {
        Transport::UdpWgobfs => TransportMode::UdpWgobfs,
        Transport::IcmpCgnat => TransportMode::IcmpCgnat,
    };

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

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .context("tokio runtime")?;

    let logs = Arc::new(LogBuffer::default());
    logs.log(format!(
        "[Z-GUARD] старт {peer_addr} ({}) mtu={}",
        if mode == TransportMode::UdpWgobfs { "udp_wgobfs" } else { "icmp_cgnat" },
        profile.wg.mtu
    ));

    let (stop, mut stop_rx_r) = watch::channel(false);
    let mut stop_rx_w = stop.subscribe();
    let mut stop_rx_p = stop.subscribe();

    let connected = Arc::new(AtomicBool::new(false));
    let ping_ms = Arc::new(AtomicI64::new(-1));
    let rx_bytes = Arc::new(AtomicU64::new(0));
    let tx_bytes = Arc::new(AtomicU64::new(0));

    let (to_dev_tx, to_dev_rx) = mpsc::channel::<Vec<u8>>(256);
    let (from_dev_tx, mut from_dev_rx) = mpsc::channel::<Vec<u8>>(256);
    let tun_tx = AndroidTunTx { tx: from_dev_tx };
    let tun_rx = AndroidTunRx {
        rx: to_dev_rx,
        mtu: MtuWatcher::new(profile.wg.mtu.clamp(1280, 1420)),
    };

    let mut peer = Peer::new(server_pub)
        .with_endpoint(peer_addr)
        .with_allowed_ip("0.0.0.0/0".parse().context("AllowedIPs")?);
    peer.keepalive = Some(profile.wg.keepalive.max(1));

    let factory = ProtectedObfsFactory::new(mode, &profile.secret, peer_addr, protect)?;

    let connected_c = connected.clone();
    let ping_c = ping_ms.clone();
    let rx_c = rx_bytes.clone();
    let tx_c = tx_bytes.clone();
    let logs_c = logs.clone();

    let device = runtime.block_on(async move {
        let dev = DeviceBuilder::new()
            .with_udp(factory)
            .with_private_key(client_secret)
            .with_peer(peer)
            .with_ip_pair(tun_tx, tun_rx)
            .build()
            .await
            .context("gotatun build")?;

        let started = Instant::now();
        match timeout(Duration::from_secs(10), dev.force_handshake(&server_pub)).await {
            Ok(Ok(())) => {
                let rtt = started.elapsed().as_millis() as i64;
                ping_c.store(rtt, Ordering::Relaxed);
                logs_c.log(format!("[WG] handshake OK ({rtt} ms)"));
            }
            Ok(Err(e)) => {
                let _ = timeout(Duration::from_secs(1), dev.stop()).await;
                return Err(anyhow!("handshake error: {e}"));
            }
            Err(_) => {
                let _ = timeout(Duration::from_secs(1), dev.stop()).await;
                return Err(anyhow!("handshake timeout (10s)"));
            }
        }

        #[allow(deprecated)]
        let tun_async = Arc::new(AsyncFd::new(owned_fd).context("AsyncFd(tun)")?);
        let tun_r = tun_async.clone();
        let tx_b = tx_c.clone();
        let logs_r = logs_c.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                tokio::select! {
                    _ = stop_rx_r.changed() => break,
                    res = tun_r.readable() => {
                        let Ok(mut guard) = res else { break };
                        let r = guard.try_io(|inner| {
                            let fd = inner.get_ref().as_raw_fd();
                            let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
                            if n < 0 { Err(io::Error::last_os_error()) } else { Ok(n as usize) }
                        });
                        match r {
                            Ok(Ok(0)) => break,
                            Ok(Ok(n)) => {
                                if n >= 20 && (buf[0] >> 4) == 4 {
                                    tx_b.fetch_add(n as u64, Ordering::Relaxed);
                                    let _ = to_dev_tx.try_send(buf[..n].to_vec());
                                }
                            }
                            Ok(Err(e)) if e.kind() == io::ErrorKind::WouldBlock => {}
                            Ok(Err(e)) => {
                                logs_r.log(format!("[TUN] read err: {e}"));
                                break;
                            }
                            Err(_) => {}
                        }
                    }
                }
            }
        });

        let rx_b = rx_c.clone();
        let logs_w = logs_c.clone();
        tokio::spawn(async move {
            loop {
                let pkt = tokio::select! {
                    _ = stop_rx_w.changed() => break,
                    p = from_dev_rx.recv() => match p {
                        Some(p) => p,
                        None => break,
                    }
                };
                rx_b.fetch_add(pkt.len() as u64, Ordering::Relaxed);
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
    })
}

fn decode_key(b64: &str) -> Result<[u8; 32]> {
    let bytes = STANDARD.decode(b64.trim()).context("base64 key")?;
    bytes
        .try_into()
        .map_err(|_| anyhow!("key must be 32 bytes"))
}