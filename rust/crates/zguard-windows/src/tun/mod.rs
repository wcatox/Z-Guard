//! Wintun TUN + native Windows route/interface setup with netsh/ipconfig fallbacks.

mod adapter;
mod dns;
mod lan;
pub mod warp;

use std::ffi::c_void;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use gotatun::device::{Device, DeviceBuilder, Peer};
use gotatun::tun::tun_async_device::TunDevice;
use gotatun::x25519::{PublicKey, StaticSecret};
use sha2::{Digest, Sha256};
use tokio::time::timeout;

use zguard_core::{is_unsafe_ip, LogBuffer, ObfsTransportFactory, RoutingMode, TransportMode};
use zguard_proto::Profile;

use crate::routes::WindowsRoutes;
use adapter::{resolve_tun_luid_index, set_address, set_mtu};
use dns::read_static_dns_servers;
pub use dns::{flush_dns, restore_dns, restore_dns_or_static, set_dns};
pub use lan::detect_lan;

const WINTUN_SHA256: &str = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce";
const TUN_NAME: &str = "zguard";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const TOKEN_QUERY: u32 = 0x0008;
const TOKEN_ELEVATION_CLASS: u32 = 20;

type ZgDevice = Device<(ObfsTransportFactory, TunDevice, TunDevice)>;

pub(super) enum TunnelDevice {
    Obfs(ZgDevice),
    Warp(warp::WarpDevice),
}

impl TunnelDevice {
    async fn force_handshake(
        &self,
        server_pub: &PublicKey,
    ) -> std::result::Result<(), gotatun::device::Error> {
        match self {
            Self::Obfs(d) => d.force_handshake(server_pub).await,
            Self::Warp(d) => d.force_handshake(server_pub).await,
        }
    }

    async fn stop(self) {
        match self {
            Self::Obfs(d) => d.stop().await,
            Self::Warp(d) => d.stop().await,
        }
    }
}

#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentProcess() -> *mut c_void;
    fn CloseHandle(h_object: *mut c_void) -> i32;
}

#[link(name = "advapi32")]
extern "system" {
    fn OpenProcessToken(ph: *mut c_void, access: u32, th: *mut *mut c_void) -> i32;
    fn GetTokenInformation(
        th: *mut c_void,
        class: u32,
        info: *mut c_void,
        len: u32,
        ret: *mut u32,
    ) -> i32;
}

#[repr(C)]
struct TokenElevation {
    token_is_elevated: u32,
}

struct RouteCleanupGuard(Option<Arc<WindowsRoutes>>);

impl RouteCleanupGuard {
    fn defuse(&mut self) {
        self.0 = None;
    }
}

impl Drop for RouteCleanupGuard {
    fn drop(&mut self) {
        if let Some(routes) = self.0.take() {
            routes.cleanup();
        }
    }
}

pub struct WindowsTunnel {
    device: TunnelDevice,
    pub tun_name: String,
    pub if_index: u32,
    pub lan_name: String,
    pub lan_gateway: Ipv4Addr,
    pub lan_if_index: u32,
    pub lan_dns: Option<Ipv4Addr>,
    pub vps_ip: Ipv4Addr,
    pub original_static_dns: Vec<String>,
    routes: Arc<WindowsRoutes>,
    server_pub: PublicKey,
}

impl WindowsTunnel {
    pub async fn force_handshake(&self) -> Result<()> {
        self.force_handshake_timeout(Duration::from_secs(12)).await
    }

    pub async fn force_handshake_timeout(&self, max_wait: Duration) -> Result<()> {
        timeout(max_wait, self.device.force_handshake(&self.server_pub))
            .await
            .map_err(|_| anyhow!("WireGuard handshake timeout"))?
            .context("WireGuard handshake")
    }

    pub fn routes(&self) -> Arc<WindowsRoutes> {
        self.routes.clone()
    }

    pub async fn stop(self) {
        let Self { device, routes, .. } = self;
        routes.cleanup();
        device.stop().await;
    }
}

pub async fn start_tunnel(
    profile: &Profile,
    mode: TransportMode,
    routing: RoutingMode,
    logs: Arc<LogBuffer>,
) -> Result<WindowsTunnel> {
    start_tunnel_with_port(profile, mode, routing, logs, None).await
}

/// Start tunnel with explicit port override (for failover: primary -> alt_port -> ICMP).
pub async fn start_tunnel_with_port(
    profile: &Profile,
    mode: TransportMode,
    routing: RoutingMode,
    logs: Arc<LogBuffer>,
    port_override: Option<u16>,
) -> Result<WindowsTunnel> {
    start_tunnel_with_options(
        profile,
        mode,
        routing,
        logs,
        port_override,
        Duration::from_secs(12),
    )
    .await
}

/// Start tunnel with explicit port override and bounded handshake timeout so failed
/// failover attempts always clean up Wintun and routes before returning.
async fn wait_cancelled(cancel: &mut tokio::sync::watch::Receiver<bool>) {
    if *cancel.borrow() {
        return;
    }
    while cancel.changed().await.is_ok() {
        if *cancel.borrow() {
            return;
        }
    }
    std::future::pending::<()>().await
}

pub async fn start_tunnel_with_options(
    profile: &Profile,
    mode: TransportMode,
    routing: RoutingMode,
    logs: Arc<LogBuffer>,
    port_override: Option<u16>,
    handshake_timeout: Duration,
) -> Result<WindowsTunnel> {
    let (_cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    start_tunnel_cancellable(
        profile,
        mode,
        routing,
        logs,
        port_override,
        handshake_timeout,
        cancel_rx,
    )
    .await
}

/// Start tunnel with explicit port override, bounded handshake timeout, and cooperative cancellation
/// so `Disconnect`/`Shutdown` always unwinds Wintun and added routes cleanly.
pub async fn start_tunnel_cancellable(
    profile: &Profile,
    mode: TransportMode,
    routing: RoutingMode,
    logs: Arc<LogBuffer>,
    port_override: Option<u16>,
    handshake_timeout: Duration,
    mut cancel: tokio::sync::watch::Receiver<bool>,
) -> Result<WindowsTunnel> {
    if *cancel.borrow() {
        bail!("подключение отменено");
    }
    if !is_elevated()? {
        bail!("Wintun requires administrator privileges");
    }

    let wintun = wintun_path()?;
    let tun = TunDevice::from_name_with_wintun_path(TUN_NAME, &wintun)
        .context("create Wintun adapter")?;
    let tun_name = tun.name().context("get Wintun adapter name")?;

    let source_ip = profile
        .wg
        .address
        .split('/')
        .next()
        .and_then(|v| v.parse::<Ipv4Addr>().ok())
        .unwrap_or(Ipv4Addr::new(10, 66, 66, 2));
    let server_ip = profile
        .wg
        .server_ip
        .parse::<Ipv4Addr>()
        .unwrap_or(Ipv4Addr::new(10, 66, 66, 1));
    let subnet = Ipv4Addr::from(u32::from(source_ip) & 0xffff_ff00);

    let (luid, if_index) = resolve_tun_luid_index(&tun_name)?;
    set_address(luid, if_index, &tun_name, source_ip).context("set Wintun IPv4 address")?;
    set_mtu(luid, if_index, &tun_name, profile.wg.mtu).context("set Wintun MTU")?;

    let (lan_name, lan_gateway, lan_if_index, lan_dns) = detect_lan()?;
    let original_static_dns = read_static_dns_servers(lan_if_index);
    logs.log(format!(
        "[TUN] {tun_name} if={if_index} {source_ip}/32 mtu={} | LAN {lan_name} if={lan_if_index} gw={lan_gateway} dns={}",
        profile.wg.mtu,
        lan_dns.map(|ip| ip.to_string()).unwrap_or_else(|| "none".into()),
    ));

    let port = port_override.unwrap_or(profile.port);
    let peer_ip = tokio::select! {
        res = resolve_ipv4(&profile.endpoint, port) => res?,
        _ = wait_cancelled(&mut cancel) => bail!("подключение отменено"),
    };
    if *cancel.borrow() {
        bail!("подключение отменено");
    }

    // Validate WireGuard keys and transport factory BEFORE touching the Windows routing table.
    let client_secret = StaticSecret::from(decode_key(&profile.wg.client_priv)?);
    let server_pub = PublicKey::from(decode_key(&profile.wg.server_pub)?);
    let mut peer = Peer::new(server_pub)
        .with_endpoint(SocketAddr::new(peer_ip.into(), port))
        .with_allowed_ip("0.0.0.0/0".parse().context("parse AllowedIPs")?);
    peer.keepalive = Some(profile.wg.keepalive.max(1));

    let factory = ObfsTransportFactory::new(
        mode,
        profile.secret.clone(),
        SocketAddr::new(peer_ip.into(), port),
    )?
    .with_data_obfs(profile.obfs_data);

    let routes = Arc::new(WindowsRoutes::new(
        if_index,
        lan_if_index,
        lan_gateway,
        logs.clone(),
    ));
    let mut route_guard = RouteCleanupGuard(Some(routes.clone()));

    routes.add_lan(peer_ip, 32, "vps-endpoint");
    routes.add_tun(subnet, 24, "zguard-subnet");
    if routing == RoutingMode::Full {
        routes.add_tun(Ipv4Addr::new(0, 0, 0, 0), 1, "full-vpn-low");
        routes.add_tun(Ipv4Addr::new(128, 0, 0, 0), 1, "full-vpn-high");
        // Sink IPv6 traffic into the IPv4-only tunnel in Full mode to prevent dual-stack leaks.
        routes.add_tun_v6(std::net::Ipv6Addr::UNSPECIFIED, 1, "full-vpn-v6-low");
        routes.add_tun_v6(
            std::net::Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0),
            1,
            "full-vpn-v6-high",
        );
    } else if let Ok(vpn_dns_ip) = profile.routing.vpn_dns.trim().parse::<Ipv4Addr>() {
        if !is_unsafe_ip(peer_ip, vpn_dns_ip) {
            routes.add_tun(vpn_dns_ip, 32, "vpn-dns");
        }
    }

    let device = DeviceBuilder::new()
        .with_udp(factory)
        .with_private_key(client_secret)
        .with_peer(peer)
        .with_ip(tun)
        .build()
        .await
        .context("build WireGuard device")?;

    let tunnel = WindowsTunnel {
        device: TunnelDevice::Obfs(device),
        tun_name,
        if_index,
        lan_name,
        lan_gateway,
        lan_if_index,
        lan_dns,
        vps_ip: peer_ip,
        original_static_dns,
        routes,
        server_pub,
    };
    // Declared after `tunnel` so on abrupt future drop routes are cleaned before Wintun closes.
    let mut hs_route_guard = RouteCleanupGuard(route_guard.0.take());

    let hs = tokio::select! {
        res = tunnel.force_handshake_timeout(handshake_timeout) => res,
        _ = wait_cancelled(&mut cancel) => Err(anyhow!("подключение отменено")),
    };
    if let Err(error) = hs {
        hs_route_guard.defuse();
        tunnel.stop().await;
        return Err(error);
    }
    hs_route_guard.defuse();
    logs.log(format!(
        "[TUN] handshake ok, {source_ip}/32 via {server_ip}"
    ));
    Ok(tunnel)
}

pub(super) fn system32_exe(rel: &str) -> PathBuf {
    let root = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    root.join("System32").join(rel)
}

async fn resolve_ipv4(host: &str, port: u16) -> Result<Ipv4Addr> {
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Ok(ip);
    }
    let addresses = tokio::net::lookup_host((host, port))
        .await
        .with_context(|| format!("resolve {host}:{port}"))?;
    for address in addresses {
        if let std::net::IpAddr::V4(ip) = address.ip() {
            return Ok(ip);
        }
    }
    bail!("no IPv4 address for {host}:{port}")
}

fn decode_key(value: &str) -> Result<[u8; 32]> {
    let bytes = STANDARD
        .decode(value.trim())
        .context("base64 WireGuard key")?;
    bytes
        .try_into()
        .map_err(|_| anyhow!("WireGuard key must be 32 bytes"))
}

fn wintun_path() -> Result<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(path) = std::env::var_os("ZGUARD_WINTUN_DLL") {
        let path = PathBuf::from(path);
        let meta =
            std::fs::symlink_metadata(&path).with_context(|| format!("stat {}", path.display()))?;
        if !meta.file_type().is_file() {
            bail!(
                "ZGUARD_WINTUN_DLL is not a regular file: {}",
                path.display()
            );
        }
        candidates.push(path);
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("wintun.dll"));
        }
    }
    #[cfg(debug_assertions)]
    candidates.push(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../assets/wintun/wintun.dll"));

    let path = candidates
        .into_iter()
        .find(|p| p.exists())
        .ok_or_else(|| anyhow!("wintun.dll not found (set ZGUARD_WINTUN_DLL)"))?;

    let meta =
        std::fs::symlink_metadata(&path).with_context(|| format!("stat {}", path.display()))?;
    if !meta.file_type().is_file() {
        bail!("wintun.dll is not a regular file: {}", path.display());
    }

    let bytes = std::fs::read(&path).with_context(|| format!("read {}", path.display()))?;
    let digest: String = Sha256::digest(&bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    if digest != WINTUN_SHA256 {
        bail!("wintun.dll checksum mismatch: expected {WINTUN_SHA256}, got {digest}");
    }
    Ok(path)
}

fn is_elevated() -> Result<bool> {
    let mut token: *mut c_void = std::ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0
        || token.is_null()
    {
        return Ok(false);
    }
    let mut elevation = TokenElevation {
        token_is_elevated: 0,
    };
    let mut returned = 0u32;
    let ok = unsafe {
        GetTokenInformation(
            token,
            TOKEN_ELEVATION_CLASS,
            (&mut elevation as *mut TokenElevation).cast(),
            std::mem::size_of::<TokenElevation>() as u32,
            &mut returned,
        )
    };
    unsafe { CloseHandle(token) };
    Ok(ok != 0 && elevation.token_is_elevated != 0)
}

pub(super) fn powershell(script: &str) -> Result<String> {
    let wrapped = format!("[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; {script}");
    run(
        system32_exe(r"WindowsPowerShell\v1.0\powershell.exe"),
        &[
            "-NoProfile".into(),
            "-NonInteractive".into(),
            "-Command".into(),
            wrapped,
        ],
    )
}

pub(super) fn run(program: impl AsRef<Path>, args: &[String]) -> Result<String> {
    use std::os::windows::process::CommandExt;

    let program = program.as_ref();
    let output = Command::new(program)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .with_context(|| format!("run {}", program.display()))?;

    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if !output.status.success() {
        bail!(
            "{} failed ({}): {}{}",
            program.display(),
            output.status,
            stdout,
            if stderr.is_empty() {
                String::new()
            } else {
                format!(" | {stderr}")
            }
        );
    }
    Ok(stdout)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system32_exe_resolves_absolute_path() {
        let p = system32_exe("netsh.exe");
        assert!(p.is_absolute());
        assert!(p.ends_with(Path::new("System32").join("netsh.exe")));
    }
}
