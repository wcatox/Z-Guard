//! Wintun TUN + native Windows route/interface setup with netsh/ipconfig fallbacks.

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
use windows_sys::Win32::Foundation::{ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceAliasToLuid, ConvertInterfaceIndexToLuid, ConvertInterfaceLuidToAlias,
    ConvertInterfaceLuidToIndex, CreateUnicastIpAddressEntry, FreeMibTable, GetBestInterface,
    GetIpForwardTable2, GetIpInterfaceEntry, InitializeIpInterfaceEntry,
    InitializeUnicastIpAddressEntry, SetIpInterfaceEntry, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2,
    MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, IN_ADDR, IN_ADDR_0, SOCKADDR_IN, SOCKADDR_INET,
};

use zguard_core::{is_unsafe_ip, LogBuffer, ObfsTransportFactory, RoutingMode, TransportMode};
use zguard_proto::Profile;

use crate::routes::WindowsRoutes;

const WINTUN_SHA256: &str = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce";
const TUN_NAME: &str = "zguard";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const TOKEN_QUERY: u32 = 0x0008;
const TOKEN_ELEVATION_CLASS: u32 = 20;
const ERROR_BUFFER_OVERFLOW: u32 = 111;

type ZgDevice = Device<(ObfsTransportFactory, TunDevice, TunDevice)>;

#[repr(C)]
struct TokenElevation {
    token_is_elevated: u32,
}

#[repr(C)]
#[allow(dead_code)]
struct IpAddrString {
    next: *mut IpAddrString,
    ip_address: [u8; 16],
    ip_mask: [u8; 16],
    context: u32,
}

#[repr(C)]
#[allow(dead_code)]
struct IpPerAdapterInfo {
    autoconfig_enabled: u32,
    autoconfig_active: u32,
    current_dns_server: *mut IpAddrString,
    dns_server_list: IpAddrString,
}

#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentProcess() -> *mut c_void;
    fn CloseHandle(h_object: *mut c_void) -> i32;
    fn LoadLibraryA(lp_lib_file_name: *const u8) -> *mut c_void;
    fn FreeLibrary(h_lib_module: *mut c_void) -> i32;
    fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const u8) -> *const c_void;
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

#[link(name = "iphlpapi")]
extern "system" {
    fn GetPerAdapterInfo(if_index: u32, info: *mut u8, len: *mut u32) -> u32;
}

pub struct WindowsTunnel {
    device: ZgDevice,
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
        device.stop().await;
        routes.cleanup();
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
pub async fn start_tunnel_with_options(
    profile: &Profile,
    mode: TransportMode,
    routing: RoutingMode,
    logs: Arc<LogBuffer>,
    port_override: Option<u16>,
    handshake_timeout: Duration,
) -> Result<WindowsTunnel> {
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

    let routes = Arc::new(WindowsRoutes::new(
        if_index,
        lan_if_index,
        lan_gateway,
        logs.clone(),
    ));
    let port = port_override.unwrap_or(profile.port);
    let peer_ip = resolve_ipv4(&profile.endpoint, port).await?;

    routes.add_lan(peer_ip, 32, "vps-endpoint");
    routes.add_tun(subnet, 24, "zguard-subnet");
    if routing == RoutingMode::Full {
        routes.add_tun(Ipv4Addr::new(0, 0, 0, 0), 1, "full-vpn-low");
        routes.add_tun(Ipv4Addr::new(128, 0, 0, 0), 1, "full-vpn-high");
    } else if let Ok(vpn_dns_ip) = profile.routing.vpn_dns.trim().parse::<Ipv4Addr>() {
        if !is_unsafe_ip(peer_ip, vpn_dns_ip) {
            routes.add_tun(vpn_dns_ip, 32, "vpn-dns");
        }
    }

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

    let device = match DeviceBuilder::new()
        .with_udp(factory)
        .with_private_key(client_secret)
        .with_peer(peer)
        .with_ip(tun)
        .build()
        .await
    {
        Ok(device) => device,
        Err(error) => {
            routes.cleanup();
            return Err(error).context("build WireGuard device");
        }
    };

    let tunnel = WindowsTunnel {
        device,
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

    if let Err(error) = tunnel.force_handshake_timeout(handshake_timeout).await {
        tunnel.stop().await;
        return Err(error);
    }
    logs.log(format!(
        "[TUN] handshake ok, {source_ip}/32 via {server_ip}"
    ));
    Ok(tunnel)
}

fn validate_dns_ip(dns: &str) -> Result<()> {
    dns.parse::<std::net::IpAddr>()
        .map_err(|_| anyhow!("invalid DNS IP address: {dns}"))?;
    Ok(())
}

pub fn set_dns(interface: &str, dns: &str) -> Result<()> {
    validate_dns_ip(dns)?;
    run(
        "netsh",
        &[
            "interface".into(),
            "ip".into(),
            "set".into(),
            "dns".into(),
            format!("name={interface}"),
            "static".into(),
            dns.into(),
            "primary".into(),
        ],
    )?;
    flush_dns();
    Ok(())
}

pub fn restore_dns(interface: &str) -> Result<()> {
    run(
        "netsh",
        &[
            "interface".into(),
            "ip".into(),
            "set".into(),
            "dns".into(),
            format!("name={interface}"),
            "source=dhcp".into(),
        ],
    )?;
    flush_dns();
    Ok(())
}

/// Restore the user's previous static DNS servers if they had any (excluding 127.0.0.1),
/// otherwise switch back to DHCP.
pub fn restore_dns_or_static(interface: &str, static_dns: &[String]) -> Result<()> {
    let valid: Vec<&str> = static_dns
        .iter()
        .map(String::as_str)
        .filter(|s| {
            s.parse::<Ipv4Addr>()
                .is_ok_and(|ip| !ip.is_loopback() && !ip.is_unspecified())
        })
        .collect();
    if valid.is_empty() {
        return restore_dns(interface);
    }
    set_dns(interface, valid[0])?;
    for (idx, extra) in valid.iter().skip(1).enumerate() {
        let _ = run(
            "netsh",
            &[
                "interface".into(),
                "ip".into(),
                "add".into(),
                "dns".into(),
                format!("name={interface}"),
                (*extra).to_string(),
                format!("index={}", idx + 2),
            ],
        );
    }
    flush_dns();
    Ok(())
}

fn read_static_dns_servers(if_index: u32) -> Vec<String> {
    let script = format!(
        r#"$g = (Get-NetAdapter -InterfaceIndex {if_index} -ErrorAction SilentlyContinue).InterfaceGuid; if ($g) {{ (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$g" -Name NameServer -ErrorAction SilentlyContinue).NameServer }}"#
    );
    let Ok(out) = powershell(&script) else {
        return Vec::new();
    };
    out.split([',', ' ', ';'])
        .map(str::trim)
        .filter(|s| {
            s.parse::<Ipv4Addr>()
                .is_ok_and(|ip| !ip.is_loopback() && !ip.is_unspecified())
        })
        .map(str::to_string)
        .collect()
}

pub fn flush_dns() {
    type DnsFlushFn = unsafe extern "system" fn() -> i32;
    let ok = unsafe {
        let module = LoadLibraryA(c"dnsapi.dll".as_ptr().cast());
        if module.is_null() {
            false
        } else {
            let proc = GetProcAddress(module, c"DnsFlushResolverCache".as_ptr().cast());
            let flushed = if proc.is_null() {
                false
            } else {
                let func: DnsFlushFn = std::mem::transmute(proc);
                func() != 0
            };
            FreeLibrary(module);
            flushed
        }
    };
    if !ok {
        let _ = run("ipconfig", &["/flushdns".into()]);
    }
}

fn resolve_tun_luid_index(interface: &str) -> Result<(NET_LUID_LH, u32)> {
    let wide: Vec<u16> = interface.encode_utf16().chain(Some(0)).collect();
    for _ in 0..20 {
        let mut luid: NET_LUID_LH = unsafe { std::mem::zeroed() };
        if unsafe { ConvertInterfaceAliasToLuid(wide.as_ptr(), &mut luid) } == NO_ERROR {
            let mut if_index = 0u32;
            if unsafe { ConvertInterfaceLuidToIndex(&luid, &mut if_index) } == NO_ERROR
                && if_index != 0
            {
                return Ok((luid, if_index));
            }
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    bail!("could not resolve Wintun interface index for {interface}")
}

fn set_address(luid: NET_LUID_LH, if_index: u32, interface: &str, address: Ipv4Addr) -> Result<()> {
    let mut row: MIB_UNICASTIPADDRESS_ROW = unsafe { std::mem::zeroed() };
    unsafe { InitializeUnicastIpAddressEntry(&mut row) };
    row.InterfaceLuid = luid;
    row.InterfaceIndex = if_index;
    row.Address = sockaddr_v4(address);
    row.OnLinkPrefixLength = 32;
    row.DadState = 4;
    row.ValidLifetime = u32::MAX;
    row.PreferredLifetime = u32::MAX;

    let status = unsafe { CreateUnicastIpAddressEntry(&row) };
    if status == NO_ERROR || status == ERROR_OBJECT_ALREADY_EXISTS {
        return Ok(());
    }
    set_address_netsh(interface, address)
}

fn set_address_netsh(interface: &str, address: Ipv4Addr) -> Result<()> {
    run(
        "netsh",
        &[
            "interface".into(),
            "ip".into(),
            "set".into(),
            "address".into(),
            format!("name={interface}"),
            "static".into(),
            address.to_string(),
            "255.255.255.255".into(),
            "none".into(),
        ],
    )?;
    Ok(())
}

fn set_mtu(luid: NET_LUID_LH, if_index: u32, interface: &str, mtu: u16) -> Result<()> {
    let mut row: MIB_IPINTERFACE_ROW = unsafe { std::mem::zeroed() };
    unsafe { InitializeIpInterfaceEntry(&mut row) };
    row.Family = AF_INET;
    row.InterfaceLuid = luid;
    row.InterfaceIndex = if_index;
    if unsafe { GetIpInterfaceEntry(&mut row) } == NO_ERROR {
        row.SitePrefixLength = 0;
        row.NlMtu = u32::from(mtu);
        if unsafe { SetIpInterfaceEntry(&mut row) } == NO_ERROR {
            return Ok(());
        }
    }
    set_mtu_netsh(interface, mtu)
}

fn set_mtu_netsh(interface: &str, mtu: u16) -> Result<()> {
    run(
        "netsh",
        &[
            "interface".into(),
            "ipv4".into(),
            "set".into(),
            "subinterface".into(),
            interface.into(),
            format!("mtu={mtu}"),
            "store=active".into(),
        ],
    )?;
    Ok(())
}

struct MibTableGuard(*mut MIB_IPFORWARD_TABLE2);

impl Drop for MibTableGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { FreeMibTable(self.0.cast()) };
        }
    }
}

pub fn detect_lan() -> Result<(String, Ipv4Addr, u32, Option<Ipv4Addr>)> {
    if let Ok(info) = detect_lan_native() {
        return Ok(info);
    }
    detect_lan_powershell()
}

fn detect_lan_native() -> Result<(String, Ipv4Addr, u32, Option<Ipv4Addr>)> {
    let mut best_if = 0u32;
    let probe_ip = u32::from_ne_bytes([1, 1, 1, 1]);
    let has_best = unsafe { GetBestInterface(probe_ip, &mut best_if) } == NO_ERROR && best_if != 0;

    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    let status = unsafe { GetIpForwardTable2(AF_INET, &mut table) };
    if status != NO_ERROR || table.is_null() {
        bail!("GetIpForwardTable2 failed: {status}");
    }
    let _guard = MibTableGuard(table);

    let count = unsafe { (*table).NumEntries as usize };
    if count == 0 {
        bail!("empty IPv4 forward table");
    }
    let rows: &[MIB_IPFORWARD_ROW2] =
        unsafe { std::slice::from_raw_parts((*table).Table.as_ptr(), count) };

    let mut best_match: Option<(u32, u32, Ipv4Addr)> = None;
    let mut any_match: Option<(u32, u32, Ipv4Addr)> = None;

    for row in rows {
        if row.DestinationPrefix.PrefixLength != 0 || row.InterfaceIndex == 0 {
            continue;
        }
        if unsafe { row.NextHop.Ipv4.sin_family } != AF_INET {
            continue;
        }
        let gw = Ipv4Addr::from(unsafe { row.NextHop.Ipv4.sin_addr.S_un.S_addr }.to_ne_bytes());
        if gw.is_unspecified() {
            continue;
        }
        let cand = (row.Metric, row.InterfaceIndex, gw);
        if has_best && row.InterfaceIndex == best_if && best_match.is_none_or(|c| cand.0 < c.0) {
            best_match = Some(cand);
        }
        if any_match.is_none_or(|c| cand.0 < c.0) {
            any_match = Some(cand);
        }
    }

    let (_, if_index, gateway) = best_match
        .or(any_match)
        .ok_or_else(|| anyhow!("no default IPv4 route"))?;

    let mut luid: NET_LUID_LH = unsafe { std::mem::zeroed() };
    if unsafe { ConvertInterfaceIndexToLuid(if_index, &mut luid) } != NO_ERROR {
        bail!("ConvertInterfaceIndexToLuid failed for if#{if_index}");
    }
    let mut alias = [0u16; 260];
    if unsafe { ConvertInterfaceLuidToAlias(&luid, alias.as_mut_ptr(), alias.len()) } != NO_ERROR {
        bail!("ConvertInterfaceLuidToAlias failed for if#{if_index}");
    }
    let nul = alias.iter().position(|&c| c == 0).unwrap_or(alias.len());
    let name = String::from_utf16_lossy(&alias[..nul]).trim().to_string();
    if name.is_empty() {
        bail!("empty adapter name for if#{if_index}");
    }
    Ok((name, gateway, if_index, read_adapter_dns(if_index)))
}

fn read_adapter_dns(if_index: u32) -> Option<Ipv4Addr> {
    let mut size: u32 = 2048;
    let mut buf = vec![0u8; size as usize];
    for _ in 0..2 {
        let status = unsafe { GetPerAdapterInfo(if_index, buf.as_mut_ptr(), &mut size) };
        if status == NO_ERROR {
            if (size as usize) < std::mem::size_of::<IpPerAdapterInfo>() {
                return None;
            }
            let info = unsafe { &*(buf.as_ptr() as *const IpPerAdapterInfo) };
            let mut cur: *const IpAddrString = &info.dns_server_list;
            while !cur.is_null() {
                let entry = unsafe { &*cur };
                let end = entry
                    .ip_address
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(entry.ip_address.len());
                if let Ok(s) = std::str::from_utf8(&entry.ip_address[..end]) {
                    if let Ok(ip) = s.trim().parse::<Ipv4Addr>() {
                        if !ip.is_unspecified() && !ip.is_loopback() {
                            return Some(ip);
                        }
                    }
                }
                cur = entry.next;
            }
            return None;
        }
        if status != ERROR_BUFFER_OVERFLOW {
            return None;
        }
        buf.resize(size as usize + 64, 0);
    }
    None
}

fn detect_lan_powershell() -> Result<(String, Ipv4Addr, u32, Option<Ipv4Addr>)> {
    let script = r#"$r = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction Stop | Where-Object { $_.NextHop -ne '0.0.0.0' } | Sort-Object RouteMetric | Select-Object -First 1; if (-not $r) { throw 'no default route' }; $a = Get-NetAdapter -InterfaceIndex $r.ifIndex; $dns = (Get-DnsClientServerAddress -InterfaceIndex $r.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses | Where-Object { $_ -and $_ -ne '127.0.0.1' -and $_ -ne '0.0.0.0' } | Select-Object -First 1; "$($a.Name)|$($r.NextHop)|$($r.ifIndex)|$dns""#;
    let output = powershell(script).context("detect LAN adapter")?;
    let parts: Vec<&str> = output.trim().split('|').collect();
    if parts.len() < 3 {
        bail!("unexpected LAN detection output: {output:?}");
    }
    let gateway: Ipv4Addr = parts[1].parse().context("parse LAN gateway")?;
    let if_index: u32 = parts[2].parse().context("parse LAN interface index")?;
    let lan_dns = parts.get(3).and_then(|s| s.trim().parse::<Ipv4Addr>().ok());
    Ok((parts[0].to_string(), gateway, if_index, lan_dns))
}

fn sockaddr_v4(ip: Ipv4Addr) -> SOCKADDR_INET {
    SOCKADDR_INET {
        Ipv4: SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: 0,
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes(ip.octets()),
                },
            },
            sin_zero: [0; 8],
        },
    }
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

fn powershell(script: &str) -> Result<String> {
    let wrapped = format!("[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; {script}");
    run(
        "powershell",
        &[
            "-NoProfile".into(),
            "-NonInteractive".into(),
            "-Command".into(),
            wrapped,
        ],
    )
}

fn run(program: &str, args: &[String]) -> Result<String> {
    use std::os::windows::process::CommandExt;

    let output = Command::new(program)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .with_context(|| format!("run {program}"))?;

    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if !output.status.success() {
        bail!(
            "{program} failed ({}): {}{}",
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
    fn validate_dns_ip_accepts_valid_ipv4() {
        assert!(validate_dns_ip("1.1.1.1").is_ok());
        assert!(validate_dns_ip("8.8.8.8").is_ok());
        assert!(validate_dns_ip("10.66.66.1").is_ok());
    }

    #[test]
    fn validate_dns_ip_accepts_valid_ipv6() {
        assert!(validate_dns_ip("::1").is_ok());
        assert!(validate_dns_ip("2001:4860:4860::8888").is_ok());
    }

    #[test]
    fn validate_dns_ip_rejects_invalid() {
        assert!(validate_dns_ip("not-an-ip").is_err());
        assert!(validate_dns_ip("256.256.256.256").is_err());
        assert!(validate_dns_ip("").is_err());
        assert!(validate_dns_ip("1.1.1").is_err());
    }
}
