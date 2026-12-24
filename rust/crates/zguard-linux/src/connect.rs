use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use gotatun::device::{Device, DeviceBuilder, Peer};
use gotatun::x25519::{PublicKey, StaticSecret};
use tokio::time::timeout;

use zguard_core::warp::{
    candidate_endpoints, parse_warp_endpoint, WarpProfile, WarpTransportFactory,
};
use zguard_core::{
    is_unsafe_ip, ListStore, LogBuffer, ObfsTransportFactory, RoutingMode, TransportMode,
};
use zguard_proto::Profile;

use crate::cli::{Args, EngineMode};
use crate::kernel_wg::{KernelWgConfig, KernelWgDevice};
use crate::routes::{self, LinuxRouteSink};
use crate::tun;

pub type ClientDevice = Device<(ObfsTransportFactory, tun::ClientTunTx, tun::ClientTunRx)>;
pub type WarpDevice = Device<(WarpTransportFactory, tun::ClientTunTx, tun::ClientTunRx)>;

pub enum ActiveDevice {
    Kernel(KernelWgDevice),
    Userspace(ClientDevice),
    Warp(WarpDevice),
}

impl ActiveDevice {
    pub async fn stop(self) {
        match self {
            Self::Kernel(kdev) => kdev.stop().await,
            Self::Userspace(udev) => udev.stop().await,
            Self::Warp(wdev) => wdev.stop().await,
        }
    }
}

fn safe_route_cidr(vps_ip: Ipv4Addr, addr: Ipv4Addr, prefix: u8) -> Option<(Ipv4Addr, u8)> {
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

const DIAG_LOG_DIRS: &[&str] = &["/run/zguard", "/var/run/zguard"];

fn open_diag_log(truncate: bool) -> Option<std::fs::File> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
    let euid = unsafe { libc::geteuid() };
    for dir in DIAG_LOG_DIRS {
        let dir_path = Path::new(dir);
        if !dir_path.exists() {
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true).mode(0o700);
            if builder.create(dir_path).is_err() {
                continue;
            }
        }
        let Ok(meta) = std::fs::symlink_metadata(dir_path) else {
            continue;
        };
        if !meta.file_type().is_dir() || meta.uid() != euid {
            continue;
        }
        if meta.mode() & 0o077 != 0 {
            let _ = std::fs::set_permissions(dir_path, std::fs::Permissions::from_mode(0o700));
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW);
        if truncate {
            opts.truncate(true);
        } else {
            opts.append(true);
        }
        if let Ok(file) = opts.open(dir_path.join("last.log")) {
            return Some(file);
        }
    }
    None
}

pub fn diag_reset() {
    let _ = open_diag_log(true);
}

pub fn diag_log(msg: &str) {
    use std::io::Write;
    if let Some(mut f) = open_diag_log(false) {
        let _ = writeln!(f, "{msg}");
    }
}

pub fn sync_split_routes(
    lists_dir: &Path,
    lists: &ListStore,
    routes: &LinuxRouteSink,
    routing: RoutingMode,
    peer_ip: Ipv4Addr,
    active_subnets: &mut HashSet<(Ipv4Addr, u8)>,
    active_auto_ips: &mut HashSet<Ipv4Addr>,
) {
    if routing != RoutingMode::Split {
        return;
    }
    let cfg_path = lists_dir.join("app-config.json");
    let loaded_subnets = match zguard_proto::AppConfig::load(&cfg_path) {
        Ok(app_cfg) => {
            let mut desired: HashSet<(Ipv4Addr, u8)> = HashSet::new();
            for cidr in &app_cfg.subnets {
                if let Some((network, prefix)) = zguard_core::parse_cidr(cidr)
                    .and_then(|net| safe_route_cidr(peer_ip, net.addr(), net.prefix_len()))
                {
                    desired.insert((network, prefix));
                }
            }
            Some(desired)
        }
        Err(_) => matches!(
            std::fs::metadata(&cfg_path),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound
        )
        .then(HashSet::new),
    };
    if let Some(desired_subnets) = loaded_subnets {
        for &(network, prefix) in active_subnets.difference(&desired_subnets) {
            routes.remove_tracked(network, prefix, "app-subnet");
        }
        for &(network, prefix) in desired_subnets.difference(active_subnets) {
            routes.add(network, prefix, "app-subnet");
        }
        *active_subnets = desired_subnets;
    }

    let desired_auto_ips: HashSet<Ipv4Addr> = lists
        .snapshot()
        .auto_ips
        .iter()
        .copied()
        .filter(|&ip| !is_unsafe_ip(peer_ip, ip))
        .collect();
    for &ip in active_auto_ips.difference(&desired_auto_ips) {
        routes.remove_tracked(ip, 32, "auto-ip");
    }
    for &ip in desired_auto_ips.difference(active_auto_ips) {
        routes.add(ip, 32, "auto-ip");
    }
    *active_auto_ips = desired_auto_ips;
}

fn install_routes_and_nat(
    args: &Args,
    routes: &Arc<LinuxRouteSink>,
    routing: RoutingMode,
    peer_ip: Ipv4Addr,
    server_ip: Ipv4Addr,
    subnet: Ipv4Addr,
) -> Result<()> {
    // The VPS has to stay reachable through the physical gateway, otherwise
    // the tunnel routes would swallow its own datagrams.
    if let Err(error) = routes::add_bypass_route(peer_ip) {
        if routing == RoutingMode::Full {
            return Err(error).context("VPS bypass route required for full-tunnel mode");
        }
        let msg = format!("warning: no VPS bypass route: {error:#}");
        println!("{msg}");
        diag_log(&msg);
    }
    routes.add(server_ip, 32, "vpn-server");
    routes.add(subnet, 24, "zguard-subnet");
    if routing == RoutingMode::Split {
        if let Ok(app_cfg) = zguard_proto::AppConfig::load(args.lists_dir.join("app-config.json")) {
            for cidr in &app_cfg.subnets {
                if let Some(net) = zguard_core::parse_cidr(cidr) {
                    if let Some((network, prefix)) =
                        safe_route_cidr(peer_ip, net.addr(), net.prefix_len())
                    {
                        routes.add(network, prefix, "app-subnet");
                    }
                }
            }
        }
    }
    if routing == RoutingMode::Full {
        routes::add_full_routes(&args.ifname).context("full-tunnel routes")?;
    }
    if args.router_nat {
        routes::setup_nat(&args.ifname).context("firewall masquerade")?;
    }
    Ok(())
}

pub async fn try_connect_with_failover(
    args: &Args,
    profile: &Profile,
    initial_mode: TransportMode,
    routing: RoutingMode,
    logs: Arc<LogBuffer>,
) -> Result<(
    ActiveDevice,
    Arc<LinuxRouteSink>,
    SocketAddr,
    TransportMode,
    String,
)> {
    let primary_port = profile.port;
    let alt_port = profile.alt_port;
    let failover = profile.failover;
    let endpoint_host = profile.endpoint.clone();

    struct Attempt {
        port: u16,
        mode: TransportMode,
        label: &'static str,
    }

    let attempts = {
        let mut attempts = Vec::new();
        match initial_mode {
            TransportMode::UdpWgobfs => {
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
                        port: primary_port,
                        mode: TransportMode::IcmpCgnat,
                        label: "ICMP/CGNAT fallback",
                    });
                }
            }
            TransportMode::IcmpCgnat => {
                attempts.push(Attempt {
                    port: primary_port,
                    mode: TransportMode::IcmpCgnat,
                    label: "primary ICMP/CGNAT",
                });
                if failover {
                    attempts.push(Attempt {
                        port: primary_port,
                        mode: TransportMode::UdpWgobfs,
                        label: "UDP fallback",
                    });
                    if alt_port > 0 && alt_port != primary_port {
                        attempts.push(Attempt {
                            port: alt_port,
                            mode: TransportMode::UdpWgobfs,
                            label: "alt_port UDP fallback",
                        });
                    }
                }
            }
        }
        attempts
    };

    let client_ip = profile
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
    let subnet = Ipv4Addr::from(u32::from(client_ip) & 0xffff_ff00);

    let mut last_error = None;
    for attempt in &attempts {
        let attempt_log = match attempt.mode {
            TransportMode::IcmpCgnat => format!("[ENGINE] trying {}", attempt.label),
            TransportMode::UdpWgobfs => {
                format!("[ENGINE] trying {} port {}", attempt.label, attempt.port)
            }
        };
        logs.log(attempt_log.clone());
        println!("{attempt_log}");

        let timeout_dur = match attempt.mode {
            TransportMode::IcmpCgnat => Duration::from_secs(5),
            TransportMode::UdpWgobfs => Duration::from_millis(4_500),
        };

        if attempt.mode == TransportMode::IcmpCgnat {
            enable_ping_group_range();
        }

        let peer_ip = match timeout(
            Duration::from_secs(3),
            resolve_ipv4(&endpoint_host, attempt.port),
        )
        .await
        {
            Ok(Ok(ip)) => ip,
            Ok(Err(error)) => {
                logs.log(format!(
                    "[ENGINE] {} resolve failed: {error:#}",
                    attempt.label
                ));
                last_error = Some(error);
                continue;
            }
            Err(_) => {
                last_error = Some(anyhow!("DNS resolve timeout for {endpoint_host}"));
                continue;
            }
        };
        let endpoint = SocketAddr::from((peer_ip, attempt.port));

        match build_and_handshake(
            args,
            profile,
            attempt.mode,
            endpoint,
            routing,
            &client_ip,
            &server_ip,
            &subnet,
            peer_ip,
            timeout_dur,
            logs.clone(),
        )
        .await
        {
            Ok((device, routes, engine_label)) => {
                let success_msg = match attempt.mode {
                    TransportMode::IcmpCgnat => {
                        format!("[ENGINE] connected via {}", attempt.label)
                    }
                    TransportMode::UdpWgobfs => {
                        format!(
                            "[ENGINE] connected via {} port {}",
                            attempt.label, attempt.port
                        )
                    }
                };
                logs.log(success_msg.clone());
                println!("{success_msg}");
                return Ok((device, routes, endpoint, attempt.mode, engine_label));
            }
            Err(error) => {
                logs.log(format!("[ENGINE] {} failed: {error:#}", attempt.label));
                last_error = Some(error);
            }
        }
    }

    let tried = attempts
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
            "Не удалось подключиться. Попробовано: {tried}. Проверьте транспорт/порт на VPS, секрет и firewall."
        )
    };
    let error = last_error.unwrap_or_else(|| anyhow::anyhow!("all transport attempts failed"));
    Err(error.context(diagnostic))
}

#[allow(clippy::too_many_arguments)]
async fn build_and_handshake(
    args: &Args,
    profile: &Profile,
    mode: TransportMode,
    endpoint: SocketAddr,
    routing: RoutingMode,
    client_ip: &Ipv4Addr,
    server_ip: &Ipv4Addr,
    subnet: &Ipv4Addr,
    peer_ip: Ipv4Addr,
    handshake_timeout: Duration,
    logs: Arc<LogBuffer>,
) -> Result<(ActiveDevice, Arc<LinuxRouteSink>, String)> {
    let client_priv = decode_key(&profile.wg.client_priv)?;
    let server_pub = decode_key(&profile.wg.server_pub)?;
    let server_pub_key = PublicKey::from(server_pub);

    let mut routes = Arc::new(LinuxRouteSink::new(args.ifname.clone(), logs.clone()));
    let mut engine_label = "userspace";
    let mut kernel_device = None;

    if matches!(args.engine, EngineMode::Auto | EngineMode::Kernel) {
        match KernelWgDevice::start(KernelWgConfig {
            ifname: &args.ifname,
            client_ip: *client_ip,
            mtu: profile.wg.mtu,
            priv_key: client_priv,
            server_pub,
            keepalive: profile.wg.keepalive.max(1),
            mode,
            secret: profile.secret.clone(),
            obfs_data: profile.obfs_data,
            vps_endpoint: endpoint,
        })
        .await
        {
            Ok(kdev) => {
                let setup_res =
                    install_routes_and_nat(args, &routes, routing, peer_ip, *server_ip, *subnet);
                let hs_res = match setup_res {
                    Ok(()) => kdev.wait_handshake(*server_ip, handshake_timeout).await,
                    Err(e) => Err(e),
                };
                match hs_res {
                    Ok(()) => {
                        engine_label = "kernel";
                        kernel_device = Some(kdev);
                    }
                    Err(err) => {
                        cleanup(args, &routes, routing, peer_ip);
                        kdev.stop().await;
                        if args.engine == EngineMode::Kernel {
                            return Err(err);
                        }
                        let msg = format!(
                            "info: kernel wireguard handshake/setup failed ({err:#}), falling back to userspace gotatun"
                        );
                        println!("{msg}");
                        diag_log(&msg);
                        routes = Arc::new(LinuxRouteSink::new(args.ifname.clone(), logs.clone()));
                    }
                }
            }
            Err(err) => {
                if args.engine == EngineMode::Kernel {
                    return Err(err);
                }
                let msg = format!(
                    "info: kernel wireguard unavailable ({err:#}), falling back to userspace gotatun"
                );
                println!("{msg}");
                diag_log(&msg);
            }
        }
    }

    let device = if let Some(kdev) = kernel_device {
        ActiveDevice::Kernel(kdev)
    } else {
        let (tun_tx, tun_rx) =
            tun::open_tun(&args.ifname, &format!("{client_ip}/24"), profile.wg.mtu)?;
        let udev = build_device(profile, mode, endpoint, tun_tx, tun_rx).await?;
        if let Err(error) =
            install_routes_and_nat(args, &routes, routing, peer_ip, *server_ip, *subnet)
        {
            cleanup(args, &routes, routing, peer_ip);
            udev.stop().await;
            return Err(error);
        }
        if let Err(error) = handshake(&udev, &server_pub_key, handshake_timeout).await {
            cleanup(args, &routes, routing, peer_ip);
            udev.stop().await;
            return Err(error);
        }
        ActiveDevice::Userspace(udev)
    };

    Ok((device, routes, engine_label.to_string()))
}

/// The ICMP transport needs an unprivileged ping socket; OpenWrt ships a
/// restrictive `ping_group_range`, so widen it best-effort when root.
fn enable_ping_group_range() {
    if unsafe { libc::geteuid() } == 0 {
        let _ = std::fs::write("/proc/sys/net/ipv4/ping_group_range", "0 2147483647\n");
    }
}

async fn build_device(
    profile: &Profile,
    mode: TransportMode,
    endpoint: SocketAddr,
    tun_tx: tun::ClientTunTx,
    tun_rx: tun::ClientTunRx,
) -> Result<ClientDevice> {
    let client_secret = StaticSecret::from(decode_key(&profile.wg.client_priv)?);
    let server_pub = PublicKey::from(decode_key(&profile.wg.server_pub)?);
    let mut peer = Peer::new(server_pub)
        .with_endpoint(endpoint)
        .with_allowed_ip("0.0.0.0/0".parse().context("parse AllowedIPs")?);
    peer.keepalive = Some(profile.wg.keepalive.max(1));

    let factory = ObfsTransportFactory::new(mode, profile.secret.clone(), endpoint)?
        .with_data_obfs(profile.obfs_data);
    DeviceBuilder::new()
        .with_udp(factory)
        .with_private_key(client_secret)
        .with_peer(peer)
        .with_ip_pair(tun_tx, tun_rx)
        .build()
        .await
        .context("build WireGuard device")
}

async fn handshake(
    device: &ClientDevice,
    server_pub: &PublicKey,
    max_wait: Duration,
) -> Result<()> {
    timeout(max_wait, device.force_handshake(server_pub))
        .await
        .map_err(|_| anyhow!("WireGuard handshake timeout (check secret/transport/VPS)"))?
        .context("WireGuard handshake")?;
    Ok(())
}

fn decode_key(value: &str) -> Result<[u8; 32]> {
    let bytes = STANDARD
        .decode(value.trim())
        .context("base64 WireGuard key")?;
    bytes
        .try_into()
        .map_err(|_| anyhow!("WireGuard key must be 32 bytes"))
}

async fn resolve_ipv4(host: &str, port: u16) -> Result<Ipv4Addr> {
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Ok(ip);
    }
    let mut resolved = tokio::net::lookup_host((host, port))
        .await
        .with_context(|| format!("resolve {host}:{port}"))?;
    resolved
        .find_map(|addr| match addr.ip() {
            IpAddr::V4(ip) => Some(ip),
            IpAddr::V6(_) => None,
        })
        .ok_or_else(|| anyhow!("no IPv4 address for {host}"))
}

pub async fn connect_warp_with_failover(
    args: &Args,
    profile: &WarpProfile,
    endpoint_override: Option<&str>,
    routing: RoutingMode,
    logs: Arc<LogBuffer>,
) -> Result<(ActiveDevice, Arc<LinuxRouteSink>, SocketAddr, Ipv4Addr)> {
    const MAX_ATTEMPTS: usize = 7;
    const HS_TIMEOUT: Duration = Duration::from_millis(3_500);

    let client_ip = profile
        .address_v4
        .split('/')
        .next()
        .and_then(|v| v.parse::<Ipv4Addr>().ok())
        .unwrap_or(Ipv4Addr::new(172, 16, 0, 2));
    let subnet = Ipv4Addr::from(u32::from(client_ip) & 0xffff_ff00);
    let vpn_dns_ip = Ipv4Addr::new(1, 1, 1, 1);
    let eff_mtu = args.warp_mtu.clamp(1280, 1420);
    let use_reserved = !args.warp_no_reserved;

    let client_secret = StaticSecret::from(decode_key(&profile.private_key)?);
    let server_pub = PublicKey::from(decode_key(&profile.peer_public_key)?);

    let candidates: Vec<String> = candidate_endpoints(profile, endpoint_override)
        .into_iter()
        .take(MAX_ATTEMPTS)
        .collect();

    let mut last_error = None;
    for ep in &candidates {
        let (host, port) = match parse_warp_endpoint(ep) {
            Ok(parsed) => parsed,
            Err(err) => {
                last_error = Some(anyhow!("{err}"));
                continue;
            }
        };
        let peer_ip = match timeout(Duration::from_secs(3), resolve_ipv4(&host, port)).await {
            Ok(Ok(ip)) => ip,
            Ok(Err(err)) => {
                logs.log(format!("[WARP] resolve {ep} failed: {err:#}"));
                last_error = Some(err);
                continue;
            }
            Err(_) => {
                last_error = Some(anyhow!("DNS resolve timeout for {host}"));
                continue;
            }
        };
        let endpoint = SocketAddr::from((peer_ip, port));
        let msg = format!("[WARP] trying {host}:{port} ({endpoint}, reserved={use_reserved})");
        logs.log(msg.clone());
        println!("{msg}");

        let routes = Arc::new(LinuxRouteSink::new(args.ifname.clone(), logs.clone()));
        let (tun_tx, tun_rx) = tun::open_tun(&args.ifname, &format!("{client_ip}/32"), eff_mtu)?;

        let mut peer = Peer::new(server_pub)
            .with_endpoint(endpoint)
            .with_allowed_ip("0.0.0.0/0".parse().context("parse AllowedIPs")?);
        peer.keepalive = Some(25);

        let factory = WarpTransportFactory::new(profile.reserved, use_reserved);
        let wdev = match DeviceBuilder::new()
            .with_udp(factory)
            .with_private_key(client_secret.clone())
            .with_peer(peer)
            .with_ip_pair(tun_tx, tun_rx)
            .build()
            .await
        {
            Ok(dev) => dev,
            Err(err) => {
                last_error = Some(anyhow!("build WARP device: {err}"));
                continue;
            }
        };

        if let Err(err) =
            install_routes_and_nat(args, &routes, routing, peer_ip, vpn_dns_ip, subnet)
        {
            cleanup(args, &routes, routing, peer_ip);
            wdev.stop().await;
            last_error = Some(err);
            continue;
        }

        match timeout(HS_TIMEOUT, wdev.force_handshake(&server_pub)).await {
            Ok(Ok(())) => {
                let ok_msg = format!("[WARP] connected via {ep} (mtu={eff_mtu})");
                logs.log(ok_msg.clone());
                println!("{ok_msg}");
                return Ok((ActiveDevice::Warp(wdev), routes, endpoint, client_ip));
            }
            Ok(Err(err)) => {
                cleanup(args, &routes, routing, peer_ip);
                wdev.stop().await;
                logs.log(format!("[WARP] {ep} handshake error: {err}"));
                last_error = Some(anyhow!("WARP handshake error: {err}"));
            }
            Err(_) => {
                cleanup(args, &routes, routing, peer_ip);
                wdev.stop().await;
                logs.log(format!("[WARP] {ep} handshake timeout"));
                last_error = Some(anyhow!("WARP handshake timeout on {ep}"));
            }
        }
    }

    let tried = candidates.join(", ");
    let err = last_error.unwrap_or_else(|| anyhow!("all WARP endpoints failed"));
    Err(err.context(format!(
        "Не удалось подключиться к Cloudflare WARP. Попробовано: {tried}."
    )))
}

pub fn cleanup(args: &Args, routes: &LinuxRouteSink, routing: RoutingMode, endpoint_ip: Ipv4Addr) {
    routes.cleanup();
    if routing == RoutingMode::Full {
        routes::remove_full_routes(&args.ifname);
    }
    let _ = routes::remove_bypass_route(endpoint_ip);
    if args.router_nat {
        routes::teardown_nat(&args.ifname);
    }
}
