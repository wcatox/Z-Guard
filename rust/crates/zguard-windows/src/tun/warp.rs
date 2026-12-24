use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use gotatun::device::{Device, DeviceBuilder, Peer};
use gotatun::tun::tun_async_device::TunDevice;
use gotatun::x25519::{PublicKey, StaticSecret};
use tokio::sync::watch;

use zguard_core::warp::{WarpProfile, WarpTransportFactory};
use zguard_core::{is_unsafe_ip, LogBuffer, RoutingMode};

use super::{
    decode_key, detect_lan, is_elevated, read_static_dns_servers, resolve_ipv4,
    resolve_tun_luid_index, set_address, set_mtu, wait_cancelled, wintun_path, RouteCleanupGuard,
    TunnelDevice, WindowsTunnel, TUN_NAME,
};
use crate::routes::WindowsRoutes;

pub(super) type WarpDevice = Device<(WarpTransportFactory, TunDevice, TunDevice)>;

const WARP_MTU: u16 = 1280;

#[allow(clippy::too_many_arguments)]
pub async fn start_warp_tunnel_cancellable(
    profile: &WarpProfile,
    endpoint_host: &str,
    endpoint_port: u16,
    routing: RoutingMode,
    vpn_dns: Ipv4Addr,
    mtu: u16,
    use_reserved: bool,
    logs: Arc<LogBuffer>,
    handshake_timeout: Duration,
    mut cancel: watch::Receiver<bool>,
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
        .address_v4
        .split('/')
        .next()
        .and_then(|v| v.parse::<Ipv4Addr>().ok())
        .unwrap_or(Ipv4Addr::new(172, 16, 0, 2));

    let eff_mtu = if mtu == 0 {
        WARP_MTU
    } else {
        mtu.clamp(1280, 1420)
    };
    let (luid, if_index) = resolve_tun_luid_index(&tun_name)?;
    set_address(luid, if_index, &tun_name, source_ip).context("set Wintun IPv4 address")?;
    set_mtu(luid, if_index, &tun_name, eff_mtu).context("set Wintun MTU")?;

    let (lan_name, lan_gateway, lan_if_index, lan_dns) = detect_lan()?;
    let original_static_dns = read_static_dns_servers(lan_if_index);
    logs.log(format!(
        "[WARP] {tun_name} if={if_index} {source_ip}/32 mtu={eff_mtu} | LAN {lan_name} if={lan_if_index} gw={lan_gateway} dns={}",
        lan_dns.map(|ip| ip.to_string()).unwrap_or_else(|| "none".into()),
    ));

    let peer_ip = tokio::select! {
        res = resolve_ipv4(endpoint_host, endpoint_port) => res?,
        _ = wait_cancelled(&mut cancel) => bail!("подключение отменено"),
    };
    if *cancel.borrow() {
        bail!("подключение отменено");
    }

    let client_secret = StaticSecret::from(decode_key(&profile.private_key)?);
    let server_pub = PublicKey::from(decode_key(&profile.peer_public_key)?);
    let mut peer = Peer::new(server_pub)
        .with_endpoint(SocketAddr::new(peer_ip.into(), endpoint_port))
        .with_allowed_ip("0.0.0.0/0".parse().context("parse AllowedIPs")?);
    peer.keepalive = Some(25);

    let factory = WarpTransportFactory::new(profile.reserved, use_reserved);

    let routes = Arc::new(WindowsRoutes::new(
        if_index,
        lan_if_index,
        lan_gateway,
        logs.clone(),
    ));
    let mut route_guard = RouteCleanupGuard(Some(routes.clone()));

    routes.add_lan(peer_ip, 32, "warp-endpoint");
    if routing == RoutingMode::Full {
        routes.add_tun(Ipv4Addr::new(0, 0, 0, 0), 1, "full-vpn-low");
        routes.add_tun(Ipv4Addr::new(128, 0, 0, 0), 1, "full-vpn-high");
        // Sink IPv6 traffic into the IPv4-only tunnel in Full mode to prevent dual-stack leaks.
        routes.add_tun_v6(Ipv6Addr::UNSPECIFIED, 1, "full-vpn-v6-low");
        routes.add_tun_v6(
            Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0),
            1,
            "full-vpn-v6-high",
        );
    } else if !is_unsafe_ip(peer_ip, vpn_dns) {
        routes.add_tun(vpn_dns, 32, "vpn-dns");
    }

    let device = DeviceBuilder::new()
        .with_udp(factory)
        .with_private_key(client_secret)
        .with_peer(peer)
        .with_ip(tun)
        .build()
        .await
        .context("build WARP device")?;

    let tunnel = WindowsTunnel {
        device: TunnelDevice::Warp(device),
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
        "[WARP] handshake ok, {source_ip}/32 via {endpoint_host}:{endpoint_port}"
    ));
    Ok(tunnel)
}
