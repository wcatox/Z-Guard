//! `zguard-client`: the Linux client runtime.
//!
//! ```text
//! sudo zguard-client --link 'zguard://...' --mode split
//! sudo zguard-client --profile /etc/zguard/profile.json --mode full --router-nat
//! ```

use anyhow::Result;

#[cfg(target_os = "linux")]
mod dpi;
#[cfg(target_os = "linux")]
mod kernel_wg;
#[cfg(target_os = "linux")]
mod routes;
#[cfg(target_os = "linux")]
mod tun;

#[cfg(target_os = "linux")]
mod client {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::Duration;

    use anyhow::{anyhow, bail, Context, Result};
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use gotatun::device::{Device, DeviceBuilder, Peer};
    use gotatun::x25519::{PublicKey, StaticSecret};
    use tokio::sync::watch;
    use tokio::time::timeout;

    use zguard_core::sync::CloudSync;
    use zguard_core::{
        is_unsafe_ip, DnsConfig, DnsMetrics, DnsProxy, ListStore, LogBuffer, ObfsTransportFactory,
        RouteSink, RoutingMode, TransportMode,
    };
    use zguard_proto::{Profile, Transport};

    use crate::dpi;
    use crate::kernel_wg::{KernelWgConfig, KernelWgDevice};
    use crate::routes::{self, LinuxRouteSink};
    use crate::tun;

    type ClientDevice = Device<(ObfsTransportFactory, tun::ClientTunTx, tun::ClientTunRx)>;

    enum ActiveDevice {
        Kernel(KernelWgDevice),
        Userspace(ClientDevice),
    }

    impl ActiveDevice {
        async fn stop(self) {
            match self {
                Self::Kernel(kdev) => kdev.stop().await,
                Self::Userspace(udev) => udev.stop().await,
            }
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum EngineMode {
        Auto,
        Kernel,
        Userspace,
    }

    pub struct Args {
        profile: PathBuf,
        link: Option<String>,
        mode: Option<String>,
        transport: Option<String>,
        engine: EngineMode,
        ifname: String,
        dns_listen: SocketAddr,
        upstream_dns: Option<Ipv4Addr>,
        lists_dir: PathBuf,
        router_nat: bool,
        dpi: bool,
    }

    const DIAG_LOG_PATH: &str = "/tmp/zguard-last.log";

    fn diag_reset() {
        let _ = std::fs::write(DIAG_LOG_PATH, "");
    }

    fn diag_log(msg: &str) {
        use std::io::Write;
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(DIAG_LOG_PATH)
        {
            let _ = writeln!(f, "{msg}");
        }
    }

    pub fn main() -> Result<()> {
        let args = Args::parse()?;
        diag_reset();
        diag_log(&format!(
            "starting zguard-client (engine={:?}, mode={:?}, transport={:?}, ifname={})",
            args.engine, args.mode, args.transport, args.ifname
        ));
        let res = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?
            .block_on(run(args));
        if let Err(ref err) = res {
            diag_log(&format!("[FATAL] {err:#}"));
        }
        res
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
            let msg = format!("warning: no VPS bypass route: {error:#}");
            println!("{msg}");
            diag_log(&msg);
        }
        routes.add(server_ip, 32, "vpn-server");
        routes.add(subnet, 24, "zguard-subnet");
        if routing == RoutingMode::Split {
            if let Ok(app_cfg) =
                zguard_proto::AppConfig::load(args.lists_dir.join("app-config.json"))
            {
                for cidr in &app_cfg.subnets {
                    if let Some(net) = zguard_core::parse_cidr(cidr) {
                        if !is_unsafe_ip(peer_ip, net.addr()) {
                            routes.add(net.addr(), net.prefix_len(), "app-subnet");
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

    async fn run(args: Args) -> Result<()> {
        let logs = Arc::new(LogBuffer::new(500));
        let profile = load_profile(&args)?;
        let requested_mode = select_transport(&args, &profile)?;
        let is_udp_mode = matches!(requested_mode, TransportMode::UdpWgobfs);
        let routing = select_routing(&args, &profile)?;

        let lists = Arc::new(ListStore::new(args.lists_dir.clone()).context("list store")?);

        let client_ip = profile
            .wg
            .address
            .split('/')
            .next()
            .and_then(|value| value.parse::<Ipv4Addr>().ok())
            .unwrap_or(Ipv4Addr::new(10, 66, 66, 2));
        let server_ip = profile
            .wg
            .server_ip
            .parse::<Ipv4Addr>()
            .unwrap_or(Ipv4Addr::new(10, 66, 66, 1));
        let subnet = Ipv4Addr::from(u32::from(client_ip) & 0xffff_ff00);

        let (device, routes, connected_endpoint, connected_mode, engine_label) = if is_udp_mode {
            try_connect_with_failover(&args, &profile, routing, logs.clone()).await?
        } else {
            let mode = requested_mode;
            enable_ping_group_range();
            let peer_ip = resolve_ipv4(&profile.endpoint, profile.port).await?;
            let endpoint = SocketAddr::from((peer_ip, profile.port));
            let (device, routes, engine_label) = build_and_handshake(
                &args,
                &profile,
                mode,
                endpoint,
                routing,
                &client_ip,
                &server_ip,
                &subnet,
                peer_ip,
                logs.clone(),
            )
            .await?;
            (device, routes, endpoint, mode, engine_label)
        };

        let peer_ip = connected_endpoint.ip();
        let peer_ip_v4 = match peer_ip {
            IpAddr::V4(ip) => ip,
            IpAddr::V6(_) => {
                return Err(anyhow!("connected endpoint is IPv6, only IPv4 supported"))
            }
        };
        let dyn_routes: Arc<dyn RouteSink> = routes.clone();

        let banner = format!(
            "{}: {client_ip} -> {connected_endpoint} via {connected_mode:?} ({engine_label}), {routing:?} on {}",
            profile.name, args.ifname
        );
        println!("{banner}");
        diag_log(&banner);
        println!("handshake ok ({client_ip} -> {server_ip})");
        diag_log(&format!("handshake ok ({client_ip} -> {server_ip})"));

        let (stop_tx, stop_rx) = watch::channel(false);
        let proxy = Arc::new(build_dns_proxy(
            &profile,
            lists.clone(),
            peer_ip_v4,
            server_ip,
            dyn_routes.clone(),
            &logs,
            args.upstream_dns,
            routing,
        )?);
        let ip_cache = Some(proxy.ip_cache());
        let serve = proxy.clone();
        let rx = stop_rx.clone();
        let listen = args.dns_listen;
        let dns_task = Some(tokio::spawn(async move {
            let udp = serve.clone().serve_udp(listen, rx.clone());
            let tcp = serve.serve_tcp(listen, rx);
            tokio::select! {
                result = udp => result,
                result = tcp => result,
            }
        }));
        println!("dns proxy listening on {listen}");

        let _dpi_guard = if args.dpi {
            match dpi::start(dpi::LinuxDpiConfig {
                queue_num: dpi::DPI_QUEUE_NUM,
                ifname: args.ifname.clone(),
                vps_ip: peer_ip_v4,
                lists_dir: args.lists_dir.clone(),
                lists: lists.clone(),
                routes: Some(dyn_routes),
                ip_cache,
                logs: logs.clone(),
            }) {
                Ok(guard) => {
                    println!("linux NFQUEUE DPI bypass started (queue 200)");
                    Some(guard)
                }
                Err(error) => {
                    eprintln!("warning: DPI bypass disabled: {error:#}");
                    None
                }
            }
        } else {
            None
        };

        if !profile.routing.lists_url.trim().is_empty() {
            let sync = Arc::new(CloudSync::new(
                profile.routing.lists_url.clone(),
                args.lists_dir.clone(),
                lists,
                logs.clone(),
            ));
            tokio::spawn(async move { sync.run(stop_rx).await });
        }

        let signal = wait_for_signal().await?;
        println!("{signal}: shutting down");
        let _ = stop_tx.send(true);
        if let Some(task) = dns_task {
            let _ = timeout(Duration::from_secs(2), task).await;
        }
        device.stop().await;
        cleanup(&args, routes.as_ref(), routing, peer_ip_v4);
        Ok(())
    }

    async fn try_connect_with_failover(
        args: &Args,
        profile: &Profile,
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
        for attempt in &attempts {
            let attempt_log = match attempt.mode {
                TransportMode::IcmpCgnat => {
                    "[ENGINE] UDP attempts failed -> trying ICMP/CGNAT fallback".to_string()
                }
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

            let connect_fut = async {
                let peer_ip = resolve_ipv4(
                    &endpoint_host,
                    match attempt.mode {
                        TransportMode::IcmpCgnat => 0,
                        TransportMode::UdpWgobfs => attempt.port,
                    },
                )
                .await?;
                let endpoint = SocketAddr::from((
                    peer_ip,
                    match attempt.mode {
                        TransportMode::IcmpCgnat => 0,
                        TransportMode::UdpWgobfs => attempt.port,
                    },
                ));
                let (device, routes, engine_label) = build_and_handshake(
                    args,
                    profile,
                    attempt.mode,
                    endpoint,
                    routing,
                    &profile
                        .wg
                        .address
                        .split('/')
                        .next()
                        .and_then(|v| v.parse::<Ipv4Addr>().ok())
                        .unwrap_or(Ipv4Addr::new(10, 66, 66, 2)),
                    &profile
                        .wg
                        .server_ip
                        .parse::<Ipv4Addr>()
                        .ok()
                        .unwrap_or(Ipv4Addr::new(10, 66, 66, 1)),
                    &Ipv4Addr::from(
                        u32::from(
                            profile
                                .wg
                                .address
                                .split('/')
                                .next()
                                .and_then(|v| v.parse::<Ipv4Addr>().ok())
                                .unwrap_or(Ipv4Addr::new(10, 66, 66, 2)),
                        ) & 0xffff_ff00,
                    ),
                    peer_ip,
                    logs.clone(),
                )
                .await?;
                Ok((device, routes, engine_label, endpoint))
            };

            match timeout(timeout_dur, connect_fut).await {
                Ok(Ok((device, routes, engine_label, endpoint))) => {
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
                    logs.log(success_msg.clone());
                    println!("{success_msg}");
                    return Ok((device, routes, endpoint, attempt.mode, engine_label));
                }
                Ok(Err(error)) => {
                    logs.log(format!("[ENGINE] {} failed: {error:#}", attempt.label));
                    last_error = Some(error);
                }
                Err(_) => {
                    logs.log(format!(
                        "[ENGINE] {} timed out after {:?}",
                        attempt.label, timeout_dur
                    ));
                    last_error = Some(anyhow::anyhow!("handshake timeout after {:?}", timeout_dur));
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
                "Не удалось подключиться через UDP. Попробовано: {tried}. Проверьте UDP-порт {primary_port} на VPS, режим сервера UDP, секрет и firewall."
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
                vps_endpoint: endpoint,
            })
            .await
            {
                Ok(kdev) => {
                    let setup_res = install_routes_and_nat(
                        args, &routes, routing, peer_ip, *server_ip, *subnet,
                    );
                    let hs_res = match setup_res {
                        Ok(()) => kdev.wait_handshake(*server_ip).await,
                        Err(e) => Err(e),
                    };
                    match hs_res {
                        Ok(()) => {
                            engine_label = "kernel";
                            kernel_device = Some(kdev);
                        }
                        Err(err) => {
                            kdev.stop().await;
                            cleanup(args, &routes, routing, peer_ip);
                            if args.engine == EngineMode::Kernel {
                                return Err(err);
                            }
                            let msg = format!(
                                "info: kernel wireguard handshake/setup failed ({err:#}), falling back to userspace gotatun"
                            );
                            println!("{msg}");
                            diag_log(&msg);
                            routes =
                                Arc::new(LinuxRouteSink::new(args.ifname.clone(), logs.clone()));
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
                udev.stop().await;
                cleanup(args, &routes, routing, peer_ip);
                return Err(error);
            }
            if let Err(error) = handshake(&udev, &server_pub_key).await {
                udev.stop().await;
                cleanup(args, &routes, routing, peer_ip);
                return Err(error);
            }
            ActiveDevice::Userspace(udev)
        };

        Ok((device, routes, engine_label.to_string()))
    }

    #[allow(dead_code)]
    async fn build_device_with_obfs(
        profile: &Profile,
        mode: TransportMode,
        endpoint: SocketAddr,
        tun_tx: tun::ClientTunTx,
        tun_rx: tun::ClientTunRx,
        obfs_data: bool,
    ) -> Result<ClientDevice> {
        let client_secret = StaticSecret::from(decode_key(&profile.wg.client_priv)?);
        let server_pub = PublicKey::from(decode_key(&profile.wg.server_pub)?);
        let mut peer = Peer::new(server_pub)
            .with_endpoint(endpoint)
            .with_allowed_ip("0.0.0.0/0".parse().context("parse AllowedIPs")?);
        peer.keepalive = Some(profile.wg.keepalive.max(1));

        let factory = ObfsTransportFactory::new(mode, profile.secret.clone(), endpoint)?
            .with_data_obfs(obfs_data);

        DeviceBuilder::new()
            .with_udp(factory)
            .with_private_key(client_secret)
            .with_peer(peer)
            .with_ip_pair(tun_tx, tun_rx)
            .build()
            .await
            .context("build WireGuard device")
    }

    fn load_profile(args: &Args) -> Result<Profile> {
        if let Some(link) = &args.link {
            let profile = Profile::decode_link(link).map_err(|error| anyhow!("--link: {error}"))?;
            if let Some(parent) = args
                .profile
                .parent()
                .filter(|path| !path.as_os_str().is_empty())
            {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("create {}", parent.display()))?;
            }
            profile
                .save(&args.profile)
                .map_err(|error| anyhow!("save {}: {error}", args.profile.display()))?;
            println!("saved {}", args.profile.display());
            Ok(profile)
        } else {
            Profile::load(&args.profile)
                .map_err(|error| anyhow!("load {}: {error}", args.profile.display()))
        }
    }

    /// The ICMP transport needs an unprivileged ping socket; OpenWrt ships a
    /// restrictive `ping_group_range`, so widen it best-effort when root.
    fn enable_ping_group_range() {
        if unsafe { libc::geteuid() } == 0 {
            let _ = std::fs::write("/proc/sys/net/ipv4/ping_group_range", "0 2147483647\n");
        }
    }

    fn select_transport(args: &Args, profile: &Profile) -> Result<TransportMode> {
        match args.transport.as_deref() {
            Some("udp_wgobfs") => Ok(TransportMode::UdpWgobfs),
            Some("icmp_cgnat") => Ok(TransportMode::IcmpCgnat),
            Some(other) => bail!("unknown transport {other:?} (use udp_wgobfs or icmp_cgnat)"),
            None => match profile.transport_kind() {
                Transport::UdpWgobfs => Ok(TransportMode::UdpWgobfs),
                Transport::IcmpCgnat => Ok(TransportMode::IcmpCgnat),
            },
        }
    }

    fn select_routing(args: &Args, profile: &Profile) -> Result<RoutingMode> {
        match args.mode.as_deref() {
            Some("full") => Ok(RoutingMode::Full),
            Some("split") => Ok(RoutingMode::Split),
            Some(other) => bail!("unknown mode {other:?} (use split or full)"),
            None => Ok(RoutingMode::from_config(&profile.routing.mode)),
        }
    }

    /// Local DNS proxy for both Split and Full routing modes.
    /// In Full mode, suppresses AAAA/HTTPS for VPN domains and uses tun_dns fallback.
    #[allow(clippy::too_many_arguments)]
    fn build_dns_proxy(
        profile: &Profile,
        lists: Arc<ListStore>,
        vps_ip: Ipv4Addr,
        server_ip: Ipv4Addr,
        routes: Arc<dyn RouteSink>,
        logs: &Arc<LogBuffer>,
        upstream_dns: Option<Ipv4Addr>,
        routing: RoutingMode,
    ) -> Result<DnsProxy> {
        let vpn_dns_ip = profile.routing.vpn_dns.trim().parse::<Ipv4Addr>().ok();
        let vpn_dns = if let Some(ip) = vpn_dns_ip {
            SocketAddr::from((ip, 53))
        } else {
            SocketAddr::from((server_ip, 53))
        };
        if let Some(ip) = vpn_dns_ip {
            if !is_unsafe_ip(vps_ip, ip) {
                routes.add_route(ip, 32, "vpn-dns");
            }
        }

        let direct_dns = upstream_dns
            .map(|ip| SocketAddr::from((ip, 53)))
            .unwrap_or_else(system_dns);
        let mut config = DnsConfig::new(vpn_dns, direct_dns, vps_ip);
        config.routing_mode = routing;
        config.tun_dns = Some(SocketAddr::from((server_ip, 53)));
        DnsProxy::new(
            config,
            lists,
            routes,
            logs.clone(),
            Arc::new(DnsMetrics::default()),
        )
    }

    /// First non-loopback IPv4 nameserver from `resolv.conf`, falling back to
    /// the same public resolver the core DNS proxy uses.
    fn system_dns() -> SocketAddr {
        let fallback: SocketAddr = "77.88.8.8:53".parse().expect("static socket addr");
        let Ok(text) = std::fs::read_to_string("/etc/resolv.conf") else {
            return fallback;
        };
        for line in text.lines() {
            let mut fields = line.split_whitespace();
            if fields.next() != Some("nameserver") {
                continue;
            }
            let Some(IpAddr::V4(ip)) = fields.next().and_then(|value| value.parse().ok()) else {
                continue;
            };
            if !ip.is_loopback() && !ip.is_unspecified() {
                return SocketAddr::from((ip, 53));
            }
        }
        fallback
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

        let factory = ObfsTransportFactory::new(mode, profile.secret.clone(), endpoint)?;
        DeviceBuilder::new()
            .with_udp(factory)
            .with_private_key(client_secret)
            .with_peer(peer)
            .with_ip_pair(tun_tx, tun_rx)
            .build()
            .await
            .context("build WireGuard device")
    }

    async fn handshake(device: &ClientDevice, server_pub: &PublicKey) -> Result<()> {
        timeout(Duration::from_secs(15), device.force_handshake(server_pub))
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

    async fn wait_for_signal() -> Result<&'static str> {
        use tokio::signal::unix::{signal, SignalKind};

        let mut interrupt = signal(SignalKind::interrupt()).context("listen for SIGINT")?;
        let mut terminate = signal(SignalKind::terminate()).context("listen for SIGTERM")?;
        tokio::select! {
            _ = interrupt.recv() => Ok("SIGINT"),
            _ = terminate.recv() => Ok("SIGTERM"),
        }
    }

    fn cleanup(args: &Args, routes: &LinuxRouteSink, routing: RoutingMode, endpoint_ip: Ipv4Addr) {
        routes.cleanup();
        if routing == RoutingMode::Full {
            routes::remove_full_routes(&args.ifname);
        }
        let _ = routes::remove_bypass_route(endpoint_ip);
        if args.router_nat {
            routes::teardown_nat(&args.ifname);
        }
        if args.dpi {
            dpi::teardown_dpi_queue(
                dpi::DPI_QUEUE_NUM,
                &args.ifname,
                &dpi::load_strategy(&args.lists_dir),
            );
        }
    }

    impl Args {
        fn parse() -> Result<Self> {
            let mut args = Args {
                profile: PathBuf::from("/etc/zguard/profile.json"),
                link: None,
                mode: None,
                transport: None,
                engine: EngineMode::Auto,
                ifname: "zg0".to_string(),
                dns_listen: "127.0.0.1:5353".parse().expect("static socket addr"),
                upstream_dns: None,
                lists_dir: PathBuf::from("/etc/zguard"),
                router_nat: false,
                dpi: false,
            };

            let mut iterator = std::env::args().skip(1);
            while let Some(arg) = iterator.next() {
                match arg.as_str() {
                    "--profile" => args.profile = PathBuf::from(value(&mut iterator, "--profile")?),
                    "--link" => args.link = Some(value(&mut iterator, "--link")?),
                    "--mode" => args.mode = Some(value(&mut iterator, "--mode")?),
                    "--transport" => {
                        args.transport = Some(value(&mut iterator, "--transport")?);
                    }
                    "--engine" => {
                        args.engine = match value(&mut iterator, "--engine")?.as_str() {
                            "auto" => EngineMode::Auto,
                            "kernel" => EngineMode::Kernel,
                            "userspace" => EngineMode::Userspace,
                            other => bail!("unknown engine {other:?} (use auto|kernel|userspace)"),
                        };
                    }
                    "--ifname" => args.ifname = value(&mut iterator, "--ifname")?,
                    "--dns-listen" => {
                        args.dns_listen = value(&mut iterator, "--dns-listen")?
                            .parse()
                            .context("--dns-listen expects ip:port")?;
                    }
                    "--upstream-dns" => {
                        let raw = value(&mut iterator, "--upstream-dns")?;
                        if !raw.trim().is_empty() {
                            args.upstream_dns = Some(
                                raw.trim()
                                    .parse()
                                    .context("--upstream-dns expects IPv4 address")?,
                            );
                        }
                    }
                    "--lists-dir" => {
                        args.lists_dir = PathBuf::from(value(&mut iterator, "--lists-dir")?)
                    }
                    "--router-nat" => args.router_nat = true,
                    "--dpi" => args.dpi = true,
                    "--help" | "-h" => {
                        println!(
                            "zguard-client [--profile <path> | --link <zguard://...>] \
                             [--mode split|full] [--transport icmp_cgnat|udp_wgobfs] \
                             [--engine auto|kernel|userspace] [--ifname zg0] \
                             [--dns-listen 127.0.0.1:5353] [--lists-dir /etc/zguard] [--router-nat]"
                        );
                        std::process::exit(0);
                    }
                    other => bail!("unknown argument {other:?}"),
                }
            }

            if args.ifname.is_empty() || args.ifname.len() > 15 {
                bail!("--ifname must be 1..=15 characters");
            }
            Ok(args)
        }
    }

    fn value(iterator: &mut impl Iterator<Item = String>, flag: &str) -> Result<String> {
        iterator
            .next()
            .ok_or_else(|| anyhow!("{flag} requires a value"))
    }
}

#[cfg(target_os = "linux")]
fn main() -> Result<()> {
    client::main()
}

#[cfg(not(target_os = "linux"))]
fn main() -> Result<()> {
    anyhow::bail!("zguard-client only runs on Linux")
}
