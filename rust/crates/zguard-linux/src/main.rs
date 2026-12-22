//! `zguard-client`: the Linux client runtime.
//!
//! ```text
//! sudo zguard-client --link 'zguard://...' --mode split
//! sudo zguard-client --profile /etc/zguard/profile.json --mode full --router-nat
//! ```

use anyhow::Result;

#[cfg(target_os = "linux")]
mod cli;
#[cfg(target_os = "linux")]
mod connect;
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
    use std::collections::HashSet;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::path::Path;
    use std::sync::Arc;
    use std::time::Duration;

    use anyhow::{anyhow, Context, Result};
    use tokio::sync::watch;
    use tokio::time::timeout;

    use zguard_core::sync::CloudSync;
    use zguard_core::{
        is_unsafe_ip, DnsConfig, DnsMetrics, DnsProxy, ListStore, LogBuffer, RouteSink, RoutingMode,
    };
    use zguard_proto::Profile;

    use crate::cli::{load_profile, select_routing, select_transport, Args};
    use crate::connect::{
        cleanup, diag_log, diag_reset, sync_split_routes, try_connect_with_failover,
    };
    use crate::dpi;
    use crate::routes::LinuxRouteSink;

    pub fn main() -> Result<()> {
        let args = Args::parse()?;
        if args.init_only {
            let _ = load_profile(&args)?;
            return Ok(());
        }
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

    async fn run(args: Args) -> Result<()> {
        let logs = Arc::new(LogBuffer::new(500));
        let profile = load_profile(&args)?;
        let requested_mode = select_transport(&args, &profile)?;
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

        let _ = (client_ip, subnet);
        let (device, routes, connected_endpoint, connected_mode, engine_label) =
            try_connect_with_failover(&args, &profile, requested_mode, routing, logs.clone())
                .await?;

        let peer_ip = connected_endpoint.ip();
        let peer_ip_v4 = match peer_ip {
            IpAddr::V4(ip) => ip,
            IpAddr::V6(_) => {
                routes.cleanup();
                if routing == RoutingMode::Full {
                    crate::routes::remove_full_routes(&args.ifname);
                }
                if args.router_nat {
                    crate::routes::teardown_nat(&args.ifname);
                }
                device.stop().await;
                return Err(anyhow!("connected endpoint is IPv6, only IPv4 supported"));
            }
        };
        let dyn_routes: Arc<dyn RouteSink> = routes.clone();

        let mut active_subnets: HashSet<(Ipv4Addr, u8)> = HashSet::new();
        let mut active_auto_ips: HashSet<Ipv4Addr> = HashSet::new();
        sync_split_routes(
            &args.lists_dir,
            &lists,
            &routes,
            routing,
            peer_ip_v4,
            &mut active_subnets,
            &mut active_auto_ips,
        );

        let banner = format!(
            "{}: {client_ip} -> {connected_endpoint} via {connected_mode:?} ({engine_label}), {routing:?} on {}",
            profile.name, args.ifname
        );
        println!("{banner}");
        diag_log(&banner);
        println!("handshake ok ({client_ip} -> {server_ip})");
        diag_log(&format!("handshake ok ({client_ip} -> {server_ip})"));

        let (stop_tx, stop_rx) = watch::channel(false);
        let proxy = match build_dns_proxy(
            &profile,
            lists.clone(),
            peer_ip_v4,
            server_ip,
            dyn_routes.clone(),
            &logs,
            args.upstream_dns,
            routing,
        ) {
            Ok(proxy) => Arc::new(proxy),
            Err(error) => {
                cleanup(&args, routes.as_ref(), routing, peer_ip_v4);
                device.stop().await;
                return Err(error);
            }
        };
        let listen = args.dns_listen;
        let udp_socket = match DnsProxy::bind_udp(listen).await {
            Ok(socket) => socket,
            Err(error) => {
                cleanup(&args, routes.as_ref(), routing, peer_ip_v4);
                device.stop().await;
                return Err(error).with_context(|| format!("bind local DNS UDP {listen}"));
            }
        };
        let tcp_listener = match DnsProxy::bind_tcp(listen).await {
            Ok(listener) => listener,
            Err(error) => {
                drop(udp_socket);
                cleanup(&args, routes.as_ref(), routing, peer_ip_v4);
                device.stop().await;
                return Err(error).with_context(|| format!("bind local DNS TCP {listen}"));
            }
        };
        let ip_cache = Some(proxy.ip_cache());
        let serve_udp = proxy.clone();
        let serve_tcp = proxy;
        let udp_rx = stop_rx.clone();
        let tcp_rx = stop_rx.clone();
        let udp_logs = logs.clone();
        let tcp_logs = logs.clone();
        let dns_udp_task = tokio::spawn(async move {
            if let Err(error) = serve_udp.serve_udp_socket(udp_socket, udp_rx).await {
                udp_logs.log(format!("[DNS] UDP stopped: {error:#}"));
            }
        });
        let dns_tcp_task = tokio::spawn(async move {
            if let Err(error) = serve_tcp.serve_tcp_listener(tcp_listener, tcp_rx).await {
                tcp_logs.log(format!("[DNS] TCP stopped: {error:#}"));
            }
        });
        println!("dns proxy listening on {listen}");
        diag_log(&format!("dns proxy listening on {listen}"));

        let dpi_guard = if args.dpi {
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

        let lists_for_sighup = lists.clone();
        if !profile.routing.lists_url.trim().is_empty() {
            let sync = Arc::new(CloudSync::new(
                profile.routing.lists_url.clone(),
                args.lists_dir.clone(),
                lists,
                logs.clone(),
            ));
            tokio::spawn(async move { sync.run(stop_rx).await });
        }

        let wait_res = wait_for_shutdown_or_reload(
            &args.lists_dir,
            &lists_for_sighup,
            &routes,
            routing,
            peer_ip_v4,
            &mut active_subnets,
            &mut active_auto_ips,
        )
        .await;
        if let Ok(sig_name) = &wait_res {
            println!("{sig_name}: shutting down");
        }
        let _ = stop_tx.send(true);
        let _ = timeout(Duration::from_secs(2), dns_udp_task).await;
        let _ = timeout(Duration::from_secs(2), dns_tcp_task).await;
        drop(dpi_guard);
        cleanup(&args, routes.as_ref(), routing, peer_ip_v4);
        device.stop().await;
        wait_res.map(|_| ())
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

    async fn wait_for_shutdown_or_reload(
        lists_dir: &Path,
        lists: &Arc<ListStore>,
        routes: &Arc<LinuxRouteSink>,
        routing: RoutingMode,
        peer_ip_v4: Ipv4Addr,
        active_subnets: &mut HashSet<(Ipv4Addr, u8)>,
        active_auto_ips: &mut HashSet<Ipv4Addr>,
    ) -> Result<&'static str> {
        use tokio::signal::unix::{signal, SignalKind};

        let mut interrupt = signal(SignalKind::interrupt()).context("listen for SIGINT")?;
        let mut terminate = signal(SignalKind::terminate()).context("listen for SIGTERM")?;
        let mut hangup = signal(SignalKind::hangup()).ok();
        loop {
            tokio::select! {
                _ = interrupt.recv() => return Ok("SIGINT"),
                _ = terminate.recv() => return Ok("SIGTERM"),
                sig = async {
                    if let Some(ref mut h) = hangup {
                        h.recv().await
                    } else {
                        std::future::pending().await
                    }
                } => {
                    if sig.is_none() {
                        hangup = None;
                        continue;
                    }
                    let snap = lists.reload();
                    sync_split_routes(
                        lists_dir,
                        lists,
                        routes,
                        routing,
                        peer_ip_v4,
                        active_subnets,
                        active_auto_ips,
                    );
                    let msg = format!(
                        "SIGHUP: reloaded lists (vpn={} direct={} smart={} auto={} subnets={})",
                        snap.vpn.len(),
                        snap.direct.len(),
                        snap.smart.len(),
                        snap.auto_count(),
                        active_subnets.len(),
                    );
                    println!("{msg}");
                    diag_log(&msg);
                }
            }
        }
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
