mod dns_server;
mod store;
mod transport;
mod tun_linux;
mod updater;
mod web;
mod wg_engine;

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{anyhow, bail, Context, Result};
use tokio::net::TcpListener;
use tokio::sync::{watch, RwLock};
use zeroize::Zeroize;
use zguard_core::LogBuffer;

use store::{hash_pass, ServerTransportMode, Store};
use updater::{apply_update, check_github, CURRENT_VERSION, DEFAULT_REPO};
use web::{build_router, AppState};
use wg_engine::WgEngine;

struct Cli {
    listen: String,
    data: PathBuf,
    init_only: bool,
    transport: Option<String>,
    port: Option<u16>,
    alt_port: Option<u16>,
    print_links: bool,
    reset_pass: Option<String>,
    reset_pass_stdin: bool,
    update: bool,
    update_source: bool,
    check_update: bool,
    repo: String,
}

fn main() -> Result<()> {
    let cli = parse_cli()?;
    if cli.check_update {
        let info = check_github(&cli.repo)?;
        println!("{}", serde_json::to_string_pretty(&info)?);
        return Ok(());
    }
    if cli.update {
        let msg = apply_update(&cli.repo, cli.update_source)?;
        println!("{msg}");
        return Ok(());
    }

    let web_port = cli
        .listen
        .parse::<SocketAddr>()
        .map(|a| a.port())
        .ok()
        .or_else(|| {
            cli.listen
                .rsplit_once(':')
                .and_then(|(_, p)| p.parse::<u16>().ok())
        })
        .unwrap_or(8080);
    let store = Store::load_or_init(&cli.data, web_port)?;

    if cli.transport.is_some() || cli.port.is_some() || cli.alt_port.is_some() {
        store.write(|cfg| {
            if let Some(tr) = &cli.transport {
                let mode = ServerTransportMode::parse(tr)
                    .ok_or_else(|| anyhow!("unknown transport {tr}"))?;
                cfg.server.transport = mode.as_str().to_string();
            }
            if let Some(p) = cli.port {
                if p > 0 {
                    cfg.server.port = p;
                }
            }
            if let Some(p) = cli.alt_port {
                cfg.server.alt_port = p;
            }
            Ok(())
        })?;
    }

    if cli.reset_pass_stdin || cli.reset_pass.is_some() {
        let mut pass = if cli.reset_pass_stdin {
            let mut line = String::new();
            std::io::stdin()
                .read_line(&mut line)
                .context("read password from stdin")?;
            let trimmed = line.trim_end_matches(['\r', '\n']).to_string();
            line.zeroize();
            trimmed
        } else {
            eprintln!(
                "WARNING: --reset-password exposes the password in process arguments; prefer --reset-password-stdin"
            );
            cli.reset_pass.unwrap_or_default()
        };
        if pass.chars().count() < 10 {
            pass.zeroize();
            bail!("password must be at least 10 characters");
        }
        let hashed = hash_pass(&pass);
        pass.zeroize();
        store.write(|cfg| {
            cfg.admin_pass_hash = hashed;
            store.rotate_session_and_clean_creds(cfg);
            Ok(())
        })?;
        println!("Admin password updated. Session rotated and panel-credentials.txt removed.");
        return Ok(());
    }

    if cli.print_links {
        let cfg = store.snapshot();
        for c in &cfg.clients {
            println!("=== {} ({}) ===", c.name, c.ip);
            println!("ICMP: {}", store.encode_link(&cfg, c, Some("icmp_cgnat")));
            println!("UDP:  {}", store.encode_link(&cfg, c, Some("udp_wgobfs")));
        }
        return Ok(());
    }

    if cli.init_only {
        let cfg = store.snapshot();
        if let Some(first) = cfg.clients.first() {
            println!("=== FIRST CLIENT zguard:// LINK ===");
            println!("{}", store.encode_link(&cfg, first, None));
            println!("===================================");
        }
        return Ok(());
    }

    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(run_server(cli, store))
}

fn parse_dns_upstreams(raw: &[String], subnet: &str, logs: &LogBuffer) -> Vec<SocketAddr> {
    let mut out: Vec<SocketAddr> = raw
        .iter()
        .filter_map(|s| {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return None;
            }
            let addr = trimmed.parse::<SocketAddr>().ok().or_else(|| {
                trimmed
                    .parse::<IpAddr>()
                    .ok()
                    .map(|ip| SocketAddr::new(ip, 53))
            })?;
            if web::validate_dns_upstream_addr(addr, subnet).is_err() {
                logs.log(format!(
                    "[DNS] отклонён небезопасный/некорректный апстрим: {addr}"
                ));
                return None;
            }
            Some(addr)
        })
        .collect();
    if out.is_empty() {
        logs.log(
            "[DNS] нет валидных апстримов в конфиге — откат на 1.1.1.1:53 / 8.8.8.8:53 / 9.9.9.9:53",
        );
        out = vec![
            SocketAddr::from(([1, 1, 1, 1], 53)),
            SocketAddr::from(([8, 8, 8, 8], 53)),
            SocketAddr::from(([9, 9, 9, 9], 53)),
        ];
    }
    out
}

async fn run_server(cli: Cli, store: Arc<Store>) -> Result<()> {
    let addr: SocketAddr = cli
        .listen
        .parse()
        .with_context(|| format!("invalid --listen {}", cli.listen))?;

    let logs = Arc::new(LogBuffer::new(400));
    logs.log(format!(
        "[Z-GUARD SERVER] запуск v{CURRENT_VERSION} (Rust gotatun + Hybrid Obfs)"
    ));

    let cfg = store.snapshot();
    let wg = Arc::new(WgEngine::start(&cfg, store.clone(), logs.clone()).await?);

    let (dns_stop_tx, dns_stop_rx) = watch::channel(false);
    let subnet = cfg.server.subnet.clone();
    let dns_upstreams = Arc::new(RwLock::new(parse_dns_upstreams(
        &cfg.server.dns_upstreams,
        &subnet,
        &logs,
    )));
    let dns_bound = Arc::new(std::sync::atomic::AtomicBool::new(false));
    tokio::spawn(dns_server::spawn(
        subnet,
        logs.clone(),
        dns_stop_rx,
        dns_upstreams.clone(),
        dns_bound.clone(),
    ));

    let listener = match TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(err) => {
            let _ = dns_stop_tx.send(true);
            match Arc::try_unwrap(wg) {
                Ok(wg_owned) => wg_owned.stop().await,
                Err(wg_arc) => wg_arc.stop_shared().await,
            }
            return Err(err).with_context(|| format!("bind panel {addr}"));
        }
    };
    logs.log(format!("[PANEL] веб-панель доступна на http://{addr}"));
    println!("Z-Guard Server v{CURRENT_VERSION} listening on http://{addr}");
    if addr.ip().is_unspecified() {
        let warn = "panel is bound to ALL interfaces (0.0.0.0/::) over plain HTTP with NO TLS; \
                    login credentials and session cookies travel in clear text. Bind to loopback or \
                    the VPN address, or terminate TLS in front of it.";
        eprintln!("WARNING: {warn}");
        logs.log(format!("[PANEL] WARNING: {warn}"));
    }

    let app = build_router(AppState {
        store,
        wg: wg.clone(),
        logs,
        dns_upstreams: dns_upstreams.clone(),
        dns_bound,
        repo: cli.repo.clone(),
    });

    let serve_res = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await;

    let _ = dns_stop_tx.send(true);

    match Arc::try_unwrap(wg) {
        Ok(wg_owned) => wg_owned.stop().await,
        Err(wg_arc) => wg_arc.stop_shared().await,
    }
    serve_res?;
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let ctrl_c = tokio::signal::ctrl_c();
        if let Ok(mut sigterm) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = ctrl_c => {}
                _ = sigterm.recv() => {}
            }
            return;
        }
        let _ = ctrl_c.await;
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn parse_cli() -> Result<Cli> {
    let mut cli = Cli {
        listen: "10.66.66.1:8080".into(),
        data: PathBuf::from("/opt/zguard/panel.json"),
        init_only: false,
        transport: None,
        port: None,
        alt_port: None,
        print_links: false,
        reset_pass: None,
        reset_pass_stdin: false,
        update: false,
        update_source: false,
        check_update: false,
        repo: std::env::var("ZGUARD_REPO").unwrap_or_else(|_| DEFAULT_REPO.to_string()),
    };

    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "update" => cli.update = true,
            "check-update" => cli.check_update = true,
            "--source" => cli.update_source = true,
            "--listen" | "-listen" => {
                cli.listen = it
                    .next()
                    .ok_or_else(|| anyhow!("--listen requires value"))?;
            }
            "--data" | "-data" => {
                cli.data =
                    PathBuf::from(it.next().ok_or_else(|| anyhow!("--data requires value"))?);
            }
            "--init-only" | "-init-only" => cli.init_only = true,
            "--print-links" => cli.print_links = true,
            "--transport" | "-transport" => {
                cli.transport = Some(
                    it.next()
                        .ok_or_else(|| anyhow!("--transport requires value"))?,
                );
            }
            "--port" | "-port" => {
                cli.port = Some(
                    it.next()
                        .ok_or_else(|| anyhow!("--port requires value"))?
                        .parse()?,
                );
            }
            "--alt-port" => {
                cli.alt_port = Some(
                    it.next()
                        .ok_or_else(|| anyhow!("--alt-port requires value"))?
                        .parse()?,
                );
            }
            "--reset-password" => {
                cli.reset_pass = Some(
                    it.next()
                        .ok_or_else(|| anyhow!("--reset-password requires value"))?,
                );
            }
            "--reset-password-stdin" => {
                cli.reset_pass_stdin = true;
            }
            "--repo" => {
                cli.repo = it.next().ok_or_else(|| anyhow!("--repo requires value"))?;
            }
            "--version" | "-V" => {
                println!("zguard-server {CURRENT_VERSION}");
                std::process::exit(0);
            }
            "--help" | "-h" => {
                println!("zguard-server [--listen IP:PORT] [--data PATH] [--init-only] [--print-links] [--reset-password-stdin] [--transport hybrid|icmp_cgnat|udp_wgobfs] [--port N] [--alt-port N] [update [--source]] [check-update]");
                std::process::exit(0);
            }
            other => bail!("unknown flag: {other}"),
        }
    }
    Ok(cli)
}
