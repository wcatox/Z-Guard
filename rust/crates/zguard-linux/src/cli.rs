use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;

use anyhow::{anyhow, bail, Context, Result};
use zguard_core::{RoutingMode, TransportMode};
use zguard_proto::{Profile, Transport};

use crate::dpi;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineMode {
    Auto,
    Kernel,
    Userspace,
}

pub struct Args {
    pub profile: PathBuf,
    pub link: Option<String>,
    pub mode: Option<String>,
    pub transport: Option<String>,
    pub engine: EngineMode,
    pub ifname: String,
    pub dns_listen: SocketAddr,
    pub upstream_dns: Option<Ipv4Addr>,
    pub lists_dir: PathBuf,
    pub router_nat: bool,
    pub dpi: bool,
    pub init_only: bool,
}

pub fn load_profile(args: &Args) -> Result<Profile> {
    if let Some(link) = &args.link {
        let profile = Profile::decode_link(link).map_err(|error| anyhow!("--link: {error}"))?;
        if let Some(parent) = args
            .profile
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
        {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create {}", parent.display()))?;
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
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

pub fn select_transport(args: &Args, profile: &Profile) -> Result<TransportMode> {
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

pub fn select_routing(args: &Args, profile: &Profile) -> Result<RoutingMode> {
    match args.mode.as_deref() {
        Some("full") => Ok(RoutingMode::Full),
        Some("split") => Ok(RoutingMode::Split),
        Some(other) => bail!("unknown mode {other:?} (use split or full)"),
        None => Ok(RoutingMode::from_config(&profile.routing.mode)),
    }
}

impl Args {
    pub fn parse() -> Result<Self> {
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
            init_only: false,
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
                "--init-only" => args.init_only = true,
                "--help" | "-h" => {
                    println!(
                        "zguard-client [--profile <path> | --link <zguard://...> | env ZGUARD_LINK] [--init-only] \
                         [--mode split|full] [--transport icmp_cgnat|udp_wgobfs] \
                         [--engine auto|kernel|userspace] [--ifname zg0] \
                         [--dns-listen 127.0.0.1:5353] [--upstream-dns <ipv4>] \
                         [--lists-dir /etc/zguard] [--router-nat] [--dpi]"
                    );
                    std::process::exit(0);
                }
                other => bail!("unknown argument {other:?}"),
            }
        }

        if args.link.is_none() {
            if let Ok(env_link) = std::env::var("ZGUARD_LINK") {
                let trimmed = env_link.trim();
                if !trimmed.is_empty() {
                    args.link = Some(trimmed.to_string());
                }
            }
        }

        if !dpi::is_valid_ifname(&args.ifname) {
            bail!("--ifname must be 1..=15 chars [A-Za-z0-9_.-] and not start with '-'");
        }
        Ok(args)
    }
}

fn value(iterator: &mut impl Iterator<Item = String>, flag: &str) -> Result<String> {
    iterator
        .next()
        .ok_or_else(|| anyhow!("{flag} requires a value"))
}
