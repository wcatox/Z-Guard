use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use zguard_core::warp::WarpProfile;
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
    pub warp: bool,
    pub warp_profile: PathBuf,
    pub warp_endpoint: Option<String>,
    pub warp_scan: bool,
    pub warp_mtu: u16,
    pub warp_no_reserved: bool,
    pub smart_dns: Option<String>,
}

pub fn load_warp_profile(path: &Path) -> Result<Option<WarpProfile>> {
    if !path.exists() {
        return Ok(None);
    }
    let raw = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let profile: WarpProfile =
        serde_json::from_str(&raw).with_context(|| format!("parse {}", path.display()))?;
    Ok(Some(profile))
}

pub fn save_warp_profile(path: &Path, profile: &WarpProfile) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
        let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
    }
    let json = serde_json::to_vec_pretty(profile).context("serialize WARP profile")?;
    let tmp = path.with_extension("json.tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .with_context(|| format!("create {}", tmp.display()))?;
    f.write_all(&json)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, path)
        .with_context(|| format!("rename {} -> {}", tmp.display(), path.display()))?;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    Ok(())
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
            warp: false,
            warp_profile: PathBuf::from("/etc/zguard/warp-profile.json"),
            warp_endpoint: None,
            warp_scan: false,
            warp_mtu: 1280,
            warp_no_reserved: false,
            smart_dns: None,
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
                "--warp" => args.warp = true,
                "--warp-profile" => {
                    args.warp_profile = PathBuf::from(value(&mut iterator, "--warp-profile")?);
                }
                "--warp-endpoint" => {
                    let raw = value(&mut iterator, "--warp-endpoint")?;
                    let trimmed = raw.trim();
                    if !trimmed.is_empty() {
                        args.warp_endpoint = Some(trimmed.to_string());
                    }
                }
                "--warp-scan" => args.warp_scan = true,
                "--warp-mtu" => {
                    let raw = value(&mut iterator, "--warp-mtu")?;
                    let mtu: u16 = raw
                        .trim()
                        .parse()
                        .context("--warp-mtu expects integer 1280..=1420")?;
                    args.warp_mtu = mtu.clamp(1280, 1420);
                }
                "--warp-no-reserved" => args.warp_no_reserved = true,
                "--smart-dns" => {
                    let raw = value(&mut iterator, "--smart-dns")?;
                    let trimmed = raw.trim();
                    if !trimmed.is_empty() {
                        args.smart_dns = Some(trimmed.to_string());
                    }
                }
                "--help" | "-h" => {
                    println!(
                        "zguard-client [--profile <path> | --link <zguard://...> | env ZGUARD_LINK] [--init-only] \
                         [--mode split|full] [--transport icmp_cgnat|udp_wgobfs] \
                         [--engine auto|kernel|userspace] [--ifname zg0] \
                         [--dns-listen 127.0.0.1:5353] [--upstream-dns <ipv4>] \
                         [--smart-dns <host|url>] [--lists-dir /etc/zguard] [--router-nat] [--dpi] \
                         [--warp] [--warp-profile /etc/zguard/warp-profile.json] \
                         [--warp-endpoint <host:port>] [--warp-scan] \
                         [--warp-mtu 1280..1420] [--warp-no-reserved]"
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
