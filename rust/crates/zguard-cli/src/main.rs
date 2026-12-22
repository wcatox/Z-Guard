//! Headless tunnel probe.
//!
//! This binary exercises the real gotatun + `wgobfs` + `udp2icmp:cgnat` path
//! without installing a TUN driver. It injects an ICMP echo into an in-memory
//! TUN channel and prints the round-trip time of the reply from `10.66.66.1`.
//!
//! ```text
//! cargo run -p zguard-cli -- --profile ..\bin\profile.json --count 4
//! ```

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
#[cfg(windows)]
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use gotatun::device::{DeviceBuilder, Peer};
use gotatun::x25519::{PublicKey, StaticSecret};
use tokio::time::timeout;

#[cfg(windows)]
use zguard_core::LogBuffer;
use zguard_core::{tun_channel, ObfsTransportFactory, TransportMode};
use zguard_proto::{checksum, Profile};

struct Args {
    profile: PathBuf,
    transport: Option<String>,
    count: u16,
    timeout: Duration,
    tun: bool,
    dpi: bool,
    seconds: u64,
    lists_dir: PathBuf,
}

fn main() -> Result<()> {
    let args = parse_args()?;
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(run(args))
}

async fn run(args: Args) -> Result<()> {
    let profile =
        Profile::load(&args.profile).with_context(|| format!("load {}", args.profile.display()))?;

    #[cfg(windows)]
    if args.tun {
        return run_tun(args, profile).await;
    }
    #[cfg(windows)]
    if args.dpi {
        return run_dpi(args, profile).await;
    }
    #[cfg(not(windows))]
    if args.tun || args.dpi {
        bail!("--tun and --dpi are only implemented on Windows");
    }

    let mode = select_mode(&args, &profile)?;

    let mut resolved = tokio::net::lookup_host((profile.endpoint.as_str(), profile.port))
        .await
        .with_context(|| format!("resolve {}:{}", profile.endpoint, profile.port))?;
    let peer_addr: SocketAddr = resolved
        .find(|addr| addr.is_ipv4())
        .ok_or_else(|| anyhow!("no IPv4 address for {}:{}", profile.endpoint, profile.port))?;

    let client_secret = StaticSecret::from(decode_key(&profile.wg.client_priv)?);
    let server_pub = PublicKey::from(decode_key(&profile.wg.server_pub)?);

    let source_ip = profile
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

    let mut peer = Peer::new(server_pub)
        .with_endpoint(peer_addr)
        .with_allowed_ip("0.0.0.0/0".parse().context("parse AllowedIPs")?);
    peer.keepalive = Some(profile.wg.keepalive.max(1));

    let factory = ObfsTransportFactory::new(mode, profile.secret.clone(), peer_addr)?
        .with_data_obfs(profile.obfs_data);
    let (mut host, tun_tx, tun_rx) = tun_channel(64, profile.wg.mtu);

    println!(
        "connecting {} -> {peer_addr} via {mode:?} (wg {source_ip} -> {server_ip}, mtu {})",
        profile.name, profile.wg.mtu
    );

    let device = DeviceBuilder::new()
        .with_udp(factory)
        .with_private_key(client_secret)
        .with_peer(peer)
        .with_ip_pair(tun_tx, tun_rx)
        .build()
        .await
        .context("build WireGuard device")?;

    timeout(Duration::from_secs(12), device.force_handshake(&server_pub))
        .await
        .map_err(|_| anyhow!("WireGuard handshake timeout (check secret/transport/VPS)"))?
        .context("WireGuard handshake")?;
    println!("handshake ok");

    let id = (std::process::id() & 0xffff) as u16;
    let mut answered = 0u16;

    for seq in 1..=args.count {
        let packet = build_icmp_echo(source_ip, server_ip, id, seq);
        let started = Instant::now();
        host.send_ip(&packet).await.context("inject ICMP packet")?;

        let deadline = Instant::now() + args.timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                println!("ping seq={seq}: timeout");
                break;
            }
            match timeout(remaining, host.recv_ip()).await {
                Ok(Ok(reply)) => {
                    if let Some(reply_seq) = parse_icmp_reply(&reply) {
                        if reply_seq == seq {
                            answered += 1;
                            println!(
                                "ping seq={seq}: reply {} bytes, {:.1} ms",
                                reply.len(),
                                started.elapsed().as_secs_f64() * 1000.0
                            );
                            break;
                        }
                    }
                }
                Ok(Err(error)) => return Err(error).context("read TUN channel"),
                Err(_) => {
                    println!("ping seq={seq}: timeout");
                    break;
                }
            }
        }
    }

    device.stop().await;
    println!("{answered}/{} pings answered", args.count);
    if answered == 0 {
        bail!("tunnel established but no ping reply from {server_ip}");
    }
    Ok(())
}

fn select_mode(args: &Args, profile: &Profile) -> Result<TransportMode> {
    match args.transport.as_deref() {
        Some("udp_wgobfs") => Ok(TransportMode::UdpWgobfs),
        Some("icmp_cgnat") => Ok(TransportMode::IcmpCgnat),
        Some(other) => bail!("unknown transport {other:?} (use udp_wgobfs or icmp_cgnat)"),
        None => match profile.transport_kind() {
            zguard_proto::Transport::UdpWgobfs => Ok(TransportMode::UdpWgobfs),
            zguard_proto::Transport::IcmpCgnat => Ok(TransportMode::IcmpCgnat),
        },
    }
}

#[cfg(windows)]
async fn run_tun(args: Args, profile: Profile) -> Result<()> {
    let mode = select_mode(&args, &profile)?;
    let logs = Arc::new(LogBuffer::new(250));
    let server_ip = profile
        .wg
        .server_ip
        .parse::<Ipv4Addr>()
        .unwrap_or(Ipv4Addr::new(10, 66, 66, 1));

    println!(
        "starting Wintun tunnel for {} via {mode:?} (stop Z-Guard desktop first if running)",
        profile.name
    );
    let tunnel = zguard_windows::start_tunnel(
        &profile,
        mode,
        zguard_core::RoutingMode::from_config(&profile.routing.mode),
        logs.clone(),
    )
    .await?;
    println!(
        "tun={} if={} server={}",
        tunnel.tun_name, tunnel.if_index, server_ip
    );

    let status = std::process::Command::new("ping")
        .args(["-n", &args.count.to_string(), &server_ip.to_string()])
        .status();

    tunnel.stop().await;

    for line in logs.snapshot() {
        println!("{line}");
    }

    match status {
        Ok(status) if status.success() => Ok(()),
        Ok(status) => bail!("ping through the tunnel failed: {status}"),
        Err(error) => Err(error).context("run ping"),
    }
}

#[cfg(windows)]
async fn run_dpi(args: Args, profile: Profile) -> Result<()> {
    let vps_ip = match profile.endpoint.parse::<Ipv4Addr>() {
        Ok(ip) => ip,
        Err(_) => tokio::net::lookup_host((profile.endpoint.as_str(), profile.port))
            .await
            .with_context(|| format!("resolve {}:{}", profile.endpoint, profile.port))?
            .find_map(|addr| match addr.ip() {
                std::net::IpAddr::V4(ip) => Some(ip),
                std::net::IpAddr::V6(_) => None,
            })
            .ok_or_else(|| anyhow!("no IPv4 address for {}", profile.endpoint))?,
    };
    let logs = Arc::new(LogBuffer::new(500));
    let config = zguard_dpi::DpiConfig {
        lists_dir: args.lists_dir.clone(),
        vps_ip,
        ..Default::default()
    };

    println!(
        "starting Stream A DPI for {}s (lists: {})",
        args.seconds,
        args.lists_dir.display()
    );
    let mut engine = zguard_dpi::DpiEngine::start(config, logs.clone())?;
    println!("dpi ready");
    tokio::time::sleep(Duration::from_secs(args.seconds)).await;
    engine.stop();
    for line in logs.snapshot() {
        println!("{line}");
    }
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

fn build_icmp_echo(source: Ipv4Addr, destination: Ipv4Addr, id: u16, seq: u16) -> Vec<u8> {
    let mut icmp = vec![8, 0, 0, 0];
    icmp.extend_from_slice(&id.to_be_bytes());
    icmp.extend_from_slice(&seq.to_be_bytes());
    icmp.extend_from_slice(b"zguard-ping-payload");

    let icmp_sum = checksum(&icmp);
    icmp[2..4].copy_from_slice(&icmp_sum.to_be_bytes());

    let mut ip = vec![0x45, 0, 0, 0, 0x12, 0x34, 0x40, 0x00, 64, 1, 0, 0];
    ip.extend_from_slice(&source.octets());
    ip.extend_from_slice(&destination.octets());

    let total = (ip.len() + icmp.len()) as u16;
    ip[2..4].copy_from_slice(&total.to_be_bytes());
    let ip_sum = checksum(&ip);
    ip[10..12].copy_from_slice(&ip_sum.to_be_bytes());

    ip.extend_from_slice(&icmp);
    ip
}

fn parse_icmp_reply(packet: &[u8]) -> Option<u16> {
    if packet.len() < 28 || packet[0] >> 4 != 4 || packet[9] != 1 {
        return None;
    }
    let header_len = usize::from(packet[0] & 0x0f) * 4;
    if header_len < 20 || header_len + 8 > packet.len() {
        return None;
    }
    let icmp = &packet[header_len..];
    if icmp[0] != 0 || icmp[1] != 0 {
        return None;
    }
    Some(u16::from_be_bytes([icmp[6], icmp[7]]))
}

fn parse_args() -> Result<Args> {
    let mut args = Args {
        profile: PathBuf::from("profile.json"),
        transport: None,
        count: 4,
        timeout: Duration::from_secs(3),
        tun: false,
        dpi: false,
        seconds: 15,
        lists_dir: PathBuf::from("..\\bin"),
    };

    let mut iterator = std::env::args().skip(1);
    while let Some(arg) = iterator.next() {
        match arg.as_str() {
            "--profile" => {
                args.profile = PathBuf::from(
                    iterator
                        .next()
                        .ok_or_else(|| anyhow!("--profile requires a path"))?,
                );
            }
            "--transport" => {
                args.transport = Some(
                    iterator
                        .next()
                        .ok_or_else(|| anyhow!("--transport requires a value"))?,
                );
            }
            "--count" => {
                args.count = iterator
                    .next()
                    .ok_or_else(|| anyhow!("--count requires a value"))?
                    .parse()
                    .context("--count")?;
            }
            "--timeout-secs" => {
                args.timeout = Duration::from_secs(
                    iterator
                        .next()
                        .ok_or_else(|| anyhow!("--timeout-secs requires a value"))?
                        .parse()
                        .context("--timeout-secs")?,
                );
            }
            "--tun" => {
                args.tun = true;
            }
            "--dpi" => {
                args.dpi = true;
            }
            "--seconds" => {
                args.seconds = iterator
                    .next()
                    .ok_or_else(|| anyhow!("--seconds requires a value"))?
                    .parse()
                    .context("--seconds")?;
            }
            "--lists-dir" => {
                args.lists_dir = PathBuf::from(
                    iterator
                        .next()
                        .ok_or_else(|| anyhow!("--lists-dir requires a path"))?,
                );
            }
            "--help" | "-h" => {
                println!(
                    "zguard-cli --profile <path> [--transport udp_wgobfs|icmp_cgnat] \
                     [--count N] [--timeout-secs N] [--tun] [--dpi --seconds N --lists-dir <dir>]"
                );
                std::process::exit(0);
            }
            other => bail!("unknown argument {other:?}"),
        }
    }
    Ok(args)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn icmp_packet_roundtrip() {
        let packet = build_icmp_echo(
            Ipv4Addr::new(10, 66, 66, 2),
            Ipv4Addr::new(10, 66, 66, 1),
            0x1234,
            7,
        );
        assert_eq!(checksum(&packet[..20]), 0);
        assert_eq!(packet[9], 1);
        assert_eq!(
            u16::from_be_bytes([packet[2], packet[3]]) as usize,
            packet.len()
        );
        assert_eq!(parse_icmp_reply(&packet), None); // request, not reply
    }

    #[test]
    fn parses_echo_reply() {
        let mut request = build_icmp_echo(
            Ipv4Addr::new(10, 66, 66, 2),
            Ipv4Addr::new(10, 66, 66, 1),
            0x1234,
            9,
        );
        request[20] = 0; // echo reply
        let icmp_sum = checksum(&request[20..]);
        request[22..24].copy_from_slice(&icmp_sum.to_be_bytes());
        assert_eq!(parse_icmp_reply(&request), Some(9));
    }
}
