use std::process::Command;

use anyhow::{bail, Context, Result};
use zguard_dpi::strategy::DpiStrategy;

const DPI_TABLE: &str = "zguard_dpi";
pub(super) const INJECT_MARK: u32 = 0x400;

/// Install the NFQUEUE capture rule using whichever firewall backend the
/// host provides (`nft`, else a clean `iptables` fallback).
pub fn setup_dpi_queue(queue_num: u16, ifname: &str, strategy: &DpiStrategy) -> Result<()> {
    match crate::routes::firewall_backend() {
        crate::routes::FirewallBackend::Nft => setup_dpi_nft(queue_num, ifname, strategy),
        crate::routes::FirewallBackend::Iptables => setup_dpi_iptables(queue_num, ifname, strategy),
    }
}

pub fn is_valid_ifname(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn merge_port_ranges(raw: &[(u16, u16)]) -> Vec<(u16, u16)> {
    let mut ranges: Vec<(u16, u16)> = raw
        .iter()
        .map(|&(a, b)| (a.min(b), a.max(b)))
        .filter(|&(a, b)| a > 0 && b > 0)
        .collect();
    ranges.sort_unstable();
    let mut merged: Vec<(u16, u16)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        if let Some(last) = merged.last_mut() {
            if start <= last.1.saturating_add(1) {
                last.1 = last.1.max(end);
                continue;
            }
        }
        merged.push((start, end));
    }
    merged
}

fn format_port_ranges(ranges: &[(u16, u16)], fallback: &str) -> String {
    let merged = merge_port_ranges(ranges);
    if merged.is_empty() {
        return fallback.to_string();
    }
    merged
        .into_iter()
        .map(|(start, end)| {
            if start == end {
                start.to_string()
            } else {
                format!("{start}-{end}")
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}

pub(super) fn build_tcp_ports(strategy: &DpiStrategy) -> String {
    let mut raw = Vec::new();
    for rule in &strategy.tcp_rules {
        if rule.port_ranges.is_empty() {
            raw.push((443, 443));
        } else {
            raw.extend_from_slice(&rule.port_ranges);
        }
    }
    format_port_ranges(&raw, "443")
}

pub(super) fn build_udp_ports(strategy: &DpiStrategy) -> String {
    let mut raw = Vec::new();
    for rule in &strategy.udp_rules {
        raw.extend_from_slice(&rule.port_ranges);
    }
    format_port_ranges(&raw, "443,19294-19344,50000-65535")
}

const IPT_CHAIN_OUT: &str = "ZGUARD_DPI_OUT";
const IPT_CHAIN_IN: &str = "ZGUARD_DPI_IN";

/// One rule inside `ZGUARD_DPI_OUT` (`-t mangle`): skip re-injected (marked)
/// packets, match the DPI port sets, queue only young flows.
/// Interface exclusions (`-o <ifname>` and `-o lo`) live as separate `-j RETURN`
/// rules because `iptables` rejects repeated `-o` flags in one rule.
fn iptables_dpi_rule(
    chain: &str,
    proto: &str,
    dports: &str,
    queue_num: u16,
    connbytes: bool,
) -> Vec<String> {
    let mut args = vec![
        "-t".into(),
        "mangle".into(),
        "-A".into(),
        chain.into(),
        "-m".into(),
        "mark".into(),
        "!".into(),
        "--mark".into(),
        format!("0x{INJECT_MARK:x}/0x{INJECT_MARK:x}"),
        "-p".into(),
        proto.into(),
        "-m".into(),
        "multiport".into(),
        "--dports".into(),
        dports.into(),
    ];
    if connbytes {
        args.extend([
            "-m".into(),
            "connbytes".into(),
            "--connbytes".into(),
            "0:16384".into(),
            "--connbytes-mode".into(),
            "bytes".into(),
            "--connbytes-dir".into(),
            "original".into(),
        ]);
    }
    args.extend([
        "-j".into(),
        "NFQUEUE".into(),
        "--queue-num".into(),
        queue_num.to_string(),
        "--queue-bypass".into(),
    ]);
    args
}

fn run_iptables(args: &[String]) -> Result<()> {
    let out = Command::new("iptables")
        .args(args)
        .output()
        .context("spawn iptables")?;
    if !out.status.success() {
        bail!(
            "iptables {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

/// One rule inside `ZGUARD_DPI_IN` (`-t mangle`) queueing incoming TCP RST
/// packets AFTER `nat PREROUTING` reverse-NAT so LAN client IPs/ports match
/// outbound `mangle POSTROUTING` flow keys.
fn iptables_rst_rule(chain: &str, sports: &str, queue_num: u16) -> Vec<String> {
    vec![
        "-t".into(),
        "mangle".into(),
        "-A".into(),
        chain.into(),
        "-p".into(),
        "tcp".into(),
        "-m".into(),
        "multiport".into(),
        "--sports".into(),
        sports.into(),
        "--tcp-flags".into(),
        "RST".into(),
        "RST".into(),
        "-j".into(),
        "NFQUEUE".into(),
        "--queue-num".into(),
        queue_num.to_string(),
        "--queue-bypass".into(),
    ]
}

fn iptables_s(args: &[&str]) -> Vec<String> {
    args.iter().map(|s| (*s).to_string()).collect()
}

pub fn setup_dpi_iptables(queue_num: u16, ifname: &str, strategy: &DpiStrategy) -> Result<()> {
    if !is_valid_ifname(ifname) {
        bail!("invalid DPI interface name: {ifname:?}");
    }
    teardown_dpi_iptables();
    let tcp_ports = build_tcp_ports(strategy).replace('-', ":");
    let udp_ports = build_udp_ports(strategy).replace('-', ":");

    if let Err(error) = run_iptables(&iptables_s(&["-t", "mangle", "-N", IPT_CHAIN_OUT])) {
        teardown_dpi_iptables();
        return Err(error).context("create mangle ZGUARD_DPI_OUT chain");
    }
    if let Err(error) = run_iptables(&iptables_s(&["-t", "mangle", "-N", IPT_CHAIN_IN])) {
        teardown_dpi_iptables();
        return Err(error).context("create mangle ZGUARD_DPI_IN chain");
    }

    for ret_args in [
        iptables_s(&[
            "-t",
            "mangle",
            "-A",
            IPT_CHAIN_OUT,
            "-o",
            ifname,
            "-j",
            "RETURN",
        ]),
        iptables_s(&[
            "-t",
            "mangle",
            "-A",
            IPT_CHAIN_OUT,
            "-o",
            "lo",
            "-j",
            "RETURN",
        ]),
        iptables_s(&[
            "-t",
            "mangle",
            "-A",
            IPT_CHAIN_IN,
            "-i",
            ifname,
            "-j",
            "RETURN",
        ]),
        iptables_s(&[
            "-t",
            "mangle",
            "-A",
            IPT_CHAIN_IN,
            "-i",
            "lo",
            "-j",
            "RETURN",
        ]),
    ] {
        if let Err(error) = run_iptables(&ret_args) {
            teardown_dpi_iptables();
            return Err(error).context("add DPI interface bypass rule");
        }
    }

    for (proto, dports) in [("tcp", tcp_ports.as_str()), ("udp", udp_ports.as_str())] {
        // Prefer a connbytes-limited rule (mirrors `ct bytes < 16384`);
        // fall back to an unrestricted one when xt_connbytes is absent.
        let with_cb = iptables_dpi_rule(IPT_CHAIN_OUT, proto, dports, queue_num, true);
        if run_iptables(&with_cb).is_ok() {
            continue;
        }
        let plain = iptables_dpi_rule(IPT_CHAIN_OUT, proto, dports, queue_num, false);
        if let Err(error) = run_iptables(&plain) {
            teardown_dpi_iptables();
            return Err(error).with_context(|| format!(
                "iptables NFQUEUE DPI unavailable for {proto} (kernel xt_NFQUEUE/xt_multiport or the iptables package missing?)"
            ));
        }
    }
    let rst = iptables_rst_rule(IPT_CHAIN_IN, &tcp_ports, queue_num);
    if let Err(error) = run_iptables(&rst) {
        teardown_dpi_iptables();
        return Err(error).context("iptables NFQUEUE DPI unavailable for incoming TCP RST");
    }

    for (hook, target) in [
        ("POSTROUTING", IPT_CHAIN_OUT),
        ("INPUT", IPT_CHAIN_IN),
        ("FORWARD", IPT_CHAIN_IN),
    ] {
        if let Err(error) = run_iptables(&iptables_s(&["-t", "mangle", "-A", hook, "-j", target])) {
            teardown_dpi_iptables();
            return Err(error).with_context(|| format!("hook mangle {hook} -> {target}"));
        }
    }
    Ok(())
}

pub fn setup_dpi_nft(queue_num: u16, ifname: &str, strategy: &DpiStrategy) -> Result<()> {
    if !is_valid_ifname(ifname) {
        bail!("invalid DPI interface name: {ifname:?}");
    }
    teardown_dpi_nft();
    let tcp_ports = build_tcp_ports(strategy);
    let udp_ports = build_udp_ports(strategy);
    let script = format!(
        "add table inet {DPI_TABLE}\n\
         add chain inet {DPI_TABLE} postrouting {{ type filter hook postrouting priority -10 ; policy accept ; }}\n\
         add rule inet {DPI_TABLE} postrouting oifname != \"{ifname}\" oifname != \"lo\" meta mark & 0x{INJECT_MARK:x} == 0 tcp dport {{ {tcp_ports} }} ct bytes < 16384 queue num {queue_num} bypass\n\
         add rule inet {DPI_TABLE} postrouting oifname != \"{ifname}\" oifname != \"lo\" meta mark & 0x{INJECT_MARK:x} == 0 udp dport {{ {udp_ports} }} ct bytes < 16384 queue num {queue_num} bypass\n\
         add chain inet {DPI_TABLE} prerouting {{ type filter hook prerouting priority -10 ; policy accept ; }}\n\
         add rule inet {DPI_TABLE} prerouting iifname != \"{ifname}\" iifname != \"lo\" tcp sport {{ {tcp_ports} }} tcp flags & rst != 0 queue num {queue_num} bypass\n"
    );
    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .context("spawn nft for DPI queue")?;
    if let Some(mut stdin) = child.stdin.take() {
        use std::io::Write;
        stdin.write_all(script.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        bail!(
            "nftables NFQUEUE failed (install kmod-nft-queue?): {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

pub fn teardown_dpi_nft() {
    let _ = Command::new("nft")
        .args(["delete", "table", "inet", DPI_TABLE])
        .output();
}

/// Remove the capture rule for both backends; each silently no-ops when the
/// backend is not the one that installed it.
pub fn teardown_dpi_queue(_queue_num: u16, _ifname: &str, _strategy: &DpiStrategy) {
    teardown_dpi_nft();
    teardown_dpi_iptables();
}

fn teardown_dpi_iptables() {
    for (hook, target) in [
        ("POSTROUTING", IPT_CHAIN_OUT),
        ("INPUT", IPT_CHAIN_IN),
        ("FORWARD", IPT_CHAIN_IN),
    ] {
        // Delete any duplicate jumps left by prior crashed runs.
        for _ in 0..8 {
            if run_iptables(&iptables_s(&["-t", "mangle", "-D", hook, "-j", target])).is_err() {
                break;
            }
        }
    }
    for chain in [IPT_CHAIN_OUT, IPT_CHAIN_IN] {
        let _ = run_iptables(&iptables_s(&["-t", "mangle", "-F", chain]));
        let _ = run_iptables(&iptables_s(&["-t", "mangle", "-X", chain]));
    }
}
