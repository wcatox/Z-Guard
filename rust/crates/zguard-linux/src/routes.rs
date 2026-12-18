//! Linux routing for the client: `ip route` for `/32` injection, split/full
//! tunnel and the VPS bypass route, plus an optional `nftables` masquerade.
//!
//! Every mutation is reversible: the sink remembers what it added, and the
//! helpers have matching `remove_*`/`teardown_*` counterparts for a clean exit.

use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};

use anyhow::{anyhow, bail, Context, Result};
use zguard_core::{LogBuffer, RouteSink};

pub const NAT_TABLE: &str = "zguard_client";

/// Which firewall userspace the host actually has. `nft` is preferred; when it
/// is absent (OpenWrt `fw3`, older kernels, Keenetic/Entware) we fall back to a
/// clean `iptables` ruleset that is fully reversible.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirewallBackend {
    Nft,
    Iptables,
}

/// Probe once, then cache: a router does not swap firewall backends mid-run.
#[cfg(target_os = "linux")]
pub fn firewall_backend() -> FirewallBackend {
    static BACKEND: OnceLock<FirewallBackend> = OnceLock::new();
    *BACKEND.get_or_init(|| match run_capture("nft", &["list", "ruleset"]) {
        // A working `nft` that can read the live ruleset means the kernel has
        // nf_tables; anything else (missing binary, unsupported subsystem)
        // points at the iptables fallback.
        Ok(_) => FirewallBackend::Nft,
        Err(_) => FirewallBackend::Iptables,
    })
}

/// The interface Z-Guard creates, e.g. `zg0`.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub struct LinuxRouteSink {
    ifname: String,
    added: Mutex<HashSet<(Ipv4Addr, u8)>>,
    logs: Arc<LogBuffer>,
}

#[cfg(target_os = "linux")]
impl LinuxRouteSink {
    pub fn new(ifname: impl Into<String>, logs: Arc<LogBuffer>) -> Self {
        Self {
            ifname: ifname.into(),
            added: Mutex::new(HashSet::new()),
            logs,
        }
    }

    /// `ip route replace <ip>/<prefix> dev <ifname>`
    pub fn add(&self, ip: Ipv4Addr, prefix: u8, label: &str) {
        let key = (ip, prefix);
        if !self
            .added
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key)
        {
            return;
        }
        let dest = format!("{ip}/{prefix}");
        match run("ip", &["route", "replace", &dest, "dev", &self.ifname]) {
            Ok(()) => self
                .logs
                .log(format!("[ROUTE] {label}: {dest} dev {}", self.ifname)),
            Err(error) => {
                self.added
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&key);
                self.logs.log(format!("[ROUTE] {dest} failed: {error:#}"));
            }
        }
    }

    /// `ip route del <ip>/<prefix> dev <ifname>`
    pub fn remove(&self, ip: Ipv4Addr, prefix: u8) -> Result<()> {
        run(
            "ip",
            &[
                "route",
                "del",
                &format!("{ip}/{prefix}"),
                "dev",
                &self.ifname,
            ],
        )
    }

    /// Delete every route this sink added.
    pub fn cleanup(&self) {
        let routes: Vec<(Ipv4Addr, u8)> =
            std::mem::take(&mut *self.added.lock().unwrap_or_else(|e| e.into_inner()))
                .into_iter()
                .collect();
        for (ip, prefix) in routes {
            if let Err(error) = self.remove(ip, prefix) {
                self.logs
                    .log(format!("[ROUTE] cleanup {ip}/{prefix}: {error:#}"));
            }
        }
    }
}

#[cfg(target_os = "linux")]
impl RouteSink for LinuxRouteSink {
    fn add_route(&self, ip: Ipv4Addr, prefix_len: u8, label: &str) {
        self.add(ip, prefix_len, label);
    }
}

/// IPv4 default route, e.g. `default via 192.168.1.1 dev eth0`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultGateway {
    pub gateway: Ipv4Addr,
    pub device: String,
}

/// Read the current default gateway with `ip route show default`.
#[cfg(target_os = "linux")]
pub fn default_gateway() -> Result<DefaultGateway> {
    let stdout = run_capture("ip", &["route", "show", "default"])?;
    parse_default_gateway(&stdout).ok_or_else(|| anyhow!("no default route with a gateway"))
}

pub fn parse_default_gateway(text: &str) -> Option<DefaultGateway> {
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        if fields.next() != Some("default") {
            continue;
        }
        let mut gateway = None;
        let mut device = None;
        while let Some(field) = fields.next() {
            match field {
                "via" => gateway = fields.next().and_then(|v| v.parse::<Ipv4Addr>().ok()),
                "dev" => device = fields.next().map(str::to_owned),
                _ => {}
            }
        }
        if let (Some(gateway), Some(device)) = (gateway, device) {
            return Some(DefaultGateway { gateway, device });
        }
    }
    None
}

/// Keep the VPS reachable through the physical gateway while the tunnel owns
/// the default route.
#[cfg(target_os = "linux")]
pub fn add_bypass_route(endpoint: Ipv4Addr) -> Result<()> {
    let gateway = default_gateway()?;
    run(
        "ip",
        &[
            "route",
            "replace",
            &format!("{endpoint}/32"),
            "via",
            &gateway.gateway.to_string(),
            "dev",
            &gateway.device,
        ],
    )
    .with_context(|| format!("bypass route via {}", gateway.device))
}

#[cfg(target_os = "linux")]
pub fn remove_bypass_route(endpoint: Ipv4Addr) -> Result<()> {
    run("ip", &["route", "del", &format!("{endpoint}/32")])
}

/// Full tunnel without touching the default route: two halves cover `0.0.0.0/0`.
#[cfg(target_os = "linux")]
pub fn add_full_routes(ifname: &str) -> Result<()> {
    for dest in ["0.0.0.0/1", "128.0.0.0/1"] {
        run("ip", &["route", "replace", dest, "dev", ifname])
            .with_context(|| format!("full route {dest} dev {ifname}"))?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn remove_full_routes(ifname: &str) {
    for dest in ["0.0.0.0/1", "128.0.0.0/1"] {
        let _ = run("ip", &["route", "del", dest, "dev", ifname]);
    }
}

/// Masquerade + forward/MSS rules for `<ifname>` (`--router-nat`), so LAN
/// hosts on OpenWrt (`fw4` drops unknown forward interfaces by default) can
/// route through the tunnel cleanly. Dispatches to `nftables` or, when `nft`
/// is unavailable, an `iptables` fallback.
#[cfg(target_os = "linux")]
pub fn setup_nat(ifname: &str) -> Result<()> {
    teardown_nat(ifname);
    match firewall_backend() {
        FirewallBackend::Nft => setup_nat_nft(ifname),
        FirewallBackend::Iptables => setup_nat_iptables(ifname),
    }
}

#[cfg(target_os = "linux")]
fn setup_nat_nft(ifname: &str) -> Result<()> {
    let script = format!(
        "add table inet {NAT_TABLE}\n\
         add chain inet {NAT_TABLE} forward {{ type filter hook forward priority -5 ; policy accept ; }}\n\
         add rule inet {NAT_TABLE} forward oifname \"{ifname}\" tcp flags syn tcp option maxseg size set rt mtu\n\
         add rule inet {NAT_TABLE} forward iifname \"{ifname}\" tcp flags syn tcp option maxseg size set rt mtu\n\
         add rule inet {NAT_TABLE} forward iifname \"{ifname}\" accept\n\
         add rule inet {NAT_TABLE} forward oifname \"{ifname}\" accept\n\
         add chain inet {NAT_TABLE} postrouting {{ type nat hook postrouting priority 100 ; }}\n\
         add rule inet {NAT_TABLE} postrouting oifname \"{ifname}\" masquerade\n"
    );
    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .context("spawn nft -f -")?;
    if let Some(mut stdin) = child.stdin.take() {
        use std::io::Write;
        stdin.write_all(script.as_bytes())?;
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        bail!(
            "nftables masquerade failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    allow_fw4_forward(ifname);
    Ok(())
}

/// `inet fw4 forward` (priority 0, policy drop on OpenWrt) runs after
/// `zguard_client forward` (priority -5), so accepting there does not save
/// LAN -> tunnel traffic: the interface belongs to no fw4 zone and fw4 drops
/// it. Pin accept rules at the top of fw4's forward chain while the tunnel is
/// up. No-op on hosts without `inet fw4`.
#[cfg(target_os = "linux")]
fn allow_fw4_forward(ifname: &str) {
    if run("nft", &["list", "table", "inet", "fw4"]).is_err() {
        return;
    }
    for direction in ["oifname", "iifname"] {
        let _ = run(
            "nft",
            &[
                "insert",
                "rule",
                "inet",
                "fw4",
                "forward",
                direction,
                ifname,
                "accept",
                "comment",
                "\"zguard\"",
            ],
        );
    }
}

/// Remove the rules `allow_fw4_forward` inserted, by handle; a no-op on hosts
/// without `inet fw4`.
#[cfg(target_os = "linux")]
fn remove_fw4_forward_rules() {
    let Ok(listing) = run_capture("nft", &["-a", "list", "chain", "inet", "fw4", "forward"]) else {
        return;
    };
    for line in listing.lines() {
        if !line.contains("comment \"zguard\"") {
            continue;
        }
        if let Some(handle) = line.split_once("# handle ").map(|(_, h)| h.trim()) {
            let _ = run(
                "nft",
                &["delete", "rule", "inet", "fw4", "forward", "handle", handle],
            );
        }
    }
}

/// The exact iptables rules `setup_nat_iptables` installs (verb-parameterised),
/// so teardown removes precisely what was added and nothing else.
#[cfg(target_os = "linux")]
fn iptables_nat_rules(verb: &str, ifname: &str) -> Vec<Vec<String>> {
    vec![
        vec![
            "-t".into(),
            "nat".into(),
            verb.into(),
            "POSTROUTING".into(),
            "-o".into(),
            ifname.into(),
            "-j".into(),
            "MASQUERADE".into(),
        ],
        vec![
            verb.into(),
            "FORWARD".into(),
            "-o".into(),
            ifname.into(),
            "-p".into(),
            "tcp".into(),
            "--tcp-flags".into(),
            "SYN,RST".into(),
            "SYN".into(),
            "-j".into(),
            "TCPMSS".into(),
            "--clamp-mss-to-pmtu".into(),
        ],
        vec![
            verb.into(),
            "FORWARD".into(),
            "-i".into(),
            ifname.into(),
            "-p".into(),
            "tcp".into(),
            "--tcp-flags".into(),
            "SYN,RST".into(),
            "SYN".into(),
            "-j".into(),
            "TCPMSS".into(),
            "--clamp-mss-to-pmtu".into(),
        ],
        vec![
            verb.into(),
            "FORWARD".into(),
            "-i".into(),
            ifname.into(),
            "-j".into(),
            "ACCEPT".into(),
        ],
        vec![
            verb.into(),
            "FORWARD".into(),
            "-o".into(),
            ifname.into(),
            "-j".into(),
            "ACCEPT".into(),
        ],
    ]
}

#[cfg(target_os = "linux")]
fn setup_nat_iptables(ifname: &str) -> Result<()> {
    for rule in iptables_nat_rules("-A", ifname) {
        let args: Vec<&str> = rule.iter().map(String::as_str).collect();
        run("iptables", &args)
            .with_context(|| format!("iptables masquerade: {}", args.join(" ")))?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn teardown_nat(ifname: &str) {
    let _ = run("nft", &["delete", "table", "inet", NAT_TABLE]);
    let _ = run("nft", &["delete", "table", "ip", NAT_TABLE]);
    remove_fw4_forward_rules();
    for rule in iptables_nat_rules("-D", ifname) {
        let args: Vec<&str> = rule.iter().map(String::as_str).collect();
        let _ = run("iptables", &args);
    }
}

#[cfg(target_os = "linux")]
fn run(prog: &str, args: &[&str]) -> Result<()> {
    let output = Command::new(prog).args(args).output()?;
    if !output.status.success() {
        bail!(
            "{prog} {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn run_capture(prog: &str, args: &[&str]) -> Result<String> {
    let output = Command::new(prog).args(args).output()?;
    if !output.status.success() {
        bail!(
            "{prog} {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_default_gateway_line() {
        let text = "default via 192.168.1.1 dev eth0 proto dhcp metric 100\n";
        assert_eq!(
            parse_default_gateway(text).unwrap(),
            DefaultGateway {
                gateway: "192.168.1.1".parse().unwrap(),
                device: "eth0".to_string(),
            }
        );
    }

    #[test]
    fn skips_lines_without_a_gateway() {
        assert!(parse_default_gateway("10.0.0.0/24 dev eth0 proto kernel scope link\n").is_none());
        assert!(parse_default_gateway("").is_none());
    }
}
