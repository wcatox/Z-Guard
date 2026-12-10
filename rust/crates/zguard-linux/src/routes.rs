//! Linux routing for the client: `ip route` for `/32` injection, split/full
//! tunnel and the VPS bypass route, plus an optional `nftables` masquerade.
//!
//! Every mutation is reversible: the sink remembers what it added, and the
//! helpers have matching `remove_*`/`teardown_*` counterparts for a clean exit.

use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::process::Command;
use std::sync::{Arc, Mutex};

use anyhow::{anyhow, bail, Context, Result};
use zguard_core::{LogBuffer, RouteSink};

pub const NAT_TABLE: &str = "zguard_client";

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
        if !self.added.lock().unwrap_or_else(|e| e.into_inner()).insert(key) {
            return;
        }
        let dest = format!("{ip}/{prefix}");
        match run(
            "ip",
            &["route", "replace", &dest, "dev", &self.ifname],
        ) {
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
/// route through the tunnel cleanly.
#[cfg(target_os = "linux")]
pub fn setup_nat(ifname: &str) -> Result<()> {
    teardown_nat();
    let script = format!(
        "add table inet {NAT_TABLE}\n\
         add chain inet {NAT_TABLE} forward {{ type filter hook forward priority -5 ; policy accept ; }}\n\
         add rule inet {NAT_TABLE} forward iifname \"{ifname}\" accept\n\
         add rule inet {NAT_TABLE} forward oifname \"{ifname}\" accept\n\
         add rule inet {NAT_TABLE} forward oifname \"{ifname}\" tcp flags syn tcp option maxseg size set rt mtu\n\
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
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn teardown_nat() {
    let _ = run("nft", &["delete", "table", "inet", NAT_TABLE]);
    let _ = run("nft", &["delete", "table", "ip", NAT_TABLE]);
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
