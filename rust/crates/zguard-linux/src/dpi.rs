//! Linux `NFQUEUE` DPI bypass + `autohostlist` engine (pure-Rust Netlink + raw IPv4 socket).
//!
//! Works on OpenWrt routers (`kmod-nft-queue`) and desktop Linux without C library
//! dependencies (`libnetfilter_queue` is not required).

use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;

use zguard_core::{DnsIpCache, ListStore, LogBuffer, RouteSink};

/// NFQUEUE number shared by the firewall rule and the userspace handler.
pub const DPI_QUEUE_NUM: u16 = 200;

#[derive(Clone)]
pub struct LinuxDpiConfig {
    pub queue_num: u16,
    pub ifname: String,
    pub vps_ip: Ipv4Addr,
    pub lists_dir: PathBuf,
    pub lists: Arc<ListStore>,
    pub routes: Option<Arc<dyn RouteSink>>,
    pub ip_cache: Option<Arc<DnsIpCache>>,
    pub logs: Arc<LogBuffer>,
}

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use std::collections::{HashMap, HashSet};
    use std::io;
    use std::mem::{size_of, zeroed};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::process::Command;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant};

    use anyhow::{bail, Context, Result};
    use zguard_core::is_unsafe_ip;
    use zguard_core::lists::normalize_domain;
    use zguard_dpi::assets::{DISCORD_DISCOVERY, QUIC_INITIAL, STUN, TLS_CLIENT_HELLO};
    use zguard_dpi::checksum::fix_ipv4_checksums;
    use zguard_dpi::strategy::{
        DpiStrategy, SplitOrder, SplitPos, TcpRule, UdpFakeBlob, UdpFakeKind, UdpRule,
        DEFAULT_DPI_CONFIG_LUA, DPI_CONFIG_FILE,
    };
    use zguard_dpi::tls::ClientHello;

    const DPI_TABLE: &str = "zguard_dpi";
    const INJECT_MARK: u32 = 0x400;

    // Netlink & NFQUEUE constants (Linux UAPI)
    const NETLINK_NETFILTER: libc::c_int = 12;
    const NFNL_SUBSYS_QUEUE: u16 = 3;
    const NFQNL_MSG_PACKET: u8 = 0;
    const NFQNL_MSG_VERDICT: u8 = 1;
    const NFQNL_MSG_CONFIG: u8 = 2;

    const NFQA_CFG_CMD: u16 = 1;
    const NFQA_CFG_PARAMS: u16 = 2;
    const NFQNL_CFG_CMD_BIND: u8 = 1;
    const NFQNL_CFG_CMD_UNBIND: u8 = 2;
    const NFQNL_COPY_PACKET: u8 = 2;

    const NFQA_PACKET_HDR: u16 = 1;
    const NFQA_VERDICT_HDR: u16 = 2;
    const NFQA_PAYLOAD: u16 = 10;

    const NF_DROP: u32 = 0;
    const NF_ACCEPT: u32 = 1;

    const NLM_F_REQUEST: u16 = 0x01;
    const NLM_F_ACK: u16 = 0x04;
    const NLMSG_ERROR: u16 = 0x02;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct NlMsgHdr {
        nlmsg_len: u32,
        nlmsg_type: u16,
        nlmsg_flags: u16,
        nlmsg_seq: u32,
        nlmsg_pid: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct NfGenMsg {
        nfgen_family: u8,
        version: u8,
        res_id: u16,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct NfAttr {
        nla_len: u16,
        nla_type: u16,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct NfqnlMsgConfigCmd {
        command: u8,
        _pad: u8,
        pf: u16,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct NfqnlMsgConfigParams {
        copy_range: u32,
        copy_mode: u8,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct NfqnlMsgVerdictHdr {
        verdict: u32,
        id: u32,
    }

    #[derive(Clone, Copy, Hash, PartialEq, Eq)]
    struct FlowKey {
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
    }

    struct PendingFlow {
        domain: Option<String>,
        started: Instant,
        syn_seq: Option<u32>,
        hello_seq: Option<u32>,
    }

    struct AutoLearn {
        cfg: zguard_dpi::AutoLearnConfig,
        vps_ip: Ipv4Addr,
        lists: Arc<ListStore>,
        routes: Option<Arc<dyn RouteSink>>,
        ip_cache: Option<Arc<DnsIpCache>>,
        logs: Arc<LogBuffer>,
        pending: HashMap<FlowKey, PendingFlow>,
        excluded: HashSet<FlowKey>,
        failures: HashMap<String, Vec<Instant>>,
        domain_ips: HashMap<String, Vec<Ipv4Addr>>,
    }

    impl AutoLearn {
        fn new(cfg: &LinuxDpiConfig, strategy: &DpiStrategy) -> Self {
            Self {
                cfg: strategy.autohostlist.clone(),
                vps_ip: cfg.vps_ip,
                lists: cfg.lists.clone(),
                routes: cfg.routes.clone(),
                ip_cache: cfg.ip_cache.clone(),
                logs: cfg.logs.clone(),
                pending: HashMap::new(),
                excluded: HashSet::new(),
                failures: HashMap::new(),
                domain_ips: HashMap::new(),
            }
        }

        fn track_domain_ip(&mut self, domain: &str, ip: Ipv4Addr) {
            let domain = normalize_domain(domain);
            let ips = self.domain_ips.entry(domain).or_default();
            if !ips.contains(&ip) {
                ips.push(ip);
                if ips.len() > 64 {
                    ips.remove(0);
                }
            }
        }

        fn is_eligible(&self, domain: &str) -> bool {
            if !self.cfg.enabled {
                return false;
            }
            let d = normalize_domain(domain);
            zguard_core::lists::is_auto_eligible(&d, &self.lists.snapshot(), None)
        }

        fn on_syn(&mut self, key: FlowKey, seq: u32) {
            if !self.cfg.enabled || is_unsafe_ip(self.vps_ip, key.dst_ip) {
                return;
            }
            let domain = self
                .ip_cache
                .as_ref()
                .and_then(|c| c.lookup(key.dst_ip))
                .map(|d| normalize_domain(&d));
            if let Some(ref d) = domain {
                if !self.is_eligible(d) {
                    return;
                }
                self.track_domain_ip(d, key.dst_ip);
            }
            self.excluded.remove(&key);
            if let Some(prev) = self.pending.get(&key) {
                if prev.syn_seq == Some(seq) && prev.started.elapsed() >= Duration::from_millis(250)
                {
                    let dom = prev.domain.clone();
                    self.pending.remove(&key);
                    if let Some(d) = dom {
                        self.record_failure(&d, key.dst_ip, "SYN retransmit");
                    }
                    return;
                }
            }
            if self.pending.len() > 2048 {
                self.pending.clear();
            }
            self.pending.insert(
                key,
                PendingFlow {
                    domain,
                    started: Instant::now(),
                    syn_seq: Some(seq),
                    hello_seq: None,
                },
            );
        }

        fn on_client_hello(&mut self, key: FlowKey, domain: &str, seq: u32) {
            let domain = normalize_domain(domain);
            if !self.is_eligible(&domain) {
                self.pending.remove(&key);
                self.excluded.insert(key);
                return;
            }
            self.track_domain_ip(&domain, key.dst_ip);
            self.excluded.remove(&key);
            if let Some(prev) = self.pending.get_mut(&key) {
                if prev.hello_seq == Some(seq) {
                    if prev.started.elapsed() >= Duration::from_millis(300) {
                        self.pending.remove(&key);
                        self.record_failure(&domain, key.dst_ip, "ClientHello retransmit");
                    }
                    return;
                }
                prev.domain = Some(domain);
                prev.hello_seq = Some(seq);
                prev.started = Instant::now();
                return;
            }
            self.pending.insert(
                key,
                PendingFlow {
                    domain: Some(domain),
                    started: Instant::now(),
                    syn_seq: None,
                    hello_seq: Some(seq),
                },
            );
        }

        fn on_incoming_rst(
            &mut self,
            remote_ip: Ipv4Addr,
            remote_port: u16,
            local_ip: Ipv4Addr,
            local_port: u16,
        ) {
            let key = FlowKey {
                src_ip: local_ip,
                src_port: local_port,
                dst_ip: remote_ip,
                dst_port: remote_port,
            };
            let Some(flow) = self.pending.get(&key) else {
                return;
            };
            if flow.hello_seq.is_none() && flow.syn_seq.is_none() {
                return;
            }
            let Some(domain) = flow.domain.clone() else {
                return;
            };
            self.pending.remove(&key);
            self.record_failure(&domain, remote_ip, "TCP RST");
        }

        fn on_established(&mut self, key: &FlowKey) {
            self.pending.remove(key);
        }

        fn record_failure(&mut self, domain: &str, ip: Ipv4Addr, reason: &str) {
            let now = Instant::now();
            let window = Duration::from_secs(self.cfg.fail_time_secs.max(10));
            self.pending
                .retain(|_, flow| flow.started.elapsed() <= window);
            self.failures.retain(|_, list| {
                list.retain(|t| t.elapsed() <= window);
                !list.is_empty()
            });
            let entries = self.failures.entry(domain.to_string()).or_default();
            entries.retain(|t| now.duration_since(*t) <= window);
            entries.push(now);

            if entries.len() >= self.cfg.fail_threshold.max(1) as usize {
                self.failures.remove(domain);
                if let Ok(added) = self.lists.append_auto(domain) {
                    if added {
                        self.logs
                            .log(format!("[DPI-AUTO] + {domain} ({ip}, {reason})"));
                        // Add routes for ALL known IPs of this domain
                        if let Some(ref routes) = self.routes {
                            if let Some(ips) = self.domain_ips.get(domain) {
                                for &dip in ips {
                                    if !is_unsafe_ip(self.vps_ip, dip) {
                                        routes.add_route(dip, 32, &format!("auto:{domain}"));
                                    }
                                }
                            } else if !is_unsafe_ip(self.vps_ip, ip) {
                                routes.add_route(ip, 32, &format!("auto:{domain}"));
                            }
                        }
                    }
                }
            }
        }

        fn sweep_stalls(&mut self) {
            if !self.cfg.enabled {
                return;
            }
            let stall_dur = Duration::from_secs(self.cfg.stall_timeout_secs.max(2));
            let mut st = self
                .pending
                .iter()
                .filter_map(|(k, v)| {
                    if v.started.elapsed() >= stall_dur {
                        Some((*k, v.domain.clone()))
                    } else {
                        None
                    }
                })
                .collect::<Vec<_>>();
            for (key, domain_opt) in st.drain(..) {
                if let Some(domain) = domain_opt {
                    if self.pending.remove(&key).is_some() {
                        self.record_failure(&domain, key.dst_ip, "TLS/QUIC stall timeout");
                    }
                }
            }
        }
    }

    pub struct LinuxDpiGuard {
        stop: Arc<AtomicBool>,
        handle: Option<JoinHandle<()>>,
        queue_num: u16,
        ifname: String,
        strategy: DpiStrategy,
    }

    impl Drop for LinuxDpiGuard {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
            teardown_dpi_queue(self.queue_num, &self.ifname, &self.strategy);
        }
    }

    pub fn start(cfg: LinuxDpiConfig) -> Result<LinuxDpiGuard> {
        let strategy = load_strategy(&cfg.lists_dir);
        setup_dpi_queue(cfg.queue_num, &cfg.ifname, &strategy)?;
        let nl_fd = open_nfqueue_socket(cfg.queue_num)?;
        let raw_fd = open_raw_send_socket()?;

        let queue_num = cfg.queue_num;
        let ifname = cfg.ifname.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let strategy_for_thread = strategy.clone();
        let handle = std::thread::Builder::new()
            .name("zguard-nfq-dpi".into())
            .spawn(move || {
                run_loop(nl_fd, raw_fd, cfg, strategy_for_thread, stop_bg);
            })
            .context("spawn zguard-nfq-dpi thread")?;

        Ok(LinuxDpiGuard {
            stop,
            handle: Some(handle),
            queue_num,
            ifname,
            strategy,
        })
    }

    pub fn load_strategy(dir: &std::path::Path) -> DpiStrategy {
        let path = dir.join(DPI_CONFIG_FILE);
        if let Ok(text) = std::fs::read_to_string(&path) {
            if let Ok(s) = DpiStrategy::parse(&text) {
                return s;
            }
        }
        DpiStrategy::parse(DEFAULT_DPI_CONFIG_LUA).expect("valid default dpi-config.lua")
    }

    /// Install the NFQUEUE capture rule using whichever firewall backend the
    /// host provides (`nft`, else a clean `iptables` fallback).
    pub fn setup_dpi_queue(queue_num: u16, ifname: &str, strategy: &DpiStrategy) -> Result<()> {
        match crate::routes::firewall_backend() {
            crate::routes::FirewallBackend::Nft => setup_dpi_nft(queue_num, ifname, strategy),
            crate::routes::FirewallBackend::Iptables => {
                setup_dpi_iptables(queue_num, ifname, strategy)
            }
        }
    }

    fn build_tcp_ports(strategy: &DpiStrategy) -> String {
        let mut ports = Vec::new();
        for rule in &strategy.tcp_rules {
            for &(start, end) in &rule.port_ranges {
                if start == end {
                    ports.push(start.to_string());
                } else {
                    ports.push(format!("{}-{}", start, end));
                }
            }
        }
        if ports.is_empty() {
            "443".to_string()
        } else {
            ports.join(",")
        }
    }

    fn build_udp_ports(strategy: &DpiStrategy) -> String {
        let mut ports = Vec::new();
        for rule in &strategy.udp_rules {
            for &(start, end) in &rule.port_ranges {
                if start == end {
                    ports.push(start.to_string());
                } else {
                    ports.push(format!("{}-{}", start, end));
                }
            }
        }
        if ports.is_empty() {
            "443,19294-19344,50000-65535".to_string()
        } else {
            ports.join(",")
        }
    }

    /// One `-t mangle POSTROUTING` rule (add or delete), mirroring the `nft`
    /// rules: skip the tunnel/loopback egress, skip re-injected (marked)
    /// packets, match the DPI port sets, queue only young flows.
    fn iptables_dpi_rule(
        verb: &str,
        proto: &str,
        dports: &str,
        queue_num: u16,
        ifname: &str,
        connbytes: bool,
    ) -> Vec<String> {
        let mut args = vec![
            "-t".into(),
            "mangle".into(),
            verb.into(),
            "POSTROUTING".into(),
            "!".into(),
            "-o".into(),
            ifname.into(),
            "!".into(),
            "-o".into(),
            "lo".into(),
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

    /// One `-t mangle INPUT` rule (add or delete) queueing incoming TCP RST
    /// packets, mirroring the `nft` input-chain rule.
    fn iptables_rst_input_rule(verb: &str, queue_num: u16, ifname: &str) -> Vec<String> {
        vec![
            "-t".into(),
            "mangle".into(),
            verb.into(),
            "PREROUTING".into(),
            "!".into(),
            "-i".into(),
            ifname.into(),
            "!".into(),
            "-i".into(),
            "lo".into(),
            "-p".into(),
            "tcp".into(),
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

    pub fn setup_dpi_iptables(queue_num: u16, ifname: &str, strategy: &DpiStrategy) -> Result<()> {
        teardown_dpi_iptables(queue_num, ifname, strategy);
        let tcp_ports = build_tcp_ports(strategy).replace('-', ":");
        let udp_ports = build_udp_ports(strategy).replace('-', ":");
        for (proto, dports) in [("tcp", tcp_ports.as_str()), ("udp", udp_ports.as_str())] {
            // Prefer a connbytes-limited rule (mirrors `ct bytes < 16384`);
            // fall back to an unrestricted one when xt_connbytes is absent.
            let with_cb = iptables_dpi_rule("-A", proto, dports, queue_num, ifname, true);
            if run_iptables(&with_cb).is_ok() {
                continue;
            }
            let plain = iptables_dpi_rule("-A", proto, dports, queue_num, ifname, false);
            if let Err(error) = run_iptables(&plain) {
                teardown_dpi_iptables(queue_num, ifname, strategy);
                return Err(error).with_context(|| format!(
                    "iptables NFQUEUE DPI unavailable for {proto} (kernel xt_NFQUEUE/xt_multiport or the iptables package missing?)"
                ));
            }
        }
        let rst = iptables_rst_input_rule("-A", queue_num, ifname);
        if let Err(error) = run_iptables(&rst) {
            teardown_dpi_iptables(queue_num, ifname, strategy);
            return Err(error).context("iptables NFQUEUE DPI unavailable for incoming TCP RST");
        }
        Ok(())
    }

    pub fn setup_dpi_nft(queue_num: u16, ifname: &str, strategy: &DpiStrategy) -> Result<()> {
        teardown_dpi_nft();
        let tcp_ports = build_tcp_ports(strategy);
        let udp_ports = build_udp_ports(strategy);
        let script = format!(
            "add table inet {DPI_TABLE}\n\
             add chain inet {DPI_TABLE} postrouting {{ type filter hook postrouting priority -10 ; policy accept ; }}\n\
             add rule inet {DPI_TABLE} postrouting oifname != \"{ifname}\" oifname != \"lo\" meta mark & 0x{INJECT_MARK:x} == 0 tcp dport {{ {tcp_ports} }} ct bytes < 16384 queue num {queue_num} bypass\n\
             add rule inet {DPI_TABLE} postrouting oifname != \"{ifname}\" oifname != \"lo\" meta mark & 0x{INJECT_MARK:x} == 0 udp dport {{ {udp_ports} }} ct bytes < 16384 queue num {queue_num} bypass\n\
             add chain inet {DPI_TABLE} prerouting {{ type filter hook prerouting priority -10 ; policy accept ; }}\n\
             add rule inet {DPI_TABLE} prerouting iifname != \"{ifname}\" iifname != \"lo\" tcp flags & rst != 0 queue num {queue_num} bypass\n"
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
    pub fn teardown_dpi_queue(queue_num: u16, ifname: &str, strategy: &DpiStrategy) {
        teardown_dpi_nft();
        teardown_dpi_iptables(queue_num, ifname, strategy);
    }

    fn teardown_dpi_iptables(queue_num: u16, ifname: &str, strategy: &DpiStrategy) {
        let tcp_ports = build_tcp_ports(strategy).replace('-', ":");
        let udp_ports = build_udp_ports(strategy).replace('-', ":");
        for (proto, dports) in [("tcp", tcp_ports.as_str()), ("udp", udp_ports.as_str())] {
            // The rule may have been installed with or without the optional
            // connbytes match, so try deleting both exact specs.
            for connbytes in [true, false] {
                let args = iptables_dpi_rule("-D", proto, dports, queue_num, ifname, connbytes);
                let _ = run_iptables(&args);
            }
        }
        let _ = run_iptables(&iptables_rst_input_rule("-D", queue_num, ifname));
    }

    fn open_nfqueue_socket(queue_num: u16) -> Result<OwnedFd> {
        let raw = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW, NETLINK_NETFILTER) };
        if raw < 0 {
            return Err(io::Error::last_os_error())
                .context("socket(AF_NETLINK, NETLINK_NETFILTER)");
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };

        let mut addr: libc::sockaddr_nl = unsafe { zeroed() };
        addr.nl_family = libc::AF_NETLINK as u16;
        addr.nl_pid = std::process::id();
        let ret = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&addr as *const libc::sockaddr_nl).cast(),
                size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error()).context("bind(AF_NETLINK)");
        }

        let tv = libc::timeval {
            tv_sec: 0,
            tv_usec: 250_000,
        };
        unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&tv as *const libc::timeval).cast(),
                size_of::<libc::timeval>() as libc::socklen_t,
            );
        }

        send_nfq_config(fd.as_raw_fd(), queue_num, NFQNL_CFG_CMD_UNBIND, None).ok();
        send_nfq_config(fd.as_raw_fd(), queue_num, NFQNL_CFG_CMD_BIND, None)
            .context("NFQNL_CFG_CMD_BIND")?;
        send_nfq_config(fd.as_raw_fd(), queue_num, 0, Some(4096)).context("NFQNL_COPY_PACKET")?;

        Ok(fd)
    }

    fn open_raw_send_socket() -> Result<OwnedFd> {
        let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_RAW) };
        if raw < 0 {
            return Err(io::Error::last_os_error())
                .context("socket(AF_INET, SOCK_RAW, IPPROTO_RAW)");
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };

        let one: libc::c_int = 1;
        unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::IPPROTO_IP,
                libc::IP_HDRINCL,
                (&one as *const libc::c_int).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        let mark: libc::c_int = INJECT_MARK as libc::c_int;
        let ret = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_MARK,
                (&mark as *const libc::c_int).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error()).context("setsockopt(SO_MARK)");
        }
        Ok(fd)
    }

    fn send_nfq_config(
        fd: libc::c_int,
        queue_num: u16,
        cmd: u8,
        copy_range: Option<u32>,
    ) -> io::Result<()> {
        let mut buf = Vec::with_capacity(64);
        buf.resize(size_of::<NlMsgHdr>() + size_of::<NfGenMsg>(), 0);

        if cmd != 0 {
            let payload = NfqnlMsgConfigCmd {
                command: cmd,
                _pad: 0,
                pf: (libc::AF_INET as u16).to_be(),
            };
            push_nla(&mut buf, NFQA_CFG_CMD, unsafe { as_bytes(&payload) });
        }
        if let Some(range) = copy_range {
            let params = NfqnlMsgConfigParams {
                copy_range: range.to_be(),
                copy_mode: NFQNL_COPY_PACKET,
            };
            push_nla(&mut buf, NFQA_CFG_PARAMS, unsafe { as_bytes(&params) });
        }

        let total_len = buf.len() as u32;
        let nl = NlMsgHdr {
            nlmsg_len: total_len,
            nlmsg_type: ((NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_CONFIG as u16),
            nlmsg_flags: NLM_F_REQUEST | NLM_F_ACK,
            nlmsg_seq: 1,
            nlmsg_pid: std::process::id(),
        };
        let gen = NfGenMsg {
            nfgen_family: libc::AF_UNSPEC as u8,
            version: 0,
            res_id: queue_num.to_be(),
        };
        unsafe {
            std::ptr::copy_nonoverlapping(
                as_bytes(&nl).as_ptr(),
                buf.as_mut_ptr(),
                size_of::<NlMsgHdr>(),
            );
            std::ptr::copy_nonoverlapping(
                as_bytes(&gen).as_ptr(),
                buf.as_mut_ptr().add(size_of::<NlMsgHdr>()),
                size_of::<NfGenMsg>(),
            );
        }

        let sent = unsafe { libc::send(fd, buf.as_ptr().cast(), buf.len(), 0) };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut ack = [0u8; 256];
        let _ = unsafe { libc::recv(fd, ack.as_mut_ptr().cast(), ack.len(), 0) };
        Ok(())
    }

    fn send_verdict(fd: libc::c_int, queue_num: u16, packet_id: u32, verdict: u32) {
        let mut buf = Vec::with_capacity(48);
        buf.resize(size_of::<NlMsgHdr>() + size_of::<NfGenMsg>(), 0);
        let vh = NfqnlMsgVerdictHdr {
            verdict: verdict.to_be(),
            id: packet_id.to_be(),
        };
        push_nla(&mut buf, NFQA_VERDICT_HDR, unsafe { as_bytes(&vh) });

        let nl = NlMsgHdr {
            nlmsg_len: buf.len() as u32,
            nlmsg_type: ((NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_VERDICT as u16),
            nlmsg_flags: NLM_F_REQUEST,
            nlmsg_seq: 0,
            nlmsg_pid: std::process::id(),
        };
        let gen = NfGenMsg {
            nfgen_family: libc::AF_UNSPEC as u8,
            version: 0,
            res_id: queue_num.to_be(),
        };
        unsafe {
            std::ptr::copy_nonoverlapping(
                as_bytes(&nl).as_ptr(),
                buf.as_mut_ptr(),
                size_of::<NlMsgHdr>(),
            );
            std::ptr::copy_nonoverlapping(
                as_bytes(&gen).as_ptr(),
                buf.as_mut_ptr().add(size_of::<NlMsgHdr>()),
                size_of::<NfGenMsg>(),
            );
            let _ = libc::send(fd, buf.as_ptr().cast(), buf.len(), 0);
        }
    }

    fn run_loop(
        nl_fd: OwnedFd,
        raw_fd: OwnedFd,
        cfg: LinuxDpiConfig,
        strategy: DpiStrategy,
        stop: Arc<AtomicBool>,
    ) {
        let mut auto = AutoLearn::new(&cfg, &strategy);
        let mut buf = vec![0u8; 8192];
        let mut last_sweep = Instant::now();

        while !stop.load(Ordering::Relaxed) {
            if last_sweep.elapsed() >= Duration::from_secs(1) {
                auto.sweep_stalls();
                last_sweep = Instant::now();
            }
            let n = unsafe { libc::recv(nl_fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n <= 0 {
                continue;
            }
            let mut offset = 0usize;
            let total = n as usize;
            while offset + size_of::<NlMsgHdr>() <= total {
                let nl = unsafe {
                    std::ptr::read_unaligned(buf.as_ptr().add(offset) as *const NlMsgHdr)
                };
                let msg_len = nl.nlmsg_len as usize;
                if msg_len < size_of::<NlMsgHdr>() || offset + msg_len > total {
                    break;
                }
                let subsys = (nl.nlmsg_type >> 8) as u16;
                let msg_type = (nl.nlmsg_type & 0xff) as u8;
                if nl.nlmsg_type != NLMSG_ERROR
                    && subsys == NFNL_SUBSYS_QUEUE
                    && msg_type == NFQNL_MSG_PACKET
                {
                    let attr_start = offset + size_of::<NlMsgHdr>() + size_of::<NfGenMsg>();
                    if attr_start <= offset + msg_len {
                        if let Some((pkt_id, payload)) =
                            parse_packet_attrs(&buf[attr_start..offset + msg_len])
                        {
                            let verdict = handle_packet(
                                raw_fd.as_raw_fd(),
                                payload,
                                &cfg,
                                &strategy,
                                &mut auto,
                            );
                            send_verdict(nl_fd.as_raw_fd(), cfg.queue_num, pkt_id, verdict);
                        }
                    }
                }
                offset += align4(msg_len);
            }
        }
    }

    fn parse_packet_attrs(mut attrs: &[u8]) -> Option<(u32, &[u8])> {
        let mut pkt_id = None;
        let mut payload = None;
        while attrs.len() >= size_of::<NfAttr>() {
            let hdr = unsafe { std::ptr::read_unaligned(attrs.as_ptr() as *const NfAttr) };
            let len = hdr.nla_len as usize;
            if len < size_of::<NfAttr>() || len > attrs.len() {
                break;
            }
            let val = &attrs[size_of::<NfAttr>()..len];
            let typ = hdr.nla_type & 0x7fff;
            match typ {
                NFQA_PACKET_HDR if val.len() >= 4 => {
                    pkt_id = Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]]));
                }
                NFQA_PAYLOAD => payload = Some(val),
                _ => {}
            }
            let step = align4(len).min(attrs.len());
            attrs = &attrs[step..];
        }
        Some((pkt_id?, payload?))
    }

    fn handle_packet(
        raw_fd: libc::c_int,
        pkt: &[u8],
        cfg: &LinuxDpiConfig,
        strategy: &DpiStrategy,
        auto: &mut AutoLearn,
    ) -> u32 {
        if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
            return NF_ACCEPT;
        }
        let ihl = ((pkt[0] & 0x0f) as usize) * 4;
        if ihl < 20 || pkt.len() < ihl {
            return NF_ACCEPT;
        }
        let proto = pkt[9];
        let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
        let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);

        if proto == 6 && pkt.len() >= ihl + 20 {
            let tcp = &pkt[ihl..];
            let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
            let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
            let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
            let data_off = ((tcp[12] >> 4) as usize) * 4;
            let flags = tcp[13];
            let key = FlowKey {
                src_ip,
                src_port,
                dst_ip,
                dst_port,
            };

            if (flags & 0x04) != 0 {
                // Incoming RST from PREROUTING: dst_ip is local/LAN, src_ip is remote server.
                if !is_unsafe_ip(cfg.vps_ip, src_ip) {
                    auto.on_incoming_rst(src_ip, src_port, dst_ip, dst_port);
                }
                return NF_ACCEPT;
            }
            if is_unsafe_ip(cfg.vps_ip, dst_ip) {
                return NF_ACCEPT;
            }
            if (flags & 0x01) != 0 {
                auto.on_established(&key);
                return NF_ACCEPT;
            }
            if (flags & 0x02) != 0 && (flags & 0x10) == 0 {
                auto.on_syn(key, seq);
                return NF_ACCEPT;
            }
            if data_off < 20 || pkt.len() <= ihl + data_off {
                return NF_ACCEPT;
            }
            let payload = &pkt[ihl + data_off..];
            let Some(hello) = ClientHello::parse(payload) else {
                if matches!(payload.first(), Some(0x14 | 0x17)) {
                    auto.on_established(&key);
                }
                return NF_ACCEPT;
            };
            auto.on_client_hello(key, &hello.sni, seq);

            let snap = cfg.lists.snapshot();
            let is_direct = snap.direct.matches(&hello.sni);
            let is_auto = snap.auto.matches(&hello.sni);
            let is_vpn = snap.vpn.matches(&hello.sni);

            for rule in &strategy.tcp_rules {
                if !port_matches(&rule.port_ranges, dst_port) {
                    continue;
                }
                if rule.exclude_direct && is_direct {
                    continue;
                }
                if rule.exclude_vpn && is_vpn {
                    continue;
                }
                if rule.match_direct && !is_direct {
                    continue;
                }
                if rule.match_auto && !is_auto {
                    continue;
                }
                if !rule.match_direct && !rule.match_auto && !is_direct && !is_auto {
                    continue;
                }
                if apply_tcp_rule(raw_fd, pkt, ihl, data_off, &hello, rule) {
                    return NF_DROP;
                }
            }
        } else if proto == 17 && pkt.len() >= ihl + 8 {
            if is_unsafe_ip(cfg.vps_ip, dst_ip) {
                return NF_ACCEPT;
            }
            let udp = &pkt[ihl..];
            let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
            let payload = &udp[8..];
            for rule in &strategy.udp_rules {
                if !port_matches(&rule.port_ranges, dst_port) {
                    continue;
                }
                if !rule.exclude_domains.is_empty() {
                    if let Some(dom) = cfg.ip_cache.as_ref().and_then(|c| c.lookup(dst_ip)) {
                        let dom_lower = dom.to_ascii_lowercase();
                        if rule.exclude_domains.iter().any(|d| dom_lower.contains(d)) {
                            continue;
                        }
                    }
                }
                if !rule.include_domains.is_empty() {
                    let Some(dom) = cfg.ip_cache.as_ref().and_then(|c| c.lookup(dst_ip)) else {
                        continue;
                    };
                    let dom_lower = dom.to_ascii_lowercase();
                    if !rule.include_domains.iter().any(|d| dom_lower.contains(d)) {
                        continue;
                    }
                }
                if !udp_payload_matches(rule.payload_kind, payload) {
                    continue;
                }
                send_udp_fakes(raw_fd, pkt, ihl, rule);
                return NF_ACCEPT;
            }
        }
        NF_ACCEPT
    }

    fn apply_tcp_rule(
        raw_fd: libc::c_int,
        pkt: &[u8],
        ihl: usize,
        data_off: usize,
        hello: &ClientHello,
        rule: &TcpRule,
    ) -> bool {
        let hdr_len = ihl + data_off;
        let payload = &pkt[hdr_len..];
        if payload.len() < 4 {
            return false;
        }

        if rule.use_fake {
            let fake_payload = rule.custom_fake_blob.as_deref().unwrap_or_else(|| {
                if TLS_CLIENT_HELLO.len() > payload.len() {
                    &TLS_CLIENT_HELLO[..payload.len()]
                } else {
                    TLS_CLIENT_HELLO
                }
            });
            for _ in 0..rule.fake_repeats.max(1) {
                let mut fake = Vec::with_capacity(hdr_len + fake_payload.len());
                fake.extend_from_slice(&pkt[..hdr_len]);
                fake.extend_from_slice(fake_payload);
                let total = fake.len() as u16;
                fake[2..4].copy_from_slice(&total.to_be_bytes());
                if let Some(ttl) = rule.fake_ttl {
                    fake[8] = ttl;
                }
                let orig_seq = u32::from_be_bytes([
                    fake[ihl + 4],
                    fake[ihl + 5],
                    fake[ihl + 6],
                    fake[ihl + 7],
                ]);
                let fake_seq = orig_seq.wrapping_add_signed(rule.fake_seq_offset);
                fake[ihl + 4..ihl + 8].copy_from_slice(&fake_seq.to_be_bytes());
                fix_ipv4_checksums(&mut fake);
                if rule.fake_badsum {
                    fake[ihl + 16] ^= 0xff;
                    fake[ihl + 17] ^= 0xff;
                }
                inject_ipv4(raw_fd, &fake);
            }
        }

        let mut boundaries = vec![0usize];
        for pos in &rule.split_positions {
            let candidate = match pos {
                SplitPos::Midsld => hello.midsld,
                SplitPos::Sni => hello.sni_offset.saturating_add(1),
                SplitPos::SniEnd => hello.sni_offset.saturating_add(hello.sni.len()),
                SplitPos::Byte(n) => *n,
            };
            if candidate > 0 && candidate < payload.len() {
                boundaries.push(candidate);
            }
        }
        boundaries.push(payload.len());
        boundaries.sort_unstable();
        boundaries.dedup();

        if boundaries.len() <= 2 {
            // Fake-only rule (no split): accept original ClientHello instead of dropping it!
            return false;
        }

        let is_disorder = matches!(rule.split_order, Some(SplitOrder::Disorder));
        let mut segments = Vec::new();
        for window in boundaries.windows(2) {
            if window[1] > window[0] {
                let seg = build_tcp_segment(
                    pkt,
                    ihl,
                    data_off,
                    window[0] as u32,
                    &payload[window[0]..window[1]],
                );
                segments.push(seg);
            }
        }

        if is_disorder {
            segments.reverse();
        }
        for seg in segments {
            inject_ipv4(raw_fd, &seg);
        }
        true
    }

    fn build_tcp_segment(
        pkt: &[u8],
        ihl: usize,
        data_off: usize,
        seq_add: u32,
        data: &[u8],
    ) -> Vec<u8> {
        let hdr_len = ihl + data_off;
        let mut seg = Vec::with_capacity(hdr_len + data.len());
        seg.extend_from_slice(&pkt[..hdr_len]);
        seg.extend_from_slice(data);
        let total = seg.len() as u16;
        seg[2..4].copy_from_slice(&total.to_be_bytes());
        let orig_seq = u32::from_be_bytes([seg[ihl + 4], seg[ihl + 5], seg[ihl + 6], seg[ihl + 7]]);
        let new_seq = orig_seq.wrapping_add(seq_add);
        seg[ihl + 4..ihl + 8].copy_from_slice(&new_seq.to_be_bytes());
        fix_ipv4_checksums(&mut seg);
        seg
    }

    fn send_udp_fakes(raw_fd: libc::c_int, pkt: &[u8], ihl: usize, rule: &UdpRule) {
        let blob = rule
            .custom_fake_blob
            .as_deref()
            .unwrap_or(match rule.fake_blob {
                UdpFakeBlob::QuicInitial => QUIC_INITIAL,
                UdpFakeBlob::DiscordDiscovery => DISCORD_DISCOVERY,
                UdpFakeBlob::Stun => STUN,
            });
        for _ in 0..rule.repeats.max(1) {
            let mut fake = Vec::with_capacity(ihl + 8 + blob.len());
            fake.extend_from_slice(&pkt[..ihl + 8]);
            fake.extend_from_slice(blob);
            let ip_len = fake.len() as u16;
            let udp_len = (8 + blob.len()) as u16;
            fake[2..4].copy_from_slice(&ip_len.to_be_bytes());
            fake[ihl + 4..ihl + 6].copy_from_slice(&udp_len.to_be_bytes());
            fix_ipv4_checksums(&mut fake);
            if rule.badsum {
                fake[ihl + 6] ^= 0xff;
                fake[ihl + 7] ^= 0xff;
            }
            inject_ipv4(raw_fd, &fake);
        }
    }

    fn inject_ipv4(raw_fd: libc::c_int, pkt: &[u8]) {
        if pkt.len() < 20 {
            return;
        }
        let mut dst: libc::sockaddr_in = unsafe { zeroed() };
        dst.sin_family = libc::AF_INET as u16;
        dst.sin_addr.s_addr = u32::from_ne_bytes([pkt[16], pkt[17], pkt[18], pkt[19]]);
        unsafe {
            let _ = libc::sendto(
                raw_fd,
                pkt.as_ptr().cast(),
                pkt.len(),
                0,
                (&dst as *const libc::sockaddr_in).cast(),
                size_of::<libc::sockaddr_in>() as libc::socklen_t,
            );
        }
    }

    fn port_matches(ranges: &[(u16, u16)], port: u16) -> bool {
        ranges.is_empty() || ranges.iter().any(|&(a, b)| port >= a && port <= b)
    }

    fn udp_payload_matches(kind: UdpFakeKind, payload: &[u8]) -> bool {
        match kind {
            UdpFakeKind::QuicInitial => {
                !payload.is_empty() && (payload[0] & 0x80) != 0 && payload.len() >= 1200
            }
            UdpFakeKind::DiscordStun => {
                let is_disc = payload.len() == 74
                    && payload[0] == 0x00
                    && payload[1] == 0x01
                    && payload[2] == 0x00
                    && payload[3] == 0x46;
                let is_stun = payload.len() >= 20
                    && payload.len() <= 256
                    && payload[4..8] == [0x21, 0x12, 0xa4, 0x42]
                    && (payload[0] & 0xc0) == 0;
                is_disc || is_stun
            }
        }
    }

    fn align4(n: usize) -> usize {
        (n + 3) & !3
    }

    fn push_nla(buf: &mut Vec<u8>, attr_type: u16, data: &[u8]) {
        let len = (size_of::<NfAttr>() + data.len()) as u16;
        let hdr = NfAttr {
            nla_len: len,
            nla_type: attr_type,
        };
        buf.extend_from_slice(unsafe { as_bytes(&hdr) });
        buf.extend_from_slice(data);
        while !buf.len().is_multiple_of(4) {
            buf.push(0);
        }
    }

    unsafe fn as_bytes<T: Sized>(val: &T) -> &[u8] {
        std::slice::from_raw_parts((val as *const T).cast::<u8>(), size_of::<T>())
    }
}

#[cfg(target_os = "linux")]
#[allow(unused_imports)]
pub use imp::{load_strategy, start, teardown_dpi_queue, LinuxDpiGuard};
