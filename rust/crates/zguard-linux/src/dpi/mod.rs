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
mod autolearn;
#[cfg(target_os = "linux")]
mod firewall;
#[cfg(target_os = "linux")]
mod nfqueue;
#[cfg(target_os = "linux")]
mod packet;

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use std::collections::HashMap;
    use std::mem::size_of;
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant, SystemTime};

    use anyhow::{bail, Context, Result};
    use zguard_dpi::strategy::{DpiStrategy, DEFAULT_DPI_CONFIG_LUA, DPI_CONFIG_FILE};

    use super::autolearn::AutoLearn;
    use super::firewall::{
        build_tcp_ports, build_udp_ports, is_valid_ifname, setup_dpi_queue, teardown_dpi_queue,
    };
    use super::nfqueue::{
        align4, open_nfqueue_socket, open_raw_send_socket, parse_packet_attrs, send_verdict,
        NlMsgHdr, NFNL_SUBSYS_QUEUE, NFQNL_MSG_PACKET, NF_GEN_MSG_SIZE, NLMSG_ERROR,
    };
    use super::packet::{handle_packet, FlowKey, HelloFrag, UdpFlowState};

    pub struct LinuxDpiGuard {
        stop: Arc<AtomicBool>,
        handle: Option<JoinHandle<()>>,
        queue_num: u16,
        ifname: String,
        active_strategy: Arc<Mutex<DpiStrategy>>,
    }

    impl Drop for LinuxDpiGuard {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
            let strategy = self
                .active_strategy
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            teardown_dpi_queue(self.queue_num, &self.ifname, &strategy);
        }
    }

    pub fn start(cfg: LinuxDpiConfig) -> Result<LinuxDpiGuard> {
        if !is_valid_ifname(&cfg.ifname) {
            bail!("invalid DPI interface name: {:?}", cfg.ifname);
        }
        let strategy = load_strategy(&cfg.lists_dir);
        setup_dpi_queue(cfg.queue_num, &cfg.ifname, &strategy)?;
        let nl_fd = match open_nfqueue_socket(cfg.queue_num) {
            Ok(fd) => fd,
            Err(err) => {
                teardown_dpi_queue(cfg.queue_num, &cfg.ifname, &strategy);
                return Err(err);
            }
        };
        let raw_fd = match open_raw_send_socket() {
            Ok(fd) => fd,
            Err(err) => {
                teardown_dpi_queue(cfg.queue_num, &cfg.ifname, &strategy);
                return Err(err);
            }
        };

        let queue_num = cfg.queue_num;
        let ifname = cfg.ifname.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let active_strategy = Arc::new(Mutex::new(strategy.clone()));
        let active_strategy_bg = active_strategy.clone();
        let strategy_for_err = strategy.clone();
        let handle = match std::thread::Builder::new()
            .name("zguard-nfq-dpi".into())
            .spawn(move || {
                run_loop(nl_fd, raw_fd, cfg, strategy, active_strategy_bg, stop_bg);
            }) {
            Ok(h) => h,
            Err(err) => {
                teardown_dpi_queue(queue_num, &ifname, &strategy_for_err);
                return Err(err).context("spawn zguard-nfq-dpi thread");
            }
        };

        Ok(LinuxDpiGuard {
            stop,
            handle: Some(handle),
            queue_num,
            ifname,
            active_strategy,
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

    fn file_mtime(path: &std::path::Path) -> Option<SystemTime> {
        std::fs::metadata(path).ok()?.modified().ok()
    }

    fn run_loop(
        nl_fd: OwnedFd,
        raw_fd: OwnedFd,
        cfg: LinuxDpiConfig,
        mut strategy: DpiStrategy,
        active_strategy: Arc<Mutex<DpiStrategy>>,
        stop: Arc<AtomicBool>,
    ) {
        let mut auto = AutoLearn::new(&cfg, &strategy);
        let mut hello_frags: HashMap<FlowKey, HelloFrag> = HashMap::new();
        let mut udp_flows: HashMap<FlowKey, UdpFlowState> = HashMap::new();
        let mut buf = vec![0u8; 65_536];
        let mut last_sweep = Instant::now();
        let mut last_reload_check = Instant::now();
        let dpi_path = cfg.lists_dir.join(DPI_CONFIG_FILE);
        let mut last_dpi_mtime = file_mtime(&dpi_path);
        let list_files = [
            cfg.lists_dir.join("vpn-domains.txt"),
            cfg.lists_dir.join("direct-dpi.txt"),
            cfg.lists_dir.join("smart-dns-domains.txt"),
            cfg.lists_dir.join("autohostlist.txt"),
        ];
        let mut last_list_mtimes: [Option<SystemTime>; 4] = [
            file_mtime(&list_files[0]),
            file_mtime(&list_files[1]),
            file_mtime(&list_files[2]),
            file_mtime(&list_files[3]),
        ];

        while !stop.load(Ordering::Relaxed) {
            if last_sweep.elapsed() >= Duration::from_secs(1) {
                auto.sweep_stalls();
                if hello_frags.len() > 256 {
                    hello_frags.retain(|_, f| f.updated.elapsed() < Duration::from_secs(5));
                    while hello_frags.len() > 512 {
                        let Some(oldest) = hello_frags
                            .iter()
                            .min_by_key(|(_, f)| f.updated)
                            .map(|(k, _)| *k)
                        else {
                            break;
                        };
                        hello_frags.remove(&oldest);
                    }
                }
                if udp_flows.len() > 2048 {
                    udp_flows.retain(|_, f| f.last_seen.elapsed() < Duration::from_secs(60));
                    while udp_flows.len() > 4096 {
                        let Some(oldest) = udp_flows
                            .iter()
                            .min_by_key(|(_, f)| f.last_seen)
                            .map(|(k, _)| *k)
                        else {
                            break;
                        };
                        udp_flows.remove(&oldest);
                    }
                }
                last_sweep = Instant::now();
            }
            if last_reload_check.elapsed() >= Duration::from_secs(3) {
                last_reload_check = Instant::now();
                let cur_list_mtimes: [Option<SystemTime>; 4] = [
                    file_mtime(&list_files[0]),
                    file_mtime(&list_files[1]),
                    file_mtime(&list_files[2]),
                    file_mtime(&list_files[3]),
                ];
                if cur_list_mtimes != last_list_mtimes {
                    last_list_mtimes = cur_list_mtimes;
                    let _ = cfg.lists.reload();
                    cfg.logs.log("[DPI] reloaded domain lists from disk");
                }
                let cur_mtime = file_mtime(&dpi_path);
                if cur_mtime != last_dpi_mtime {
                    last_dpi_mtime = cur_mtime;
                    if let Ok(text) = std::fs::read_to_string(&dpi_path) {
                        if let Ok(next_strategy) = DpiStrategy::parse(&text) {
                            let ports_changed = build_tcp_ports(&next_strategy)
                                != build_tcp_ports(&strategy)
                                || build_udp_ports(&next_strategy) != build_udp_ports(&strategy);
                            if ports_changed {
                                teardown_dpi_queue(cfg.queue_num, &cfg.ifname, &strategy);
                                if let Err(err) =
                                    setup_dpi_queue(cfg.queue_num, &cfg.ifname, &next_strategy)
                                {
                                    cfg.logs
                                        .log(format!("[DPI] reload firewall failed: {err:#}"));
                                    let _ = setup_dpi_queue(cfg.queue_num, &cfg.ifname, &strategy);
                                    continue;
                                }
                            }
                            if !next_strategy.autohostlist.enabled {
                                auto.clear_pending();
                            }
                            auto.cfg = next_strategy.autohostlist.clone();
                            strategy = next_strategy.clone();
                            *active_strategy.lock().unwrap_or_else(|e| e.into_inner()) =
                                next_strategy;
                            cfg.logs.log("[DPI] reloaded dpi-config.lua");
                        }
                    }
                }
            }
            let n = unsafe { libc::recv(nl_fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n == 0 {
                cfg.logs.log("[DPI] netlink socket closed (EOF)");
                break;
            }
            if n < 0 {
                let err = std::io::Error::last_os_error();
                let raw = err.raw_os_error();
                let transient = err.kind() == std::io::ErrorKind::Interrupted
                    || err.kind() == std::io::ErrorKind::WouldBlock
                    || err.kind() == std::io::ErrorKind::TimedOut
                    || raw == Some(libc::ENOBUFS);
                if !transient {
                    cfg.logs
                        .log(format!("[DPI] fatal netlink recv error: {err}"));
                    break;
                }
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
                    let attr_start = offset + size_of::<NlMsgHdr>() + NF_GEN_MSG_SIZE;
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
                                &mut hello_frags,
                                &mut udp_flows,
                            );
                            send_verdict(nl_fd.as_raw_fd(), cfg.queue_num, pkt_id, verdict);
                        }
                    }
                }
                offset += align4(msg_len);
            }
        }
    }
}

#[cfg(target_os = "linux")]
#[allow(unused_imports)]
pub use firewall::{is_valid_ifname, teardown_dpi_queue};
#[cfg(target_os = "linux")]
#[allow(unused_imports)]
pub use imp::{load_strategy, start, LinuxDpiGuard};
