use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use zguard_core::lists::normalize_domain;
use zguard_core::{is_unsafe_ip, DnsIpCache, ListStore, LogBuffer, RouteSink};
use zguard_dpi::strategy::DpiStrategy;

use super::packet::FlowKey;
use super::LinuxDpiConfig;

struct PendingFlow {
    domain: Option<String>,
    started: Instant,
    syn_seq: Option<u32>,
    hello_seq: Option<u32>,
}

pub(super) struct AutoLearn {
    pub(super) cfg: zguard_dpi::AutoLearnConfig,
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
    pub(super) fn new(cfg: &LinuxDpiConfig, strategy: &DpiStrategy) -> Self {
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
        if !self.domain_ips.contains_key(&domain) && self.domain_ips.len() >= 1024 {
            self.domain_ips.clear();
        }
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

    pub(super) fn on_syn(&mut self, key: FlowKey, seq: u32) {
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
            if prev.syn_seq == Some(seq) && prev.started.elapsed() >= Duration::from_millis(250) {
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

    pub(super) fn on_client_hello(&mut self, key: FlowKey, domain: &str, seq: u32) {
        let domain = normalize_domain(domain);
        if !self.is_eligible(&domain) {
            self.pending.remove(&key);
            if self.excluded.len() >= 4096 {
                self.excluded.clear();
            }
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
        if self.pending.len() > 2048 {
            self.pending.clear();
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

    pub(super) fn clear_pending(&mut self) {
        self.pending.clear();
        self.failures.clear();
    }

    pub(super) fn on_incoming_rst(
        &mut self,
        remote_ip: Ipv4Addr,
        remote_port: u16,
        local_ip: Ipv4Addr,
        local_port: u16,
    ) {
        if !self.cfg.enabled {
            return;
        }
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

    pub(super) fn on_established(&mut self, key: &FlowKey) {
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
        while self.failures.len() >= 2048 && !self.failures.contains_key(domain) {
            let Some(oldest) = self
                .failures
                .iter()
                .min_by_key(|(_, list)| list.last().copied().unwrap_or(now))
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            self.failures.remove(&oldest);
        }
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

    pub(super) fn sweep_stalls(&mut self) {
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
            if self.pending.remove(&key).is_none() {
                continue;
            }
            if let Some(domain) = domain_opt {
                self.record_failure(&domain, key.dst_ip, "TLS/QUIC stall timeout");
            }
        }
        let window = Duration::from_secs(self.cfg.fail_time_secs.max(10));
        self.failures.retain(|_, list| {
            list.retain(|t| t.elapsed() <= window);
            !list.is_empty()
        });
        if self.excluded.len() > 4096 {
            self.excluded.clear();
        }
    }
}
