use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use zguard_core::lists::{is_auto_eligible, normalize_domain, ListStore};
use zguard_core::LogBuffer;

use crate::dns::FakeIpNat;

const FAIL_WINDOW: Duration = Duration::from_secs(60);
const FAIL_THRESHOLD: usize = 2;

// ---------------------------------------------------------------------------
// DPI block detector
// ---------------------------------------------------------------------------

/// Per-domain DPI-failure accounting, driven entirely from the relay tick.
pub(super) struct AutoLearn {
    lists: Arc<ListStore>,
    nat: Arc<Mutex<FakeIpNat>>,
    logs: Arc<LogBuffer>,
    failures: HashMap<String, Vec<Instant>>,
    promoted_fakes: Vec<Ipv4Addr>,
}

impl AutoLearn {
    pub(super) fn new(
        lists: Arc<ListStore>,
        nat: Arc<Mutex<FakeIpNat>>,
        logs: Arc<LogBuffer>,
    ) -> Self {
        Self {
            lists,
            nat,
            logs,
            failures: HashMap::new(),
            promoted_fakes: Vec::new(),
        }
    }

    pub(super) fn take_promoted(&mut self) -> Vec<Ipv4Addr> {
        std::mem::take(&mut self.promoted_fakes)
    }

    fn eligible(&self, domain: &str) -> bool {
        let d = normalize_domain(domain);
        !d.is_empty() && is_auto_eligible(&d, &self.lists.snapshot(), None)
    }

    /// A direct TLS connection for `domain` looked DPI-blocked (reset/stall after the
    /// ClientHello). Records it and, past the threshold, learns + promotes to VPN.
    pub(super) fn record_failure(&mut self, domain: &str, reason: &str) {
        let domain = normalize_domain(domain);
        if domain.is_empty() || !self.eligible(&domain) {
            return;
        }
        let now = Instant::now();
        self.failures.retain(|_, list| {
            list.retain(|t| now.duration_since(*t) <= FAIL_WINDOW);
            !list.is_empty()
        });
        while self.failures.len() >= 512 && !self.failures.contains_key(&domain) {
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
        let entries = self.failures.entry(domain.clone()).or_default();
        entries.retain(|t| now.duration_since(*t) <= FAIL_WINDOW);
        entries.push(now);
        if entries.len() < FAIL_THRESHOLD {
            return;
        }
        self.failures.remove(&domain);

        match self.lists.append_auto(&domain) {
            Ok(true) => {
                self.logs
                    .log(format!("[AUTO-DPI] + {domain} → VPN ({reason})"));
                if let Ok(mut nat) = self.nat.lock() {
                    self.promoted_fakes.extend(nat.promote_to_vpn(&domain));
                }
                let _ = self.lists.flush_auto();
            }
            Ok(false) => {}
            Err(e) => self
                .logs
                .log(format!("[AUTO-DPI] append_auto {domain}: {e}")),
        }
    }

    /// A direct connection succeeded — forget any pending failures for the domain.
    pub(super) fn record_success(&mut self, domain: &str) {
        self.failures.remove(&normalize_domain(domain));
    }
}
