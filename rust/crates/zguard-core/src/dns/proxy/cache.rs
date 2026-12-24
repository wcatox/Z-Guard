use std::hash::{Hash, Hasher};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::metrics::DnsMetrics;
use crate::{RoutingMode, SmartMode};

use super::super::wire;
use super::DnsConfig;

const DNS_CACHE_MAX_ENTRIES: usize = 1024;
const DNS_CACHE_MIN_TTL_SECS: u64 = 15;
const DNS_CACHE_MAX_TTL_SECS: u64 = 120;

/// Cache key for DNS responses: (lowercase qname, qtype, mode_key, list_generation, is_tcp)
#[derive(Debug, Clone, Eq)]
pub(super) struct DnsCacheKey {
    pub(super) qname_lower: String,
    pub(super) qtype: u16,
    pub(super) mode_key: u8,
    pub(super) list_gen: u64,
    pub(super) is_tcp: bool,
}

impl PartialEq for DnsCacheKey {
    fn eq(&self, other: &Self) -> bool {
        self.qname_lower == other.qname_lower
            && self.qtype == other.qtype
            && self.mode_key == other.mode_key
            && self.list_gen == other.list_gen
            && self.is_tcp == other.is_tcp
    }
}

impl Hash for DnsCacheKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.qname_lower.hash(state);
        self.qtype.hash(state);
        self.mode_key.hash(state);
        self.list_gen.hash(state);
        self.is_tcp.hash(state);
    }
}

/// Only cache clean, non-truncated `NOERROR` responses.
pub(super) fn should_cache_response(response: &[u8]) -> bool {
    if response.len() < 12 {
        return false;
    }
    let rcode = response[3] & 0x0f;
    let truncated = (response[2] & 0x02) != 0;
    rcode == 0 && !truncated
}

/// Cached DNS response entry.
#[derive(Debug, Clone)]
struct DnsCacheEntry {
    response: Vec<u8>,
    expires_at: Instant,
}

pub(super) struct DnsResponseCache {
    map: Mutex<lru::LruCache<DnsCacheKey, DnsCacheEntry>>,
}

impl DnsResponseCache {
    pub(super) fn new() -> Self {
        Self {
            map: Mutex::new(lru::LruCache::new(
                std::num::NonZeroUsize::new(DNS_CACHE_MAX_ENTRIES).unwrap(),
            )),
        }
    }

    pub(super) fn get(&self, key: &DnsCacheKey, metrics: &DnsMetrics) -> Option<Vec<u8>> {
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = map.get_mut(key) {
            if entry.expires_at > Instant::now() {
                DnsMetrics::inc(&metrics.cache_hits);
                let response = entry.response.clone();
                return Some(response);
            } else {
                map.pop(key);
            }
        }
        DnsMetrics::inc(&metrics.cache_misses);
        None
    }

    pub(super) fn insert(&self, key: DnsCacheKey, response: Vec<u8>, ttl_secs: u32) {
        let ttl_secs = ttl_secs.clamp(DNS_CACHE_MIN_TTL_SECS as u32, DNS_CACHE_MAX_TTL_SECS as u32);
        let expires_at = Instant::now() + Duration::from_secs(ttl_secs as u64);
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        map.put(
            key,
            DnsCacheEntry {
                response,
                expires_at,
            },
        );
    }

    pub(super) fn clear(&self) {
        self.map.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    pub(super) fn extract_ttl(response: &[u8]) -> u32 {
        if response.len() < 12 {
            return DNS_CACHE_MIN_TTL_SECS as u32;
        }
        let qdcount = u16::from_be_bytes([response[4], response[5]]) as usize;
        let ancount = u16::from_be_bytes([response[6], response[7]]) as usize;
        if ancount == 0 {
            return DNS_CACHE_MIN_TTL_SECS as u32;
        }
        let mut offset = 12usize;
        for _ in 0..qdcount {
            let Some(next) = wire::skip_name(response, offset) else {
                return DNS_CACHE_MIN_TTL_SECS as u32;
            };
            let Some(after_q) = next.checked_add(4) else {
                return DNS_CACHE_MIN_TTL_SECS as u32;
            };
            if after_q > response.len() {
                return DNS_CACHE_MIN_TTL_SECS as u32;
            }
            offset = after_q;
        }
        let mut min_ttl = u32::MAX;
        for _ in 0..ancount {
            let Some(next) = wire::skip_name(response, offset) else {
                break;
            };
            let Some(rdata_start) = next.checked_add(10) else {
                break;
            };
            if rdata_start > response.len() {
                break;
            }
            let rtype = u16::from_be_bytes([response[next], response[next + 1]]);
            let ttl = u32::from_be_bytes([
                response[next + 4],
                response[next + 5],
                response[next + 6],
                response[next + 7],
            ]);
            let rdlen = u16::from_be_bytes([response[next + 8], response[next + 9]]) as usize;
            let Some(end) = rdata_start.checked_add(rdlen) else {
                break;
            };
            if end > response.len() {
                break;
            }
            if rtype == wire::TYPE_A || rtype == wire::TYPE_AAAA {
                min_ttl = min_ttl.min(ttl);
            }
            offset = end;
        }
        if min_ttl == u32::MAX {
            DNS_CACHE_MIN_TTL_SECS as u32
        } else {
            min_ttl
        }
    }
}

/// Mode key for cache: 0=direct, 1=vpn, 2=smart, 3=full
pub(super) fn mode_key(
    config: &DnsConfig,
    lists: &crate::lists::DomainLists,
    question_name: &str,
) -> u8 {
    if config.routing_mode == RoutingMode::Full {
        let smart_enabled = config
            .smart_dns
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .is_some();
        if config.allow_smart_in_full && smart_enabled && lists.is_smart(question_name) {
            return 2;
        }
        return 3;
    }
    let smart_enabled = config
        .smart_dns
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .is_some();
    if smart_enabled && lists.is_smart(question_name) {
        return 2;
    }
    if lists.is_vpn(question_name, config.routing_mode) {
        return 1;
    }
    if smart_enabled
        && config.smart_dns_mode == SmartMode::All
        && !lists.direct.matches(question_name)
    {
        return 2;
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lists::{DomainLists, DomainSet};

    #[test]
    fn mode_key_prefers_vpn_over_smart_all() {
        let mut cfg = DnsConfig::new(
            "10.66.66.1:53".parse().unwrap(),
            "1.1.1.1:53".parse().unwrap(),
            std::net::Ipv4Addr::new(198, 51, 100, 1),
        );
        cfg.routing_mode = RoutingMode::Split;
        cfg.smart_dns = Some("203.0.113.5".into());
        cfg.smart_dns_mode = SmartMode::All;

        let lists = DomainLists {
            vpn: DomainSet::from_text("vpn.example\n"),
            smart: DomainSet::from_text("smart.example\n"),
            ..DomainLists::default()
        };
        assert_eq!(mode_key(&cfg, &lists, "smart.example"), 2);
        assert_eq!(mode_key(&cfg, &lists, "vpn.example"), 1);
        assert_eq!(mode_key(&cfg, &lists, "other.example"), 2);
    }

    #[test]
    fn mode_key_full_mode_smart_opt_in() {
        let smart_cfg = {
            let mut c = DnsConfig::new(
                "10.66.66.1:53".parse().unwrap(),
                "1.1.1.1:53".parse().unwrap(),
                std::net::Ipv4Addr::new(198, 51, 100, 1),
            );
            c.routing_mode = RoutingMode::Full;
            c.smart_dns = Some("203.0.113.5".into());
            c.allow_smart_in_full = true;
            c
        };
        let failclosed_cfg = {
            let mut c = smart_cfg.clone();
            c.allow_smart_in_full = false;
            c
        };

        let lists = DomainLists {
            vpn: DomainSet::from_text("vpn.example\n"),
            smart: DomainSet::from_text("smart.example\n"),
            ..DomainLists::default()
        };

        // allow_smart_in_full == true: smart domains -> 2, others -> 3
        assert_eq!(mode_key(&smart_cfg, &lists, "smart.example"), 2);
        assert_eq!(mode_key(&smart_cfg, &lists, "vpn.example"), 3);
        assert_eq!(mode_key(&smart_cfg, &lists, "other.example"), 3);

        // allow_smart_in_full == false (VPS default): 3 even for smart domains
        assert_eq!(mode_key(&failclosed_cfg, &lists, "smart.example"), 3);
        assert_eq!(mode_key(&failclosed_cfg, &lists, "other.example"), 3);
    }
}
