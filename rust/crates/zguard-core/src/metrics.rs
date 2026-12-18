//! DNS and routing counters exposed to the UI.

use std::sync::atomic::{AtomicU64, Ordering};

/// Atomic counters shared by the DNS proxy.
#[derive(Debug, Default)]
pub struct DnsMetrics {
    pub queries: AtomicU64,
    pub smart_queries: AtomicU64,
    pub vpn_queries: AtomicU64,
    pub direct_queries: AtomicU64,
    pub suppressed: AtomicU64,
    pub routes_added: AtomicU64,
    pub failures: AtomicU64,
    pub cache_hits: AtomicU64,
    pub cache_misses: AtomicU64,
}

/// A plain snapshot suitable for JSON serialization by the UI layer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DnsMetricsSnapshot {
    pub queries: u64,
    pub smart_queries: u64,
    pub vpn_queries: u64,
    pub direct_queries: u64,
    pub suppressed: u64,
    pub routes_added: u64,
    pub failures: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
}

impl DnsMetrics {
    pub fn inc(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> DnsMetricsSnapshot {
        DnsMetricsSnapshot {
            queries: self.queries.load(Ordering::Relaxed),
            smart_queries: self.smart_queries.load(Ordering::Relaxed),
            vpn_queries: self.vpn_queries.load(Ordering::Relaxed),
            direct_queries: self.direct_queries.load(Ordering::Relaxed),
            suppressed: self.suppressed.load(Ordering::Relaxed),
            routes_added: self.routes_added.load(Ordering::Relaxed),
            failures: self.failures.load(Ordering::Relaxed),
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            cache_misses: self.cache_misses.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_reflects_counters() {
        let metrics = DnsMetrics::default();
        DnsMetrics::inc(&metrics.queries);
        DnsMetrics::inc(&metrics.queries);
        DnsMetrics::inc(&metrics.smart_queries);

        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.queries, 2);
        assert_eq!(snapshot.smart_queries, 1);
        assert_eq!(snapshot.vpn_queries, 0);
    }
}
