//! Cross-platform Z-Guard core.
//!
//! This crate deliberately avoids platform APIs. Windows/Android/Linux
//! integration is layered on top through small traits such as
//! [`RouteSink`](net::RouteSink) and the transport adapters added in later
//! steps.

#![deny(unsafe_code)]

pub mod ai;
pub mod dns;
pub mod lists;
pub mod log;
pub mod metrics;
pub mod net;
pub mod sync;
pub mod transport;
pub mod tun;
pub mod warp;

pub use ai::{
    diagnose_network, filter_safe_tail_domains, list_ai_models, resolve_tail,
    suggest_dpi_candidates, suggest_routing, test_ai_connection, DpiCandidate, DpiFailureReason,
    DpiTelemetryEvent, DpiTelemetryLog, NetworkDiagSnapshot, NetworkDiagnosis, RoutingSuggestion,
    TailResolution,
};
pub use dns::{DnsConfig, DnsProxy};
pub use lists::{
    default_smart_domains_text, ensure_files, DnsIpCache, DomainLists, DomainSet, ListStore,
    DPI_CONFIG_FILE,
};
pub use log::LogBuffer;
pub use metrics::{DnsMetrics, DnsMetricsSnapshot};
pub use net::{is_unsafe_ip, parse_cidr, NoopRouteSink, RouteSink};
pub use sync::{load_ai_config, save_ai_config, AI_CONFIG_FILE};
pub use transport::{ObfsTransportFactory, TransportMode};
pub use tun::{channel as tun_channel, ChannelTunRx, ChannelTunTx, HostChannel};
pub use zguard_proto::{AiConfig, AiPrompts, AiProvider};

/// Split-tunnel mode selected in the client UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoutingMode {
    /// Only listed domains go through the tunnel (`electrovelik`).
    Split,
    /// Everything goes through the tunnel (`full`).
    Full,
}

impl RoutingMode {
    /// Same fallback as the Go client: anything except `full` is split.
    pub fn from_config(value: &str) -> Self {
        if value == "full" {
            Self::Full
        } else {
            Self::Split
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Split => "electrovelik",
            Self::Full => "full",
        }
    }
}

/// Smart DNS scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmartMode {
    /// Only domains from `smart-dns-domains.txt`.
    List,
    /// Every domain that is not handled by another rule.
    All,
}

impl SmartMode {
    /// Same fallback as the Go client: anything except `all` is `list`.
    pub fn from_config(value: &str) -> Self {
        if value == "all" {
            Self::All
        } else {
            Self::List
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routing_mode_fallback_matches_go() {
        assert_eq!(RoutingMode::from_config("full"), RoutingMode::Full);
        assert_eq!(RoutingMode::from_config("electrovelik"), RoutingMode::Split);
        assert_eq!(RoutingMode::from_config("garbage"), RoutingMode::Split);
    }

    #[test]
    fn smart_mode_fallback_matches_go() {
        assert_eq!(SmartMode::from_config("all"), SmartMode::All);
        assert_eq!(SmartMode::from_config("list"), SmartMode::List);
        assert_eq!(SmartMode::from_config("garbage"), SmartMode::List);
    }
}
