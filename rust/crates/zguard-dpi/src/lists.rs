//! Stream A hostlists.

use std::path::Path;

use zguard_core::lists::{DomainSet, AUTO_FILE, DIRECT_FILE, VPN_FILE};

/// The three lists used by Stream A.
#[derive(Debug, Clone, Default)]
pub struct DpiLists {
    pub direct: DomainSet,
    pub vpn: DomainSet,
    pub auto: DomainSet,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsAction {
    /// Domain is in `direct-dpi.txt`: fake ClientHello + multidisorder.
    FakeAndSplit,
    /// Domain is in `autohostlist.txt`: multidisorder only.
    SplitOnly,
    /// VPN domain or unknown: pass untouched.
    Pass,
}

impl DpiLists {
    pub fn load_dir(dir: impl AsRef<Path>) -> Self {
        let dir = dir.as_ref();
        Self {
            direct: DomainSet::from_file(dir.join(DIRECT_FILE)),
            vpn: DomainSet::from_file(dir.join(VPN_FILE)),
            auto: DomainSet::from_file(dir.join(AUTO_FILE)),
        }
    }

    pub fn tls_action(&self, host: &str) -> TlsAction {
        if self.vpn.matches(host) {
            TlsAction::Pass
        } else if self.direct.matches(host) {
            TlsAction::FakeAndSplit
        } else if self.auto.matches(host) {
            TlsAction::SplitOnly
        } else {
            TlsAction::Pass
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn direct_wins_and_vpn_is_excluded() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(DIRECT_FILE), "discord.com\n").unwrap();
        fs::write(dir.path().join(VPN_FILE), "youtube.com\n").unwrap();
        fs::write(dir.path().join(AUTO_FILE), "blocked.example\n").unwrap();
        let lists = DpiLists::load_dir(dir.path());

        assert_eq!(
            lists.tls_action("gateway.discord.com"),
            TlsAction::FakeAndSplit
        );
        assert_eq!(lists.tls_action("www.youtube.com"), TlsAction::Pass);
        assert_eq!(lists.tls_action("blocked.example"), TlsAction::SplitOnly);
        assert_eq!(lists.tls_action("example.org"), TlsAction::Pass);
    }
}
