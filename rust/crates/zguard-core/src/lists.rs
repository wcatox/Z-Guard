//! Domain lists, split-routing decisions, self-learning autohostlist, and DNS->IP cache.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use crate::RoutingMode;

pub const VPN_FILE: &str = "vpn-domains.txt";
pub const DIRECT_FILE: &str = "direct-dpi.txt";
pub const AUTO_FILE: &str = "autohostlist.txt";
pub const SMART_FILE: &str = "smart-dns-domains.txt";
pub const DPI_CONFIG_FILE: &str = "dpi-config.lua";

const IP_CACHE_MAX: usize = 4096;
const IP_CACHE_TTL: Duration = Duration::from_secs(7200);

pub fn normalize_domain(raw: &str) -> String {
    let token = raw
        .trim()
        .split(|c: char| c.is_whitespace() || c == '#')
        .next()
        .unwrap_or("");
    if token.is_empty() || token.starts_with('#') {
        return String::new();
    }
    let mut normalized = token.to_ascii_lowercase();
    if let Some(rest) = normalized.strip_prefix("*.") {
        normalized = rest.to_string();
    }
    normalized
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_string()
}

pub fn is_cis_tld(host: &str) -> bool {
    let host = host.trim_end_matches('.');
    host.ends_with(".ru")
        || host.ends_with(".su")
        || host.ends_with(".by")
        || host.ends_with(".kz")
        || host.ends_with(".xn--p1ai")
}

#[derive(Debug, Clone, Default)]
pub struct DomainSet {
    names: HashSet<String>,
}

impl DomainSet {
    pub fn from_text(text: &str) -> Self {
        let mut names = HashSet::new();
        for line in text.lines() {
            let normalized = normalize_domain(line);
            if !normalized.is_empty() && normalized.parse::<Ipv4Addr>().is_err() {
                names.insert(normalized);
            }
        }
        Self { names }
    }

    pub fn from_file(path: impl AsRef<Path>) -> Self {
        fs::read_to_string(path)
            .map(|text| Self::from_text(&text))
            .unwrap_or_default()
    }

    pub fn len(&self) -> usize {
        self.names.len()
    }

    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }

    pub fn matches(&self, host: &str) -> bool {
        let host = host.trim_end_matches('.');
        let mut candidate = host;
        loop {
            if self.names.contains(candidate) {
                return true;
            }
            match candidate.find('.') {
                Some(index) => candidate = &candidate[index + 1..],
                None => return false,
            }
        }
    }

    pub fn contains(&self, host: &str) -> bool {
        self.matches(&host.to_ascii_lowercase())
    }

    pub fn iter(&self) -> impl Iterator<Item = &str> {
        self.names.iter().map(String::as_str)
    }
}

#[derive(Debug, Clone, Default)]
pub struct DomainLists {
    pub vpn: DomainSet,
    pub direct: DomainSet,
    pub auto: DomainSet,
    pub smart: DomainSet,
    pub auto_ips: HashSet<Ipv4Addr>,
}

fn parse_ip_set(text: &str) -> HashSet<Ipv4Addr> {
    let mut ips = HashSet::new();
    for line in text.lines() {
        let tok = normalize_domain(line);
        if let Ok(ip) = tok.parse::<Ipv4Addr>() {
            if !ip.is_unspecified() && !ip.is_loopback() {
                ips.insert(ip);
            }
        }
    }
    ips
}

impl DomainLists {
    pub fn load_dir(dir: impl AsRef<Path>) -> Self {
        let dir = dir.as_ref();
        let auto_text = fs::read_to_string(dir.join(AUTO_FILE)).unwrap_or_default();
        Self {
            vpn: DomainSet::from_file(dir.join(VPN_FILE)),
            direct: DomainSet::from_file(dir.join(DIRECT_FILE)),
            auto: DomainSet::from_text(&auto_text),
            smart: DomainSet::from_file(dir.join(SMART_FILE)),
            auto_ips: parse_ip_set(&auto_text),
        }
    }

    pub fn has_auto_ip(&self, ip: Ipv4Addr) -> bool {
        self.auto_ips.contains(&ip)
    }

    pub fn auto_count(&self) -> usize {
        self.auto.len() + self.auto_ips.len()
    }

    pub fn is_smart(&self, host: &str) -> bool {
        self.smart.matches(host)
    }

    pub fn is_vpn(&self, host: &str, mode: RoutingMode) -> bool {
        if mode == RoutingMode::Full {
            return true;
        }
        if self.direct.matches(host) {
            return false;
        }
        if self.auto.matches(host) {
            return true;
        }
        self.vpn.matches(host)
    }
}

#[derive(Debug, Clone)]
struct CachedIp {
    domain: String,
    updated_at: Instant,
}

#[derive(Debug, Default)]
pub struct DnsIpCache {
    map: RwLock<HashMap<Ipv4Addr, CachedIp>>,
}

impl DnsIpCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record(&self, domain: &str, ips: &[Ipv4Addr]) {
        if ips.is_empty() {
            return;
        }
        let domain = normalize_domain(domain);
        if domain.is_empty() || domain.parse::<Ipv4Addr>().is_ok() {
            return;
        }
        let now = Instant::now();
        let mut map = self.map.write().unwrap_or_else(|e| e.into_inner());
        if map.len() >= IP_CACHE_MAX {
            map.retain(|_, v| now.duration_since(v.updated_at) < IP_CACHE_TTL);
            if map.len() >= IP_CACHE_MAX {
                map.clear();
            }
        }
        for &ip in ips {
            if ip.is_unspecified() || ip.is_loopback() {
                continue;
            }
            map.insert(
                ip,
                CachedIp {
                    domain: domain.clone(),
                    updated_at: now,
                },
            );
        }
    }

    pub fn lookup(&self, ip: Ipv4Addr) -> Option<String> {
        let map = self.map.read().unwrap_or_else(|e| e.into_inner());
        map.get(&ip)
            .filter(|entry| entry.updated_at.elapsed() < IP_CACHE_TTL)
            .map(|entry| entry.domain.clone())
    }

    pub fn ips_for_domain(&self, domain: &str) -> Vec<Ipv4Addr> {
        let domain = normalize_domain(domain);
        if domain.is_empty() {
            return Vec::new();
        }
        let map = self.map.read().unwrap_or_else(|e| e.into_inner());
        map.iter()
            .filter(|(_, entry)| {
                entry.updated_at.elapsed() < IP_CACHE_TTL && entry.domain == domain
            })
            .map(|(ip, _)| *ip)
            .collect()
    }
}

#[derive(Debug)]
pub struct ListStore {
    dir: PathBuf,
    current: RwLock<Arc<DomainLists>>,
    write_lock: Mutex<()>,
    auto_generation: AtomicU64,
    sync_generation: AtomicU64,
}

impl ListStore {
    pub fn new(dir: impl Into<PathBuf>) -> io::Result<Self> {
        let dir = dir.into();
        ensure_files(&dir)?;
        let lists = DomainLists::load_dir(&dir);
        Ok(Self {
            dir,
            current: RwLock::new(Arc::new(lists)),
            write_lock: Mutex::new(()),
            auto_generation: AtomicU64::new(0),
            sync_generation: AtomicU64::new(0),
        })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn snapshot(&self) -> Arc<DomainLists> {
        self.current
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn auto_generation(&self) -> u64 {
        self.auto_generation.load(Ordering::Relaxed)
    }

    pub fn sync_generation(&self) -> u64 {
        self.sync_generation.load(Ordering::Relaxed)
    }

    pub fn bump_sync_generation(&self) {
        self.sync_generation.fetch_add(1, Ordering::Relaxed);
    }

    pub fn reload(&self) -> Arc<DomainLists> {
        let lists = Arc::new(DomainLists::load_dir(&self.dir));
        *self.current.write().unwrap_or_else(|e| e.into_inner()) = lists.clone();
        lists
    }

    pub fn append_auto(&self, host: &str) -> io::Result<bool> {
        let normalized = normalize_domain(host);
        if normalized.is_empty()
            || !normalized.contains('.')
            || normalized.parse::<Ipv4Addr>().is_ok()
            || is_cis_tld(&normalized)
        {
            return Ok(false);
        }

        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let snap = self.snapshot();
        if snap.direct.matches(&normalized)
            || snap.vpn.matches(&normalized)
            || snap.auto.matches(&normalized)
        {
            return Ok(false);
        }

        let path = self.dir.join(AUTO_FILE);
        let mut content = fs::read_to_string(&path).unwrap_or_default();
        if !content.is_empty() && !content.ends_with('\n') {
            content.push('\n');
        }
        content.push_str(&normalized);
        content.push('\n');

        let tmp = path.with_extension("tmp");
        fs::write(&tmp, content.as_bytes())?;
        fs::rename(&tmp, &path)?;

        self.reload();
        self.auto_generation.fetch_add(1, Ordering::Relaxed);
        Ok(true)
    }

    /// Объединяет входящий автосписок с локальным, не удаляя локальные записи.
    pub fn merge_auto(&self, incoming: &[String]) -> io::Result<bool> {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let path = self.dir.join(AUTO_FILE);
        let mut content = fs::read_to_string(&path).unwrap_or_default();
        let mut existing: HashSet<String> = content
            .lines()
            .map(normalize_domain)
            .filter(|l| !l.is_empty())
            .collect();
        let mut added = false;
        for item in incoming {
            let normalized = normalize_domain(item);
            if normalized.is_empty() || !existing.insert(normalized.clone()) {
                continue;
            }
            if !content.is_empty() && !content.ends_with('\n') {
                content.push('\n');
            }
            content.push_str(&normalized);
            content.push('\n');
            added = true;
        }
        if !added {
            return Ok(false);
        }
        let tmp = path.with_extension("tmp");
        fs::write(&tmp, content.as_bytes())?;
        fs::rename(&tmp, &path)?;
        self.reload();
        self.auto_generation.fetch_add(1, Ordering::Relaxed);
        Ok(true)
    }

    pub fn append_auto_ip(&self, ip: Ipv4Addr) -> io::Result<bool> {
        if ip.is_unspecified()
            || ip.is_loopback()
            || ip.is_private()
            || ip.is_link_local()
            || ip.is_multicast()
        {
            return Ok(false);
        }

        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        if self.snapshot().auto_ips.contains(&ip) {
            return Ok(false);
        }

        let path = self.dir.join(AUTO_FILE);
        let mut content = fs::read_to_string(&path).unwrap_or_default();
        if !content.is_empty() && !content.ends_with('\n') {
            content.push('\n');
        }
        content.push_str(&ip.to_string());
        content.push('\n');

        let tmp = path.with_extension("tmp");
        fs::write(&tmp, content.as_bytes())?;
        fs::rename(&tmp, &path)?;

        self.reload();
        self.auto_generation.fetch_add(1, Ordering::Relaxed);
        Ok(true)
    }
}

pub fn ensure_files(dir: impl AsRef<Path>) -> io::Result<()> {
    let dir = dir.as_ref();
    fs::create_dir_all(dir)?;
    for name in [VPN_FILE, DIRECT_FILE, AUTO_FILE] {
        let path = dir.join(name);
        if !path.exists() {
            fs::write(path, b"")?;
        }
    }
    let smart = dir.join(SMART_FILE);
    if !smart.exists() {
        fs::write(smart, default_smart_domains_text())?;
    }
    Ok(())
}

pub fn default_smart_domains_text() -> &'static str {
    concat!(
        "# Google AI Studio & Gemini (через Smart DNS / SNI-прокси)\n",
        "aistudio.google.com\n",
        "alkalimakersuite-pa.clients6.google.com\n",
        "webchannel-alkalimakersuite-pa.clients6.google.com\n",
        "alkalicore-pa.clients6.google.com\n",
        "generativelanguage.googleapis.com\n",
        "aistudiocdn.com\n",
        "ai.google.dev\n",
        "makersuite.google.com\n",
        "ai.studio\n",
        "waa-pa.clients6.google.com\n",
        "jnn-pa.googleapis.com\n",
        "proactivebackend-pa.googleapis.com\n",
        "gemini.google.com\n",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lists(vpn: &str, direct: &str, auto: &str, smart: &str) -> DomainLists {
        DomainLists {
            vpn: DomainSet::from_text(vpn),
            direct: DomainSet::from_text(direct),
            auto: DomainSet::from_text(auto),
            smart: DomainSet::from_text(smart),
            auto_ips: HashSet::new(),
        }
    }

    #[test]
    fn parses_comments_wildcards_and_case() {
        let set = DomainSet::from_text("# c\n*.Example.COM # t\n.example.org\nplain.net x\n");
        assert!(set.matches("example.com"));
        assert!(set.matches("www.example.com"));
        assert!(set.matches("example.org"));
        assert!(set.matches("plain.net"));
        assert!(!set.matches("notplain.net"));
        assert_eq!(set.len(), 3);
    }

    #[test]
    fn routing_priority_and_append_auto() {
        let l = lists("discord.com\nyoutube.com", "discord.com", "", "");
        assert!(!l.is_vpn("discord.com", RoutingMode::Split));
        assert!(l.is_vpn("youtube.com", RoutingMode::Split));

        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(DIRECT_FILE), "discord.com\n").unwrap();
        let store = ListStore::new(dir.path()).unwrap();
        assert!(!store.append_auto("yandex.ru").unwrap());
        assert!(store.append_auto("Blocked.Example.").unwrap());
        assert_eq!(store.auto_generation(), 1);
        assert!(!store.append_auto("sub.blocked.example").unwrap());
        assert!(store
            .snapshot()
            .is_vpn("sub.blocked.example", RoutingMode::Split));
        assert!(!store.append_auto("discord.com").unwrap());
        assert!(!store
            .snapshot()
            .is_vpn("cdn.discord.com", RoutingMode::Split));
    }

    #[test]
    fn dns_ip_cache_roundtrip() {
        let cache = DnsIpCache::new();
        let ip = Ipv4Addr::new(203, 0, 113, 10);
        cache.record("Example.COM.", &[ip, Ipv4Addr::LOCALHOST]);
        assert_eq!(cache.lookup(ip).as_deref(), Some("example.com"));
        assert_eq!(cache.lookup(Ipv4Addr::LOCALHOST), None);
        assert_eq!(cache.ips_for_domain("example.com"), vec![ip]);
    }
}
