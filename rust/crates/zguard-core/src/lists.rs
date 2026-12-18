//! Domain lists, split-routing decisions, self-learning autohostlist, and DNS->IP cache.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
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

/// Максимум записей в `autohostlist.txt` (старые вытесняются).
pub const AUTO_MAX_ENTRIES: usize = 5000;
const IP_CACHE_MAX: usize = 4096;
const IP_CACHE_TTL: Duration = Duration::from_secs(7200);
const AUTO_WRITE_DEBOUNCE: Duration = Duration::from_millis(500);
const AUTO_FLUSH_THRESHOLD: usize = 8;

const LOCAL_SUFFIXES: &[&str] = &[
    ".local",
    ".lan",
    ".home",
    ".internal",
    ".arpa",
    ".localhost",
];

/// Домены связности и системного push — никогда не должны попадать в автосписок.
const SYSTEM_PUSH_DOMAINS: &[&str] = &[
    "connectivitycheck.gstatic.com",
    "clients3.google.com",
    "mtalk.google.com",
    "msftconnecttest.com",
    "www.msftconnecttest.com",
    "captive.apple.com",
    "detectportal.firefox.com",
    "nmcheck.gnome.org",
];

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

const CIS_SUFFIXES: &[&str] = &[".ru", ".рф", ".su", ".by", ".kz", ".uz", ".xn--p1ai"];

pub fn is_cis_tld(host: &str) -> bool {
    let host = host.trim_end_matches('.');
    CIS_SUFFIXES.iter().any(|suffix| host.ends_with(suffix))
}

/// Единый для Core / Windows / Linux фильтр доменов, пригодных для autohostlist.
pub fn is_auto_eligible(
    host: &str,
    lists: &DomainLists,
    custom_direct: Option<&DomainSet>,
) -> bool {
    let host = normalize_domain(host);
    if host.is_empty() || !host.contains('.') {
        return false;
    }
    if host.parse::<IpAddr>().is_ok() {
        return false;
    }
    if LOCAL_SUFFIXES.iter().any(|suffix| host.ends_with(suffix)) {
        return false;
    }
    if is_cis_tld(&host) {
        return false;
    }
    if SYSTEM_PUSH_DOMAINS
        .iter()
        .any(|domain| host == *domain || host.ends_with(&format!(".{domain}")))
    {
        return false;
    }
    if lists.direct.matches(&host) || custom_direct.is_some_and(|set| set.matches(&host)) {
        return false;
    }
    !lists.vpn.matches(&host) && !lists.auto.matches(&host)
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

    pub fn insert(&mut self, domain: String) -> bool {
        self.names.insert(domain)
    }

    pub fn remove(&mut self, domain: &str) -> bool {
        self.names.remove(domain)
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

#[derive(Debug, Default)]
struct AutoBuffer {
    /// Порядок вставки записей автосписка (домены и IPv4 в одном списке).
    order: VecDeque<String>,
    members: HashSet<String>,
    /// Записи, ещё не записанные на диск.
    pending: Vec<String>,
    /// Записи, вытесненные из-за лимита: их нужно убрать с диска.
    evicted: Vec<String>,
    last_write: Option<Instant>,
}

#[derive(Debug)]
pub struct ListStore {
    dir: PathBuf,
    current: RwLock<Arc<DomainLists>>,
    write_lock: Mutex<()>,
    auto_buffer: Mutex<AutoBuffer>,
    auto_generation: AtomicU64,
    sync_generation: AtomicU64,
}

fn read_auto_entries(path: impl AsRef<Path>) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for line in fs::read_to_string(path).unwrap_or_default().lines() {
        let entry = normalize_domain(line);
        if entry.is_empty() {
            continue;
        }
        if seen.insert(entry.clone()) {
            out.push(entry);
        }
    }
    out
}

impl ListStore {
    pub fn new(dir: impl Into<PathBuf>) -> io::Result<Self> {
        let dir = dir.into();
        ensure_files(&dir)?;
        let lists = DomainLists::load_dir(&dir);
        let entries = read_auto_entries(dir.join(AUTO_FILE));
        let members: HashSet<String> = entries.iter().cloned().collect();
        Ok(Self {
            dir,
            current: RwLock::new(Arc::new(lists)),
            write_lock: Mutex::new(()),
            auto_buffer: Mutex::new(AutoBuffer {
                order: entries.into(),
                members,
                pending: Vec::new(),
                evicted: Vec::new(),
                last_write: None,
            }),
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

    fn reload_snapshot(&self) -> Arc<DomainLists> {
        let lists = Arc::new(DomainLists::load_dir(&self.dir));
        *self.current.write().unwrap_or_else(|e| e.into_inner()) = lists.clone();
        lists
    }

    pub fn reload(&self) -> Arc<DomainLists> {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let entries = read_auto_entries(self.dir.join(AUTO_FILE));
        let members: HashSet<String> = entries.iter().cloned().collect();
        {
            let mut buf = self.auto_buffer.lock().unwrap_or_else(|e| e.into_inner());
            buf.order = entries.into();
            buf.members = members;
            buf.pending.clear();
            buf.evicted.clear();
        }
        self.reload_snapshot()
    }

    pub fn append_auto(&self, host: &str) -> io::Result<bool> {
        let normalized = normalize_domain(host);
        let snap = self.snapshot();
        if !is_auto_eligible(&normalized, &snap, None) {
            return Ok(false);
        }

        let mut should_flush = false;
        {
            let mut buf = self.auto_buffer.lock().unwrap_or_else(|e| e.into_inner());
            if !buf.members.insert(normalized.clone()) {
                return Ok(false);
            }
            buf.order.push_back(normalized.clone());
            buf.pending.push(normalized.clone());
            while buf.order.len() > AUTO_MAX_ENTRIES {
                if let Some(old) = buf.order.pop_front() {
                    buf.members.remove(&old);
                    buf.evicted.push(old);
                }
            }
            if buf.pending.len() >= AUTO_FLUSH_THRESHOLD
                || !buf.evicted.is_empty()
                || buf
                    .last_write
                    .is_none_or(|t| t.elapsed() >= AUTO_WRITE_DEBOUNCE)
            {
                should_flush = true;
            }
        }

        // Update in-memory snapshot immediately so routing reacts right away.
        {
            let mut cur = self.current.write().unwrap_or_else(|e| e.into_inner());
            let mut updated = (**cur).clone();
            updated.auto.names.insert(normalized);
            *cur = Arc::new(updated);
        }
        self.auto_generation.fetch_add(1, Ordering::Relaxed);

        if should_flush {
            self.flush_auto()?;
        }
        Ok(true)
    }

    fn write_auto_durable(&self, entries: &[String]) -> io::Result<()> {
        let path = self.dir.join(AUTO_FILE);
        let mut content = entries.join("\n");
        if !content.is_empty() {
            content.push('\n');
        }
        let tmp = path.with_extension("tmp");
        {
            use std::io::Write;
            let mut file = std::fs::File::create(&tmp)?;
            file.write_all(content.as_bytes())?;
            file.flush()?;
            file.sync_all()?;
        }
        fs::rename(&tmp, &path)?;
        if let Ok(dir) = std::fs::File::open(self.dir.as_os_str()) {
            let _ = dir.sync_all();
        }
        Ok(())
    }

    /// Сбрасывает накопленные записи автосписка на диск (с учётом лимита `AUTO_MAX_ENTRIES`).
    pub fn flush_auto(&self) -> io::Result<()> {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let (entries, has_changes) = {
            let mut buf = self.auto_buffer.lock().unwrap_or_else(|e| e.into_inner());
            if buf.pending.is_empty() && buf.evicted.is_empty() {
                (Vec::new(), false)
            } else {
                buf.pending.clear();
                buf.evicted.clear();
                buf.last_write = Some(Instant::now());
                (buf.order.iter().cloned().collect::<Vec<_>>(), true)
            }
        };
        if !has_changes {
            return Ok(());
        }

        self.write_auto_durable(&entries)?;
        self.reload_snapshot();
        Ok(())
    }

    /// Объединяет входящий автосписок с локальным, не удаляя локальные записи.
    pub fn merge_auto(&self, incoming: &[String]) -> io::Result<bool> {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let (entries, added) = {
            let mut buf = self.auto_buffer.lock().unwrap_or_else(|e| e.into_inner());
            let mut added = false;
            for item in incoming {
                let normalized = normalize_domain(item);
                if normalized.is_empty() || !buf.members.insert(normalized.clone()) {
                    continue;
                }
                buf.order.push_back(normalized);
                while buf.order.len() > AUTO_MAX_ENTRIES {
                    if let Some(old) = buf.order.pop_front() {
                        buf.members.remove(&old);
                    }
                }
                added = true;
            }
            if !added {
                (Vec::new(), false)
            } else {
                buf.pending.clear();
                buf.evicted.clear();
                buf.last_write = Some(Instant::now());
                (buf.order.iter().cloned().collect::<Vec<_>>(), true)
            }
        };
        if !added {
            return Ok(false);
        }
        self.write_auto_durable(&entries)?;
        self.reload_snapshot();
        self.auto_generation.fetch_add(1, Ordering::Relaxed);
        Ok(true)
    }

    pub fn append_auto_ip(&self, ip: Ipv4Addr) -> io::Result<bool> {
        if crate::net::is_unsafe_ip(Ipv4Addr::UNSPECIFIED, ip) {
            return Ok(false);
        }

        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let ip_str = ip.to_string();
        let entries = {
            let mut buf = self.auto_buffer.lock().unwrap_or_else(|e| e.into_inner());
            if !buf.members.insert(ip_str.clone()) {
                return Ok(false);
            }
            buf.order.push_back(ip_str);
            while buf.order.len() > AUTO_MAX_ENTRIES {
                if let Some(old) = buf.order.pop_front() {
                    buf.members.remove(&old);
                }
            }
            buf.pending.clear();
            buf.evicted.clear();
            buf.last_write = Some(Instant::now());
            buf.order.iter().cloned().collect::<Vec<_>>()
        };

        self.write_auto_durable(&entries)?;
        self.reload_snapshot();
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
    fn auto_filter_rejects_cis_local_ips_connectivity_and_direct() {
        let l = lists("vpn.example", "direct.example", "already.example", "");
        let custom = DomainSet::from_text("custom-direct.example");

        assert!(!is_auto_eligible("yandex.ru", &l, Some(&custom)));
        assert!(!is_auto_eligible("site.рф", &l, Some(&custom)));
        assert!(!is_auto_eligible("gov.by", &l, Some(&custom)));
        assert!(!is_auto_eligible("portal.kz", &l, Some(&custom)));
        assert!(!is_auto_eligible("news.uz", &l, Some(&custom)));
        assert!(!is_auto_eligible("printer.local", &l, Some(&custom)));
        assert!(!is_auto_eligible("router.lan", &l, Some(&custom)));
        assert!(!is_auto_eligible("localhost", &l, Some(&custom)));
        assert!(!is_auto_eligible("1.1.1.1", &l, Some(&custom)));
        assert!(!is_auto_eligible("2001:db8::1", &l, Some(&custom)));
        assert!(!is_auto_eligible(
            "connectivitycheck.gstatic.com",
            &l,
            Some(&custom)
        ));
        assert!(!is_auto_eligible("captive.apple.com", &l, Some(&custom)));
        assert!(!is_auto_eligible("sub.direct.example", &l, Some(&custom)));
        assert!(!is_auto_eligible(
            "sub.custom-direct.example",
            &l,
            Some(&custom)
        ));
        assert!(!is_auto_eligible("vpn.example", &l, Some(&custom)));
        assert!(!is_auto_eligible("already.example", &l, Some(&custom)));

        assert!(is_auto_eligible("blocked.example", &l, Some(&custom)));
    }

    #[test]
    fn auto_buffer_caps_at_5000_and_flushes() {
        let dir = tempfile::tempdir().unwrap();
        let store = ListStore::new(dir.path()).unwrap();
        for i in 0..5010 {
            let dom = format!("d{i}.example");
            assert!(store.append_auto(&dom).unwrap());
        }
        store.flush_auto().unwrap();
        let saved = fs::read_to_string(dir.path().join(AUTO_FILE)).unwrap();
        let lines: Vec<&str> = saved.lines().collect();
        assert_eq!(lines.len(), AUTO_MAX_ENTRIES);
        assert_eq!(lines.first().copied(), Some("d10.example"));
        assert_eq!(lines.last().copied(), Some("d5009.example"));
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
