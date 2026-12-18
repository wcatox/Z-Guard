use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{rand_core::RngCore, OsRng};
use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use gotatun::x25519::{PublicKey, StaticSecret};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroize;
use zguard_proto::{AiConfig, CloudBundle, Profile, RoutingConfig, WgConfig};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerTransportMode {
    Hybrid,
    IcmpCgnat,
    UdpWgobfs,
}

impl ServerTransportMode {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "hybrid" => Some(Self::Hybrid),
            "icmp_cgnat" | "icmp" => Some(Self::IcmpCgnat),
            "udp_wgobfs" | "udp" => Some(Self::UdpWgobfs),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hybrid => "hybrid",
            Self::IcmpCgnat => "icmp_cgnat",
            Self::UdpWgobfs => "udp_wgobfs",
        }
    }

    pub fn allows_icmp(self) -> bool {
        matches!(self, Self::Hybrid | Self::IcmpCgnat)
    }

    pub fn allows_udp(self) -> bool {
        matches!(self, Self::Hybrid | Self::UdpWgobfs)
    }
}

fn default_dns_upstreams() -> Vec<String> {
    vec![
        "1.1.1.1:53".to_string(),
        "8.8.8.8:53".to_string(),
        "9.9.9.9:53".to_string(),
    ]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerCfg {
    #[serde(default)]
    pub public_ip: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default)]
    pub alt_port: u16,
    #[serde(default)]
    pub obfs_data: bool,
    #[serde(default = "default_wan")]
    pub wan_iface: String,
    #[serde(default = "default_transport")]
    pub transport: String,
    #[serde(default)]
    pub secret: String,
    #[serde(default)]
    pub server_priv: String,
    #[serde(default)]
    pub server_pub: String,
    #[serde(default = "default_subnet")]
    pub subnet: String,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    #[serde(default = "default_keepalive")]
    pub keepalive: u16,
    #[serde(default = "default_dns_upstreams")]
    pub dns_upstreams: Vec<String>,
    #[serde(default)]
    pub allow_sub_push: bool,
    #[serde(default)]
    pub share_ai_key_in_sub: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Client {
    pub id: String,
    pub name: String,
    pub ip: String,
    pub priv_key: String,
    pub pub_key: String,
    pub enabled: bool,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub transport: String,
    #[serde(default)]
    pub total_rx: u64,
    #[serde(default)]
    pub total_tx: u64,
    #[serde(default)]
    pub traffic_limit_gb: u64,
    #[serde(default)]
    pub expires_at: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DomainLists {
    #[serde(default)]
    pub vpn: Vec<String>,
    #[serde(default)]
    pub direct: Vec<String>,
    #[serde(default)]
    pub smart: Vec<String>,
    #[serde(default)]
    pub auto: Vec<String>,
    #[serde(default)]
    pub subnets: Vec<String>,
    #[serde(default)]
    pub apps: Vec<String>,
    #[serde(default)]
    pub dpi_config: String,
}

impl From<DomainLists> for CloudBundle {
    fn from(v: DomainLists) -> Self {
        Self {
            vpn: v.vpn,
            direct: v.direct,
            smart: v.smart,
            auto: v.auto,
            subnets: v.subnets,
            apps: v.apps,
            dpi_config: v.dpi_config,
            ai_config: None,
        }
    }
}

pub fn mask_api_key(key: &str) -> String {
    if key.is_empty() {
        return String::new();
    }
    if key.chars().count() > 8 {
        let prefix: String = key.chars().take(4).collect();
        format!("{prefix}****")
    } else {
        "****".to_string()
    }
}

pub fn sub_ai_config(cfg: &PanelConfig) -> Option<AiConfig> {
    if !cfg.ai_config.sync_with_panel {
        return None;
    }
    let mut ai = cfg.ai_config.clone();
    if !cfg.server.share_ai_key_in_sub {
        ai.api_key.clear();
    }
    Some(ai)
}

pub fn build_cloud_bundle(cfg: &PanelConfig) -> CloudBundle {
    let mut bundle: CloudBundle = cfg.lists.clone().into();
    bundle.ai_config = sub_ai_config(cfg);
    bundle
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PanelConfig {
    pub admin_user: String,
    pub admin_pass_hash: String,
    pub session_secret: String,
    pub sub_token: String,
    pub server: ServerCfg,
    #[serde(default)]
    pub clients: Vec<Client>,
    #[serde(default)]
    pub lists: DomainLists,
    #[serde(default)]
    pub ai_config: AiConfig,
}

fn default_port() -> u16 {
    51820
}
fn default_wan() -> String {
    "ens3".to_string()
}
fn default_transport() -> String {
    "hybrid".to_string()
}
fn default_subnet() -> String {
    "10.66.66".to_string()
}
fn default_mtu() -> u16 {
    1360
}
fn default_keepalive() -> u16 {
    15
}

pub struct Store {
    path: PathBuf,
    web_port: u16,
    inner: RwLock<Arc<PanelConfig>>,
}

impl Store {
    pub fn load_or_init(path: &Path, web_port: u16) -> Result<Arc<Self>> {
        #[cfg(unix)]
        fix_startup_permissions(path);
        if path.exists() {
            let bytes = fs::read(path).with_context(|| format!("read {}", path.display()))?;
            let mut cfg: PanelConfig = serde_json::from_slice(&bytes)
                .with_context(|| format!("parse {}", path.display()))?;
            if cfg.server.public_ip.trim().is_empty() {
                cfg.server.public_ip = detect_public_ip();
            }
            if cfg.server.wan_iface.trim().is_empty() {
                cfg.server.wan_iface = detect_wan_iface();
            }
            if cfg.server.subnet.trim().is_empty() {
                cfg.server.subnet = "10.66.66".into();
            }
            if cfg.server.mtu == 0 {
                cfg.server.mtu = 1360;
            }
            if cfg.server.keepalive == 0 {
                cfg.server.keepalive = 15;
            }
            if cfg.server.dns_upstreams.is_empty() {
                cfg.server.dns_upstreams = default_dns_upstreams();
            }
            if ServerTransportMode::parse(&cfg.server.transport).is_none() {
                cfg.server.transport = "hybrid".into();
            }
            let store = Arc::new(Self {
                path: path.to_path_buf(),
                web_port,
                inner: RwLock::new(Arc::new(cfg)),
            });
            store.save()?;
            return Ok(store);
        }

        let (s_priv, s_pub) = {
            let p1 = read_trim("/etc/wireguard/server_private.key");
            let p2 = read_trim("/etc/wireguard/server_public.key");
            if !p1.is_empty() && !p2.is_empty() {
                (p1, p2)
            } else {
                gen_wg_keypair()
            }
        };

        let secret = {
            let s = read_trim("/opt/zguard/secret.key");
            if s.is_empty() {
                rand_hex(16)
            } else {
                s
            }
        };

        let admin_pass = rand_hex(8);
        let subnet = "10.66.66".to_string();
        let mut clients = Vec::new();
        let c_priv = read_trim("/etc/wireguard/client_private.key");
        let c_pub = read_trim("/etc/wireguard/client_public.key");
        if !c_priv.is_empty() && !c_pub.is_empty() {
            clients.push(Client {
                id: rand_hex(6),
                name: "Main PC".into(),
                ip: format!("{subnet}.2"),
                priv_key: c_priv,
                pub_key: c_pub,
                enabled: true,
                created_at: iso_now(),
                transport: "icmp_cgnat".into(),
                total_rx: 0,
                total_tx: 0,
                traffic_limit_gb: 0,
                expires_at: 0,
                note: String::new(),
            });
        } else {
            let (priv_k, pub_k) = gen_wg_keypair();
            clients.push(Client {
                id: rand_hex(6),
                name: "Main PC".into(),
                ip: format!("{subnet}.2"),
                priv_key: priv_k,
                pub_key: pub_k,
                enabled: true,
                created_at: iso_now(),
                transport: "icmp_cgnat".into(),
                total_rx: 0,
                total_tx: 0,
                traffic_limit_gb: 0,
                expires_at: 0,
                note: String::new(),
            });
        }

        let cfg = PanelConfig {
            admin_user: "admin".into(),
            admin_pass_hash: hash_pass(&admin_pass),
            session_secret: rand_hex(32),
            sub_token: rand_hex(16),
            server: ServerCfg {
                public_ip: detect_public_ip(),
                port: 51820,
                alt_port: 0,
                obfs_data: false,
                wan_iface: detect_wan_iface(),
                transport: "hybrid".into(),
                secret,
                server_priv: s_priv,
                server_pub: s_pub,
                subnet: subnet.clone(),
                mtu: 1360,
                keepalive: 15,
                dns_upstreams: default_dns_upstreams(),
                allow_sub_push: false,
                share_ai_key_in_sub: false,
            },
            clients,
            lists: DomainLists {
                vpn: default_vpn_list(),
                direct: default_direct_list(),
                smart: default_smart_list(),
                auto: Vec::new(),
                subnets: Vec::new(),
                apps: Vec::new(),
                dpi_config: zguard_dpi::DEFAULT_DPI_CONFIG_LUA.to_string(),
            },
            ai_config: AiConfig::default(),
        };

        let store = Arc::new(Self {
            path: path.to_path_buf(),
            web_port,
            inner: RwLock::new(Arc::new(cfg)),
        });
        store.save()?;

        let cred_text =
            format!("URL: http://{subnet}.1:{web_port}\nUser: admin\nPassword: {admin_pass}\n");
        if let Some(parent) = path.parent() {
            let cred_path = parent.join("panel-credentials.txt");
            if fs::write(&cred_path, &cred_text).is_ok() {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&cred_path, fs::Permissions::from_mode(0o600));
                }
            }
        }
        println!("=== Z-GUARD PANEL INITIALIZED ===");
        print!("{cred_text}");
        println!("=================================");

        Ok(store)
    }

    #[allow(dead_code)]
    pub fn web_port(&self) -> u16 {
        self.web_port
    }

    pub fn snapshot(&self) -> Arc<PanelConfig> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        Arc::clone(&guard)
    }

    pub fn write<R>(&self, f: impl FnOnce(&mut PanelConfig) -> Result<R>) -> Result<R> {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let mut next = (**guard).clone();
        let res = f(&mut next)?;
        save_config_to_path(&self.path, &next)?;
        *guard = Arc::new(next);
        Ok(res)
    }

    pub fn write_in_memory<R>(&self, f: impl FnOnce(&mut PanelConfig) -> Result<R>) -> Result<R> {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let mut next = (**guard).clone();
        let res = f(&mut next)?;
        *guard = Arc::new(next);
        Ok(res)
    }

    pub fn save(&self) -> Result<()> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        save_config_to_path(&self.path, &guard)
    }

    /// Rotates the session secret (invalidating every existing cookie) and drops
    /// the plaintext `panel-credentials.txt` so starter credentials never linger
    /// after the admin password is changed or reset. Call with the config guard
    /// already held (e.g. inside `Store::write`).
    pub fn rotate_session_and_clean_creds(&self, cfg: &mut PanelConfig) {
        cfg.session_secret = rand_hex(32);
        if let Some(parent) = self.path.parent() {
            let _ = fs::remove_file(parent.join("panel-credentials.txt"));
        }
    }

    pub fn sub_url(&self, cfg: &PanelConfig) -> String {
        format!(
            "http://{}.1:{}/sub/{}",
            cfg.server.subnet, self.web_port, cfg.sub_token
        )
    }

    pub fn encode_link(
        &self,
        cfg: &PanelConfig,
        c: &Client,
        forced_transport: Option<&str>,
    ) -> String {
        let tr = forced_transport
            .filter(|s| *s == "icmp_cgnat" || *s == "udp_wgobfs")
            .unwrap_or_else(|| {
                if c.transport == "udp_wgobfs" || c.transport == "icmp_cgnat" {
                    c.transport.as_str()
                } else if cfg.server.transport == "udp_wgobfs" {
                    "udp_wgobfs"
                } else {
                    "icmp_cgnat"
                }
            });

        let profile = Profile {
            v: 1,
            name: c.name.clone(),
            endpoint: cfg.server.public_ip.clone(),
            port: cfg.server.port,
            transport: tr.to_string(),
            secret: cfg.server.secret.clone(),
            wg: WgConfig {
                client_priv: c.priv_key.clone(),
                server_pub: cfg.server.server_pub.clone(),
                address: format!("{}/32", c.ip),
                server_ip: format!("{}.1", cfg.server.subnet),
                mtu: cfg.server.mtu,
                keepalive: cfg.server.keepalive,
            },
            routing: RoutingConfig {
                mode: "electrovelik".into(),
                vpn_dns: "1.1.1.1".into(),
                lists_url: self.sub_url(cfg),
            },
            alt_port: cfg.server.alt_port,
            obfs_data: cfg.server.obfs_data,
            failover: true,
        };
        profile.encode_link().unwrap_or_default()
    }

    pub fn build_wg_conf(&self, cfg: &PanelConfig, c: &Client, mode: &str) -> String {
        if mode == "full" {
            format!(
                "[Interface]\nPrivateKey = {}\nAddress = {}/32\nDNS = 1.1.1.1\nMTU = {}\n\n[Peer]\nPublicKey = {}\nEndpoint = {}:{}\nAllowedIPs = 0.0.0.0/1, 128.0.0.0/1\nPersistentKeepalive = {}\n",
                c.priv_key, c.ip, cfg.server.mtu, cfg.server.server_pub, cfg.server.public_ip, cfg.server.port, cfg.server.keepalive
            )
        } else {
            format!(
                "[Interface]\nPrivateKey = {}\nAddress = {}/32\nMTU = {}\nTable = off\n\n[Peer]\nPublicKey = {}\nEndpoint = {}:{}\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = {}\n",
                c.priv_key, c.ip, cfg.server.mtu, cfg.server.server_pub, cfg.server.public_ip, cfg.server.port, cfg.server.keepalive
            )
        }
    }
}

pub fn next_free_ip(cfg: &PanelConfig) -> Result<String> {
    let used: HashSet<&str> = cfg.clients.iter().map(|c| c.ip.as_str()).collect();
    for i in 2..=254u8 {
        let ip = format!("{}.{}", cfg.server.subnet, i);
        if !used.contains(ip.as_str()) {
            return Ok(ip);
        }
    }
    Err(anyhow!(
        "В подсети {}.0/24 закончились свободные IP",
        cfg.server.subnet
    ))
}

pub fn gen_wg_keypair() -> (String, String) {
    let mut raw = [0u8; 32];
    OsRng.fill_bytes(&mut raw);
    let secret = StaticSecret::from(raw);
    raw.zeroize();
    let public = PublicKey::from(&secret);
    (
        STANDARD.encode(secret.to_bytes()),
        STANDARD.encode(public.as_bytes()),
    )
}

pub fn decode_key_32(b64: &str) -> Result<[u8; 32]> {
    let bytes = STANDARD
        .decode(b64.trim())
        .context("invalid base64 WireGuard key")?;
    bytes
        .try_into()
        .map_err(|_| anyhow!("WireGuard key must be 32 bytes"))
}

pub fn rand_hex(bytes_len: usize) -> String {
    let mut buf = vec![0u8; bytes_len];
    OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

pub fn hash_pass(pass: &str) -> String {
    hash_argon2(pass).unwrap_or_else(|_| {
        let salt = rand_hex(16);
        format!("{salt}:{}", derive_hash(pass, &salt))
    })
}

pub fn verify_pass(pass: &str, stored: &str) -> bool {
    if stored.starts_with("$argon2") {
        verify_argon2(pass, stored)
    } else {
        let Some((salt, expected_hex)) = stored.split_once(':') else {
            return false;
        };
        let got = derive_hash(pass, salt);
        ct_eq(got.as_bytes(), expected_hex.as_bytes())
    }
}

/// Returns true when the stored hash is a legacy HMAC value that should be
/// transparently upgraded to Argon2id on the next successful login.
pub fn needs_rehash(stored: &str) -> bool {
    !stored.starts_with("$argon2")
}

fn hash_argon2(pass: &str) -> Result<String> {
    use argon2::password_hash::{rand_core::OsRng, PasswordHasher, SaltString};
    use argon2::Argon2;
    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default()
        .hash_password(pass.as_bytes(), &salt)
        .map_err(|e| anyhow!("argon2 hash failed: {e}"))?;
    Ok(hash.to_string())
}

fn verify_argon2(pass: &str, stored: &str) -> bool {
    use argon2::password_hash::{PasswordHash, PasswordVerifier};
    use argon2::Argon2;
    match PasswordHash::new(stored) {
        Ok(parsed) => Argon2::default()
            .verify_password(pass.as_bytes(), &parsed)
            .is_ok(),
        Err(_) => false,
    }
}

fn derive_hash(pass: &str, salt: &str) -> String {
    let mut cur = pass.as_bytes().to_vec();
    let key = salt.as_bytes();
    for _ in 0..10_000 {
        let mut mac =
            HmacSha256::new_from_slice(key).expect("HMAC-SHA256 accepts keys of any length");
        mac.update(&cur);
        cur = mac.finalize().into_bytes().to_vec();
    }
    hex::encode(cur)
}

pub fn sign_session(secret: &str, user: &str, exp: i64) -> String {
    let payload = format!("{user}|{exp}");
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .expect("HMAC-SHA256 accepts keys of any length");
    mac.update(payload.as_bytes());
    let sig = hex::encode(mac.finalize().into_bytes());
    format!("{payload}|{sig}")
}

pub fn verify_session(secret: &str, cookie_val: &str) -> bool {
    let mut it = cookie_val.splitn(3, '|');
    let (Some(user), Some(exp_raw), Some(sig_hex)) = (it.next(), it.next(), it.next()) else {
        return false;
    };
    if user.is_empty() || sig_hex.contains('|') {
        return false;
    }
    let Ok(exp) = exp_raw.parse::<i64>() else {
        return false;
    };
    if unix_now() > exp {
        return false;
    }
    let want = sign_session(secret, user, exp);
    let Some((_, want_sig)) = want.rsplit_once('|') else {
        return false;
    };
    ct_eq(want_sig.as_bytes(), sig_hex.as_bytes())
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn clean_lines(raw: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for item in raw {
        let s = item.trim().to_ascii_lowercase();
        if s.is_empty() || s.starts_with('#') || !seen.insert(s.clone()) {
            continue;
        }
        out.push(s);
    }
    out
}

pub fn clean_lines_preserve_case(raw: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for item in raw {
        let s = item.trim().to_string();
        let lower = s.to_ascii_lowercase();
        if s.is_empty() || s.starts_with('#') || !seen.insert(lower) {
            continue;
        }
        out.push(s);
    }
    out
}

pub fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn iso_now() -> String {
    let secs = unix_now();
    format!("{secs}")
}

fn read_trim(path: &str) -> String {
    fs::read_to_string(path)
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

fn save_config_to_path(path: &Path, cfg: &PanelConfig) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    let json = serde_json::to_string_pretty(cfg)?;
    let tmp = path.with_extension("json.tmp");
    {
        use std::io::Write;
        let mut f = fs::File::create(&tmp)?;
        f.write_all(json.as_bytes())?;
        f.flush()?;
        f.sync_all()?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, path)?;
    if let Some(parent) = path.parent() {
        if let Ok(dir) = fs::File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

/// On startup, re-assert restrictive permissions on the data directory, the panel
/// config, and any lingering credentials file (in case an earlier run or an
/// external tool loosened them). Unix only.
#[cfg(unix)]
fn fix_startup_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let Some(parent) = path.parent() else {
        return;
    };
    if parent.exists() {
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    if path.exists() {
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    let creds = parent.join("panel-credentials.txt");
    if creds.exists() {
        let _ = fs::set_permissions(&creds, fs::Permissions::from_mode(0o600));
    }
}

fn detect_wan_iface() -> String {
    if let Ok(out) = Command::new("ip")
        .args(["route", "show", "default"])
        .output()
    {
        let txt = String::from_utf8_lossy(&out.stdout);
        let fields: Vec<&str> = txt.split_whitespace().collect();
        for w in fields.windows(2) {
            if w[0] == "dev" {
                return w[1].to_string();
            }
        }
    }
    "ens3".into()
}

fn detect_public_ip() -> String {
    for url in ["https://api.ipify.org", "https://ifconfig.me"] {
        if let Ok(out) = Command::new("curl")
            .args(["-4", "-fsS", "--max-time", "4", url])
            .output()
        {
            if out.status.success() {
                let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if s.parse::<std::net::Ipv4Addr>().is_ok() {
                    return s;
                }
            }
        }
    }
    String::new()
}

fn default_vpn_list() -> Vec<String> {
    [
        "ifconfig.me",
        "youtube.com",
        "youtu.be",
        "googlevideo.com",
        "ytimg.com",
        "ggpht.com",
        "youtubei.googleapis.com",
        "gemini.google.com",
        "bard.google.com",
        "aistudio.google.com",
        "labs.google",
        "clients6.google.com",
        "googleapis.com",
        "googleusercontent.com",
        "ogs.google.com",
        "accounts.google.com",
        "play.google.com",
        "notebooklm.google.com",
        "chatgpt.com",
        "openai.com",
        "oaistatic.com",
        "oaiusercontent.com",
        "auth0.openai.com",
        "claude.ai",
        "anthropic.com",
        "spotify.com",
        "scdn.co",
        "spotifycdn.com",
        "instagram.com",
        "cdninstagram.com",
        "fbcdn.net",
        "x.com",
        "twitter.com",
        "twimg.com",
        "discord.media",
        "notion.so",
        "canva.com",
        "figma.com",
        "medium.com",
        "patreon.com",
        "rutracker.org",
        "ntc.party",
    ]
    .into_iter()
    .map(str::to_string)
    .collect()
}

fn default_direct_list() -> Vec<String> {
    [
        "discord.com",
        "discordapp.com",
        "discordapp.net",
        "discord.gg",
        "discordcdn.com",
        "discord.co",
    ]
    .into_iter()
    .map(str::to_string)
    .collect()
}

fn default_smart_list() -> Vec<String> {
    zguard_core::lists::default_smart_domains_text()
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_verify_session_valid() {
        let secret = "test-secret";
        let user = "admin";
        let exp = unix_now() + 3600;
        let token = sign_session(secret, user, exp);
        assert!(verify_session(secret, &token));
    }

    #[test]
    fn test_verify_session_expired() {
        let secret = "test-secret";
        let user = "admin";
        let exp = unix_now() - 3600;
        let token = sign_session(secret, user, exp);
        assert!(!verify_session(secret, &token));
    }

    #[test]
    fn test_verify_session_fake_sig() {
        let secret = "test-secret";
        let user = "admin";
        let exp = unix_now() + 3600;
        let mut token = sign_session(secret, user, exp);
        token.push('x');
        assert!(!verify_session(secret, &token));
    }

    #[test]
    fn test_verify_session_empty_user() {
        let secret = "test-secret";
        let exp = unix_now() + 3600;
        let payload = format!("|{exp}");
        let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(payload.as_bytes());
        let sig = hex::encode(mac.finalize().into_bytes());
        let token = format!("{payload}|{sig}");
        assert!(!verify_session(secret, &token));
    }

    #[test]
    fn test_verify_session_extra_pipe() {
        let secret = "test-secret";
        let user = "admin";
        let exp = unix_now() + 3600;
        let token = sign_session(secret, user, exp);
        let bad_token = format!("{token}|extra");
        assert!(!verify_session(secret, &bad_token));
    }

    #[test]
    fn test_store_cow_snapshot_write() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.json");
        let store = Store::load_or_init(&path, 8080).unwrap();

        let snap1 = store.snapshot();
        let old_ptr = Arc::as_ptr(&snap1);

        store
            .write(|cfg| {
                cfg.admin_user = "newadmin".to_string();
                Ok(())
            })
            .unwrap();

        let snap2 = store.snapshot();
        let new_ptr = Arc::as_ptr(&snap2);

        assert_ne!(
            old_ptr, new_ptr,
            "snapshot() after write() must return new Arc"
        );
        assert_eq!(snap1.admin_user, "admin", "old snapshot must not mutate");
        assert_eq!(
            snap2.admin_user, "newadmin",
            "new snapshot must reflect write"
        );
    }

    #[test]
    fn test_client_defaults_and_quota_expiry() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.json");
        let store = Store::load_or_init(&path, 8080).unwrap();

        let cfg = store.snapshot();
        let client = cfg.clients.first().expect("at least one client");
        assert_eq!(client.total_rx, 0);
        assert_eq!(client.total_tx, 0);
        assert_eq!(client.traffic_limit_gb, 0);
        assert_eq!(client.expires_at, 0);
        assert!(client.note.is_empty());
    }

    #[test]
    fn test_backward_compat_json_load() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("panel.json");
        let legacy_json = r#"{
            "admin_user": "admin",
            "admin_pass_hash": "salt:hash",
            "session_secret": "session",
            "sub_token": "token",
            "server": {
                "public_ip": "1.2.3.4",
                "port": 51820,
                "wan_iface": "eth0",
                "transport": "hybrid",
                "secret": "secret",
                "server_priv": "priv",
                "server_pub": "pub",
                "subnet": "10.66.66",
                "mtu": 1360,
                "keepalive": 15
            },
            "clients": [
                {
                    "id": "abc123",
                    "name": "Legacy",
                    "ip": "10.66.66.2",
                    "priv_key": "priv",
                    "pub_key": "pub",
                    "enabled": true,
                    "created_at": "1234567890",
                    "transport": "icmp_cgnat"
                }
            ],
            "lists": {}
        }"#;
        std::fs::write(&path, legacy_json).unwrap();

        let store = Store::load_or_init(&path, 8080).unwrap();
        let cfg = store.snapshot();

        assert_eq!(cfg.server.alt_port, 0);
        assert!(!cfg.server.obfs_data);
        assert_eq!(cfg.server.dns_upstreams.len(), 3);

        let client = cfg.clients.first().expect("client loaded");
        assert_eq!(client.total_rx, 0);
        assert_eq!(client.total_tx, 0);
        assert_eq!(client.traffic_limit_gb, 0);
        assert_eq!(client.expires_at, 0);
        assert!(client.note.is_empty());
    }

    #[test]
    fn test_encode_link_includes_alt_port_obfs_data() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.json");
        let store = Store::load_or_init(&path, 8080).unwrap();

        store
            .write(|cfg| {
                cfg.server.public_ip = "203.0.113.10".to_string();
                cfg.server.alt_port = 443;
                cfg.server.obfs_data = true;
                Ok(())
            })
            .unwrap();

        let cfg = store.snapshot();
        let client = cfg.clients.first().expect("client");
        let link = store.encode_link(&cfg, client, None);
        let profile = zguard_proto::Profile::decode_link(&link).unwrap();

        assert_eq!(profile.alt_port, 443);
        assert!(profile.obfs_data);
    }
}
