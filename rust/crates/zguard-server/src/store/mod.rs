mod crypto;
mod defaults;
mod models;

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Context, Result};
use zguard_proto::{AiConfig, Profile, RoutingConfig, WgConfig};

pub use crypto::{
    ct_eq, decode_key_32, gen_wg_keypair, hash_pass, needs_rehash, rand_hex, sign_session,
    verify_pass, verify_session_for_user,
};
pub use defaults::{clean_lines, clean_lines_preserve_case};
use defaults::{
    default_direct_list, default_smart_list, default_vpn_list, detect_public_ip, detect_wan_iface,
};
use models::default_dns_upstreams;
pub use models::{
    build_cloud_bundle, mask_api_key, sub_ai_config, Client, DomainLists, PanelConfig, ServerCfg,
    ServerTransportMode,
};

pub struct Store {
    path: PathBuf,
    web_port: u16,
    inner: RwLock<Arc<PanelConfig>>,
    io_lock: Mutex<()>,
}

impl Store {
    pub fn load_or_init(path: &Path, web_port: u16) -> Result<Arc<Self>> {
        #[cfg(unix)]
        fix_startup_permissions(path);
        if path.exists() {
            let bytes = fs::read(path).with_context(|| format!("read {}", path.display()))?;
            let mut cfg: PanelConfig = serde_json::from_slice(&bytes)
                .with_context(|| format!("parse {}", path.display()))?;
            let mut dirty = false;
            if cfg.server.public_ip.trim().is_empty() {
                let detected = detect_public_ip();
                if !detected.is_empty() {
                    cfg.server.public_ip = detected;
                    dirty = true;
                }
            }
            if cfg.server.wan_iface.trim().is_empty() {
                cfg.server.wan_iface = detect_wan_iface();
                dirty = true;
            }
            if cfg.server.subnet.trim().is_empty() {
                cfg.server.subnet = "10.66.66".into();
                dirty = true;
            }
            if cfg.server.mtu == 0 {
                cfg.server.mtu = 1360;
                dirty = true;
            } else {
                let clamped = cfg.server.mtu.clamp(576, 4000);
                if clamped != cfg.server.mtu {
                    cfg.server.mtu = clamped;
                    dirty = true;
                }
            }
            if cfg.server.dns_upstreams.is_empty() {
                cfg.server.dns_upstreams = default_dns_upstreams();
                dirty = true;
            }
            if ServerTransportMode::parse(&cfg.server.transport).is_none() {
                cfg.server.transport = "hybrid".into();
                dirty = true;
            }
            let store = Arc::new(Self {
                path: path.to_path_buf(),
                web_port,
                inner: RwLock::new(Arc::new(cfg)),
                io_lock: Mutex::new(()),
            });
            if dirty {
                store.save()?;
            }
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
            io_lock: Mutex::new(()),
        });
        store.save()?;

        let cred_text =
            format!("URL: http://{subnet}.1:{web_port}\nUser: admin\nPassword: {admin_pass}\n");
        if let Some(parent) = path.parent() {
            let cred_path = parent.join("panel-credentials.txt");
            let _ = write_private_atomic(&cred_path, cred_text.as_bytes());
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
        let _io = self.io_lock.lock().unwrap_or_else(|e| e.into_inner());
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
        let _io = self.io_lock.lock().unwrap_or_else(|e| e.into_inner());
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
        let clean = |s: &str| -> String {
            s.chars()
                .filter(|ch| !matches!(ch, '\r' | '\n' | '\0'))
                .collect()
        };
        let priv_key = clean(&c.priv_key);
        let ip = clean(&c.ip);
        let server_pub = clean(&cfg.server.server_pub);
        let public_ip = clean(&cfg.server.public_ip);
        if mode == "full" {
            format!(
                "[Interface]\nPrivateKey = {priv_key}\nAddress = {ip}/32\nDNS = 1.1.1.1\nMTU = {}\n\n[Peer]\nPublicKey = {server_pub}\nEndpoint = {public_ip}:{}\nAllowedIPs = 0.0.0.0/1, 128.0.0.0/1\nPersistentKeepalive = {}\n",
                cfg.server.mtu, cfg.server.port, cfg.server.keepalive
            )
        } else {
            format!(
                "[Interface]\nPrivateKey = {priv_key}\nAddress = {ip}/32\nMTU = {}\nTable = off\n\n[Peer]\nPublicKey = {server_pub}\nEndpoint = {public_ip}:{}\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = {}\n",
                cfg.server.mtu, cfg.server.port, cfg.server.keepalive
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

fn write_private_atomic(path: &Path, body: &[u8]) -> Result<()> {
    use std::io::Write;
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("panel.json");
    let tmp = path.with_file_name(format!(".{file_name}.tmp.{pid}.{seq}"));

    let write_res = (|| -> std::io::Result<()> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
        }
        f.write_all(body)?;
        f.flush()?;
        f.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err.into());
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err.into());
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        if let Ok(dir) = fs::File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

fn save_config_to_path(path: &Path, cfg: &PanelConfig) -> Result<()> {
    let json = serde_json::to_string_pretty(cfg)?;
    write_private_atomic(path, json.as_bytes())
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
    if fs::symlink_metadata(parent).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir()) {
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    if fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file()) {
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    let creds = parent.join("panel-credentials.txt");
    if fs::symlink_metadata(&creds).is_ok_and(|m| !m.file_type().is_symlink() && m.is_file()) {
        let _ = fs::set_permissions(&creds, fs::Permissions::from_mode(0o600));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn test_debug_redacts_server_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("panel.json");
        let store = Store::load_or_init(&path, 8080).unwrap();
        store
            .write(|cfg| {
                cfg.session_secret = "super-secret-session-token".into();
                cfg.sub_token = "super-secret-sub-token".into();
                cfg.server.secret = "super-secret-obfs".into();
                cfg.server.server_priv = "super-secret-srv-priv".into();
                if let Some(c) = cfg.clients.first_mut() {
                    c.priv_key = "super-secret-cli-priv".into();
                }
                Ok(())
            })
            .unwrap();
        let cfg = store.snapshot();
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("super-secret-session-token"));
        assert!(!dbg.contains("super-secret-sub-token"));
        assert!(!dbg.contains("super-secret-obfs"));
        assert!(!dbg.contains("super-secret-srv-priv"));
        assert!(!dbg.contains("super-secret-cli-priv"));
        assert!(dbg.contains("<redacted>"));
    }
}
