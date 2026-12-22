//! `zguard://` links and the shared client configuration schema.

mod ai;
mod bundle;
mod profile;

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

pub use ai::{AiConfig, AiPrompts, AiProvider};
pub use bundle::{AppConfig, CloudBundle};
pub use profile::{Profile, RoutingConfig, Transport, WgConfig};

pub const DEFAULT_MTU: u16 = 1360;
pub const DEFAULT_KEEPALIVE: u16 = 15;
pub const DEFAULT_SERVER_IP: &str = "10.66.66.1";
pub const DEFAULT_VPN_DNS: &str = "1.1.1.1";
pub const LINK_PREFIX: &str = "zguard://";
pub const MAX_LINK_LEN: usize = 64 * 1024;

/// Default Stream A arguments, copied verbatim from the Go client.
pub const DEFAULT_STREAM_A_ARGS: &str = concat!(
    "--filter-tcp=443 --filter-l7=tls --hostlist=direct-dpi.txt --out-range=-d10 ",
    "--payload=tls_client_hello --lua-desync=fake:blob=fake_default_tls:tcp_md5:tcp_seq=-10000:repeats=6 ",
    "--lua-desync=multisplit:pos=1,midsld ",
    "--new ",
    "--filter-tcp=2053,2083,2087,2096,8443 --filter-l7=tls --hostlist=direct-dpi.txt --out-range=-d10 ",
    "--payload=tls_client_hello --lua-desync=fake:blob=fake_default_tls:tcp_md5:tcp_seq=-10000:repeats=6 ",
    "--new ",
    "--filter-udp=443 --filter-l7=quic --hostlist=direct-dpi.txt --out-range=-d10 --payload=quic_initial ",
    "--lua-desync=fake:blob=fake_default_quic:repeats=11 ",
    "--new ",
    "--filter-udp=19294-19344,50000-65535 --filter-l7=discord,stun ",
    "--payload=discord_ip_discovery,stun --lua-desync=fake:blob=fake_default_quic:repeats=6 ",
    "--new ",
    "--filter-tcp=443 --filter-l7=tls --hostlist-exclude=direct-dpi.txt ",
    "--hostlist-exclude=vpn-domains.txt --hostlist-auto=autohostlist.txt ",
    "--hostlist-auto-fail-threshold=3 --hostlist-auto-fail-time=60 --out-range=-d10 ",
    "--payload=tls_client_hello --lua-desync=multisplit:pos=1,midsld"
);

pub(super) fn is_zero_u16(v: &u16) -> bool {
    *v == 0
}

pub(super) fn is_false(v: &bool) -> bool {
    !*v
}

pub(super) fn is_true(v: &bool) -> bool {
    *v
}

pub(super) fn default_true() -> bool {
    true
}

/// Errors produced while parsing links or configuration.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum LinkError {
    #[error("link must start with zguard://")]
    BadPrefix,
    #[error("invalid base64 payload")]
    Base64,
    #[error("invalid json payload: {0}")]
    Json(String),
    #[error("incomplete link: missing {0}")]
    Incomplete(&'static str),
    #[error("io error: {0}")]
    Io(String),
}

pub(super) fn default_version() -> u32 {
    1
}

pub(super) fn default_server_ip() -> String {
    DEFAULT_SERVER_IP.to_string()
}

pub(super) fn default_vpn_dns() -> String {
    DEFAULT_VPN_DNS.to_string()
}

pub(super) fn default_routing_mode() -> String {
    "electrovelik".to_string()
}

pub(super) fn default_smart_dns_mode() -> String {
    "list".to_string()
}

pub(super) fn default_stream_a_args() -> String {
    DEFAULT_STREAM_A_ARGS.to_string()
}

pub(super) fn write_private_atomic(path: &Path, body: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("profile.json");
    let tmp = path.with_file_name(format!(".{file_name}.tmp.{pid}.{nanos}.{seq}"));

    let write_res = (|| -> std::io::Result<()> {
        let mut opts = std::fs::OpenOptions::new();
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
            let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
        }
        f.write_all(body)?;
        f.flush()?;
        f.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_JSON: &str = r#"{
        "v": 1,
        "name": "Main PC",
        "endpoint": "198.51.100.123",
        "port": 51820,
        "transport": "icmp_cgnat",
        "secret": "0123456789abcdef0123456789abcdef",
        "wg": {
            "client_priv": "client-private",
            "server_pub": "server-public",
            "address": "10.66.66.2/32",
            "server_ip": "10.66.66.1",
            "mtu": 1360,
            "keepalive": 15
        },
        "routing": {
            "mode": "electrovelik",
            "vpn_dns": "1.1.1.1",
            "lists_url": "http://10.66.66.1:8080/sub/token"
        }
    }"#;

    #[test]
    fn debug_redacts_profile_and_ai_secrets() {
        let profile = Profile::from_json(SAMPLE_JSON.as_bytes()).unwrap();
        let prof_dbg = format!("{profile:?}");
        assert!(!prof_dbg.contains("0123456789abcdef"));
        assert!(!prof_dbg.contains("client-private"));
        assert!(prof_dbg.contains("<redacted>"));

        let ai = AiConfig {
            api_key: "sk-super-secret-value-12345".into(),
            ..AiConfig::default()
        };
        let ai_dbg = format!("{ai:?}");
        assert!(!ai_dbg.contains("sk-super-secret-value-12345"));
        assert!(ai_dbg.contains("<redacted>"));
    }
}
