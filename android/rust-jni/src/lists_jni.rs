use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use anyhow::{anyhow, Result};
use jni::objects::{JClass, JString};
use jni::sys::jstring;
use jni::JNIEnv;
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use webpki_roots::TLS_SERVER_ROOTS;
use zguard_core::lists::{normalize_domain, ListStore, DIRECT_FILE, SMART_FILE, VPN_FILE};
use zguard_core::sync::CloudSync;
use zguard_core::LogBuffer;

use crate::tunnel::safe_subnet_cidr;
use crate::{jni_catch, list_dir_from, TUNNEL_STORE};

fn lists_panic_json() -> String {
    serde_json::json!({ "ok": false, "error": "internal Rust panic" }).to_string()
}

#[no_mangle]
pub extern "system" fn Java_ru_zguard_app_ZGuardNative_syncListsNow(
    mut env: JNIEnv,
    _class: JClass,
    lists_url: JString,
    data_dir: JString,
    use_ai_cloud_sync: jni::sys::jboolean,
) -> jstring {
    jni_catch(std::ptr::null_mut(), move || {
        let url: String = env
            .get_string(&lists_url)
            .map(Into::into)
            .unwrap_or_default();
        let dir: String = env
            .get_string(&data_dir)
            .map(Into::into)
            .unwrap_or_default();
        let ai_sync = use_ai_cloud_sync != 0;
        let json = jni_catch(lists_panic_json(), || {
            match sync_once_blocking(&url, &dir, ai_sync) {
                Ok(v) => v.to_string(),
                Err(e) => serde_json::json!({ "ok": false, "error": format!("{e:#}") }).to_string(),
            }
        });
        env.new_string(json)
            .map(|s| s.into_raw())
            .unwrap_or(std::ptr::null_mut())
    })
}

#[no_mangle]
pub extern "system" fn Java_ru_zguard_app_ZGuardNative_getListsSummary(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
) -> jstring {
    jni_catch(std::ptr::null_mut(), move || {
        let dir: String = env
            .get_string(&data_dir)
            .map(Into::into)
            .unwrap_or_default();
        let json = jni_catch(lists_panic_json(), || {
            let base = list_dir_from(&dir);
            match store_for(&dir) {
                Some(store) => {
                    let snap = store.snapshot();
                    let bundle_path = base.join("bundle-subnets.json");
                    let subnets: Vec<String> = std::fs::read(&bundle_path)
                        .ok()
                        .and_then(|b| serde_json::from_slice(&b).ok())
                        .unwrap_or_default();
                    serde_json::json!({
                        "ok": true,
                        "vpn_domains": snap.vpn.len(),
                        "direct_domains": snap.direct.len(),
                        "smart_domains": snap.smart.len(),
                        "auto_domains": snap.auto.len(),
                        "subnets": subnets,
                    })
                    .to_string()
                }
                None => {
                    serde_json::json!({ "ok": false, "error": "ListStore unavailable" }).to_string()
                }
            }
        });
        env.new_string(json)
            .map(|s| s.into_raw())
            .unwrap_or(std::ptr::null_mut())
    })
}

// ---------------------------------------------------------------------------
// autohostlist / list-file editing for the Kotlin UI
// ---------------------------------------------------------------------------

/// The live store if its dir matches, otherwise a fresh one on the same directory (never panics).
fn store_for(dir: &str) -> Option<Arc<ListStore>> {
    let base = list_dir_from(dir);
    if let Ok(guard) = TUNNEL_STORE.read() {
        if let Some(store) = guard.as_ref() {
            if store.dir() == base.as_path() {
                return Some(store.clone());
            }
        }
    }
    ListStore::new(&base)
        .or_else(|_| ListStore::new(std::env::temp_dir().join("zguard_lists")))
        .ok()
        .map(Arc::new)
}

pub(crate) fn write_atomic(path: &Path, body: &[u8]) -> std::io::Result<()> {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("list");
    let tmp = path.with_file_name(format!(".{fname}.tmp.{pid}.{seq}"));

    let write_res = (|| -> std::io::Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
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

fn flush_auto_if_needed(store: Option<&Arc<ListStore>>) {
    if let Some(s) = store {
        let _ = s.flush_auto();
    }
}

fn read_list_lines(path: &Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(|l| {
            l.split('#')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase()
        })
        .filter(|l| !l.is_empty())
        .collect()
}

fn write_list_lines(path: &Path, lines: &[String]) -> std::io::Result<()> {
    let mut body = String::new();
    for l in lines {
        body.push_str(l);
        body.push('\n');
    }
    write_atomic(path, body.as_bytes())
}

fn auto_domains_json(dir: &str) -> String {
    let store = store_for(dir);
    flush_auto_if_needed(store.as_ref());
    let base = list_dir_from(dir);
    let domains = read_list_lines(&base.join(zguard_core::lists::AUTO_FILE));
    serde_json::json!({ "ok": true, "count": domains.len(), "domains": domains }).to_string()
}

static LIST_EDIT_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn remove_auto_domain_impl(dir: &str, domain: &str) -> String {
    let _edit_guard = LIST_EDIT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let domain = normalize_domain(domain);
    if domain.is_empty() {
        return serde_json::json!({ "ok": false, "error": "пустой домен" }).to_string();
    }
    let store = store_for(dir);
    flush_auto_if_needed(store.as_ref());
    let base = list_dir_from(dir);
    let path = base.join(zguard_core::lists::AUTO_FILE);
    let lines = read_list_lines(&path);
    let kept: Vec<String> = lines.iter().filter(|l| **l != domain).cloned().collect();
    if kept.len() == lines.len() {
        return serde_json::json!({ "ok": false, "error": format!("нет такого: {domain}") })
            .to_string();
    }
    match write_list_lines(&path, &kept) {
        Ok(()) => {
            if let Some(s) = store {
                s.reload();
            }
            serde_json::json!({ "ok": true, "count": kept.len() }).to_string()
        }
        Err(e) => serde_json::json!({ "ok": false, "error": e.to_string() }).to_string(),
    }
}

fn clear_auto_domains_impl(dir: &str) -> String {
    let _edit_guard = LIST_EDIT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let store = store_for(dir);
    let res = if let Some(s) = store {
        s.clear_auto()
    } else {
        let base = list_dir_from(dir);
        write_list_lines(&base.join(zguard_core::lists::AUTO_FILE), &[])
    };
    match res {
        Ok(()) => serde_json::json!({ "ok": true, "count": 0 }).to_string(),
        Err(e) => serde_json::json!({ "ok": false, "error": e.to_string() }).to_string(),
    }
}

/// Move `domain` out of `from_file` into `to_file` (both plain hostlist files).
fn move_domain_impl(dir: &str, domain: &str, from_file: &str, to_file: &str) -> String {
    let _edit_guard = LIST_EDIT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let domain = normalize_domain(domain);
    if domain.is_empty() {
        return serde_json::json!({ "ok": false, "error": "пустой домен" }).to_string();
    }
    let store = store_for(dir);
    if from_file == zguard_core::lists::AUTO_FILE || to_file == zguard_core::lists::AUTO_FILE {
        flush_auto_if_needed(store.as_ref());
    }
    let base = list_dir_from(dir);
    let from_path = base.join(from_file);
    let to_path = base.join(to_file);

    let src = read_list_lines(&from_path);
    let kept: Vec<String> = src.iter().filter(|l| **l != domain).cloned().collect();
    if kept.len() == src.len() {
        return serde_json::json!({ "ok": false, "error": format!("нет такого: {domain}") })
            .to_string();
    }

    let prev_dst = read_list_lines(&to_path);
    let mut dst = prev_dst.clone();
    if !dst.iter().any(|l| l == &domain) {
        dst.push(domain.clone());
    }
    if write_list_lines(&to_path, &dst).is_err() {
        return serde_json::json!({ "ok": false, "error": "не удалось записать целевой список" })
            .to_string();
    }

    if write_list_lines(&from_path, &kept).is_err() {
        let _ = write_list_lines(&to_path, &prev_dst);
        if let Some(s) = store {
            s.reload();
        }
        return serde_json::json!({ "ok": false, "error": "не удалось перезаписать исходный список" })
            .to_string();
    }

    if let Some(s) = store {
        s.reload();
    }
    serde_json::json!({ "ok": true, "count": kept.len() }).to_string()
}

#[no_mangle]
pub extern "system" fn Java_ru_zguard_app_ZGuardNative_getAutoDomains(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
) -> jstring {
    jni_catch(std::ptr::null_mut(), move || {
        let dir: String = env
            .get_string(&data_dir)
            .map(Into::into)
            .unwrap_or_default();
        let json = jni_catch(lists_panic_json(), || auto_domains_json(&dir));
        env.new_string(json)
            .map(|s| s.into_raw())
            .unwrap_or(std::ptr::null_mut())
    })
}

#[no_mangle]
pub extern "system" fn Java_ru_zguard_app_ZGuardNative_clearAutoDomains(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
) -> jstring {
    jni_catch(std::ptr::null_mut(), move || {
        let dir: String = env
            .get_string(&data_dir)
            .map(Into::into)
            .unwrap_or_default();
        let json = jni_catch(lists_panic_json(), || clear_auto_domains_impl(&dir));
        env.new_string(json)
            .map(|s| s.into_raw())
            .unwrap_or(std::ptr::null_mut())
    })
}

#[no_mangle]
pub extern "system" fn Java_ru_zguard_app_ZGuardNative_removeAutoDomain(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
    domain: JString,
) -> jstring {
    jni_catch(std::ptr::null_mut(), move || {
        let dir: String = env
            .get_string(&data_dir)
            .map(Into::into)
            .unwrap_or_default();
        let dom: String = env.get_string(&domain).map(Into::into).unwrap_or_default();
        let json = jni_catch(lists_panic_json(), || remove_auto_domain_impl(&dir, &dom));
        env.new_string(json)
            .map(|s| s.into_raw())
            .unwrap_or(std::ptr::null_mut())
    })
}

#[no_mangle]
pub extern "system" fn Java_ru_zguard_app_ZGuardNative_moveAutoDomain(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
    domain: JString,
    target: JString,
) -> jstring {
    jni_catch(std::ptr::null_mut(), move || {
        let dir: String = env
            .get_string(&data_dir)
            .map(Into::into)
            .unwrap_or_default();
        let dom: String = env.get_string(&domain).map(Into::into).unwrap_or_default();
        let target: String = env.get_string(&target).map(Into::into).unwrap_or_default();
        let json = jni_catch(lists_panic_json(), || match target.as_str() {
            "vpn" => move_domain_impl(
                &dir,
                &dom,
                zguard_core::lists::AUTO_FILE,
                zguard_core::lists::VPN_FILE,
            ),
            "direct" => move_domain_impl(
                &dir,
                &dom,
                zguard_core::lists::AUTO_FILE,
                zguard_core::lists::DIRECT_FILE,
            ),
            _ => serde_json::json!({
                "ok": false,
                "error": format!("неизвестная цель: {target}")
            })
            .to_string(),
        });
        env.new_string(json)
            .map(|s| s.into_raw())
            .unwrap_or(std::ptr::null_mut())
    })
}

fn shared_tls_connector() -> &'static TlsConnector {
    static CONNECTOR: OnceLock<TlsConnector> = OnceLock::new();
    CONNECTOR.get_or_init(|| {
        let roots = rustls::RootCertStore {
            roots: TLS_SERVER_ROOTS.to_vec(),
        };
        let config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        TlsConnector::from(Arc::new(config))
    })
}

fn live_store_or_new(dir: &Path) -> Result<Arc<ListStore>> {
    if let Ok(guard) = TUNNEL_STORE.read() {
        if let Some(store) = guard.as_ref() {
            if store.dir() == dir {
                return Ok(store.clone());
            }
        }
    }
    Ok(Arc::new(ListStore::new(dir)?))
}

fn write_list_if_changed(path: &Path, items: &[String]) -> Result<bool> {
    let body = if items.is_empty() {
        String::new()
    } else {
        format!("{}\n", items.join("\n"))
    };
    let old = std::fs::read(path).unwrap_or_default();
    if old == body.as_bytes() {
        return Ok(false);
    }
    write_atomic(path, body.as_bytes())?;
    Ok(true)
}

fn same_base_url(a: &str, b: &str) -> bool {
    let split = |raw: &str| {
        let s = raw.trim().trim_end_matches('/');
        if let Some((scheme, rest)) = s.split_once("://") {
            let cut = rest.find(['/', '?', '#']).unwrap_or(rest.len());
            (
                scheme.to_ascii_lowercase(),
                rest[..cut].to_ascii_lowercase(),
                rest[cut..].to_string(),
            )
        } else {
            (String::new(), String::new(), s.to_string())
        }
    };
    split(a) == split(b)
}

fn apply_bundle_json(
    dir: &Path,
    lists: &Arc<ListStore>,
    raw: &[u8],
    use_ai_sync: bool,
) -> Result<(bool, Option<Vec<String>>)> {
    let val: serde_json::Value = serde_json::from_slice(raw)?;
    let has_subnets = val.get("subnets").is_some_and(serde_json::Value::is_array);
    let bundle = zguard_proto::CloudBundle::from_json(raw)?;
    let mut changed = false;
    if !bundle.vpn.is_empty() && write_list_if_changed(&dir.join(VPN_FILE), &bundle.vpn)? {
        changed = true;
    }
    if !bundle.direct.is_empty() && write_list_if_changed(&dir.join(DIRECT_FILE), &bundle.direct)? {
        changed = true;
    }
    if !bundle.smart.is_empty() && write_list_if_changed(&dir.join(SMART_FILE), &bundle.smart)? {
        changed = true;
    }
    if !bundle.auto.is_empty() && lists.merge_auto(&bundle.auto)? {
        changed = true;
    }
    if use_ai_sync {
        if let Some(ai_cfg) = &bundle.ai_config {
            if ai_cfg.sync_with_panel && !ai_cfg.api_key.ends_with("****") {
                let mut normalized = ai_cfg.clone();
                normalized.normalize();
                let current = zguard_core::sync::load_ai_config(dir).ok().map(|mut c| {
                    c.normalize();
                    c
                });
                let same_target = current.as_ref().is_some_and(|cur| {
                    cur.provider == normalized.provider
                        && same_base_url(&cur.base_url, &normalized.base_url)
                });
                if normalized.api_key.trim().is_empty() && same_target {
                    if let Some(ref cur) = current {
                        normalized.api_key = cur.api_key.clone();
                    }
                }
                if current.as_ref() != Some(&normalized)
                    && zguard_core::sync::save_ai_config(dir, &normalized).is_ok()
                {
                    changed = true;
                }
            }
        }
    }
    let subnets = if has_subnets {
        Some(
            bundle
                .subnets
                .into_iter()
                .filter_map(|s| safe_subnet_cidr(&s))
                .collect::<Vec<String>>(),
        )
    } else {
        None
    };
    if changed {
        lists.reload();
        lists.bump_sync_generation();
    }
    Ok((changed, subnets))
}

fn sync_once_blocking(
    lists_url: &str,
    data_dir: &str,
    use_ai_sync: bool,
) -> Result<serde_json::Value> {
    let dir = list_dir_from(data_dir);
    let lists = live_store_or_new(&dir)?;
    let logs = Arc::new(LogBuffer::new(32));
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let trimmed = lists_url.trim();
    let is_https = trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("https://");

    let (mut changed, fetched_subnets) = if is_https {
        let base = trimmed.trim_end_matches('/');
        let raw = rt.block_on(fetch_url_bytes(&format!("{base}/bundle.json")))?;
        apply_bundle_json(&dir, &lists, &raw, use_ai_sync)?
    } else {
        let ch = rt.block_on(async {
            let sync = CloudSync::new(trimmed, &dir, lists.clone(), logs).with_ai_sync(use_ai_sync);
            sync.sync_once().await
        })?;
        // Always ensure live store picks up any changes written to disk.
        if ch {
            lists.reload();
        }
        let sn = rt.block_on(fetch_bundle_subnets(trimmed)).unwrap_or(None);
        (ch, sn)
    };

    let subnets_path = dir.join("bundle-subnets.json");
    let subnets: Vec<String> = match fetched_subnets {
        Some(sn) => {
            let old: Vec<String> = std::fs::read(&subnets_path)
                .ok()
                .and_then(|b| serde_json::from_slice(&b).ok())
                .unwrap_or_default();
            if old != sn {
                let encoded = serde_json::to_vec(&sn).unwrap_or_default();
                if write_atomic(&subnets_path, &encoded).is_ok() {
                    changed = true;
                    sn
                } else {
                    old
                }
            } else {
                sn
            }
        }
        None => std::fs::read(&subnets_path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default(),
    };

    let snap = lists.snapshot();
    Ok(serde_json::json!({
        "ok": true,
        "changed": changed,
        "vpn_domains": snap.vpn.len(),
        "direct_domains": snap.direct.len(),
        "smart_domains": snap.smart.len(),
        "auto_domains": snap.auto.len(),
        "subnets": subnets,
    }))
}

fn parse_http_url(raw: &str) -> Result<(bool, String, u16, String, String)> {
    let trimmed = raw.trim();
    if trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(anyhow!("invalid control/whitespace in url"));
    }
    let (is_tls, default_port, rest) =
        if trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("https://") {
            (true, 443u16, &trimmed[8..])
        } else if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("http://") {
            (false, 80u16, &trimmed[7..])
        } else {
            return Err(anyhow!("unsupported url scheme"));
        };
    let rest = rest.split('#').next().unwrap_or(rest);
    let split_idx = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..split_idx];
    let tail = &rest[split_idx..];
    if authority.is_empty() || authority.contains('@') {
        return Err(anyhow!("invalid authority"));
    }
    let path = if tail.is_empty() {
        "/".to_string()
    } else if tail.starts_with('?') {
        format!("/{tail}")
    } else {
        tail.to_string()
    };

    let (host, port, host_header) = if let Some(after_open) = authority.strip_prefix('[') {
        let (h, rem) = after_open
            .split_once(']')
            .ok_or_else(|| anyhow!("unclosed IPv6 bracket"))?;
        if h.is_empty() || h.contains('[') || h.contains(']') {
            return Err(anyhow!("invalid IPv6 host"));
        }
        let port = if rem.is_empty() {
            default_port
        } else if let Some(p_str) = rem.strip_prefix(':') {
            let p = p_str.parse::<u16>().map_err(|_| anyhow!("invalid port"))?;
            if p == 0 {
                return Err(anyhow!("port must be > 0"));
            }
            p
        } else {
            return Err(anyhow!("unexpected trailing chars after IPv6 host"));
        };
        let hdr = if port == default_port {
            format!("[{h}]")
        } else {
            format!("[{h}]:{port}")
        };
        (h.to_string(), port, hdr)
    } else if let Some((h, p_str)) = authority.split_once(':') {
        if h.is_empty() || p_str.contains(':') {
            return Err(anyhow!("invalid host:port"));
        }
        let p = p_str.parse::<u16>().map_err(|_| anyhow!("invalid port"))?;
        if p == 0 {
            return Err(anyhow!("port must be > 0"));
        }
        (h.to_string(), p, authority.to_string())
    } else {
        (authority.to_string(), default_port, authority.to_string())
    };

    Ok((is_tls, host, port, host_header, path))
}

async fn fetch_url_bytes(url: &str) -> Result<Vec<u8>> {
    let (is_tls, host, port, host_header, path) = parse_http_url(url)?;
    let stream = timeout(
        Duration::from_secs(4),
        TcpStream::connect((host.as_str(), port)),
    )
    .await??;
    let resp = if is_tls {
        let server_name = rustls::pki_types::ServerName::try_from(host.clone())
            .map_err(|_| anyhow!("invalid TLS server name: {host}"))?;
        let mut tls_stream = timeout(
            Duration::from_secs(5),
            shared_tls_connector().connect(server_name, stream),
        )
        .await??;
        timeout(
            Duration::from_secs(5),
            zguard_core::dns::http::request(
                &mut tls_stream,
                "GET",
                &path,
                &host_header,
                None,
                Some("application/json"),
                &[],
                4 * 1024 * 1024,
            ),
        )
        .await??
    } else {
        let mut plain = stream;
        timeout(
            Duration::from_secs(5),
            zguard_core::dns::http::request(
                &mut plain,
                "GET",
                &path,
                &host_header,
                None,
                Some("application/json"),
                &[],
                4 * 1024 * 1024,
            ),
        )
        .await??
    };
    if resp.status != 200 {
        return Err(anyhow!("HTTP {}", resp.status));
    }
    Ok(resp.body)
}

/// Fetches `bundle.json` and returns `Some(subnets)` when the JSON explicitly contains a
/// `"subnets"` array (including empty `[]`, allowing deletion of stale routes), or `None`
/// if the field is absent.
pub(crate) async fn fetch_bundle_subnets(lists_url: &str) -> Result<Option<Vec<String>>> {
    let base = lists_url.trim().trim_end_matches('/');
    if base.is_empty() {
        return Ok(None);
    }
    let body = fetch_url_bytes(&format!("{base}/bundle.json")).await?;
    let val: serde_json::Value = serde_json::from_slice(&body)?;
    if !val.get("subnets").is_some_and(serde_json::Value::is_array) {
        return Ok(None);
    }
    let bundle = zguard_proto::CloudBundle::from_json(&body)?;
    Ok(Some(
        bundle
            .subnets
            .into_iter()
            .filter_map(|s| safe_subnet_cidr(&s))
            .collect(),
    ))
}

#[cfg(test)]
mod tests {
    use super::parse_http_url;

    #[test]
    fn parses_ipv4_ipv6_and_rejects_bad_ports() {
        assert_eq!(
            parse_http_url("http://1.2.3.4:8080/sub/tok/bundle.json").unwrap(),
            (
                false,
                "1.2.3.4".to_string(),
                8080,
                "1.2.3.4:8080".to_string(),
                "/sub/tok/bundle.json".to_string()
            )
        );
        assert_eq!(
            parse_http_url("https://panel.example.com/sub/tok/bundle.json").unwrap(),
            (
                true,
                "panel.example.com".to_string(),
                443,
                "panel.example.com".to_string(),
                "/sub/tok/bundle.json".to_string()
            )
        );
        assert_eq!(
            parse_http_url("http://[::1]:8080/sub/tok/bundle.json").unwrap(),
            (
                false,
                "::1".to_string(),
                8080,
                "[::1]:8080".to_string(),
                "/sub/tok/bundle.json".to_string()
            )
        );
        assert_eq!(
            parse_http_url("http://[::1]/bundle.json").unwrap(),
            (
                false,
                "::1".to_string(),
                80,
                "[::1]".to_string(),
                "/bundle.json".to_string()
            )
        );
        assert!(parse_http_url("http://1.2.3.4:abc/bundle.json").is_err());
        assert!(parse_http_url("http://1.2.3.4:0/bundle.json").is_err());
        assert!(parse_http_url("http://::1:8080/bundle.json").is_err());
        assert!(parse_http_url("ftp://1.2.3.4:21/bundle.json").is_err());
    }
}
