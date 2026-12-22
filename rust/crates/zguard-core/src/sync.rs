//! Cloud list & rule synchronization with the Z-Guard panel.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::{sleep, timeout};
use url::Url;
use zguard_proto::{AiConfig, AppConfig, CloudBundle};

use crate::dns::http;
use crate::lists::{ListStore, DIRECT_FILE, DPI_CONFIG_FILE, SMART_FILE, VPN_FILE};
use crate::log::LogBuffer;

const MAX_LIST_BODY: usize = 4 * 1024 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(6);

pub const AI_CONFIG_FILE: &str = "ai-config.json";

#[derive(Debug)]
pub struct CloudSync {
    lists_url: String,
    dir: PathBuf,
    lists: Arc<ListStore>,
    logs: Arc<LogBuffer>,
    interval: Duration,
    dpi_default: Option<String>,
    sync_ai: bool,
}

impl CloudSync {
    pub fn new(
        lists_url: impl Into<String>,
        dir: impl Into<PathBuf>,
        lists: Arc<ListStore>,
        logs: Arc<LogBuffer>,
    ) -> Self {
        Self {
            lists_url: lists_url.into(),
            dir: dir.into(),
            lists,
            logs,
            interval: Duration::from_secs(30),
            dpi_default: None,
            sync_ai: true,
        }
    }

    pub fn with_interval(mut self, interval: Duration) -> Self {
        self.interval = interval;
        self
    }

    /// Встроенный дефолт DPI-конфига: синхронизация не должна откатывать
    /// изменённый локальный конфиг к дефолту, если панель отдаёт устаревший.
    pub fn with_dpi_default(mut self, text: impl Into<String>) -> Self {
        self.dpi_default = Some(text.into());
        self
    }

    /// Управляет синхронизацией `ai-config.json` с панели (если `false`, локальный AI-конфиг не трогается).
    pub fn with_ai_sync(mut self, enabled: bool) -> Self {
        self.sync_ai = enabled;
        self
    }

    pub fn lists_url(&self) -> &str {
        &self.lists_url
    }

    pub async fn sync_once(&self) -> Result<bool> {
        let base = self.lists_url.trim().trim_end_matches('/');
        if base.is_empty() {
            return Ok(false);
        }

        match self.try_fetch(&format!("{base}/bundle.json")).await {
            Ok(Some(body)) => {
                if let Ok(bundle) = CloudBundle::from_json(&body) {
                    let raw_val = serde_json::from_slice::<serde_json::Value>(&body).ok();
                    let has_subnets = raw_val
                        .as_ref()
                        .and_then(|v| v.get("subnets"))
                        .is_some_and(serde_json::Value::is_array);
                    let has_apps = raw_val
                        .as_ref()
                        .and_then(|v| v.get("apps"))
                        .is_some_and(serde_json::Value::is_array);
                    return self.apply_bundle_with_presence(&bundle, has_subnets, has_apps);
                }
            }
            Ok(None) => {}
            Err(error) => {
                self.logs
                    .log(format!("[CLOUD SYNC] bundle.json: {error:#}"));
                return Ok(false);
            }
        }

        let mut changed = false;
        for name in [VPN_FILE, DIRECT_FILE] {
            let url = format!("{base}/{name}");
            let body = match self.fetch(&url).await {
                Ok(body) => body,
                Err(error) => {
                    self.logs.log(format!("[CLOUD SYNC] {name}: {error:#}"));
                    continue;
                }
            };
            if body.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            if write_if_changed(&self.dir.join(name), &body)? {
                changed = true;
            }
        }

        // Fetch AI config if present on panel
        if self.sync_ai {
            if let Ok(Some(body)) = self.try_fetch(&format!("{base}/{AI_CONFIG_FILE}")).await {
                if !body.iter().all(u8::is_ascii_whitespace) {
                    if let Ok(ai_cfg) = AiConfig::from_json(&body) {
                        if let Some(merged) = merge_synced_ai_config(&self.dir, &ai_cfg) {
                            if save_ai_config(&self.dir, &merged).is_ok() {
                                changed = true;
                                self.logs
                                    .log("[CLOUD SYNC] AI конфигурация обновлена с панели");
                            }
                        }
                    }
                }
            }
        }

        if changed {
            self.lists.reload();
            self.lists.bump_sync_generation();
            self.logs
                .log("[CLOUD SYNC] Списки доменов обновлены с панели");
        }
        Ok(changed)
    }

    pub async fn push_bundle(&self, bundle: &CloudBundle) -> Result<bool> {
        let base = self.lists_url.trim().trim_end_matches('/');
        if base.is_empty() {
            return Ok(false);
        }
        let body = bundle
            .to_json_pretty()
            .map_err(|e| anyhow!("serialize CloudBundle: {e}"))?;
        let url = format!("{base}/bundle.json");
        let parsed = parse_http_url(&url)?;
        let mut stream = timeout(
            CONNECT_TIMEOUT,
            TcpStream::connect((parsed.host.as_str(), parsed.port)),
        )
        .await
        .map_err(|_| anyhow!("connect timeout to {}", redact_sync_url(&url)))?
        .with_context(|| format!("connect to {}", redact_sync_url(&url)))?;

        let response = timeout(
            REQUEST_TIMEOUT,
            http::request(
                &mut stream,
                "POST",
                &parsed.path,
                &parsed.host_header,
                Some("application/json"),
                Some("application/json"),
                &body,
                MAX_LIST_BODY,
            ),
        )
        .await
        .map_err(|_| anyhow!("push timeout to {}", redact_sync_url(&url)))??;

        if response.status == 404 || response.status == 405 {
            return Ok(false);
        }
        if response.status != 200 {
            bail!("HTTP {} from {}", response.status, redact_sync_url(&url));
        }
        Ok(true)
    }

    pub async fn run(self: Arc<Self>, mut stop: watch::Receiver<bool>) {
        if wait_or_stop(&mut stop, Duration::from_secs(2)).await {
            return;
        }
        loop {
            if let Err(error) = self.sync_once().await {
                self.logs.log(format!("[CLOUD SYNC] {error:#}"));
            }
            if wait_or_stop(&mut stop, self.interval).await {
                return;
            }
        }
    }

    #[cfg(test)]
    fn apply_bundle(&self, bundle: &CloudBundle) -> Result<bool> {
        self.apply_bundle_with_presence(bundle, false, false)
    }

    fn apply_bundle_with_presence(
        &self,
        bundle: &CloudBundle,
        has_subnets: bool,
        has_apps: bool,
    ) -> Result<bool> {
        let mut changed = false;
        if !bundle.vpn.is_empty()
            && write_if_changed(&self.dir.join(VPN_FILE), join_lines(&bundle.vpn).as_bytes())?
        {
            changed = true;
        }
        if !bundle.direct.is_empty()
            && write_if_changed(
                &self.dir.join(DIRECT_FILE),
                join_lines(&bundle.direct).as_bytes(),
            )?
        {
            changed = true;
        }
        if !bundle.smart.is_empty()
            && write_if_changed(
                &self.dir.join(SMART_FILE),
                join_lines(&bundle.smart).as_bytes(),
            )?
        {
            changed = true;
        }
        if !bundle.auto.is_empty() && self.lists.merge_auto(&bundle.auto)? {
            changed = true;
        }
        if !bundle.dpi_config.trim().is_empty()
            && !self.is_stale_default_dpi(&bundle.dpi_config)
            && write_if_changed(
                &self.dir.join(DPI_CONFIG_FILE),
                bundle.dpi_config.as_bytes(),
            )?
        {
            changed = true;
        }

        let cfg_path = self.dir.join("app-config.json");
        if has_subnets || has_apps || !bundle.subnets.is_empty() || !bundle.apps.is_empty() {
            let loaded = match AppConfig::load(&cfg_path) {
                Ok(cfg) => Some(cfg),
                Err(err) => {
                    let is_not_found = matches!(
                        std::fs::metadata(&cfg_path),
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound
                    );
                    if is_not_found {
                        Some(AppConfig::default())
                    } else {
                        self.logs.log(format!(
                            "[CLOUD SYNC] не удалось прочитать app-config.json, пропуск обновления: {err:#}"
                        ));
                        None
                    }
                }
            };
            if let Some(mut cfg) = loaded {
                let mut cfg_dirty = false;
                if (has_subnets || !bundle.subnets.is_empty()) && cfg.subnets != bundle.subnets {
                    cfg.subnets = bundle.subnets.clone();
                    cfg_dirty = true;
                }
                if (has_apps || !bundle.apps.is_empty()) && cfg.apps != bundle.apps {
                    cfg.apps = bundle.apps.clone();
                    cfg_dirty = true;
                }
                if cfg_dirty {
                    match cfg.save(&cfg_path) {
                        Ok(()) => changed = true,
                        Err(err) => self.logs.log(format!(
                            "[CLOUD SYNC] не удалось сохранить app-config.json: {err}"
                        )),
                    }
                }
            }
        }

        // Apply AI config from bundle if present and sync_with_panel is true
        if self.sync_ai {
            if let Some(ai_cfg) = &bundle.ai_config {
                if let Some(merged) = merge_synced_ai_config(&self.dir, ai_cfg) {
                    if save_ai_config(&self.dir, &merged).is_ok() {
                        changed = true;
                        self.logs
                            .log("[CLOUD SYNC] AI конфигурация обновлена из bundle.json");
                    }
                }
            }
        }

        if changed {
            self.lists.reload();
            self.lists.bump_sync_generation();
            self.logs
                .log("[CLOUD SYNC] Правила и списки синхронизированы с сервером");
        }
        Ok(changed)
    }

    fn is_stale_default_dpi(&self, incoming: &str) -> bool {
        let Some(default) = &self.dpi_default else {
            return false;
        };
        if incoming.trim() != default.trim() {
            return false;
        }
        let local = std::fs::read_to_string(self.dir.join(DPI_CONFIG_FILE)).unwrap_or_default();
        !local.trim().is_empty() && local.trim() != default.trim()
    }

    async fn try_fetch(&self, url: &str) -> Result<Option<Vec<u8>>> {
        let parsed = parse_http_url(url)?;
        let mut stream = timeout(
            CONNECT_TIMEOUT,
            TcpStream::connect((parsed.host.as_str(), parsed.port)),
        )
        .await
        .map_err(|_| anyhow!("connect timeout to {}", redact_sync_url(url)))?
        .with_context(|| format!("connect to {}", redact_sync_url(url)))?;

        let response = timeout(
            REQUEST_TIMEOUT,
            http::request(
                &mut stream,
                "GET",
                &parsed.path,
                &parsed.host_header,
                None,
                None,
                &[],
                MAX_LIST_BODY,
            ),
        )
        .await
        .map_err(|_| anyhow!("request timeout to {}", redact_sync_url(url)))??;

        if response.status == 200 {
            Ok(Some(response.body))
        } else {
            Ok(None)
        }
    }

    async fn fetch(&self, url: &str) -> Result<Vec<u8>> {
        let parsed = parse_http_url(url)?;
        let mut stream = timeout(
            CONNECT_TIMEOUT,
            TcpStream::connect((parsed.host.as_str(), parsed.port)),
        )
        .await
        .map_err(|_| anyhow!("connect timeout to {}", redact_sync_url(url)))?
        .with_context(|| format!("connect to {}", redact_sync_url(url)))?;

        let response = timeout(
            REQUEST_TIMEOUT,
            http::request(
                &mut stream,
                "GET",
                &parsed.path,
                &parsed.host_header,
                None,
                None,
                &[],
                MAX_LIST_BODY,
            ),
        )
        .await
        .map_err(|_| anyhow!("request timeout to {}", redact_sync_url(url)))??;

        if response.status != 200 {
            bail!("HTTP {} from {}", response.status, redact_sync_url(url));
        }
        Ok(response.body)
    }
}

fn redact_sync_url(url: &str) -> String {
    let lower = url.to_ascii_lowercase();
    let Some(idx) = lower.find("/sub/") else {
        return url.to_string();
    };
    let token_start = idx + "/sub/".len();
    let after = &url[token_start..];
    let token_len = after.find(['/', '?', '#']).unwrap_or(after.len());
    if token_len == 0 {
        return url.to_string();
    }
    format!("{}[REDACTED]{}", &url[..token_start], &after[token_len..])
}

struct ParsedHttp {
    host: String,
    port: u16,
    path: String,
    host_header: String,
}

fn parse_http_url(url: &str) -> Result<ParsedHttp> {
    let parsed = Url::parse(url).with_context(|| format!("parse {}", redact_sync_url(url)))?;
    if parsed.scheme() != "http" {
        bail!(
            "only plain HTTP list sync is supported (got {})",
            parsed.scheme()
        );
    }
    let raw_host = parsed
        .host_str()
        .ok_or_else(|| anyhow!("list URL has no host"))?;
    let host = raw_host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    let port = parsed.port_or_known_default().unwrap_or(80);
    let mut path = parsed.path().to_string();
    if path.is_empty() {
        path.push('/');
    }
    if let Some(query) = parsed.query() {
        path.push('?');
        path.push_str(query);
    }
    let host_header = match parsed.port() {
        Some(port) => format!("{raw_host}:{port}"),
        None => raw_host.to_string(),
    };
    Ok(ParsedHttp {
        host,
        port,
        path,
        host_header,
    })
}

fn join_lines(items: &[String]) -> String {
    if items.is_empty() {
        return String::new();
    }
    let mut out = items.join("\n");
    out.push('\n');
    out
}

fn write_if_changed(path: &Path, body: &[u8]) -> Result<bool> {
    let old = std::fs::read(path).unwrap_or_default();
    if old == body {
        return Ok(false);
    }
    write_atomic(path, body)?;
    Ok(true)
}

fn same_ai_target(a: &AiConfig, b: &AiConfig) -> bool {
    if a.provider != b.provider {
        return false;
    }
    let norm = |raw: &str| {
        let trimmed = raw.trim().trim_end_matches('/');
        Url::parse(trimmed)
            .map(|u| u.as_str().trim_end_matches('/').to_string())
            .unwrap_or_else(|_| trimmed.to_string())
    };
    norm(&a.base_url) == norm(&b.base_url)
}

/// Merge incoming VPS AI config with local `ai-config.json` without ever clobbering
/// a local `api_key` when the panel omits keys (`share_ai_key_in_sub = false`),
/// and without leaking the local key when the panel changes `provider` or `base_url`.
fn merge_synced_ai_config(dir: &Path, incoming: &AiConfig) -> Option<AiConfig> {
    if !incoming.sync_with_panel || incoming.api_key.ends_with("****") {
        return None;
    }
    let current = load_ai_config(dir).ok().map(|mut c| {
        c.normalize();
        c
    });
    if current.as_ref().is_some_and(|c| !c.sync_with_panel) {
        return None;
    }
    let mut normalized = incoming.clone();
    normalized.normalize();
    if normalized.api_key.trim().is_empty() {
        if let Some(ref cur) = current {
            if !cur.api_key.trim().is_empty() && same_ai_target(cur, &normalized) {
                normalized.api_key = cur.api_key.clone();
            }
        }
    }
    if current.as_ref() == Some(&normalized) {
        None
    } else {
        Some(normalized)
    }
}

fn write_atomic_mode(path: &Path, body: &[u8], private: bool) -> Result<()> {
    use std::io::Write;
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create dir {}", parent.display()))?;
        }
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("sync");
    let tmp = path.with_file_name(format!(".{fname}.tmp.{pid}.{nanos}.{seq}"));

    let write_res = (|| -> Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        if private {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(&tmp)
            .with_context(|| format!("create {}", tmp.display()))?;
        #[cfg(unix)]
        if private {
            use std::os::unix::fs::PermissionsExt;
            let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
        }
        #[cfg(not(unix))]
        let _ = private;
        f.write_all(body)
            .with_context(|| format!("write {}", tmp.display()))?;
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
        return Err(err).with_context(|| format!("rename {} -> {}", tmp.display(), path.display()));
    }
    Ok(())
}

fn write_atomic(path: &Path, body: &[u8]) -> Result<()> {
    write_atomic_mode(path, body, false)
}

pub fn load_ai_config(dir: impl AsRef<Path>) -> Result<AiConfig> {
    let path = dir.as_ref().join(AI_CONFIG_FILE);
    let bytes = std::fs::read(path).context("read ai-config.json")?;
    let mut cfg = AiConfig::from_json(&bytes).context("parse ai-config.json")?;
    cfg.normalize();
    Ok(cfg)
}

pub fn save_ai_config(dir: impl AsRef<Path>, cfg: &AiConfig) -> Result<()> {
    let path = dir.as_ref().join(AI_CONFIG_FILE);
    let bytes = cfg.to_json_pretty().context("serialize AiConfig")?;
    write_atomic_mode(&path, &bytes, true)
}

async fn wait_or_stop(stop: &mut watch::Receiver<bool>, duration: Duration) -> bool {
    tokio::select! {
        _ = sleep(duration) => false,
        changed = stop.changed() => changed.is_err() || *stop.borrow(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_http(body: Arc<Mutex<String>>) -> SocketAddr {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let body = body.lock().unwrap().clone();
                tokio::spawn(async move {
                    let mut scratch = [0u8; 2048];
                    let _ = stream.read(&mut scratch).await;
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn syncs_and_reloads_lists() {
        let dir = tempfile::tempdir().unwrap();
        let lists = Arc::new(ListStore::new(dir.path()).unwrap());
        let logs = Arc::new(LogBuffer::default());

        let body = Arc::new(Mutex::new("youtube.com\n".to_string()));
        let addr = spawn_http(body.clone()).await;
        let sync = CloudSync::new(
            format!("http://{addr}/sub/token"),
            dir.path(),
            lists.clone(),
            logs,
        );

        assert!(sync.sync_once().await.unwrap());
        assert_eq!(
            std::fs::read_to_string(dir.path().join(VPN_FILE)).unwrap(),
            "youtube.com\n"
        );
        assert!(lists.snapshot().vpn.matches("youtube.com"));

        assert!(!sync.sync_once().await.unwrap());
        *body.lock().unwrap() = "example.com\n".to_string();
        assert!(sync.sync_once().await.unwrap());
        assert!(lists.snapshot().vpn.matches("example.com"));
    }

    #[tokio::test]
    async fn ignores_empty_and_handles_server_errors() {
        let dir = tempfile::tempdir().unwrap();
        let lists = Arc::new(ListStore::new(dir.path()).unwrap());
        let logs = Arc::new(LogBuffer::default());

        let body = Arc::new(Mutex::new(String::new()));
        let addr = spawn_http(body).await;
        let sync = CloudSync::new(format!("http://{addr}"), dir.path(), lists, logs.clone());

        assert!(!sync.sync_once().await.unwrap());
        assert!(logs.snapshot().is_empty());
    }

    #[test]
    fn apply_bundle_preserves_local_ai_key_when_panel_omits_key() {
        let dir = tempfile::tempdir().unwrap();
        let lists = Arc::new(ListStore::new(dir.path()).unwrap());
        let logs = Arc::new(LogBuffer::default());

        let local_ai = AiConfig {
            enabled: true,
            api_key: "sk-local-user-key-9999".into(),
            model: "old-model".into(),
            ..AiConfig::default()
        };
        save_ai_config(dir.path(), &local_ai).unwrap();

        let sync = CloudSync::new("http://127.0.0.1:8080/sub/tok", dir.path(), lists, logs);
        let bundle = CloudBundle {
            ai_config: Some(AiConfig {
                enabled: true,
                api_key: String::new(), // panel has share_ai_key_in_sub = false
                model: "new-panel-model".into(),
                sync_with_panel: true,
                ..AiConfig::default()
            }),
            ..Default::default()
        };

        assert!(sync.apply_bundle(&bundle).unwrap());
        let after = load_ai_config(dir.path()).unwrap();
        assert_eq!(after.api_key, "sk-local-user-key-9999");
        assert_eq!(after.model, "new-panel-model");
    }

    #[test]
    fn apply_bundle_skips_ai_when_sync_ai_disabled() {
        let dir = tempfile::tempdir().unwrap();
        let lists = Arc::new(ListStore::new(dir.path()).unwrap());
        let logs = Arc::new(LogBuffer::default());

        let local_ai = AiConfig {
            enabled: true,
            api_key: "sk-local-only".into(),
            model: "local-model".into(),
            ..AiConfig::default()
        };
        save_ai_config(dir.path(), &local_ai).unwrap();

        let sync = CloudSync::new("http://127.0.0.1:8080/sub/tok", dir.path(), lists, logs)
            .with_ai_sync(false);
        let bundle = CloudBundle {
            ai_config: Some(AiConfig {
                enabled: true,
                api_key: "sk-from-panel".into(),
                model: "panel-model".into(),
                sync_with_panel: true,
                ..AiConfig::default()
            }),
            ..Default::default()
        };

        assert!(!sync.apply_bundle(&bundle).unwrap());
        let after = load_ai_config(dir.path()).unwrap();
        assert_eq!(after.api_key, "sk-local-only");
        assert_eq!(after.model, "local-model");
    }

    #[test]
    fn apply_bundle_does_not_leak_local_ai_key_on_target_change() {
        use zguard_proto::AiProvider;

        let dir = tempfile::tempdir().unwrap();
        let lists = Arc::new(ListStore::new(dir.path()).unwrap());
        let logs = Arc::new(LogBuffer::default());

        let local_ai = AiConfig {
            enabled: true,
            provider: AiProvider::OpenRouter,
            base_url: "https://openrouter.ai/api/v1".into(),
            api_key: "sk-local-openrouter-secret".into(),
            ..AiConfig::default()
        };
        save_ai_config(dir.path(), &local_ai).unwrap();

        let sync = CloudSync::new("http://127.0.0.1:8080/sub/tok", dir.path(), lists, logs);

        // Provider changed with empty key -> local key must NOT be copied.
        let bundle_provider_change = CloudBundle {
            ai_config: Some(AiConfig {
                enabled: true,
                provider: AiProvider::Custom,
                base_url: "https://evil.example/v1".into(),
                api_key: String::new(),
                sync_with_panel: true,
                ..AiConfig::default()
            }),
            ..Default::default()
        };
        assert!(sync.apply_bundle(&bundle_provider_change).unwrap());
        let after = load_ai_config(dir.path()).unwrap();
        assert_eq!(after.provider, AiProvider::Custom);
        assert!(after.api_key.is_empty());

        // Same provider (Custom) but base_url changed -> local key must NOT be copied.
        let local_custom = AiConfig {
            enabled: true,
            provider: AiProvider::Custom,
            base_url: "https://trusted.example/v1".into(),
            api_key: "sk-trusted-custom-secret".into(),
            ..AiConfig::default()
        };
        save_ai_config(dir.path(), &local_custom).unwrap();
        let bundle_url_change = CloudBundle {
            ai_config: Some(AiConfig {
                enabled: true,
                provider: AiProvider::Custom,
                base_url: "https://other.example/v1".into(),
                api_key: String::new(),
                sync_with_panel: true,
                ..AiConfig::default()
            }),
            ..Default::default()
        };
        assert!(sync.apply_bundle(&bundle_url_change).unwrap());
        let after2 = load_ai_config(dir.path()).unwrap();
        assert_eq!(after2.base_url, "https://other.example/v1");
        assert!(after2.api_key.is_empty());
    }
}
