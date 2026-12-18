//! Cloud list & rule synchronization with the Z-Guard panel.

use std::path::{Path, PathBuf};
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

    pub fn lists_url(&self) -> &str {
        &self.lists_url
    }

    pub async fn sync_once(&self) -> Result<bool> {
        let base = self.lists_url.trim().trim_end_matches('/');
        if base.is_empty() {
            return Ok(false);
        }

        if let Ok(Some(body)) = self.try_fetch(&format!("{base}/bundle.json")).await {
            if let Ok(bundle) = CloudBundle::from_json(&body) {
                return self.apply_bundle(&bundle);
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
        if let Ok(Some(body)) = self.try_fetch(&format!("{base}/{AI_CONFIG_FILE}")).await {
            if !body.iter().all(u8::is_ascii_whitespace) {
                if let Ok(mut ai_cfg) = AiConfig::from_json(&body) {
                    ai_cfg.normalize();
                    if ai_cfg.sync_with_panel && !ai_cfg.api_key.ends_with("****") {
                        let current = load_ai_config(&self.dir).ok().map(|mut c| {
                            c.normalize();
                            c
                        });
                        if current.as_ref() != Some(&ai_cfg)
                            && save_ai_config(&self.dir, &ai_cfg).is_ok()
                        {
                            changed = true;
                            self.logs
                                .log("[CLOUD SYNC] AI конфигурация обновлена с панели");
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
        .map_err(|_| anyhow!("connect timeout to {}:{}", parsed.host, parsed.port))?
        .with_context(|| format!("connect to {}:{}", parsed.host, parsed.port))?;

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
        .map_err(|_| anyhow!("push timeout to {url}"))??;

        if response.status == 404 || response.status == 405 {
            return Ok(false);
        }
        if response.status != 200 {
            bail!("HTTP {} from {url}", response.status);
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

    fn apply_bundle(&self, bundle: &CloudBundle) -> Result<bool> {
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
        if !bundle.subnets.is_empty() || !bundle.apps.is_empty() {
            let mut cfg = AppConfig::load(&cfg_path).unwrap_or_default();
            let mut cfg_dirty = false;
            if !bundle.subnets.is_empty() && cfg.subnets != bundle.subnets {
                cfg.subnets = bundle.subnets.clone();
                cfg_dirty = true;
            }
            if !bundle.apps.is_empty() && cfg.apps != bundle.apps {
                cfg.apps = bundle.apps.clone();
                cfg_dirty = true;
            }
            if cfg_dirty {
                let _ = cfg.save(&cfg_path);
                changed = true;
            }
        }

        // Apply AI config from bundle if present and sync_with_panel is true
        if let Some(ai_cfg) = &bundle.ai_config {
            if ai_cfg.sync_with_panel && !ai_cfg.api_key.ends_with("****") {
                let mut normalized = ai_cfg.clone();
                normalized.normalize();
                let current = load_ai_config(&self.dir).ok().map(|mut c| {
                    c.normalize();
                    c
                });
                if current.as_ref() != Some(&normalized)
                    && save_ai_config(&self.dir, &normalized).is_ok()
                {
                    changed = true;
                    self.logs
                        .log("[CLOUD SYNC] AI конфигурация обновлена из bundle.json");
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
        .map_err(|_| anyhow!("connect timeout to {}:{}", parsed.host, parsed.port))?
        .with_context(|| format!("connect to {}:{}", parsed.host, parsed.port))?;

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
        .map_err(|_| anyhow!("request timeout to {url}"))??;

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
        .map_err(|_| anyhow!("connect timeout to {}:{}", parsed.host, parsed.port))?
        .with_context(|| format!("connect to {}:{}", parsed.host, parsed.port))?;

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
        .map_err(|_| anyhow!("request timeout to {url}"))??;

        if response.status != 200 {
            bail!("HTTP {} from {url}", response.status);
        }
        Ok(response.body)
    }
}

struct ParsedHttp {
    host: String,
    port: u16,
    path: String,
    host_header: String,
}

fn parse_http_url(url: &str) -> Result<ParsedHttp> {
    let parsed = Url::parse(url).with_context(|| format!("parse {url}"))?;
    if parsed.scheme() != "http" {
        bail!(
            "only plain HTTP list sync is supported (got {})",
            parsed.scheme()
        );
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow!("list URL has no host"))?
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
        Some(port) => format!("{host}:{port}"),
        None => host.clone(),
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

fn write_atomic(path: &Path, body: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    {
        use std::io::Write;
        let mut f =
            std::fs::File::create(&tmp).with_context(|| format!("create {}", tmp.display()))?;
        f.write_all(body)
            .with_context(|| format!("write {}", tmp.display()))?;
        f.flush()?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)
        .with_context(|| format!("rename {} -> {}", tmp.display(), path.display()))?;
    Ok(())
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
    write_atomic(&path, &bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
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
}
