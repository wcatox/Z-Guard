use anyhow::{anyhow, bail, Context, Result};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use tempfile::{NamedTempFile, TempDir};

pub const DEFAULT_REPO: &str = "wcatox/Z-Guard";
pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Ed25519 public key that signs `SHA256SUMS.txt` for our GitHub Releases.
/// All-zero disables signature verification; override at build time with
/// `ZGUARD_RELEASE_PUBKEY_HEX=<64 hex chars> cargo build ...`.
pub const TRUSTED_RELEASE_PUBKEY_HEX: &str = match option_env!("ZGUARD_RELEASE_PUBKEY_HEX") {
    Some(key) => key,
    None => "0000000000000000000000000000000000000000000000000000000000000000",
};

const ZERO_PUBKEY_HEX: &str = "0000000000000000000000000000000000000000000000000000000000000000";

static UPDATE_IN_PROGRESS: AtomicBool = AtomicBool::new(false);

struct UpdateGuard;

impl Drop for UpdateGuard {
    fn drop(&mut self) {
        UPDATE_IN_PROGRESS.store(false, Ordering::Release);
    }
}

fn is_valid_repo(repo: &str) -> bool {
    let Some((owner, name)) = repo.split_once('/') else {
        return false;
    };
    !owner.is_empty()
        && !name.is_empty()
        && !name.contains('/')
        && owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn is_valid_tag(tag: &str) -> bool {
    !tag.is_empty()
        && tag.len() <= 64
        && !tag.contains("..")
        && tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
}

/// Decides whether signature verification must run, may be skipped, or must fail closed.
/// Returns `Ok(true)` when Ed25519 signature verification must be performed,
/// `Ok(false)` only when explicitly permitted by `allow_unsigned`, or `Err`.
fn check_signature_policy(
    pubkey: Option<[u8; 32]>,
    has_sig: bool,
    allow_unsigned: bool,
) -> Result<bool> {
    match pubkey {
        Some(_) => {
            if has_sig {
                Ok(true)
            } else if allow_unsigned {
                Ok(false)
            } else {
                bail!("SHA256SUMS.txt.sig отсутствует в релизе, а ZGUARD_ALLOW_UNSIGNED_UPDATE!=1")
            }
        }
        None => {
            if allow_unsigned {
                Ok(false)
            } else {
                bail!(
                    "В бинарник не вшит доверенный Ed25519 ключ (ZGUARD_RELEASE_PUBKEY_HEX) — \
                     установка неподписанного обновления запрещена \
                     (для обхода задайте ZGUARD_ALLOW_UNSIGNED_UPDATE=1)"
                )
            }
        }
    }
}

fn parse_trusted_pubkey(raw: &str) -> Option<[u8; 32]> {
    let hex_key = raw.trim();
    if hex_key.is_empty()
        || hex_key == ZERO_PUBKEY_HEX
        || hex_key.len() != 64
        || !hex_key.chars().all(|c| c.is_ascii_hexdigit())
    {
        return None;
    }
    let bytes = hex::decode(hex_key).ok()?;
    bytes.try_into().ok()
}

fn trusted_pubkey() -> Option<[u8; 32]> {
    parse_trusted_pubkey(TRUSTED_RELEASE_PUBKEY_HEX)
}

fn allow_unsigned_update() -> bool {
    let allowed = std::env::var("ZGUARD_ALLOW_UNSIGNED_UPDATE").as_deref() == Ok("1");
    if allowed {
        eprintln!("[SECURITY WARNING] ZGUARD_ALLOW_UNSIGNED_UPDATE=1: allowing unsigned updates without Ed25519 verification!");
    }
    allowed
}

fn download_to(url: &str, dest: &str) -> bool {
    Command::new("curl")
        .args(["-fsSL", "--max-time", "20", "-o", dest, url])
        .status()
        .is_ok_and(|s| s.success())
}

fn verify_release_signature(pubkey: &[u8; 32], sums: &[u8], sig_path: &str) -> Result<()> {
    let raw = std::fs::read(sig_path).context("read SHA256SUMS.txt.sig")?;
    // Accept a raw 64-byte signature or a hex-encoded one (possibly with a
    // trailing newline, as produced by `sigsum`/`minisign`-style tooling).
    let sig_bytes = if raw.len() == 64 {
        raw
    } else {
        let text = String::from_utf8(raw.clone())
            .map_err(|_| anyhow!("SHA256SUMS.txt.sig neither raw ed25519 nor hex"))?;
        let trimmed = text.trim();
        let decoded = hex::decode(trimmed).map_err(|e| anyhow!("bad hex signature: {e}"))?;
        if decoded.len() != 64 {
            bail!("signature must be 64 bytes, got {}", decoded.len());
        }
        decoded
    };
    let signature = Signature::from_slice(&sig_bytes).map_err(|e| anyhow!("bad signature: {e}"))?;
    let key = VerifyingKey::from_bytes(pubkey).map_err(|e| anyhow!("bad trusted pubkey: {e}"))?;
    key.verify_strict(sums, &signature)
        .map_err(|_| anyhow!("ED25519 подпись SHA256SUMS.txt не прошла проверку доверенным ключом"))
}

pub fn is_update_in_progress() -> bool {
    UPDATE_IN_PROGRESS.load(Ordering::Acquire)
}

fn sha256_of_file(path: &str) -> Result<String> {
    use std::io::Read;
    let file = std::fs::File::open(path).context("open binary for sha256")?;
    let mut reader = std::io::BufReader::new(file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf).context("read binary for sha256")?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Find `want_name` in `SHA256SUMS.txt` content and compare it against the
/// hash of the downloaded binary.
fn verify_binary_sha256(sums: &[u8], want_name: &str, bin_path: &str) -> Result<()> {
    let text = String::from_utf8_lossy(sums);
    let actual = sha256_of_file(bin_path)?;
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let (Some(hash), Some(file)) = (fields.next(), fields.next()) else {
            continue;
        };
        let file = file.trim_start_matches('*').trim_start_matches("./");
        if file != want_name && !file.ends_with(&format!("/{want_name}")) {
            continue;
        }
        if !hash.eq_ignore_ascii_case(&actual) {
            bail!("SHA-256 бинарника не совпадает с SHA256SUMS.txt");
        }
        return Ok(());
    }
    bail!("{want_name} не найден в SHA256SUMS.txt")
}

fn secure_temp_path(prefix: &str) -> Result<NamedTempFile> {
    let mut builder = tempfile::Builder::new();
    builder.prefix(prefix);
    if let Ok(dir) = std::env::var("ZGUARD_TEMP_DIR") {
        builder
            .tempfile_in(&dir)
            .with_context(|| format!("create temp file in ZGUARD_TEMP_DIR ({dir})"))
    } else if std::path::Path::new("/opt/zguard").exists() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions("/opt/zguard", std::fs::Permissions::from_mode(0o700));
        }
        builder
            .tempfile_in("/opt/zguard")
            .context("create temp file in /opt/zguard")
    } else {
        builder
            .tempfile_in(std::env::temp_dir())
            .context("create temp file in system temp")
    }
}

fn version_is_newer(candidate: &str, current: &str) -> bool {
    fn split_semver(raw: &str) -> (Vec<u64>, Option<&str>) {
        let no_build = raw.split('+').next().unwrap_or(raw);
        let (core_s, pre) = match no_build.split_once('-') {
            Some((c, p)) if !p.is_empty() => (c, Some(p)),
            _ => (no_build, None),
        };
        let core = core_s
            .split('.')
            .map(|p| p.parse::<u64>().unwrap_or(0))
            .collect();
        (core, pre)
    }

    let (c_core, c_pre) = split_semver(candidate);
    let (cur_core, cur_pre) = split_semver(current);
    for i in 0..c_core.len().max(cur_core.len()) {
        let l = c_core.get(i).copied().unwrap_or(0);
        let r = cur_core.get(i).copied().unwrap_or(0);
        if l != r {
            return l > r;
        }
    }
    match (c_pre, cur_pre) {
        (None, Some(_)) => true,  // final release > prerelease
        (Some(_), None) => false, // prerelease < final release
        (None, None) => false,
        (Some(lp), Some(rp)) => {
            let l_parts: Vec<&str> = lp.split('.').collect();
            let r_parts: Vec<&str> = rp.split('.').collect();
            for i in 0..l_parts.len().max(r_parts.len()) {
                match (l_parts.get(i), r_parts.get(i)) {
                    (Some(a), Some(b)) if a != b => {
                        return match (a.parse::<u64>(), b.parse::<u64>()) {
                            (Ok(an), Ok(bn)) => an > bn,
                            _ => a > b,
                        };
                    }
                    (Some(_), None) => return true,
                    (None, Some(_)) => return false,
                    _ => {}
                }
            }
            false
        }
    }
}

/// Verify a downloaded release binary against `SHA256SUMS.txt` (+ Ed25519 `.sig`)
/// and return the verified `SHA256SUMS.txt` bytes for secondary asset checks.
fn verify_downloaded_release(
    release_base: &str,
    arch: &str,
    bin_path: &str,
) -> Result<Option<Vec<u8>>> {
    let want_name = format!("zguard-server-linux-{arch}");
    let pubkey = trusted_pubkey();

    let sums_file = secure_temp_path("zguard-sums-")?;
    let sig_file = secure_temp_path("zguard-sig-")?;
    let sums_path = sums_file.path().to_string_lossy().to_string();
    let sig_path = sig_file.path().to_string_lossy().to_string();

    let have_sums = download_to(&format!("{release_base}/SHA256SUMS.txt"), &sums_path);
    let result = if have_sums {
        let sums = std::fs::read(&sums_path).context("read SHA256SUMS.txt")?;
        let have_sig = pubkey.is_some()
            && download_to(&format!("{release_base}/SHA256SUMS.txt.sig"), &sig_path);
        let allow_unsigned = allow_unsigned_update();
        if check_signature_policy(pubkey, have_sig, allow_unsigned)? {
            let key = pubkey.ok_or_else(|| anyhow!("missing trusted pubkey"))?;
            verify_release_signature(&key, &sums, &sig_path)?;
            println!("[UPDATE] Ed25519 подпись SHA256SUMS.txt проверена доверенным ключом");
        } else {
            eprintln!("[SECURITY WARNING] Проверка Ed25519 подписи пропущена (ZGUARD_ALLOW_UNSIGNED_UPDATE=1)");
        }
        verify_binary_sha256(&sums, &want_name, bin_path)?;
        println!("[UPDATE] SHA-256 бинарника сверен с SHA256SUMS.txt");
        Ok(Some(sums))
    } else if pubkey.is_none() && allow_unsigned_update() {
        println!("[UPDATE] ВНИМАНИЕ: SHA256SUMS.txt в релизе не найден — целостность не проверена (разрешено ZGUARD_ALLOW_UNSIGNED_UPDATE=1 без доверенного ключа)");
        Ok(None)
    } else {
        Err(anyhow!(
            "SHA256SUMS.txt отсутствует в релизе — установка без проверки целостности запрещена \
             (для обхода задайте ZGUARD_ALLOW_UNSIGNED_UPDATE=1)"
        ))
    };

    drop(sums_file);
    drop(sig_file);
    result
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateCheck {
    pub current_version: String,
    pub latest_tag: String,
    pub latest_commit: String,
    pub has_binary: bool,
    pub release_url: String,
    pub update_available: bool,
}

pub fn check_github(repo: &str) -> Result<UpdateCheck> {
    check_github_inner(repo, true)
}

fn check_github_inner(repo: &str, include_commit: bool) -> Result<UpdateCheck> {
    if !is_valid_repo(repo) {
        bail!("Некорректное имя репозитория: {repo}");
    }
    let rel_url = format!("https://api.github.com/repos/{repo}/releases/latest");
    let out = Command::new("curl")
        .args([
            "-fsSL",
            "--max-time",
            "8",
            "-H",
            "Accept: application/vnd.github+json",
            &rel_url,
        ])
        .output()
        .with_context(|| format!("запуск curl для {rel_url}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!(
            "Ошибка запроса GitHub API ({:?}): {}",
            out.status.code(),
            stderr.trim()
        );
    }
    let v: serde_json::Value =
        serde_json::from_slice(&out.stdout).context("разбор ответа GitHub API")?;

    let latest_tag = v["tag_name"].as_str().unwrap_or("").to_string();
    let mut release_url = format!("https://github.com/{repo}/releases");
    release_url = v["html_url"].as_str().unwrap_or(&release_url).to_string();
    let arch = target_arch_tag();
    let want = format!("zguard-server-linux-{arch}");
    let has_binary = v["assets"].as_array().is_some_and(|assets| {
        assets
            .iter()
            .any(|a| a["name"].as_str() == Some(want.as_str()))
    });

    let mut latest_commit = String::new();
    if include_commit {
        if let Ok(out) = Command::new("curl")
            .args([
                "-fsSL",
                "--max-time",
                "8",
                "-H",
                "Accept: application/vnd.github+json",
                &format!("https://api.github.com/repos/{repo}/commits/main"),
            ])
            .output()
        {
            if out.status.success() {
                if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&out.stdout) {
                    latest_commit = v["sha"].as_str().unwrap_or("").chars().take(7).collect();
                }
            }
        }
    }

    let clean_tag = latest_tag.trim_start_matches(['v', 'V']);
    let update_available = !clean_tag.is_empty() && version_is_newer(clean_tag, CURRENT_VERSION);

    Ok(UpdateCheck {
        current_version: CURRENT_VERSION.to_string(),
        latest_tag,
        latest_commit,
        has_binary,
        release_url,
        update_available,
    })
}

pub fn apply_update(repo: &str, force_source: bool) -> Result<String> {
    if !is_valid_repo(repo) {
        bail!("Некорректное имя репозитория: {repo}");
    }
    if UPDATE_IN_PROGRESS
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        bail!("Обновление уже выполняется");
    }
    let _guard = UpdateGuard;

    let arch = target_arch_tag();
    let bin_path = "/opt/zguard/zguard-server";

    if !force_source {
        let info = check_github_inner(repo, false)
            .context("не удалось проверить последний релиз на GitHub")?;
        if info.latest_tag.is_empty() || !is_valid_tag(&info.latest_tag) {
            bail!(
                "Некорректный или пустой тег релиза GitHub ('{}')",
                info.latest_tag
            );
        }
        let clean_tag = info.latest_tag.trim_start_matches(['v', 'V']);
        let allow_downgrade = std::env::var("ZGUARD_ALLOW_DOWNGRADE").as_deref() == Ok("1");
        if !allow_downgrade && !version_is_newer(clean_tag, CURRENT_VERSION) {
            if clean_tag == CURRENT_VERSION {
                bail!(
                    "Уже установлена актуальная версия v{CURRENT_VERSION} \
                     (для переустановки задайте ZGUARD_ALLOW_DOWNGRADE=1)"
                );
            }
            bail!(
                "Отказ от понижения версии: релиз {} не новее текущей v{} \
                 (для обхода задайте ZGUARD_ALLOW_DOWNGRADE=1)",
                info.latest_tag,
                CURRENT_VERSION
            );
        }
        if !info.has_binary {
            bail!(
                "В релизе {} нет прекомпилированного бинарника для {arch} \
                 (автоматическая сборка из исходников отключена; используйте --source явно)",
                info.latest_tag
            );
        }

        let release_base = format!(
            "https://github.com/{repo}/releases/download/{}",
            info.latest_tag
        );
        let url = format!("{release_base}/zguard-server-linux-{arch}");
        let tmp_bin_file = secure_temp_path("zguard-bin-")?;
        let tmp_bin = tmp_bin_file.path().to_string_lossy().to_string();

        println!("[UPDATE] Скачиваем релиз {url} ...");
        let st = Command::new("curl")
            .args(["-fsSL", "--max-time", "120", "-o", &tmp_bin, &url])
            .status()
            .context("download binary")?;
        if !st.success() {
            bail!(
                "Не удалось скачать бинарник релиза {url} (код {:?})",
                st.code()
            );
        }

        let verified_sums = verify_downloaded_release(&release_base, arch, &tmp_bin)
            .map_err(|e| anyhow!("Проверка релиза не пройдена: {e}"))?;

        let tmp_path = tmp_bin_file.into_temp_path();
        install_new_binary(&tmp_bin, bin_path)?;
        drop(tmp_path);
        refresh_menu_from_github(&release_base, &info.latest_tag, verified_sums.as_deref());
        restart_service();
        return Ok(format!("Обновлено до релиза {}", info.latest_tag));
    }

    println!("[UPDATE] Явный режим --source: собираем из GitHub ({repo})...");
    ensure_swap_for_rust();
    ensure_rust_toolchain()?;

    let tmp_dir = secure_build_temp_dir("zguard-build-").context("create secure temp build dir")?;
    let src_dir = tmp_dir.path().to_string_lossy().to_string();
    let st = Command::new("git")
        .args([
            "clone",
            "--depth",
            "1",
            &format!("https://github.com/{repo}.git"),
            &src_dir,
        ])
        .status()
        .context("git clone")?;
    if !st.success() {
        bail!("Не удалось клонировать https://github.com/{repo}.git");
    }

    let cargo_bin = find_cargo_bin().ok_or_else(|| anyhow!("cargo не найден"))?;
    let mut build_cmd = Command::new(&cargo_bin);
    build_cmd
        .current_dir(tmp_dir.path().join("rust"))
        .env("CARGO_BUILD_JOBS", "1")
        .args(["build", "--release", "-p", "zguard-server"]);
    if trusted_pubkey().is_some() {
        build_cmd.env("ZGUARD_RELEASE_PUBKEY_HEX", TRUSTED_RELEASE_PUBKEY_HEX);
    }
    let st = build_cmd.status().context("cargo build")?;
    if !st.success() {
        bail!("Ошибка сборки zguard-server");
    }

    let built = tmp_dir
        .path()
        .join("rust/target/release/zguard-server")
        .to_string_lossy()
        .to_string();
    install_new_binary(&built, bin_path)?;
    let menu_src = tmp_dir.path().join("scripts/zguard-menu.sh");
    if menu_src.exists() {
        if let Ok(content) = std::fs::read(&menu_src) {
            let _ = write_executable_atomic("/usr/local/bin/zguard", &content);
        }
    }
    drop(tmp_dir);
    restart_service();
    Ok("Собрано и обновлено из ветки main".into())
}

fn write_executable_atomic(dest: &str, content: &[u8]) -> Result<()> {
    use std::io::Write;
    let dest_path = std::path::Path::new(dest);
    let parent = dest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let mut staged = tempfile::Builder::new()
        .prefix(".zguard-stage-")
        .tempfile_in(parent)
        .with_context(|| format!("create temp file in {}", parent.display()))?;
    staged.write_all(content)?;
    staged.as_file().sync_all()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(staged.path(), std::fs::Permissions::from_mode(0o755))?;
    }
    staged
        .persist(dest_path)
        .map_err(|e| anyhow!("persist {dest}: {}", e.error))?;
    Ok(())
}

fn install_new_binary(from: &str, dest: &str) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(from, std::fs::Permissions::from_mode(0o755))?;
    }
    if std::fs::rename(from, dest).is_ok() {
        return Ok(());
    }
    let dest_path = std::path::Path::new(dest);
    let parent = dest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let staged = tempfile::Builder::new()
        .prefix(".zguard-bin-")
        .tempfile_in(parent)
        .context("create staged binary temp file")?;
    std::fs::copy(from, staged.path()).context("copy staged binary")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(staged.path(), std::fs::Permissions::from_mode(0o755))?;
    }
    staged
        .persist(dest_path)
        .map_err(|e| anyhow!("install binary to {dest}: {}", e.error))?;
    let _ = std::fs::remove_file(from);
    Ok(())
}

fn refresh_menu_from_github(release_base: &str, tag: &str, sums: Option<&[u8]>) {
    if sums.is_none() && !allow_unsigned_update() {
        eprintln!("[UPDATE] Пропуск обновления меню: отсутствует проверенный SHA256SUMS.txt");
        return;
    }
    let url = format!("{release_base}/zguard-menu.sh");
    let Ok(tmp_file) = secure_temp_path("zguard-menu-") else {
        eprintln!("[UPDATE] Не удалось создать временный файл для zguard-menu.sh");
        return;
    };
    let tmp_path = tmp_file.path().to_string_lossy().to_string();
    let status = Command::new("curl")
        .args(["-fsSL", "--max-time", "20", "-o", &tmp_path, &url])
        .status();
    let ok = status.is_ok_and(|s| s.success());
    if !ok {
        eprintln!("[UPDATE] zguard-menu.sh отсутствует в релизе {tag} — пропуск обновления меню");
        return;
    }
    let Ok(content) = std::fs::read(&tmp_path) else {
        eprintln!("[UPDATE] Не удалось прочитать скачанный zguard-menu.sh");
        return;
    };
    if !content.starts_with(b"#!") {
        eprintln!("[UPDATE] Отказ: скачанный zguard-menu.sh не начинается с shebang (возможно HTML/ошибка)");
        return;
    }
    if let Some(sums_data) = sums {
        let mut hasher = Sha256::new();
        hasher.update(&content);
        let actual = hex::encode(hasher.finalize());
        let text = String::from_utf8_lossy(sums_data);
        let mut found = false;
        for line in text.lines() {
            let mut fields = line.split_whitespace();
            let (Some(hash), Some(file)) = (fields.next(), fields.next()) else {
                continue;
            };
            let file = file.trim_start_matches('*').trim_start_matches("./");
            if file == "zguard-menu.sh" || file.ends_with("/zguard-menu.sh") {
                found = true;
                if !hash.eq_ignore_ascii_case(&actual) {
                    eprintln!(
                        "[UPDATE] SHA-256 zguard-menu.sh не совпадает с SHA256SUMS.txt — пропуск"
                    );
                    return;
                }
                break;
            }
        }
        if !found {
            eprintln!(
                "[UPDATE] zguard-menu.sh не найден в SHA256SUMS.txt — пропуск обновления меню"
            );
            return;
        }
    }
    let dest = "/usr/local/bin/zguard";
    if let Err(e) = write_executable_atomic(dest, &content) {
        eprintln!("[UPDATE] Ошибка записи {dest}: {e}");
        return;
    }
    println!("[UPDATE] Меню zguard обновлено из релиза {tag}");
}

fn secure_build_temp_dir(prefix: &str) -> Result<TempDir> {
    let mut builder = tempfile::Builder::new();
    builder.prefix(prefix);
    if let Ok(dir) = std::env::var("ZGUARD_TEMP_DIR") {
        return builder
            .tempdir_in(&dir)
            .with_context(|| format!("create build dir in ZGUARD_TEMP_DIR ({dir})"));
    }
    for cand in ["/var/tmp", "/opt/zguard"] {
        let p = std::path::Path::new(cand);
        if p.exists() {
            if let Ok(td) = builder.tempdir_in(p) {
                return Ok(td);
            }
        }
    }
    builder
        .tempdir_in(std::env::temp_dir())
        .context("create build dir in system temp")
}

fn restart_service() {
    let _ = Command::new("systemctl")
        .args(["restart", "--no-block", "zguard-server.service"])
        .status();
}

fn target_arch_tag() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "arm64",
        _ => "amd64",
    }
}

fn ensure_swap_for_rust() {
    if let Ok(mem) = std::fs::read_to_string("/proc/meminfo") {
        let mut mem_kb = 0u64;
        let mut swap_kb = 0u64;
        for line in mem.lines() {
            let mut it = line.split_whitespace();
            let k = it.next().unwrap_or("");
            let v: u64 = it.next().and_then(|s| s.parse().ok()).unwrap_or(0);
            if k == "MemTotal:" {
                mem_kb = v;
            } else if k == "SwapTotal:" {
                swap_kb = v;
            }
        }
        if mem_kb < 1_600_000 && swap_kb < 1_000_000 && !std::path::Path::new("/swapfile").exists()
        {
            println!("[UPDATE] Создаём 2 GiB swapfile (0600) для сборки Rust на малой RAM...");
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                let created = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open("/swapfile");
                if created.is_err() {
                    return;
                }
                drop(created);
                let ok = Command::new("fallocate")
                    .args(["-l", "2G", "/swapfile"])
                    .status()
                    .is_ok_and(|s| s.success())
                    && Command::new("mkswap")
                        .arg("/swapfile")
                        .status()
                        .is_ok_and(|s| s.success())
                    && Command::new("swapon")
                        .arg("/swapfile")
                        .status()
                        .is_ok_and(|s| s.success());
                if !ok {
                    let _ = std::fs::remove_file("/swapfile");
                }
            }
        }
    }
}

fn find_cargo_bin() -> Option<String> {
    let mut candidates = Vec::with_capacity(4);
    if let Some(home) = std::env::var_os("HOME") {
        candidates.push(
            std::path::PathBuf::from(home)
                .join(".cargo/bin/cargo")
                .to_string_lossy()
                .to_string(),
        );
    }
    candidates.extend([
        "/root/.cargo/bin/cargo".to_string(),
        "/usr/local/cargo/bin/cargo".to_string(),
        "cargo".to_string(),
    ]);
    candidates.into_iter().find(|cand| {
        Command::new(cand)
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
    })
}

fn ensure_rust_toolchain() -> Result<()> {
    if find_cargo_bin().is_some() {
        return Ok(());
    }
    let _ = Command::new("apt-get").args(["update", "-qq"]).status();
    let _ = Command::new("apt-get")
        .args([
            "install",
            "-y",
            "-qq",
            "build-essential",
            "pkg-config",
            "git",
            "curl",
        ])
        .status();
    let st = Command::new("bash")
        .args([
            "-c",
            "curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal",
        ])
        .status()
        .context("install rustup")?;
    if !st.success() {
        bail!("Не удалось установить Rust toolchain");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::io::Write;
    use tempfile::NamedTempFile;

    fn make_temp_bin(content: &[u8]) -> NamedTempFile {
        let mut f = NamedTempFile::new().unwrap();
        f.write_all(content).unwrap();
        f.flush().unwrap();
        f
    }

    #[test]
    fn verify_binary_sha256_match() {
        let bin_content = b"test binary content";
        let mut hasher = Sha256::new();
        hasher.update(bin_content);
        let hash = hex::encode(hasher.finalize());
        let sums = format!("{}  zguard-server-linux-amd64\n", hash);
        let bin_file = make_temp_bin(bin_content);
        let path = bin_file.path().to_string_lossy().to_string();
        let result = verify_binary_sha256(sums.as_bytes(), "zguard-server-linux-amd64", &path);
        assert!(result.is_ok());
    }

    #[test]
    fn verify_binary_sha256_mismatch() {
        let bin_content = b"test binary content";
        let mut hasher = Sha256::new();
        hasher.update(b"different content");
        let hash = hex::encode(hasher.finalize());
        let sums = format!("{}  zguard-server-linux-amd64\n", hash);
        let bin_file = make_temp_bin(bin_content);
        let path = bin_file.path().to_string_lossy().to_string();
        let result = verify_binary_sha256(sums.as_bytes(), "zguard-server-linux-amd64", &path);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("не совпадает"));
    }

    #[test]
    fn verify_binary_sha256_missing_in_sums() {
        let bin_content = b"test binary content";
        let mut hasher = Sha256::new();
        hasher.update(bin_content);
        let hash = hex::encode(hasher.finalize());
        let sums = format!("{}  some-other-file\n", hash);
        let bin_file = make_temp_bin(bin_content);
        let path = bin_file.path().to_string_lossy().to_string();
        let result = verify_binary_sha256(sums.as_bytes(), "zguard-server-linux-amd64", &path);
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("не найден в SHA256SUMS.txt"));
    }

    #[test]
    fn trusted_pubkey_zero_key_returns_none() {
        assert!(parse_trusted_pubkey(
            "0000000000000000000000000000000000000000000000000000000000000000"
        )
        .is_none());
    }

    #[test]
    fn trusted_pubkey_invalid_hex_returns_none() {
        assert!(parse_trusted_pubkey(
            "GGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGG"
        )
        .is_none());
    }

    #[test]
    fn trusted_pubkey_short_hex_returns_none() {
        assert!(parse_trusted_pubkey("abc").is_none());
    }

    #[test]
    fn trusted_pubkey_valid_64_hex_returns_some() {
        let key = parse_trusted_pubkey(
            "1111111111111111111111111111111111111111111111111111111111111111",
        );
        assert_eq!(key, Some([0x11; 32]));
    }

    #[test]
    fn version_is_newer_detects_upgrades_and_downgrades() {
        assert!(version_is_newer("2.5.2", "2.5.1"));
        assert!(version_is_newer("2.6.0", "2.5.9"));
        assert!(!version_is_newer("2.5.1", "2.5.1"));
        assert!(!version_is_newer("2.5.0", "2.5.1"));
        assert!(!version_is_newer("1.9.9", "2.5.1"));
        assert!(version_is_newer("2.5.1", "2.5.1-rc1"));
        assert!(!version_is_newer("2.5.1-rc1", "2.5.1"));
        assert!(!version_is_newer("2.5.1-1", "2.5.1"));
        assert!(version_is_newer("2.5.1-rc2", "2.5.1-rc1"));
    }

    #[test]
    fn signature_policy_fails_closed_when_pubkey_missing() {
        assert!(check_signature_policy(None, false, false).is_err());
        assert!(check_signature_policy(None, true, false).is_err());
        assert!(!check_signature_policy(None, false, true).unwrap());
        assert!(check_signature_policy(Some([0x11; 32]), false, false).is_err());
        assert!(!check_signature_policy(Some([0x11; 32]), false, true).unwrap());
        assert!(check_signature_policy(Some([0x11; 32]), true, false).unwrap());
    }

    #[test]
    fn validates_repo_and_tag_strings() {
        assert!(is_valid_repo("wcatox/Z-Guard"));
        assert!(!is_valid_repo("wcatox/Z-Guard/extra"));
        assert!(!is_valid_repo("wcatox"));
        assert!(!is_valid_repo("wcatox/Z-Guard?foo=1"));
        assert!(check_github("wcatox/Z-Guard/extra").is_err());
        assert!(is_valid_tag("v2.5.2"));
        assert!(!is_valid_tag("../evil"));
        assert!(!is_valid_tag("v2.5.2/bad"));
    }
}
