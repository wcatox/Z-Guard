use anyhow::{anyhow, bail, Context, Result};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::process::Command;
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

fn sha256_of_file(path: &str) -> Result<String> {
    let data = std::fs::read(path).context("read binary for sha256")?;
    let mut hasher = Sha256::new();
    hasher.update(&data);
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

fn secure_temp_path(prefix: &str) -> NamedTempFile {
    let mut builder = tempfile::Builder::new();
    builder.prefix(prefix);
    if let Ok(dir) = std::env::var("ZGUARD_TEMP_DIR") {
        builder
            .tempfile_in(dir)
            .expect("create temp file in ZGUARD_TEMP_DIR")
    } else if std::path::Path::new("/opt/zguard").exists() {
        let _ = std::fs::create_dir_all("/opt/zguard");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions("/opt/zguard", std::fs::Permissions::from_mode(0o700));
        }
        builder
            .tempfile_in("/opt/zguard")
            .expect("create temp file in /opt/zguard")
    } else {
        builder
            .tempfile_in(std::env::temp_dir())
            .expect("create temp file in system temp")
    }
}

fn version_is_newer(candidate: &str, current: &str) -> bool {
    fn parts(v: &str) -> Vec<u64> {
        v.split(['.', '-', '+'])
            .map(|p| p.parse::<u64>().unwrap_or(0))
            .collect()
    }
    let c = parts(candidate);
    let cur = parts(current);
    for i in 0..c.len().max(cur.len()) {
        let l = c.get(i).copied().unwrap_or(0);
        let r = cur.get(i).copied().unwrap_or(0);
        if l != r {
            return l > r;
        }
    }
    false
}

/// Verify a downloaded release binary against `SHA256SUMS.txt` (+ Ed25519 `.sig`)
/// and return the verified `SHA256SUMS.txt` bytes for secondary asset checks.
fn verify_downloaded_release(repo: &str, arch: &str, bin_path: &str) -> Result<Option<Vec<u8>>> {
    let base = format!("https://github.com/{repo}/releases/latest/download");
    let want_name = format!("zguard-server-linux-{arch}");
    let pubkey = trusted_pubkey();

    let sums_file = secure_temp_path("zguard-sums-");
    let sig_file = secure_temp_path("zguard-sig-");
    let sums_path = sums_file.path().to_string_lossy().to_string();
    let sig_path = sig_file.path().to_string_lossy().to_string();

    let have_sums = download_to(&format!("{base}/SHA256SUMS.txt"), &sums_path);
    let result = if have_sums {
        let sums = std::fs::read(&sums_path).context("read SHA256SUMS.txt")?;
        if let Some(key) = pubkey {
            let have_sig = download_to(&format!("{base}/SHA256SUMS.txt.sig"), &sig_path);
            if !have_sig {
                if !allow_unsigned_update() {
                    bail!("SHA256SUMS.txt.sig отсутствует в релизе, а ZGUARD_ALLOW_UNSIGNED_UPDATE!=1");
                } else {
                    eprintln!("[SECURITY WARNING] SHA256SUMS.txt.sig отсутствует — проверка Ed25519 пропущена (ZGUARD_ALLOW_UNSIGNED_UPDATE=1)");
                }
            } else {
                verify_release_signature(&key, &sums, &sig_path)?;
                println!("[UPDATE] Ed25519 подпись SHA256SUMS.txt проверена доверенным ключом");
            }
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
    let rel_out = Command::new("curl")
        .args([
            "-fsSL",
            "--max-time",
            "8",
            "-H",
            "Accept: application/vnd.github+json",
            &format!("https://api.github.com/repos/{repo}/releases/latest"),
        ])
        .output();

    let mut latest_tag = String::new();
    let mut has_binary = false;
    let mut release_url = format!("https://github.com/{repo}/releases");
    let arch = target_arch_tag();

    if let Ok(out) = rel_out {
        if out.status.success() {
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&out.stdout) {
                latest_tag = v["tag_name"].as_str().unwrap_or("").to_string();
                release_url = v["html_url"].as_str().unwrap_or(&release_url).to_string();
                if let Some(assets) = v["assets"].as_array() {
                    let want = format!("zguard-server-linux-{arch}");
                    has_binary = assets
                        .iter()
                        .any(|a| a["name"].as_str() == Some(want.as_str()));
                }
            }
        }
    }

    let mut latest_commit = String::new();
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
    let arch = target_arch_tag();
    let bin_path = "/opt/zguard/zguard-server";
    let tmp_bin = "/opt/zguard/zguard-server.new";

    let info = check_github(repo).ok();
    let try_binary = !force_source && info.as_ref().is_some_and(|i| i.has_binary);

    if try_binary {
        let url = format!(
            "https://github.com/{repo}/releases/latest/download/zguard-server-linux-{arch}"
        );
        println!("[UPDATE] Скачиваем релиз {url} ...");
        let st = Command::new("curl")
            .args(["-fsSL", "--max-time", "120", "-o", tmp_bin, &url])
            .status()
            .context("download binary")?;
        if st.success() {
            let verified_sums = match verify_downloaded_release(repo, arch, tmp_bin) {
                Ok(sums) => sums,
                Err(e) => {
                    let _ = std::fs::remove_file(tmp_bin);
                    bail!("Проверка релиза не пройдена: {e}");
                }
            };
            install_new_binary(tmp_bin, bin_path)?;
            refresh_menu_from_github(repo, verified_sums.as_deref());
            restart_service();
            return Ok(format!(
                "Обновлено до релиза {}",
                info.and_then(|i| if i.latest_tag.is_empty() {
                    None
                } else {
                    Some(i.latest_tag)
                })
                .unwrap_or_else(|| "latest".into())
            ));
        }
    }

    println!("[UPDATE] Прекомпилированного релиза нет — собираем из GitHub ({repo})...");
    ensure_swap_for_rust();
    ensure_rust_toolchain()?;

    let tmp_dir = TempDir::new().context("create secure temp build dir")?;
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
    let st = Command::new(&cargo_bin)
        .current_dir(tmp_dir.path().join("rust"))
        .env("CARGO_BUILD_JOBS", "1")
        .args(["build", "--release", "-p", "zguard-server"])
        .status()
        .context("cargo build")?;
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
        let _ = std::fs::copy(&menu_src, "/usr/local/bin/zguard");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(
                "/usr/local/bin/zguard",
                std::fs::Permissions::from_mode(0o755),
            );
        }
    }
    drop(tmp_dir);
    restart_service();
    Ok("Собрано и обновлено из ветки main".into())
}

fn install_new_binary(from: &str, dest: &str) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(from, std::fs::Permissions::from_mode(0o755))?;
    }
    std::fs::rename(from, dest).or_else(|_| {
        std::fs::copy(from, format!("{dest}.tmp"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(
                format!("{dest}.tmp"),
                std::fs::Permissions::from_mode(0o755),
            );
        }
        std::fs::rename(format!("{dest}.tmp"), dest)
    })?;
    Ok(())
}

fn refresh_menu_from_github(repo: &str, sums: Option<&[u8]>) {
    let url = format!("https://github.com/{repo}/releases/latest/download/zguard-menu.sh");
    let tmp_file = secure_temp_path("zguard-menu-");
    let tmp_path = tmp_file.path().to_string_lossy().to_string();
    let status = Command::new("curl")
        .args(["-fsSL", "--max-time", "20", "-o", &tmp_path, &url])
        .status();
    let ok = status.is_ok_and(|s| s.success());
    if !ok {
        eprintln!("[UPDATE] zguard-menu.sh отсутствует в релизе — пропуск обновления меню");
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
    if let Err(e) = std::fs::write(dest, &content) {
        eprintln!("[UPDATE] Ошибка записи {dest}: {e}");
        return;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dest, std::fs::Permissions::from_mode(0o755));
    }
    println!("[UPDATE] Меню zguard обновлено из main");
}

fn restart_service() {
    let _ = Command::new("systemctl")
        .args(["restart", "zguard-server.service"])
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
            println!("[UPDATE] Создаём 2 GiB swapfile для сборки Rust на малой RAM...");
            let _ = Command::new("fallocate")
                .args(["-l", "2G", "/swapfile"])
                .status();
            let _ = Command::new("chmod").args(["600", "/swapfile"]).status();
            let _ = Command::new("mkswap").arg("/swapfile").status();
            let _ = Command::new("swapon").arg("/swapfile").status();
        }
    }
}

fn find_cargo_bin() -> Option<String> {
    for cand in [
        "/root/.cargo/bin/cargo",
        "/usr/local/cargo/bin/cargo",
        "cargo",
    ] {
        if Command::new(cand)
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            return Some(cand.to_string());
        }
    }
    None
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
}
