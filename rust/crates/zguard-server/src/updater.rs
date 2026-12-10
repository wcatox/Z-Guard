use anyhow::{anyhow, bail, Context, Result};
use serde::Serialize;
use std::process::Command;

pub const DEFAULT_REPO: &str = "wcatox/z-guard";
pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");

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

    let clean_tag = latest_tag.trim_start_matches('v');
    let update_available = !clean_tag.is_empty() && clean_tag != CURRENT_VERSION;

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
            .args(["-fsSL", "-o", tmp_bin, &url])
            .status()
            .context("download binary")?;
        if st.success() {
            install_new_binary(tmp_bin, bin_path)?;
            refresh_menu_from_github(repo);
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

    let src_dir = "/tmp/zguard-update-src";
    let _ = std::fs::remove_dir_all(src_dir);
    let st = Command::new("git")
        .args([
            "clone",
            "--depth",
            "1",
            &format!("https://github.com/{repo}.git"),
            src_dir,
        ])
        .status()
        .context("git clone")?;
    if !st.success() {
        bail!("Не удалось клонировать https://github.com/{repo}.git");
    }

    let cargo_bin = find_cargo_bin().ok_or_else(|| anyhow!("cargo не найден"))?;
    let st = Command::new(&cargo_bin)
        .current_dir(format!("{src_dir}/rust"))
        .env("CARGO_BUILD_JOBS", "1")
        .args(["build", "--release", "-p", "zguard-server"])
        .status()
        .context("cargo build")?;
    if !st.success() {
        let _ = std::fs::remove_dir_all(src_dir);
        bail!("Ошибка сборки zguard-server");
    }

    let built = format!("{src_dir}/rust/target/release/zguard-server");
    install_new_binary(&built, bin_path)?;
    let menu_src = format!("{src_dir}/scripts/zguard-menu.sh");
    if std::path::Path::new(&menu_src).exists() {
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
    let _ = std::fs::remove_dir_all(src_dir);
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

fn refresh_menu_from_github(repo: &str) {
    let url = format!("https://raw.githubusercontent.com/{repo}/main/scripts/zguard-menu.sh");
    let _ = Command::new("curl")
        .args(["-fsSL", "-o", "/usr/local/bin/zguard", &url])
        .status();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(
            "/usr/local/bin/zguard",
            std::fs::Permissions::from_mode(0o755),
        );
    }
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
