use std::collections::HashSet;
use std::process::Command;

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

pub(super) fn detect_wan_iface() -> String {
    let mut best: Option<(u32, String)> = None;
    if let Ok(out) = Command::new("ip")
        .args(["route", "show", "default"])
        .output()
    {
        if !out.status.success() {
            return "ens3".into();
        }
        let txt = String::from_utf8_lossy(&out.stdout);
        for line in txt.lines() {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.first() != Some(&"default") {
                continue;
            }
            let mut dev: Option<&str> = None;
            let mut metric: u32 = 0;
            let mut i = 0;
            while i + 1 < fields.len() {
                match fields[i] {
                    "dev" => {
                        dev = Some(fields[i + 1]);
                        i += 2;
                    }
                    "metric" => {
                        if let Ok(m) = fields[i + 1].parse::<u32>() {
                            metric = m;
                        }
                        i += 2;
                    }
                    _ => i += 1,
                }
            }
            if let Some(d) = dev {
                if !d.is_empty()
                    && d.len() <= 15
                    && !d.starts_with('-')
                    && d.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
                {
                    let replace = match best {
                        None => true,
                        Some((m, _)) => metric < m,
                    };
                    if replace {
                        best = Some((metric, d.to_string()));
                    }
                }
            }
        }
    }
    best.map(|(_, d)| d).unwrap_or_else(|| "ens3".into())
}

pub(super) fn detect_public_ip() -> String {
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

pub(super) fn default_vpn_list() -> Vec<String> {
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

pub(super) fn default_direct_list() -> Vec<String> {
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

pub(super) fn default_smart_list() -> Vec<String> {
    zguard_core::lists::default_smart_domains_text()
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect()
}
