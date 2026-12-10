//! Parser and presets for user-editable DPI bypass configs (Lua + zapret2 / winws2 CLI).

use serde::{Deserialize, Serialize};

pub const DPI_CONFIG_FILE: &str = "dpi-config.lua";

pub const DEFAULT_DPI_CONFIG_LUA: &str = r#"-- Z-Guard DPI Config (zapret2 / Lua)
-- Совместим с флагами zapret2 / winws2 и конфигами сообщества.
-- Нажмите «Сохранить и применить» — изменения применятся без разрыва туннеля.

zguard = {
  autohostlist = {
    enabled = true,
    fail_threshold = 3,
    fail_time = 60,
    stall_timeout_secs = 5,
  },

  zapret2 = [[
--filter-tcp=443 --filter-l7=tls --hostlist=direct-dpi.txt --out-range=-d10 --payload=tls_client_hello --lua-desync=fake:blob=fake_default_tls:tcp_md5:tcp_seq=-10000:repeats=6 --lua-desync=multisplit:pos=1,midsld
--new
--filter-tcp=2053,2083,2087,2096,8443 --filter-l7=tls --hostlist=direct-dpi.txt --out-range=-d10 --payload=tls_client_hello --lua-desync=fake:blob=fake_default_tls:tcp_md5:tcp_seq=-10000:repeats=6
--new
--filter-udp=443 --filter-l7=quic --hostlist=direct-dpi.txt --out-range=-d10 --payload=quic_initial --lua-desync=fake:blob=fake_default_quic:repeats=11
--new
--filter-udp=19294-19344,50000-65535 --filter-l7=discord,stun --payload=discord_ip_discovery,stun --lua-desync=fake:blob=fake_default_quic:repeats=6
--new
--filter-tcp=443 --filter-l7=tls --hostlist-exclude=direct-dpi.txt --hostlist-exclude=vpn-domains.txt --hostlist-auto=autohostlist.txt --hostlist-auto-fail-threshold=3 --hostlist-auto-fail-time=60 --out-range=-d10 --payload=tls_client_hello --lua-desync=multisplit:pos=1,midsld
  ]]
}
"#;

pub const PRESET_AGGRESSIVE_LUA: &str = r#"-- Z-Guard DPI Config — Усиленный (ТСПУ / жёсткий DPI)
zguard = {
  autohostlist = {
    enabled = true,
    fail_threshold = 2,
    fail_time = 60,
    stall_timeout_secs = 4,
  },

  zapret2 = [[
--filter-tcp=443 --filter-l7=tls --hostlist=direct-dpi.txt --payload=tls_client_hello --lua-desync=fake:blob=fake_default_tls:ip_ttl=6:badsum:tcp_md5:tcp_seq=-10000:repeats=2 --lua-desync=multidisorder:pos=1,sniext+1,midsld
--new
--filter-udp=443 --filter-l7=quic --hostlist=direct-dpi.txt --out-range=-d10 --payload=quic_initial --lua-desync=fake:blob=fake_default_quic:repeats=12
--new
--filter-udp=19294-19344,50000-65535 --filter-l7=discord,stun --payload=discord_ip_discovery,stun --lua-desync=fake:blob=fake_default_quic:repeats=6
--new
--filter-tcp=443 --filter-l7=tls --hostlist-exclude=direct-dpi.txt --hostlist-exclude=vpn-domains.txt --hostlist-auto=autohostlist.txt --hostlist-auto-fail-threshold=3 --hostlist-auto-fail-time=60 --payload=tls_client_hello --lua-desync=fake:blob=fake_default_tls:badsum:tcp_seq=-10000 --lua-desync=multidisorder:pos=1,sniext+1,midsld
  ]]
}
"#;

pub const PRESET_SOFT_SPLIT_LUA: &str = r#"-- Z-Guard DPI Config — Мягкий split (без fake-пакетов)
zguard = {
  autohostlist = {
    enabled = true,
    fail_threshold = 3,
    fail_time = 60,
    stall_timeout_secs = 5,
  },

  zapret2 = [[
--filter-tcp=443,2053,2083,2087,2096,8443 --filter-l7=tls --hostlist=direct-dpi.txt --payload=tls_client_hello --lua-desync=multisplit:pos=1,midsld
--new
--filter-udp=19294-19344,50000-65535 --filter-l7=discord,stun --payload=discord_ip_discovery,stun --lua-desync=fake:blob=fake_default_quic:repeats=6
--new
--filter-tcp=443 --filter-l7=tls --hostlist-exclude=direct-dpi.txt --hostlist-exclude=vpn-domains.txt --hostlist-auto=autohostlist.txt --hostlist-auto-fail-threshold=3 --hostlist-auto-fail-time=60 --payload=tls_client_hello --lua-desync=multisplit:pos=1,midsld
  ]]
}
"#;

pub const PRESET_RAW_CLI: &str = r#"# Чистый формат аргументов zapret2 / winws2 (можно вставлять прямо из сообщества)
--filter-tcp=443 --filter-l7=tls --hostlist=direct-dpi.txt --out-range=-d10 --payload=tls_client_hello --lua-desync=fake:blob=fake_default_tls:tcp_md5:tcp_seq=-10000:repeats=6 --lua-desync=multisplit:pos=1,midsld
--new
--filter-tcp=2053,2083,2087,2096,8443 --filter-l7=tls --hostlist=direct-dpi.txt --out-range=-d10 --payload=tls_client_hello --lua-desync=fake:blob=fake_default_tls:tcp_md5:tcp_seq=-10000:repeats=6
--new
--filter-udp=443 --filter-l7=quic --hostlist=direct-dpi.txt --out-range=-d10 --payload=quic_initial --lua-desync=fake:blob=fake_default_quic:repeats=11
--new
--filter-udp=19294-19344,50000-65535 --filter-l7=discord,stun --payload=discord_ip_discovery,stun --lua-desync=fake:blob=fake_default_quic:repeats=6
--new
--filter-tcp=443 --filter-l7=tls --hostlist-exclude=direct-dpi.txt --hostlist-exclude=vpn-domains.txt --hostlist-auto=autohostlist.txt --hostlist-auto-fail-threshold=3 --hostlist-auto-fail-time=60 --out-range=-d10 --payload=tls_client_hello --lua-desync=multisplit:pos=1,midsld
"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SplitPos {
    Byte(usize),
    Sni,
    SniEnd,
    Midsld,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SplitOrder {
    Disorder,
    Split,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UdpFakeKind {
    QuicInitial,
    DiscordStun,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UdpFakeBlob {
    QuicInitial,
    DiscordDiscovery,
    Stun,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoLearnConfig {
    pub enabled: bool,
    pub fail_threshold: u32,
    pub fail_time_secs: u64,
    pub stall_timeout_secs: u64,
}

impl Default for AutoLearnConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            fail_threshold: 2,
            fail_time_secs: 60,
            stall_timeout_secs: 5,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpRule {
    pub port_ranges: Vec<(u16, u16)>,
    pub match_direct: bool,
    pub match_auto: bool,
    pub exclude_direct: bool,
    pub exclude_vpn: bool,
    pub use_fake: bool,
    pub fake_repeats: u8,
    pub fake_ttl: Option<u8>,
    pub fake_badsum: bool,
    pub fake_md5: bool,
    pub fake_seq_offset: i32,
    pub fake_ts_offset: Option<i32>,
    pub split_order: Option<SplitOrder>,
    pub split_positions: Vec<SplitPos>,
}

impl Default for TcpRule {
    fn default() -> Self {
        Self {
            port_ranges: Vec::new(),
            match_direct: false,
            match_auto: false,
            exclude_direct: false,
            exclude_vpn: false,
            use_fake: false,
            fake_repeats: 1,
            fake_ttl: None,
            fake_badsum: false,
            fake_md5: true,
            fake_seq_offset: -10_000,
            fake_ts_offset: None,
            split_order: Some(SplitOrder::Disorder),
            split_positions: vec![SplitPos::Midsld],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpRule {
    pub port_ranges: Vec<(u16, u16)>,
    pub repeats: u8,
    pub out_limit: Option<u8>,
    pub payload_kind: UdpFakeKind,
    pub fake_blob: UdpFakeBlob,
    pub badsum: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DpiStrategy {
    pub raw_zapret2: String,
    pub autohostlist: AutoLearnConfig,
    pub tcp_rules: Vec<TcpRule>,
    pub udp_rules: Vec<UdpRule>,
    pub warnings: Vec<String>,
}

impl Default for DpiStrategy {
    fn default() -> Self {
        Self::parse(DEFAULT_DPI_CONFIG_LUA).expect("default dpi config is always valid")
    }
}

impl DpiStrategy {
    pub fn parse(input: &str) -> Result<Self, String> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err("Конфиг пуст".into());
        }

        let mut autohostlist = AutoLearnConfig::default();
        let raw_zapret2 = if looks_like_lua(trimmed) {
            extract_lua_fields(trimmed, &mut autohostlist)?
        } else {
            strip_cli_comments(trimmed)
        };

        let tokens = tokenize_args(&raw_zapret2)?;
        if tokens.is_empty() {
            return Err("Не найдены аргументы --filter-tcp / --filter-udp".into());
        }

        let mut groups: Vec<Vec<String>> = vec![Vec::new()];
        for tok in tokens {
            if tok == "--new" {
                if !groups.last().is_some_and(Vec::is_empty) {
                    groups.push(Vec::new());
                }
            } else if let Some(last) = groups.last_mut() {
                last.push(tok);
            }
        }
        groups.retain(|g| !g.is_empty());

        let mut tcp_rules = Vec::new();
        let mut udp_rules = Vec::new();
        let mut warnings = Vec::new();

        for group in groups {
            parse_rule_group(
                &group,
                &mut autohostlist,
                &mut tcp_rules,
                &mut udp_rules,
                &mut warnings,
            )?;
        }

        if tcp_rules.is_empty() && udp_rules.is_empty() {
            return Err(
                "Не распознано ни одного рабочего правила --filter-tcp или --filter-udp".into(),
            );
        }

        Ok(Self {
            raw_zapret2,
            autohostlist,
            tcp_rules,
            udp_rules,
            warnings,
        })
    }

    pub fn summary(&self) -> String {
        let auto = if self.autohostlist.enabled {
            format!(
                "автосписок ≥{} за {}с / пауза {}с",
                self.autohostlist.fail_threshold,
                self.autohostlist.fail_time_secs,
                self.autohostlist.stall_timeout_secs
            )
        } else {
            "автосписок выкл".to_string()
        };
        format!(
            "TCP: {} правил · UDP: {} правил · {auto}",
            self.tcp_rules.len(),
            self.udp_rules.len()
        )
    }
}

fn looks_like_lua(text: &str) -> bool {
    text.contains("zguard")
        || text.contains("[[")
        || text.contains("zapret2")
        || text.contains("autohostlist =")
        || text.contains("autohostlist=")
}

fn extract_lua_fields(text: &str, auto: &mut AutoLearnConfig) -> Result<String, String> {
    if let Some(v) = find_lua_bool(text, "enabled") {
        auto.enabled = v;
    }
    if let Some(v) = find_lua_num(text, "fail_threshold") {
        auto.fail_threshold = (v as u32).clamp(1, 20);
    }
    if let Some(v) = find_lua_num(text, "fail_time") {
        auto.fail_time_secs = v.clamp(10, 600);
    }
    if let Some(v) = find_lua_num(text, "stall_timeout_secs") {
        auto.stall_timeout_secs = v.clamp(2, 30);
    }

    if let Some(cli) = extract_lua_long_string(text, "zapret2")
        .or_else(|| extract_lua_quoted_string(text, "zapret2"))
    {
        return Ok(strip_cli_comments(&cli));
    }

    // Если пользователь написал просто `[[ ... ]]` или сырые флаги внутри Lua-файла
    if let Some(start) = text.find("[[") {
        let rest = &text[start + 2..];
        if let Some(end) = rest.find("]]") {
            return Ok(strip_cli_comments(&rest[..end]));
        }
        return Err("Не закрыта скобка ]] в Lua-конфиге".into());
    }

    let stripped = strip_lua_comments(text);
    if stripped.contains("--filter-") {
        Ok(stripped)
    } else {
        Err("В Lua-конфиге не найден блок zapret2 = [[ ... ]]".into())
    }
}

fn extract_lua_long_string(text: &str, key: &str) -> Option<String> {
    let idx = text.find(key)?;
    let after_key = &text[idx + key.len()..];
    let eq = after_key.find('=')?;
    let after_eq = after_key[eq + 1..].trim_start();
    let rest = after_eq.strip_prefix("[[")?;
    let end = rest.find("]]")?;
    Some(rest[..end].to_string())
}

fn extract_lua_quoted_string(text: &str, key: &str) -> Option<String> {
    let idx = text.find(key)?;
    let after_key = &text[idx + key.len()..];
    let eq = after_key.find('=')?;
    let after_eq = after_key[eq + 1..].trim_start();
    let quote = after_eq.chars().next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let mut out = String::new();
    let mut escaped = false;
    for ch in after_eq[1..].chars() {
        if escaped {
            out.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == quote {
            return Some(out);
        } else {
            out.push(ch);
        }
    }
    None
}

fn find_lua_bool(text: &str, key: &str) -> Option<bool> {
    for line in text.lines() {
        let code = line.split("--").next().unwrap_or("").trim();
        if let Some(pos) = code.find(key) {
            let after = code[pos + key.len()..].trim_start();
            if let Some(val) = after.strip_prefix('=') {
                let tok = val
                    .trim_start()
                    .trim_end_matches(',')
                    .trim()
                    .to_ascii_lowercase();
                if tok == "true" {
                    return Some(true);
                }
                if tok == "false" {
                    return Some(false);
                }
            }
        }
    }
    None
}

fn find_lua_num(text: &str, key: &str) -> Option<u64> {
    for line in text.lines() {
        let code = line.split("--").next().unwrap_or("").trim();
        if let Some(pos) = code.find(key) {
            let after = code[pos + key.len()..].trim_start();
            if let Some(val) = after.strip_prefix('=') {
                let digits: String = val
                    .trim_start()
                    .chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect();
                if !digits.is_empty() {
                    return digits.parse().ok();
                }
            }
        }
    }
    None
}

fn strip_lua_comments(text: &str) -> String {
    text.lines()
        .filter(|line| {
            let t = line.trim_start();
            t.starts_with("--filter-") || t == "--new" || !t.starts_with("--")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn strip_cli_comments(text: &str) -> String {
    text.lines()
        .map(|line| {
            let t = line.trim();
            if t.starts_with('#') || t.starts_with("//") || t == "^" || t == "\\" {
                ""
            } else {
                t.trim_end_matches('^').trim_end_matches('\\').trim()
            }
        })
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

fn tokenize_args(text: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;

    for ch in text.chars() {
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            } else {
                cur.push(ch);
            }
        } else if ch == '"' || ch == '\'' {
            quote = Some(ch);
        } else if ch.is_whitespace() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    if quote.is_some() {
        return Err("Незакрытая кавычка в аргументах zapret2".into());
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    Ok(out)
}

fn parse_rule_group(
    args: &[String],
    auto: &mut AutoLearnConfig,
    tcp_rules: &mut Vec<TcpRule>,
    udp_rules: &mut Vec<UdpRule>,
    warnings: &mut Vec<String>,
) -> Result<(), String> {
    let mut is_tcp = false;
    let mut udp_ranges: Vec<(u16, u16)> = Vec::new();
    let mut tcp = TcpRule {
        split_order: None,
        split_positions: Vec::new(),
        fake_md5: false,
        fake_seq_offset: 0,
        ..TcpRule::default()
    };
    let mut udp_repeats: u8 = 0;
    let mut udp_out_limit: Option<u8> = None;
    let mut udp_kind = UdpFakeKind::QuicInitial;
    let mut udp_blob: Option<UdpFakeBlob> = None;
    let mut udp_badsum = false;
    let mut has_hostlist = false;

    for arg in args {
        let (key, val) = match arg.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (arg.as_str(), None),
        };
        match key {
            "--filter-tcp" => {
                is_tcp = true;
                if let Some(v) = val {
                    tcp.port_ranges.extend(parse_port_ranges(v)?);
                }
            }
            "--filter-udp" => {
                if let Some(v) = val {
                    udp_ranges.extend(parse_port_ranges(v)?);
                }
            }
            "--hostlist" => {
                has_hostlist = true;
                if let Some(v) = val {
                    let lower = v.to_ascii_lowercase();
                    if lower.contains("auto") {
                        tcp.match_auto = true;
                    } else {
                        tcp.match_direct = true;
                    }
                }
            }
            "--hostlist-auto" => {
                tcp.match_auto = true;
            }
            "--hostlist-exclude" => {
                if let Some(v) = val {
                    let lower = v.to_ascii_lowercase();
                    if lower.contains("direct") {
                        tcp.exclude_direct = true;
                    }
                    if lower.contains("vpn") {
                        tcp.exclude_vpn = true;
                    }
                }
            }
            "--hostlist-auto-fail-threshold" => {
                if let Some(n) = val.and_then(|v| v.parse::<u32>().ok()) {
                    auto.fail_threshold = n.clamp(1, 20);
                }
            }
            "--hostlist-auto-fail-time" => {
                if let Some(n) = val.and_then(|v| v.parse::<u64>().ok()) {
                    auto.fail_time_secs = n.clamp(10, 600);
                }
            }
            "--payload" => {
                if let Some(v) = val {
                    let lower = v.to_ascii_lowercase();
                    if lower.contains("discord") || lower.contains("stun") {
                        udp_kind = UdpFakeKind::DiscordStun;
                    } else if lower.contains("quic") {
                        udp_kind = UdpFakeKind::QuicInitial;
                    }
                }
            }
            "--lua-desync" => {
                if let Some(spec) = val {
                    apply_lua_desync(
                        spec,
                        &mut tcp,
                        &mut udp_repeats,
                        &mut udp_blob,
                        &mut udp_badsum,
                    );
                }
            }
            "--dpi-desync" => {
                if let Some(spec) = val {
                    apply_legacy_desync(spec, &mut tcp, &mut udp_repeats);
                }
            }
            "--dpi-desync-repeats" => {
                if let Some(n) = val.and_then(|v| v.parse::<u8>().ok()) {
                    tcp.fake_repeats = n.clamp(1, 16);
                    udp_repeats = n.clamp(1, 16);
                }
            }
            "--dpi-desync-fooling" => {
                if let Some(v) = val {
                    let lower = v.to_ascii_lowercase();
                    if lower.contains("md5sig") || lower.contains("md5") {
                        tcp.fake_md5 = true;
                    }
                    if lower.contains("badsum") {
                        tcp.fake_badsum = true;
                        udp_badsum = true;
                    }
                    if lower.contains("badseq") {
                        tcp.fake_seq_offset = -10_000;
                    }
                    if lower.split(',').any(|p| p.trim() == "ts") {
                        tcp.fake_ts_offset = Some(-600_000);
                    }
                }
            }
            "--dpi-desync-ttl" => {
                if let Some(n) = val.and_then(|v| v.parse::<u8>().ok()) {
                    tcp.fake_ttl = Some(n.max(1));
                }
            }
            "--dpi-desync-split-pos" => {
                if let Some(v) = val {
                    tcp.split_positions = parse_split_positions(v);
                }
            }
            "--out-range" => {
                if let Some(n) = val.and_then(|v| {
                    let d: String = v
                        .trim()
                        .trim_start_matches('-')
                        .trim_start_matches('d')
                        .chars()
                        .take_while(|c| c.is_ascii_digit())
                        .collect();
                    d.parse::<u8>().ok()
                }) {
                    udp_out_limit = Some(n.clamp(1, 64));
                }
            }
            "--filter-l7" => {
                if let Some(v) = val {
                    let lower = v.to_ascii_lowercase();
                    if lower.contains("discord") || lower.contains("stun") {
                        udp_kind = UdpFakeKind::DiscordStun;
                    } else if lower.contains("quic") {
                        udp_kind = UdpFakeKind::QuicInitial;
                    }
                }
            }
            "--in-range" | "--wf-tcp" | "--wf-udp" => {}
            other => {
                if other.starts_with("--") {
                    warnings.push(format!("Игнорируется флаг {other}"));
                }
            }
        }
    }

    if is_tcp {
        if !has_hostlist && !tcp.match_auto && !tcp.exclude_direct && !tcp.exclude_vpn {
            tcp.match_direct = true;
            tcp.match_auto = true;
        }
        if tcp.split_order.is_some() && tcp.split_positions.is_empty() {
            tcp.split_positions.push(SplitPos::Midsld);
        }
        if tcp.use_fake || tcp.split_order.is_some() {
            tcp_rules.push(tcp);
        }
    }

    if !udp_ranges.is_empty() {
        let repeats = udp_repeats.max(if udp_ranges.iter().any(|&(a, _)| a == 443) {
            11
        } else {
            4
        });
        let fake_blob = udp_blob.unwrap_or(match udp_kind {
            UdpFakeKind::QuicInitial => UdpFakeBlob::QuicInitial,
            UdpFakeKind::DiscordStun => UdpFakeBlob::DiscordDiscovery,
        });
        udp_rules.push(UdpRule {
            port_ranges: udp_ranges,
            repeats,
            out_limit: udp_out_limit,
            payload_kind: udp_kind,
            fake_blob,
            badsum: udp_badsum,
        });
    }

    Ok(())
}

fn apply_lua_desync(
    spec: &str,
    tcp: &mut TcpRule,
    udp_repeats: &mut u8,
    udp_blob: &mut Option<UdpFakeBlob>,
    udp_badsum: &mut bool,
) {
    let mut parts = spec.split(':');
    let Some(action) = parts.next() else {
        return;
    };
    let action_lower = action.to_ascii_lowercase();
    for part in action_lower.split(',') {
        match part.trim() {
            "fake" => tcp.use_fake = true,
            "multidisorder" | "disorder" | "disorder2" => {
                tcp.split_order = Some(SplitOrder::Disorder);
            }
            "multisplit" | "split" | "split2" => {
                tcp.split_order = Some(SplitOrder::Split);
            }
            _ => {}
        }
    }

    for kv in parts {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        match k.trim().to_ascii_lowercase().as_str() {
            "blob" => {
                let vl = v.to_ascii_lowercase();
                if vl.contains("quic") {
                    *udp_blob = Some(UdpFakeBlob::QuicInitial);
                } else if vl.contains("stun") {
                    *udp_blob = Some(UdpFakeBlob::Stun);
                } else if vl.contains("discord") {
                    *udp_blob = Some(UdpFakeBlob::DiscordDiscovery);
                }
            }
            "tcp_md5" | "md5sig" => tcp.fake_md5 = true,
            "badsum" => {
                tcp.fake_badsum = true;
                *udp_badsum = true;
            }
            "tcp_seq" => {
                if let Ok(off) = v.parse::<i32>() {
                    tcp.fake_seq_offset = off;
                }
            }
            "tcp_ts" => {
                if let Ok(off) = v.parse::<i32>() {
                    tcp.fake_ts_offset = Some(off);
                }
            }
            "ip_ttl" | "ttl" => {
                if let Ok(ttl) = v.parse::<u8>() {
                    tcp.fake_ttl = Some(ttl.max(1));
                }
            }
            "repeats" => {
                if let Ok(r) = v.parse::<u8>() {
                    tcp.fake_repeats = r.clamp(1, 20);
                    *udp_repeats = r.clamp(1, 20);
                }
            }
            "pos" => {
                let parsed = parse_split_positions(v);
                if !parsed.is_empty() {
                    tcp.split_positions = parsed;
                }
            }
            _ => {}
        }
    }

    if tcp.use_fake
        && !tcp.fake_badsum
        && tcp.fake_ttl.is_none()
        && !tcp.fake_md5
        && tcp.fake_seq_offset == 0
        && tcp.fake_ts_offset.is_none()
    {
        // Если не задан ни один другой способ отсечения фейка (md5, badseq, ts, ttl),
        // используем неверную контрольную сумму.
        tcp.fake_badsum = true;
    }
}

fn apply_legacy_desync(spec: &str, tcp: &mut TcpRule, udp_repeats: &mut u8) {
    for mode in spec.split(',') {
        match mode.trim().to_ascii_lowercase().as_str() {
            "fake" => {
                tcp.use_fake = true;
                *udp_repeats = (*udp_repeats).max(6);
            }
            "multidisorder" | "disorder" | "disorder2" => {
                tcp.split_order = Some(SplitOrder::Disorder);
            }
            "multisplit" | "split" | "split2" => {
                tcp.split_order = Some(SplitOrder::Split);
            }
            _ => {}
        }
    }
}

fn parse_split_positions(spec: &str) -> Vec<SplitPos> {
    let mut out = Vec::new();
    for item in spec.split(',') {
        let s = item.trim().to_ascii_lowercase();
        if s.is_empty() {
            continue;
        }
        if s == "midsld" {
            out.push(SplitPos::Midsld);
        } else if s.starts_with("sniext") || s == "host" || s == "sni" {
            out.push(SplitPos::Sni);
        } else if s == "endsld" || s == "endhost" {
            out.push(SplitPos::SniEnd);
        } else if let Ok(n) = s.parse::<usize>() {
            out.push(SplitPos::Byte(n));
        }
    }
    out
}

fn parse_port_ranges(spec: &str) -> Result<Vec<(u16, u16)>, String> {
    let mut out = Vec::new();
    for part in spec.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((a, b)) = part.split_once('-') {
            let start = a
                .trim()
                .parse::<u16>()
                .map_err(|_| format!("Неверный порт: {part}"))?;
            let end = b
                .trim()
                .parse::<u16>()
                .map_err(|_| format!("Неверный порт: {part}"))?;
            out.push((start.min(end), start.max(end)));
        } else {
            let p = part
                .parse::<u16>()
                .map_err(|_| format!("Неверный порт: {part}"))?;
            out.push((p, p));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_presets() {
        for preset in [
            DEFAULT_DPI_CONFIG_LUA,
            PRESET_AGGRESSIVE_LUA,
            PRESET_SOFT_SPLIT_LUA,
            PRESET_RAW_CLI,
        ] {
            let parsed = DpiStrategy::parse(preset).expect("preset must parse");
            assert!(!parsed.tcp_rules.is_empty());
            assert!(!parsed.udp_rules.is_empty());
            assert!(parsed.autohostlist.enabled);
        }
    }

    #[test]
    fn parses_legacy_community_zapret_line() {
        let raw = "--filter-tcp=443 --hostlist=direct-dpi.txt --dpi-desync=fake,multisplit --dpi-desync-fooling=md5sig,badsum --dpi-desync-split-pos=midsld";
        let parsed = DpiStrategy::parse(raw).expect("legacy zapret flags");
        assert_eq!(parsed.tcp_rules.len(), 1);
        assert!(parsed.tcp_rules[0].use_fake);
        assert!(parsed.tcp_rules[0].fake_md5);
        assert!(parsed.tcp_rules[0].fake_badsum);
        assert_eq!(parsed.tcp_rules[0].split_order, Some(SplitOrder::Split));
    }

    #[test]
    fn preserves_discord_payload_matcher_with_quic_fake_blob() {
        let parsed = DpiStrategy::parse(DEFAULT_DPI_CONFIG_LUA).expect("default parses");
        let discord_rule = parsed
            .udp_rules
            .iter()
            .find(|r| r.payload_kind == UdpFakeKind::DiscordStun)
            .expect("discord udp rule");
        assert_eq!(discord_rule.fake_blob, UdpFakeBlob::QuicInitial);
        assert_eq!(discord_rule.repeats, 6);
        assert_eq!(discord_rule.out_limit, None);
        assert!(!discord_rule.badsum);
    }

    #[test]
    fn rejects_empty_config() {
        assert!(DpiStrategy::parse("   \n# comment only").is_err());
    }
}
