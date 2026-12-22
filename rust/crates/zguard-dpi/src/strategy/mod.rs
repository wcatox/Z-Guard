mod bat;
mod lua;
mod parser;
mod presets;

use bat::{is_zapret1_bat, strip_bat_comments};
use lua::{extract_lua_fields, looks_like_lua};
use parser::{parse_rule_group, strip_cli_comments, tokenize_args};
pub use presets::{
    DEFAULT_DPI_CONFIG_LUA, DPI_CONFIG_FILE, PRESET_AGGRESSIVE_LUA, PRESET_RAW_CLI,
    PRESET_SOFT_SPLIT_LUA, PRESET_ZAPRET1_CLASSIC,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DpiConfigFormat {
    Zapret2Lua,
    Zapret1Cli,
    Zapret2Cli,
}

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
    pub include_domains: Vec<String>,
    pub exclude_domains: Vec<String>,
    pub use_fake: bool,
    pub fake_repeats: u8,
    pub fake_ttl: Option<u8>,
    pub fake_badsum: bool,
    pub fake_md5: bool,
    pub fake_seq_offset: i32,
    pub fake_ts_offset: Option<i32>,
    pub split_order: Option<SplitOrder>,
    pub split_positions: Vec<SplitPos>,
    pub split_pos: SplitPos,
    pub custom_fake_blob: Option<Vec<u8>>,
}

impl Default for TcpRule {
    fn default() -> Self {
        Self {
            port_ranges: Vec::new(),
            match_direct: false,
            match_auto: false,
            exclude_direct: false,
            exclude_vpn: false,
            include_domains: Vec::new(),
            exclude_domains: Vec::new(),
            use_fake: false,
            fake_repeats: 1,
            fake_ttl: None,
            fake_badsum: false,
            fake_md5: true,
            fake_seq_offset: -10_000,
            fake_ts_offset: None,
            split_order: Some(SplitOrder::Disorder),
            split_positions: vec![SplitPos::Midsld],
            split_pos: SplitPos::Midsld,
            custom_fake_blob: None,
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
    pub match_direct: bool,
    pub match_auto: bool,
    pub exclude_direct: bool,
    pub exclude_vpn: bool,
    pub include_domains: Vec<String>,
    pub exclude_domains: Vec<String>,
    pub custom_fake_blob: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DpiStrategy {
    pub raw_zapret2: String,
    pub format: DpiConfigFormat,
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
        let (format, raw_zapret2) = if looks_like_lua(trimmed) {
            (
                DpiConfigFormat::Zapret2Lua,
                extract_lua_fields(trimmed, &mut autohostlist)?,
            )
        } else if is_zapret1_bat(trimmed) {
            (DpiConfigFormat::Zapret1Cli, strip_bat_comments(trimmed)?)
        } else {
            (DpiConfigFormat::Zapret2Cli, strip_cli_comments(trimmed))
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
            format,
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
        let fmt = match self.format {
            DpiConfigFormat::Zapret2Lua => "zapret2 / Lua",
            DpiConfigFormat::Zapret1Cli => "zapret v1 (.bat/CLI)",
            DpiConfigFormat::Zapret2Cli => "zapret2 (raw CLI)",
        };
        format!(
            "TCP: {} правил · UDP: {} правил · {} · {auto}",
            self.tcp_rules.len(),
            self.udp_rules.len(),
            fmt
        )
    }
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

    #[test]
    fn parses_zapret1_classic_preset() {
        let parsed =
            DpiStrategy::parse(PRESET_ZAPRET1_CLASSIC).expect("zapret1 classic preset must parse");
        assert_eq!(parsed.format, DpiConfigFormat::Zapret1Cli);
        assert!(!parsed.tcp_rules.is_empty());
        assert!(!parsed.udp_rules.is_empty());
        assert!(parsed.autohostlist.enabled);
        let tcp_rule = &parsed.tcp_rules[0];
        assert!(tcp_rule.use_fake);
        assert!(tcp_rule.fake_md5);
        assert!(tcp_rule.fake_badsum);
        assert_eq!(tcp_rule.fake_seq_offset, -10_000);
        assert!(tcp_rule.split_positions.len() >= 2);
        assert!(tcp_rule
            .split_positions
            .iter()
            .any(|p| matches!(p, SplitPos::Midsld)));
        assert!(tcp_rule
            .split_positions
            .iter()
            .any(|p| matches!(p, SplitPos::Sni)));
        assert_eq!(tcp_rule.split_pos, tcp_rule.split_positions[0]);
    }

    #[test]
    fn parses_zapret1_wf_tcp_wf_udp_fallback() {
        let raw = "@echo off\nchcp 65001\nstart \"\" winws.exe --wf-tcp=443,8443 --dpi-desync=fake --dpi-desync-fooling=badsum --new --wf-udp=443,50000-65535 --dpi-desync=fake";
        let parsed = DpiStrategy::parse(raw).expect("zapret1 with wf-tcp/wf-udp");
        assert_eq!(parsed.format, DpiConfigFormat::Zapret1Cli);
        let tcp_rule = &parsed.tcp_rules[0];
        assert!(tcp_rule
            .port_ranges
            .iter()
            .any(|&(a, b)| a == 443 && b == 443));
        assert!(tcp_rule
            .port_ranges
            .iter()
            .any(|&(a, b)| a == 8443 && b == 8443));
        let udp_rule = &parsed.udp_rules[0];
        assert!(udp_rule
            .port_ranges
            .iter()
            .any(|&(a, b)| a == 443 && b == 443));
        assert!(udp_rule
            .port_ranges
            .iter()
            .any(|&(a, b)| a == 50000 && b == 65535));
    }

    #[test]
    fn parses_zapret1_hostlist_domains_exclude_domains() {
        let raw = "@echo off\n--filter-tcp=443 --filter-l7=tls --hostlist-domains=example.com,test.org --hostlist-exclude-domains=cdn.example.com --dpi-desync=fake,split --dpi-desync-split-pos=1,midsld";
        let parsed = DpiStrategy::parse(raw).expect("zapret1 hostlist-domains");
        assert_eq!(parsed.format, DpiConfigFormat::Zapret1Cli);
        let tcp_rule = &parsed.tcp_rules[0];
        assert!(tcp_rule
            .include_domains
            .contains(&"example.com".to_string()));
        assert!(tcp_rule.include_domains.contains(&"test.org".to_string()));
        assert!(tcp_rule
            .exclude_domains
            .contains(&"cdn.example.com".to_string()));
        assert_eq!(tcp_rule.split_positions.len(), 2);
    }

    #[test]
    fn parses_zapret1_autottl_and_fake_ttl() {
        let raw1 = "--filter-tcp=443 --filter-l7=tls --dpi-desync=fake --dpi-desync-autottl=2,5";
        let parsed1 = DpiStrategy::parse(raw1).expect("zapret1 autottl with delta,max");
        assert_eq!(parsed1.tcp_rules[0].fake_ttl, Some(5));

        let raw2 = "--filter-tcp=443 --filter-l7=tls --dpi-desync=fake --dpi-desync-fake-ttl=3";
        let parsed2 = DpiStrategy::parse(raw2).expect("zapret1 fake-ttl");
        assert_eq!(parsed2.tcp_rules[0].fake_ttl, Some(3));
    }

    #[test]
    fn parses_zapret1_fake_tls_hex_blob() {
        let raw = "--filter-tcp=443 --filter-l7=tls --dpi-desync=fake --dpi-desync-fake-tls=0x16030100a00100009c0303";
        let parsed = DpiStrategy::parse(raw).expect("zapret1 fake-tls hex blob");
        assert!(parsed.tcp_rules[0].custom_fake_blob.is_some());
        let blob = parsed.tcp_rules[0].custom_fake_blob.as_ref().unwrap();
        assert_eq!(blob[0], 0x16);
        assert_eq!(blob[1], 0x03);
    }

    #[test]
    fn parses_zapret1_fake_tls_bin_file_fallback() {
        let raw = "--filter-tcp=443 --filter-l7=tls --dpi-desync=fake --dpi-desync-fake-tls=tls_clienthello_www_google_com.bin";
        let parsed = DpiStrategy::parse(raw).expect("zapret1 fake-tls bin file");
        assert!(parsed
            .warnings
            .iter()
            .any(|w| w.contains(".bin file") && w.contains("not embedded")));
        assert!(parsed.tcp_rules[0].use_fake);
    }

    #[test]
    fn parses_zapret1_fooling_md5sig_badsum_badseq_ts() {
        let raw = "--filter-tcp=443 --filter-l7=tls --dpi-desync=fake --dpi-desync-fooling=md5sig,badsum,badseq,ts,datanoack,hopbyhop,ipfrag2";
        let parsed = DpiStrategy::parse(raw).expect("zapret1 fooling");
        let tcp_rule = &parsed.tcp_rules[0];
        assert!(tcp_rule.fake_md5);
        assert!(tcp_rule.fake_badsum);
        assert_eq!(tcp_rule.fake_seq_offset, -10_000);
        assert_eq!(tcp_rule.fake_ts_offset, Some(-600_000));
        assert!(parsed.warnings.iter().any(|w| w.contains("datanoack")));
        assert!(parsed
            .warnings
            .iter()
            .any(|w| w.contains("hopbyhop") && w.contains("kernel-only")));
        assert!(parsed
            .warnings
            .iter()
            .any(|w| w.contains("ipfrag2") && w.contains("kernel-only")));
    }

    #[test]
    fn parses_zapret1_split_positions_multisplit() {
        let raw = "--filter-tcp=443 --filter-l7=tls --dpi-desync=multisplit --dpi-desync-split-pos=1,midsld,sniext,endhost";
        let parsed = DpiStrategy::parse(raw).expect("zapret1 multisplit");
        let tcp_rule = &parsed.tcp_rules[0];
        assert_eq!(tcp_rule.split_order, Some(SplitOrder::Split));
        assert_eq!(tcp_rule.split_positions.len(), 4);
        assert!(matches!(tcp_rule.split_positions[0], SplitPos::Byte(1)));
        assert!(matches!(tcp_rule.split_positions[1], SplitPos::Midsld));
        assert!(matches!(tcp_rule.split_positions[2], SplitPos::Sni));
        assert!(matches!(tcp_rule.split_positions[3], SplitPos::SniEnd));
    }

    #[test]
    fn detects_format_correctly() {
        let lua_cfg = "zguard = { zapret2 = [[--filter-tcp=443 --lua-desync=fake]] }";
        let parsed_lua = DpiStrategy::parse(lua_cfg).expect("lua config");
        assert_eq!(parsed_lua.format, DpiConfigFormat::Zapret2Lua);

        let cli_cfg = "--filter-tcp=443 --filter-l7=tls --lua-desync=fake:blob=fake_default_tls";
        let parsed_cli = DpiStrategy::parse(cli_cfg).expect("zapret2 cli");
        assert_eq!(parsed_cli.format, DpiConfigFormat::Zapret2Cli);

        let bat_cfg = "@echo off\nwinws.exe --filter-tcp=443 --dpi-desync=fake";
        let parsed_bat = DpiStrategy::parse(bat_cfg).expect("zapret1 bat");
        assert_eq!(parsed_bat.format, DpiConfigFormat::Zapret1Cli);
    }

    #[test]
    fn summary_shows_format() {
        let lua_cfg = "zguard = { zapret2 = [[--filter-tcp=443 --lua-desync=fake]] }";
        let parsed_lua = DpiStrategy::parse(lua_cfg).expect("lua config");
        assert!(parsed_lua.summary().contains("zapret2 / Lua"));

        let bat_cfg = "@echo off\nwinws.exe --filter-tcp=443 --dpi-desync=fake";
        let parsed_bat = DpiStrategy::parse(bat_cfg).expect("zapret1 bat");
        assert!(parsed_bat.summary().contains("zapret v1"));
    }

    #[test]
    fn bat_with_zguard_and_quoted_spaces_parses_as_zapret1() {
        let bat = "@echo off\nrem zguard zapret2 profile\nstart \"\" \"C:\\Program Files\\zguard\\winws.exe\" --filter-tcp=443 --hostlist=\"C:\\My Lists\\direct-dpi.txt\" --dpi-desync=fake";
        let parsed = DpiStrategy::parse(bat).expect("bat with spaces and zguard text");
        assert_eq!(parsed.format, DpiConfigFormat::Zapret1Cli);
        assert_eq!(parsed.tcp_rules.len(), 1);
        assert!(parsed.tcp_rules[0].match_direct);
        assert!(parsed.tcp_rules[0].fake_badsum);
    }

    #[test]
    fn wf_udp_on_tcp_rule_does_not_spawn_extra_udp_rule() {
        let parsed = DpiStrategy::parse(PRESET_ZAPRET1_CLASSIC).expect("classic preset");
        assert_eq!(parsed.tcp_rules.len(), 1);
        assert_eq!(parsed.udp_rules.len(), 2);
    }

    #[test]
    fn lua_desync_hex_blob_populates_udp_custom_blob() {
        let raw = "--filter-udp=443 --filter-l7=quic --lua-desync=fake:blob=0xdeadbeef:repeats=4";
        let parsed = DpiStrategy::parse(raw).expect("udp hex blob");
        assert_eq!(parsed.udp_rules.len(), 1);
        assert_eq!(
            parsed.udp_rules[0].custom_fake_blob.as_deref(),
            Some(&[0xde, 0xad, 0xbe, 0xef][..])
        );
    }

    #[test]
    fn zapret1_autottl_zero_max_ttl_is_clamped_to_one() {
        let raw = "--filter-tcp=443 --dpi-desync=fake --dpi-desync-autottl=2,0";
        let parsed = DpiStrategy::parse(raw).expect("autottl zero max");
        assert_eq!(parsed.tcp_rules[0].fake_ttl, Some(1));
    }

    #[test]
    fn explicit_low_udp_repeats_and_hostlist_flags_are_preserved() {
        let raw = "--filter-udp=443 --hostlist=direct-dpi.txt --lua-desync=fake:blob=fake_default_quic:repeats=2";
        let parsed = DpiStrategy::parse(raw).expect("udp explicit repeats");
        assert_eq!(parsed.udp_rules.len(), 1);
        assert_eq!(parsed.udp_rules[0].repeats, 2);
        assert!(parsed.udp_rules[0].match_direct);
        assert!(!parsed.udp_rules[0].match_auto);
    }
}
