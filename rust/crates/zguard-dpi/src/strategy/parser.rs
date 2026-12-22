use super::{AutoLearnConfig, SplitOrder, SplitPos, TcpRule, UdpFakeBlob, UdpFakeKind, UdpRule};

pub(super) fn strip_cli_comments(text: &str) -> String {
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

pub(super) fn tokenize_args(text: &str) -> Result<Vec<String>, String> {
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

pub(super) fn parse_rule_group(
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
    let mut udp_custom_blob: Option<Vec<u8>> = None;
    let mut udp_badsum = false;
    let mut has_hostlist = false;
    let mut wf_tcp_ports: Option<Vec<(u16, u16)>> = None;
    let mut wf_udp_ports: Option<Vec<(u16, u16)>> = None;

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
            "--wf-tcp" => {
                if let Some(v) = val {
                    wf_tcp_ports = Some(parse_port_ranges(v)?);
                }
            }
            "--wf-udp" => {
                if let Some(v) = val {
                    wf_udp_ports = Some(parse_port_ranges(v)?);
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
            "--hostlist-domains" => {
                if let Some(v) = val {
                    for d in v.split(',') {
                        let d = d.trim().to_ascii_lowercase();
                        if !d.is_empty() {
                            tcp.include_domains.push(d);
                        }
                    }
                }
            }
            "--hostlist-exclude-domains" => {
                if let Some(v) = val {
                    for d in v.split(',') {
                        let d = d.trim().to_ascii_lowercase();
                        if !d.is_empty() {
                            tcp.exclude_domains.push(d);
                        }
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
                        &mut udp_custom_blob,
                        &mut udp_badsum,
                        warnings,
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
                    for part in lower.split(',') {
                        let p = part.trim();
                        match p {
                            "md5sig" | "md5" => tcp.fake_md5 = true,
                            "badsum" => {
                                tcp.fake_badsum = true;
                                udp_badsum = true;
                            }
                            "badseq" => tcp.fake_seq_offset = -10_000,
                            "ts" => tcp.fake_ts_offset = Some(-600_000),
                            "datanoack" => {
                                warnings.push(
                                    "fooling=datanoack: best-effort TCP badack/seq trick".into(),
                                );
                            }
                            "hopbyhop" | "ipfrag2" => {
                                warnings.push(format!(
                                    "fooling={p}: kernel-only option, ignored on userspace DPI"
                                ));
                            }
                            _ => {}
                        }
                    }
                }
            }
            "--dpi-desync-ttl" => {
                if let Some(n) = val.and_then(|v| v.parse::<u8>().ok()) {
                    tcp.fake_ttl = Some(n.max(1));
                }
            }
            "--dpi-desync-fake-ttl" => {
                if let Some(n) = val.and_then(|v| v.parse::<u8>().ok()) {
                    tcp.fake_ttl = Some(n.max(1));
                }
            }
            "--dpi-desync-autottl" => {
                if let Some(v) = val {
                    let parts: Vec<&str> = v.split(',').map(|s| s.trim()).collect();
                    if parts.len() >= 2 {
                        if let (Ok(delta), Ok(max_ttl)) =
                            (parts[0].parse::<i8>(), parts[1].parse::<u8>())
                        {
                            let clamped = max_ttl.max(1);
                            tcp.fake_ttl = Some(clamped);
                            warnings.push(format!(
                                "autottl: delta={delta}, max_ttl={clamped} (using max_ttl)"
                            ));
                        }
                    } else if let Ok(ttl) = v.parse::<u8>() {
                        tcp.fake_ttl = Some(ttl.max(1));
                    } else {
                        tcp.fake_ttl = Some(4);
                        warnings.push("autottl: using default low fake TTL=4".into());
                    }
                } else {
                    tcp.fake_ttl = Some(4);
                    warnings.push("autottl: using default low fake TTL=4".into());
                }
            }
            "--dpi-desync-split-pos" => {
                if let Some(v) = val {
                    tcp.split_positions = parse_split_positions(v);
                    if !tcp.split_positions.is_empty() {
                        tcp.split_pos = tcp.split_positions[0];
                    }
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
            "--dpi-desync-fake-tls" => {
                if let Some(v) = val {
                    if let Some(blob) = parse_fake_blob(v, warnings) {
                        tcp.custom_fake_blob = Some(blob);
                        tcp.use_fake = true;
                    }
                }
            }
            "--dpi-desync-fake-quic" => {
                if let Some(v) = val {
                    if let Some(blob) = parse_fake_blob(v, warnings) {
                        udp_custom_blob = Some(blob);
                        udp_blob = Some(UdpFakeBlob::QuicInitial);
                        udp_kind = UdpFakeKind::QuicInitial;
                    }
                }
            }
            "--dpi-desync-fake-http" => {
                if let Some(v) = val {
                    if let Some(blob) = parse_fake_blob(v, warnings) {
                        tcp.custom_fake_blob = Some(blob);
                        tcp.use_fake = true;
                    }
                }
            }
            "--dpi-desync-cutoff" => {
                if let Some(_v) = val {
                    warnings
                        .push("dpi-desync-cutoff: ignored (no-op in this implementation)".into());
                }
            }
            "--dpi-desync-split-seqovl" => {
                if let Some(_v) = val {
                    warnings.push(
                        "dpi-desync-split-seqovl: ignored (no-op in this implementation)".into(),
                    );
                }
            }
            "--dpi-desync-split-http-req" => {
                if let Some(_v) = val {
                    warnings.push(
                        "dpi-desync-split-http-req: ignored (no-op in this implementation)".into(),
                    );
                }
            }
            "--dpi-desync-split-tls" => {
                if let Some(_v) = val {
                    warnings.push(
                        "dpi-desync-split-tls: ignored (no-op in this implementation)".into(),
                    );
                }
            }
            "--in-range" => {}
            other => {
                if other.starts_with("--") {
                    warnings.push(format!("Игнорируется флаг {other}"));
                }
            }
        }
    }

    let has_explicit_udp = !udp_ranges.is_empty();
    if tcp.port_ranges.is_empty() && !has_explicit_udp {
        if let Some(wf) = wf_tcp_ports {
            tcp.port_ranges = wf;
            is_tcp = true;
        }
    }
    let has_udp_desync = udp_repeats > 0 || udp_blob.is_some() || udp_custom_blob.is_some();
    // Do not spawn an extra UDP rule from a global --wf-udp flag on a TCP-only rule group.
    if udp_ranges.is_empty() && !is_tcp && has_udp_desync {
        if let Some(wf) = wf_udp_ports {
            udp_ranges = wf;
        }
    }

    let udp_match_direct = tcp.match_direct;
    let udp_match_auto = tcp.match_auto;
    let udp_exclude_direct = tcp.exclude_direct;
    let udp_exclude_vpn = tcp.exclude_vpn;
    let udp_include_domains = if udp_ranges.is_empty() {
        Vec::new()
    } else {
        tcp.include_domains.clone()
    };
    let udp_exclude_domains = if udp_ranges.is_empty() {
        Vec::new()
    } else {
        tcp.exclude_domains.clone()
    };

    if is_tcp {
        if !has_hostlist && !tcp.match_auto && !tcp.exclude_direct && !tcp.exclude_vpn {
            tcp.match_direct = true;
            tcp.match_auto = true;
        }
        if tcp.use_fake
            && !tcp.fake_badsum
            && tcp.fake_ttl.is_none()
            && !tcp.fake_md5
            && tcp.fake_seq_offset == 0
            && tcp.fake_ts_offset.is_none()
        {
            tcp.fake_badsum = true;
        }
        if tcp.split_order.is_some() && tcp.split_positions.is_empty() {
            tcp.split_positions.push(SplitPos::Midsld);
        }
        if !tcp.split_positions.is_empty() {
            tcp.split_pos = tcp.split_positions[0];
        }
        if tcp.use_fake || tcp.split_order.is_some() {
            tcp_rules.push(tcp);
        }
    }

    let has_udp_action = udp_repeats > 0 || udp_blob.is_some() || udp_custom_blob.is_some();
    if !udp_ranges.is_empty() && has_udp_action {
        let repeats = if udp_repeats > 0 {
            udp_repeats
        } else if udp_ranges.iter().any(|&(a, b)| a <= 443 && 443 <= b) {
            11
        } else {
            4
        };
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
            match_direct: udp_match_direct,
            match_auto: udp_match_auto,
            exclude_direct: udp_exclude_direct,
            exclude_vpn: udp_exclude_vpn,
            include_domains: udp_include_domains,
            exclude_domains: udp_exclude_domains,
            custom_fake_blob: udp_custom_blob,
        });
    }

    Ok(())
}

fn parse_fake_blob(spec: &str, warnings: &mut Vec<String>) -> Option<Vec<u8>> {
    let spec = spec.trim();
    if spec.starts_with("0x") || spec.starts_with("0X") {
        let hex = &spec[2..];
        if !hex.len().is_multiple_of(2) {
            warnings.push(format!("fake blob hex length must be even: {spec}"));
            return None;
        }
        let mut out = Vec::with_capacity(hex.len() / 2);
        for chunk in hex.as_bytes().chunks(2) {
            let Ok(byte_str) = std::str::from_utf8(chunk) else {
                warnings.push(format!("invalid hex in fake blob: {spec}"));
                return None;
            };
            let Ok(byte) = u8::from_str_radix(byte_str, 16) else {
                warnings.push(format!("invalid hex in fake blob: {spec}"));
                return None;
            };
            out.push(byte);
        }
        return Some(out);
    }
    if spec.ends_with(".bin") {
        warnings.push(format!(
            "fake blob .bin file '{spec}' not embedded; using default embedded blob"
        ));
        return None;
    }
    None
}

fn apply_lua_desync(
    spec: &str,
    tcp: &mut TcpRule,
    udp_repeats: &mut u8,
    udp_blob: &mut Option<UdpFakeBlob>,
    udp_custom_blob: &mut Option<Vec<u8>>,
    udp_badsum: &mut bool,
    warnings: &mut Vec<String>,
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
                let vl = v.trim();
                if vl.starts_with("0x") || vl.starts_with("0X") {
                    if let Some(blob) = parse_fake_blob(vl, warnings) {
                        if action_lower.contains("fake") {
                            *udp_custom_blob = Some(blob.clone());
                            tcp.custom_fake_blob = Some(blob);
                        }
                    }
                } else if vl.ends_with(".bin") {
                    warnings.push(format!("lua-desync blob .bin file '{vl}' not embedded; using default embedded blob"));
                } else {
                    let vl_lower = vl.to_ascii_lowercase();
                    if vl_lower.contains("quic") {
                        *udp_blob = Some(UdpFakeBlob::QuicInitial);
                    } else if vl_lower.contains("stun") {
                        *udp_blob = Some(UdpFakeBlob::Stun);
                    } else if vl_lower.contains("discord") {
                        *udp_blob = Some(UdpFakeBlob::DiscordDiscovery);
                    }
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
}

fn apply_legacy_desync(spec: &str, tcp: &mut TcpRule, udp_repeats: &mut u8) {
    for mode in spec.split(',') {
        match mode.trim().to_ascii_lowercase().as_str() {
            "fake" => {
                tcp.use_fake = true;
                if *udp_repeats == 0 {
                    *udp_repeats = 6;
                }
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
