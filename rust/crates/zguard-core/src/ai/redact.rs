use super::telemetry::DpiTelemetryLog;

impl DpiTelemetryLog {
    /// Redact secrets and public IPs from a log string before sending to AI.
    pub fn redact_secrets(input: &str) -> String {
        let mut out = input.to_string();
        out = redact_zguard_links(&out);
        out = redact_sub_tokens(&out);
        out = redact_bearer_tokens(&out);
        for key in [
            "api_key",
            "x-api-key",
            "x-goog-api-key",
            "zg_sess",
            "password",
            "passwd",
            "admin_pass_hash",
            "session_secret",
            "sub_token",
            "priv_key",
            "client_priv",
            "server_priv",
            "secret",
        ] {
            out = redact_kv_secret(&out, key);
        }
        out = redact_authorization_header(&out);
        out = redact_header_value(&out, "x-goog-api-key:");
        out = redact_header_value(&out, "x-api-key:");
        out = redact_header_line_value(&out, "cookie:");
        out = redact_header_line_value(&out, "set-cookie:");
        out = redact_known_key_prefixes(&out);
        out = redact_private_keys(&out);
        out = redact_public_ips(&out);
        out = redact_raw_public_ipv4s(&out);
        out = redact_raw_public_ipv6s(&out);
        out
    }
}

fn redact_zguard_links(input: &str) -> String {
    let mut result = String::new();
    let mut remaining = input;
    while let Some(idx) = remaining.to_ascii_lowercase().find("zguard://") {
        result.push_str(&remaining[..idx]);
        result.push_str("zguard://[REDACTED]");
        let after = &remaining[idx + "zguard://".len()..];
        if let Some(end) = after.find(|c: char| c.is_whitespace() || c == '"' || c == '\'') {
            remaining = &after[end..];
        } else {
            remaining = "";
        }
    }
    result.push_str(remaining);
    result
}

fn redact_bearer_tokens(input: &str) -> String {
    let mut result = String::new();
    let mut remaining = input;
    while let Some(idx) = remaining.to_ascii_lowercase().find("bearer") {
        let after_kw = &remaining[idx + "bearer".len()..];
        let ws_len = after_kw
            .bytes()
            .take_while(|&b| b == b' ' || b == b'\t')
            .count();
        let left_ok = idx == 0 || !remaining.as_bytes()[idx - 1].is_ascii_alphanumeric();
        if left_ok && ws_len > 0 {
            let prefix_end = idx + "bearer".len() + ws_len;
            result.push_str(&remaining[..prefix_end]);
            result.push_str("[REDACTED]");
            let after = &remaining[prefix_end..];
            if let Some(end) = after.find(|c: char| c.is_whitespace() || c == '"' || c == '\'') {
                remaining = &after[end..];
            } else {
                remaining = "";
            }
        } else {
            result.push_str(&remaining[..idx + "bearer".len()]);
            remaining = after_kw;
        }
    }
    result.push_str(remaining);
    result
}

fn redact_sub_tokens(input: &str) -> String {
    let mut result = String::new();
    let mut remaining = input;
    while let Some(idx) = remaining.to_ascii_lowercase().find("/sub/") {
        let prefix_end = idx + "/sub/".len();
        result.push_str(&remaining[..prefix_end]);
        let after = &remaining[prefix_end..];
        let mut skip = 0usize;
        for c in after.chars() {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                skip += c.len_utf8();
            } else {
                break;
            }
        }
        if skip >= 1 {
            result.push_str("[REDACTED]");
            remaining = &after[skip..];
        } else {
            remaining = after;
        }
    }
    result.push_str(remaining);
    result
}

fn redact_kv_secret(input: &str, key_name: &str) -> String {
    let mut result = String::new();
    let mut remaining = input;
    let key_lower = key_name.to_ascii_lowercase();
    while let Some(idx) = remaining.to_ascii_lowercase().find(&key_lower) {
        let left_ok = idx == 0
            || !remaining.as_bytes()[idx - 1].is_ascii_alphanumeric()
                && remaining.as_bytes()[idx - 1] != b'_';
        let after_key = &remaining[idx + key_name.len()..];
        let sep_offset = after_key
            .char_indices()
            .take_while(|(_, c)| matches!(c, ' ' | '\t' | '"' | '\'' | '\\'))
            .last()
            .map(|(i, c)| i + c.len_utf8())
            .unwrap_or(0);
        if left_ok && after_key[sep_offset..].starts_with(['=', ':']) {
            let mut val_start = idx + key_name.len() + sep_offset + 1;
            while let Some(ch) = remaining[val_start..].chars().next() {
                if ch == ' ' || ch == '\t' {
                    val_start += 1;
                } else {
                    break;
                }
            }
            let escaped_quote = remaining[val_start..].starts_with("\\\"");
            let quote = if escaped_quote {
                val_start += 2;
                Some('"')
            } else {
                let q = remaining[val_start..]
                    .chars()
                    .next()
                    .filter(|&c| c == '"' || c == '\'');
                if q.is_some() {
                    val_start += 1;
                }
                q
            };
            result.push_str(&remaining[..val_start]);
            let after = &remaining[val_start..];
            let mut skip = 0;
            let mut escaped = false;
            for c in after.chars() {
                if c == '\r' || c == '\n' {
                    break;
                }
                if let Some(q) = quote {
                    if escaped_quote && !escaped && c == '\\' {
                        if after[skip..].starts_with("\\\"") {
                            break;
                        }
                        escaped = true;
                        skip += c.len_utf8();
                        continue;
                    }
                    if escaped {
                        escaped = false;
                        skip += c.len_utf8();
                        continue;
                    }
                    if c == '\\' {
                        escaped = true;
                        skip += c.len_utf8();
                        continue;
                    }
                    if c == q {
                        break;
                    }
                } else if c.is_whitespace()
                    || matches!(c, '"' | '\'' | ',' | ';' | ')' | ']' | '}' | '<' | '>')
                {
                    break;
                }
                skip += c.len_utf8();
            }
            if skip >= 1 {
                result.push_str("[REDACTED]");
                remaining = &after[skip..];
            } else {
                remaining = after;
            }
        } else {
            result.push_str(&remaining[..idx + key_name.len()]);
            remaining = after_key;
        }
    }
    result.push_str(remaining);
    result
}

fn redact_authorization_header(input: &str) -> String {
    let mut result = String::new();
    let mut remaining = input;
    while let Some(idx) = remaining.to_ascii_lowercase().find("authorization:") {
        let after_colon = &remaining[idx + "authorization:".len()..];
        let ws_len = after_colon
            .bytes()
            .take_while(|&b| b == b' ' || b == b'\t')
            .count();
        let rest = &after_colon[ws_len..];
        let rest_lower = rest.to_ascii_lowercase();
        let scheme_len = if let Some(rest_after) = rest_lower.strip_prefix("bearer") {
            let s_ws = rest_after
                .bytes()
                .take_while(|&b| b == b' ' || b == b'\t')
                .count();
            (s_ws > 0).then_some("bearer".len() + s_ws)
        } else if let Some(rest_after) = rest_lower.strip_prefix("basic") {
            let s_ws = rest_after
                .bytes()
                .take_while(|&b| b == b' ' || b == b'\t')
                .count();
            (s_ws > 0).then_some("basic".len() + s_ws)
        } else {
            None
        };
        if let Some(slen) = scheme_len {
            let prefix_end = idx + "authorization:".len() + ws_len + slen;
            result.push_str(&remaining[..prefix_end]);
            result.push_str("[REDACTED]");
            let after = &remaining[prefix_end..];
            if let Some(end) = after.find(|c: char| c.is_whitespace() || c == '"' || c == '\'') {
                remaining = &after[end..];
            } else {
                remaining = "";
            }
        } else {
            result.push_str(&remaining[..idx + "authorization:".len()]);
            remaining = after_colon;
        }
    }
    result.push_str(remaining);
    result
}

fn redact_header_value(input: &str, header: &str) -> String {
    let mut result = String::new();
    let mut remaining = input;
    let header_lower = header.to_ascii_lowercase();
    while let Some(idx) = remaining.to_ascii_lowercase().find(&header_lower) {
        let after_colon = &remaining[idx + header.len()..];
        if let Some(space_idx) = after_colon.find(|c: char| !c.is_whitespace()) {
            let value_start = idx + header.len() + space_idx;
            result.push_str(&remaining[..value_start]);
            result.push_str("[REDACTED]");
            let after = &remaining[value_start..];
            if let Some(end) =
                after.find(|c: char| c.is_whitespace() || matches!(c, '\n' | '\r' | '"' | '\''))
            {
                remaining = &after[end..];
            } else {
                remaining = "";
            }
        } else {
            result.push_str(&remaining[..idx + header.len()]);
            remaining = after_colon;
        }
    }
    result.push_str(remaining);
    result
}

fn redact_header_line_value(input: &str, header: &str) -> String {
    let mut result = String::new();
    let mut remaining = input;
    let header_lower = header.to_ascii_lowercase();
    while let Some(idx) = remaining.to_ascii_lowercase().find(&header_lower) {
        let after_colon = &remaining[idx + header.len()..];
        let ws_len = after_colon
            .bytes()
            .take_while(|&b| b == b' ' || b == b'\t')
            .count();
        let value_slice = &after_colon[ws_len..];
        if !value_slice.is_empty() && !value_slice.starts_with(['\r', '\n']) {
            let value_start = idx + header.len() + ws_len;
            result.push_str(&remaining[..value_start]);
            result.push_str("[REDACTED]");
            if let Some(end) = value_slice.find(['\r', '\n']) {
                remaining = &value_slice[end..];
            } else {
                remaining = "";
            }
        } else {
            result.push_str(&remaining[..idx + header.len()]);
            remaining = after_colon;
        }
    }
    result.push_str(remaining);
    result
}

fn redact_known_key_prefixes(input: &str) -> String {
    const PREFIXES: &[&str] = &[
        "sk-ant-", "sk-or-", "sk-proj-", "sk-", "AIza", "gsk_", "nvapi-",
    ];
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let prev_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
        let mut matched = None;
        if prev_ok {
            for &p in PREFIXES {
                if input[i..].starts_with(p) {
                    let mut end = i + p.len();
                    while end < bytes.len()
                        && (bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'-' | b'_'))
                    {
                        end += 1;
                    }
                    if end - (i + p.len()) >= 12 {
                        matched = Some(end);
                        break;
                    }
                }
            }
        }
        if let Some(end) = matched {
            out.push_str("[REDACTED]");
            i = end;
        } else if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn redact_private_keys(input: &str) -> String {
    let mut result = String::new();
    let mut remaining = input;
    while let Some(idx) = remaining.find("-----BEGIN ") {
        result.push_str(&remaining[..idx]);
        result.push_str("[REDACTED PRIVATE KEY]");
        if let Some(end_idx) = remaining[idx..].find("-----END ") {
            let full_end = idx + end_idx;
            let end_line_end = remaining[full_end..]
                .find('\n')
                .map(|n| full_end + n + 1)
                .unwrap_or(remaining.len());
            remaining = &remaining[end_line_end..];
        } else {
            remaining = "";
        }
    }
    result.push_str(remaining);
    result
}

fn redact_public_ips(input: &str) -> String {
    let mut result = String::new();
    let mut remaining = input;
    while let Some(idx) = remaining.to_ascii_lowercase().find("public_ip") {
        let after_key = &remaining[idx + "public_ip".len()..];
        let sep_offset = after_key
            .char_indices()
            .take_while(|(_, c)| matches!(c, ' ' | '\t' | '"' | '\''))
            .last()
            .map(|(i, c)| i + c.len_utf8())
            .unwrap_or(0);
        if after_key[sep_offset..].starts_with(['=', ':']) {
            let mut val_start = idx + "public_ip".len() + sep_offset + 1;
            while let Some(ch) = remaining[val_start..].chars().next() {
                if ch == ' ' || ch == '\t' {
                    val_start += 1;
                } else {
                    break;
                }
            }
            if remaining[val_start..].starts_with(['"', '\'']) {
                val_start += 1;
            }
            result.push_str(&remaining[..val_start]);
            let after = &remaining[val_start..];
            let mut skip = 0;
            let mut dot_count = 0;
            for c in after.chars() {
                if c.is_ascii_digit() || c == '.' {
                    if c == '.' {
                        dot_count += 1;
                    }
                    skip += c.len_utf8();
                } else {
                    break;
                }
            }
            if dot_count == 3 && skip >= 7 {
                result.push_str("[REDACTED]");
                remaining = &after[skip..];
            } else {
                remaining = after;
            }
        } else {
            result.push_str(&remaining[..idx + "public_ip".len()]);
            remaining = after_key;
        }
    }
    result.push_str(remaining);
    result
}

fn is_well_known_public_dns(ip: std::net::Ipv4Addr) -> bool {
    matches!(
        ip.octets(),
        [1, 1, 1, 1]
            | [1, 0, 0, 1]
            | [8, 8, 8, 8]
            | [8, 8, 4, 4]
            | [9, 9, 9, 9]
            | [77, 88, 8, 8]
            | [77, 88, 8, 1]
    )
}

fn redact_raw_public_ipv4s(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit()
            && (i == 0
                || !(bytes[i - 1].is_ascii_alphanumeric()
                    || matches!(bytes[i - 1], b'_' | b'-' | b'.')))
        {
            let mut end = i;
            while end < bytes.len() && (bytes[end].is_ascii_digit() || bytes[end] == b'.') {
                end += 1;
            }
            let next_ok = end == bytes.len()
                || !(bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'_' | b'-'));
            let cand = &input[i..end];
            if next_ok {
                if let Ok(ip) = cand.parse::<std::net::Ipv4Addr>() {
                    if !crate::net::is_unsafe_ip(std::net::Ipv4Addr::UNSPECIFIED, ip)
                        && !is_well_known_public_dns(ip)
                    {
                        out.push_str("[REDACTED_IP]");
                        i = end;
                        continue;
                    }
                }
            }
            out.push_str(cand);
            i = end;
        } else if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

pub(super) fn is_public_ipv6(ip: std::net::Ipv6Addr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    let segs = ip.segments();
    let seg0 = segs[0];
    // Link-local fe80::/10, deprecated site-local fec0::/10, Unique Local fc00::/7
    if (seg0 & 0xffc0) == 0xfe80 || (seg0 & 0xffc0) == 0xfec0 || (seg0 & 0xfe00) == 0xfc00 {
        return false;
    }
    // Documentation 2001:db8::/32, Teredo 2001::/32, Benchmarking 2001:2::/48,
    // ORCHID 2001:10::/28, ORCHIDv2 2001:20::/28
    if seg0 == 0x2001
        && (segs[1] == 0x0db8
            || segs[1] == 0x0000
            || (segs[1] == 0x0002 && segs[2] == 0x0000)
            || (segs[1] & 0xfff0) == 0x0010
            || (segs[1] & 0xfff0) == 0x0020)
    {
        return false;
    }
    // RFC 9637 documentation 3fff::/20
    if seg0 == 0x3fff && (segs[1] & 0xf000) == 0x0000 {
        return false;
    }
    // IPv4-translated ::ffff:0:0:0/96
    if segs[0..6] == [0, 0, 0, 0, 0xffff, 0] {
        return false;
    }
    // Discard 100::/64
    if seg0 == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 {
        return false;
    }
    // NAT64 well-known 64:ff9b::/96 and local-use 64:ff9b:1::/48
    if seg0 == 0x0064
        && segs[1] == 0xff9b
        && (segs[2] == 0x0001 || (segs[2] == 0 && segs[3] == 0 && segs[4] == 0 && segs[5] == 0))
    {
        return false;
    }
    // 6to4 2002::/16 — reject private/loopback embedded IPv4
    if seg0 == 0x2002 {
        let [a, b] = segs[1].to_be_bytes();
        let [c, d] = segs[2].to_be_bytes();
        let v4 = std::net::Ipv4Addr::new(a, b, c, d);
        return !crate::net::is_unsafe_ip(std::net::Ipv4Addr::UNSPECIFIED, v4)
            && !is_well_known_public_dns(v4);
    }
    if let Some(v4) = ip.to_ipv4_mapped() {
        return !crate::net::is_unsafe_ip(std::net::Ipv4Addr::UNSPECIFIED, v4)
            && !is_well_known_public_dns(v4);
    }
    // Deprecated IPv4-compatible ::a.b.c.d
    if segs[0..6] == [0; 6] {
        let [a, b] = segs[6].to_be_bytes();
        let [c, d] = segs[7].to_be_bytes();
        let v4 = std::net::Ipv4Addr::new(a, b, c, d);
        return !crate::net::is_unsafe_ip(std::net::Ipv4Addr::UNSPECIFIED, v4)
            && !is_well_known_public_dns(v4);
    }
    true
}

fn redact_raw_public_ipv6s(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let is_v6_start = bytes[i].is_ascii_hexdigit() || bytes[i] == b':';
        let prev_ok = i == 0
            || !(bytes[i - 1].is_ascii_alphanumeric() || matches!(bytes[i - 1], b'_' | b'-'));
        if is_v6_start && prev_ok {
            let mut end = i;
            let mut colons = 0usize;
            while end < bytes.len()
                && (bytes[end].is_ascii_hexdigit() || matches!(bytes[end], b':' | b'.'))
            {
                if bytes[end] == b':' {
                    colons += 1;
                }
                end += 1;
            }
            let next_ok = end == bytes.len()
                || !(bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'_' | b'-'));
            let cand = &input[i..end];
            if colons >= 2 && cand.len() >= 4 && next_ok {
                let trimmed = cand.trim_end_matches('.');
                // Retry after stripping a single leading ':' / digits prefix or trailing ':port'.
                let mut matched_span: Option<(usize, usize)> = None;
                let try_parse = |s: &str| {
                    s.parse::<std::net::Ipv6Addr>()
                        .ok()
                        .filter(|&ip| is_public_ipv6(ip))
                };
                if try_parse(trimmed).is_some() {
                    matched_span = Some((0, trimmed.len()));
                } else {
                    if let Some(stripped) = trimmed.strip_prefix(':') {
                        if try_parse(stripped).is_some() {
                            matched_span = Some((1, trimmed.len()));
                        }
                    }
                    if matched_span.is_none() {
                        if let Some((base, port_s)) = trimmed.rsplit_once(':') {
                            if port_s.bytes().all(|b| b.is_ascii_digit())
                                && !port_s.is_empty()
                                && try_parse(base).is_some()
                            {
                                matched_span = Some((0, base.len()));
                            }
                        }
                    }
                    if matched_span.is_none() {
                        if let Some(dot_idx) = trimmed.find('.') {
                            let after_dot = &trimmed[dot_idx + 1..];
                            if trimmed[..dot_idx].bytes().all(|b| b.is_ascii_digit())
                                && try_parse(after_dot).is_some()
                            {
                                matched_span = Some((dot_idx + 1, trimmed.len()));
                            }
                        }
                    }
                }
                if let Some((s_off, e_off)) = matched_span {
                    out.push_str(&cand[..s_off]);
                    out.push_str("[REDACTED_IP]");
                    out.push_str(&cand[e_off..]);
                    i = end;
                    continue;
                }
            }
            out.push_str(cand);
            i = end;
        } else if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_secrets_basic() {
        let input = "zguard://abc123 bearer token123 api_key=secret123";
        let redacted = DpiTelemetryLog::redact_secrets(input);
        assert!(redacted.contains("[REDACTED]"));
        assert!(!redacted.contains("abc123"));
        assert!(!redacted.contains("token123"));
        assert!(!redacted.contains("secret123"));
    }

    #[test]
    fn redact_secrets_covers_cookies_passwords_sub_tokens_and_ipv6() {
        let input = "ZGUARD://TopSecret\nCookie: zg_sess=admin|1234|deadbeef\n\
            http://10.66.66.1:8080/sub/0123456789abcdef0123456789abcdef/bundle.json \
            password=myStrongPass99 priv_key=AAAA1111BBBB2222 \
            peer=2a00:1450:4001:82f::200e local=fe80::1";
        let redacted = DpiTelemetryLog::redact_secrets(input);
        assert!(!redacted.contains("TopSecret"));
        assert!(!redacted.contains("deadbeef"));
        assert!(!redacted.contains("0123456789abcdef"));
        assert!(!redacted.contains("myStrongPass99"));
        assert!(!redacted.contains("AAAA1111BBBB2222"));
        assert!(!redacted.contains("2a00:1450:4001:82f::200e"));
        assert!(redacted.contains("fe80::1"));
    }

    #[test]
    fn redact_secrets_masks_full_cookie_line_and_basic_auth() {
        let input = "Authorization: Basic dXNlcjpzZWNyZXQ=\r\n\
            Cookie: a=1; session=super_secret_token; theme=dark\r\n\
            Set-Cookie: zg_sess=xyz987; Path=/; HttpOnly\n\
            X-Keep: ok";
        let redacted = DpiTelemetryLog::redact_secrets(input);
        assert!(!redacted.contains("dXNlcjpzZWNyZXQ="));
        assert!(!redacted.contains("super_secret_token"));
        assert!(!redacted.contains("theme=dark"));
        assert!(!redacted.contains("xyz987"));
        assert!(!redacted.contains("HttpOnly"));
        assert!(redacted.contains("X-Keep: ok"));
    }

    #[test]
    fn redact_secrets_handles_special_char_passwords_and_ipv6_ranges() {
        let input = r#"password=P@ss!w0rd#99&ok secret="ab!@#cd%^*ef" next=keep"#;
        let redacted = DpiTelemetryLog::redact_secrets(input);
        assert!(!redacted.contains("P@ss"));
        assert!(!redacted.contains("w0rd#99"));
        assert!(!redacted.contains("ab!@#cd"));
        assert!(redacted.contains("next=keep"));

        assert!(!is_public_ipv6("64:ff9b::127.0.0.1".parse().unwrap()));
        assert!(!is_public_ipv6("::127.0.0.1".parse().unwrap()));
        assert!(!is_public_ipv6("fec0::1".parse().unwrap()));
        assert!(!is_public_ipv6("2001:db8::1".parse().unwrap()));
        assert!(!is_public_ipv6("2002:7f00:0001::".parse().unwrap()));
        assert!(is_public_ipv6("2a00:1450:4001:82f::200e".parse().unwrap()));
    }
}
