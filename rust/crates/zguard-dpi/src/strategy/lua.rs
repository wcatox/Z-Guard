use super::bat::is_zapret1_bat;
use super::parser::strip_cli_comments;
use super::AutoLearnConfig;

fn strip_lua_inline_comments(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    let mut in_block = false;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    while i < bytes.len() {
        if in_block {
            if bytes[i..].starts_with(b"]]") {
                in_block = false;
                i += 2;
                continue;
            }
            if bytes[i] == b'\n' {
                out.push('\n');
            }
            i += 1;
            continue;
        }
        if let Some(q) = quote {
            let ch = text[i..].chars().next().unwrap();
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
            i += ch.len_utf8();
            continue;
        }
        if bytes[i..].starts_with(b"--[[") {
            in_block = true;
            i += 4;
            continue;
        }
        if bytes[i..].starts_with(b"--") {
            let at_line_start =
                out.is_empty() || out.rsplit('\n').next().is_some_and(|l| l.trim().is_empty());
            let rest = &text[i..];
            let line_end = rest.find('\n').unwrap_or(rest.len());
            let frag = &rest[..line_end];
            if at_line_start && (frag.starts_with("--filter-") || frag.starts_with("--new")) {
                out.push_str(frag);
            }
            i += line_end;
            continue;
        }
        let ch = text[i..].chars().next().unwrap();
        if ch == '"' || ch == '\'' {
            quote = Some(ch);
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn has_lua_assignment(text: &str, key: &str) -> bool {
    let cleaned = strip_lua_inline_comments(text);
    for line in cleaned.lines() {
        let code = line.trim();
        if let Some(rest) = code.strip_prefix(key) {
            if rest.trim_start().starts_with('=') {
                return true;
            }
        }
    }
    false
}

pub(super) fn looks_like_lua(text: &str) -> bool {
    if is_zapret1_bat(text) {
        return false;
    }
    let cleaned = strip_lua_inline_comments(text);
    if cleaned.contains("[[") {
        return true;
    }
    has_lua_assignment(text, "zguard")
        || has_lua_assignment(text, "zapret2")
        || has_lua_assignment(text, "autohostlist")
}

pub(super) fn extract_lua_fields(text: &str, auto: &mut AutoLearnConfig) -> Result<String, String> {
    if let Some(v) = find_lua_bool(text, "enabled") {
        auto.enabled = v;
    }
    if let Some(v) = find_lua_num(text, "fail_threshold") {
        auto.fail_threshold = v.clamp(1, 20) as u32;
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
    let cleaned = strip_lua_inline_comments(text);
    if let Some(start) = cleaned.find("[[") {
        let rest = &cleaned[start + 2..];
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

fn find_lua_assignment_rhs<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let mut offset = 0usize;
    let mut in_block = false;
    for raw_line in text.split_inclusive('\n') {
        if in_block {
            if let Some(end) = raw_line.find("]]") {
                in_block = false;
                offset += end + 2;
                let tail = &raw_line[end + 2..];
                if let Some(rhs) = find_assignment_in_slice(tail, key) {
                    return Some(&text[offset + rhs..]);
                }
                offset += tail.len();
            } else {
                offset += raw_line.len();
            }
            continue;
        }
        let code_end = find_lua_comment_start(raw_line);
        let code = &raw_line[..code_end];
        if let Some(rhs) = find_assignment_in_slice(code, key) {
            return Some(&text[offset + rhs..]);
        }
        if raw_line[code_end..].starts_with("--[[") && !raw_line[code_end + 4..].contains("]]") {
            in_block = true;
        }
        offset += raw_line.len();
    }
    None
}

fn find_lua_comment_start(line: &str) -> usize {
    let bytes = line.as_bytes();
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if bytes[i] == b'\\' {
                escaped = true;
            } else if bytes[i] == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            quote = Some(bytes[i]);
            i += 1;
            continue;
        }
        if bytes[i..].starts_with(b"--") {
            return i;
        }
        i += 1;
    }
    line.len()
}

fn find_assignment_in_slice(code: &str, key: &str) -> Option<usize> {
    let mut search = 0usize;
    while let Some(rel) = code[search..].find(key) {
        let pos = search + rel;
        let left_ok = pos == 0
            || !(code.as_bytes()[pos - 1].is_ascii_alphanumeric()
                || code.as_bytes()[pos - 1] == b'_');
        let after_key = &code[pos + key.len()..];
        let ws_len = after_key
            .bytes()
            .take_while(|b| matches!(b, b' ' | b'\t'))
            .count();
        if left_ok && after_key[ws_len..].starts_with('=') {
            let eq_end = pos + key.len() + ws_len + 1;
            let trimmed = code[eq_end..].trim_start();
            let lead_ws = code[eq_end..].len() - trimmed.len();
            return Some(eq_end + lead_ws);
        }
        search = pos + key.len();
    }
    None
}

fn extract_lua_long_string(text: &str, key: &str) -> Option<String> {
    let after_eq = find_lua_assignment_rhs(text, key)?;
    let rest = after_eq.strip_prefix("[[")?;
    let end = rest.find("]]")?;
    Some(rest[..end].to_string())
}

fn extract_lua_quoted_string(text: &str, key: &str) -> Option<String> {
    let after_eq = find_lua_assignment_rhs(text, key)?;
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
    let cleaned = strip_lua_inline_comments(text);
    for line in cleaned.lines() {
        let mut search = 0usize;
        while let Some(rel) = line[search..].find(key) {
            let pos = search + rel;
            let left_ok = pos == 0
                || !(line.as_bytes()[pos - 1].is_ascii_alphanumeric()
                    || line.as_bytes()[pos - 1] == b'_');
            search = pos + key.len();
            if !left_ok {
                continue;
            }
            let after = line[pos + key.len()..].trim_start();
            if let Some(val) = after.strip_prefix('=') {
                let tok = val
                    .trim_start()
                    .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '}' | ')'))
                    .next()
                    .unwrap_or("")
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
    let cleaned = strip_lua_inline_comments(text);
    for line in cleaned.lines() {
        let mut search = 0usize;
        while let Some(rel) = line[search..].find(key) {
            let pos = search + rel;
            let left_ok = pos == 0
                || !(line.as_bytes()[pos - 1].is_ascii_alphanumeric()
                    || line.as_bytes()[pos - 1] == b'_');
            search = pos + key.len();
            if !left_ok {
                continue;
            }
            let after = line[pos + key.len()..].trim_start();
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
    strip_lua_inline_comments(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zapret1_bat_with_double_brackets_is_not_detected_as_lua() {
        let bat = r#"@echo off
rem [[custom profile]]
start "zapret" /min "%BIN%winws.exe" --wf-tcp=80,443 --dpi-desync=fake --dpi-desync-ttl=4
"#;
        assert!(is_zapret1_bat(bat));
        assert!(!looks_like_lua(bat));
    }

    #[test]
    fn lua_extracts_zapret2_even_when_comment_mentions_zapret2() {
        let lua = r#"-- zapret2 = [[wrong]]
zguard = {
  autohostlist = { enabled = true },
  zapret2 = [[--filter-tcp=443 --lua-desync=fake:repeats=2]]
}"#;
        let mut auto = AutoLearnConfig::default();
        let cli = extract_lua_fields(lua, &mut auto).expect("must extract real zapret2 block");
        assert!(cli.contains("--filter-tcp=443"));
        assert!(!cli.contains("wrong"));
    }
}
