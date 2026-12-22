use super::parser::tokenize_args;

pub(super) fn is_zapret1_bat(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("winws.exe")
        || lower.contains("nfqws")
        || lower.contains("--wf-tcp")
        || lower.contains("--wf-udp")
        || lower.contains("@echo")
        || lower.contains("chcp")
        || lower.contains("setlocal")
        || lower.contains("start \"\"")
        || lower.contains("%bin%")
        || lower.contains("%lists%")
}

pub(super) fn strip_bat_comments(text: &str) -> Result<String, String> {
    let mut joined = String::new();

    for line in text.lines() {
        let trimmed = line.trim();

        if trimmed.is_empty() {
            continue;
        }

        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("@echo")
            || lower.starts_with("echo ")
            || lower == "echo"
            || lower.starts_with("chcp")
            || lower.starts_with("setlocal")
            || lower.starts_with("endlocal")
            || lower.starts_with("set ")
            || lower.starts_with("pushd")
            || lower.starts_with("popd")
            || lower.starts_with("cd ")
            || lower.starts_with("if ")
            || lower.starts_with("goto")
            || lower.starts_with("taskkill")
            || lower.starts_with("net stop")
            || lower.starts_with("rem ")
            || lower == "rem"
            || lower.starts_with("::")
        {
            continue;
        }

        let mut cleaned = trimmed;

        if cleaned.ends_with('^') || cleaned.ends_with('\\') {
            cleaned = cleaned
                .trim_end_matches('^')
                .trim_end_matches('\\')
                .trim_end();
        }

        if !joined.is_empty() {
            joined.push(' ');
        }
        joined.push_str(cleaned);
    }

    let tokens = tokenize_args(&joined)?;
    let mut out = String::new();
    for token in tokens {
        let lower = token.to_ascii_lowercase();
        if lower.is_empty()
            || lower == "start"
            || lower == "/min"
            || lower == "/b"
            || lower == "winws.exe"
            || lower == "winws"
            || lower == "nfqws"
            || lower == "nfqws2"
            || lower.ends_with("winws.exe")
            || lower.ends_with("\\winws")
            || lower.ends_with("/winws")
            || lower.ends_with("\\nfqws")
            || lower.ends_with("/nfqws")
            || lower.ends_with("\\nfqws2")
            || lower.ends_with("/nfqws2")
        {
            continue;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        if token.chars().any(char::is_whitespace) {
            out.push('"');
            out.push_str(&token);
            out.push('"');
        } else {
            out.push_str(&token);
        }
    }

    Ok(out)
}
