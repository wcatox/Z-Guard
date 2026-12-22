use crate::lists::normalize_domain;

/// Root CDN domains that must NEVER be added to routing lists (only their specific service subdomains allowed).
const BLOCKED_ROOT_CDNS: &[&str] = &[
    "googleapis.com",
    "gstatic.com",
    "googleusercontent.com",
    "gvt1.com",
    "gvt2.com",
    "cloudfront.net",
    "akamaihd.net",
    "akamaized.net",
    "akamai.net",
    "edgekey.net",
    "edgesuite.net",
    "cloudflare.com",
    "cloudflare.net",
    "fastly.net",
    "fastlylb.net",
    "amazonaws.com",
    "azureedge.net",
    "trafficmanager.net",
    "fbcdn.net",
    "cdn77.org",
    "jsdelivr.net",
    "unpkg.com",
    "bunnycdn.com",
    "b-cdn.net",
];

/// CIS TLDs that should stay in DIRECT.
const CIS_TLDS: &[&str] = &[".ru", ".рф", ".su", ".by", ".kz", ".uz", ".xn--p1ai"];

/// Local suffixes that should never be routed.
const LOCAL_SUFFIXES: &[&str] = &[
    ".local",
    ".lan",
    ".home",
    ".internal",
    ".arpa",
    ".localhost",
];

fn is_valid_hostname(host: &str, allow_unicode: bool) -> bool {
    if host.is_empty() || host.len() > 253 || !host.contains('.') {
        return false;
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        let valid_chars = if allow_unicode {
            label.chars().all(|c| c.is_alphanumeric() || c == '-')
        } else {
            label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        };
        if !valid_chars {
            return false;
        }
    }
    true
}

pub(super) fn filter_safe_app_names(apps: &[String]) -> Vec<String> {
    let mut safe = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for raw in apps {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.len() > 128
            || trimmed.contains("..")
            || !trimmed
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ' '))
        {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if seen.insert(lower) {
            safe.push(trimmed.to_string());
            if safe.len() >= 24 {
                break;
            }
        }
    }
    safe
}

/// Filter AI-suggested tail domains: block root CDNs, CIS TLDs, local suffixes, IPs, wildcards, invalid hostnames.
/// Returns (safe_domains, blocked_root_cdns).
pub fn filter_safe_tail_domains(domains: &[String]) -> (Vec<String>, Vec<String>) {
    let mut safe = Vec::new();
    let mut blocked_root_cdns = Vec::new();
    let mut seen = std::collections::HashSet::new();

    for domain in domains {
        if domain.contains('*') || domain.contains('/') {
            continue;
        }
        let normalized = normalize_domain(domain);
        if normalized.is_empty() || normalized.parse::<std::net::IpAddr>().is_ok() {
            continue;
        }
        if CIS_TLDS.iter().any(|tld| normalized.ends_with(tld)) {
            continue;
        }
        if LOCAL_SUFFIXES.iter().any(|suf| normalized.ends_with(suf)) {
            continue;
        }
        if !is_valid_hostname(&normalized, false) {
            continue;
        }
        // Check if it's a blocked root CDN (exact match)
        if BLOCKED_ROOT_CDNS.iter().any(|cdn| normalized == *cdn) {
            blocked_root_cdns.push(normalized);
            continue;
        }
        // Allow specific service subdomains of CDNs (e.g., clients6.google.com, d3c33hcgiwev3.cloudfront.net)
        if seen.insert(normalized.clone()) {
            safe.push(normalized);
            if safe.len() >= 24 {
                break;
            }
        }
    }
    (safe, blocked_root_cdns)
}

/// Filter direct-list domains (allows CIS domains, still blocks root CDNs, local suffixes, IPs, wildcards).
pub(super) fn filter_safe_direct_domains(domains: &[String]) -> Vec<String> {
    let mut safe = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for domain in domains {
        if domain.contains('*') || domain.contains('/') {
            continue;
        }
        let normalized = normalize_domain(domain);
        if normalized.is_empty()
            || normalized.parse::<std::net::IpAddr>().is_ok()
            || !is_valid_hostname(&normalized, true)
            || LOCAL_SUFFIXES.iter().any(|suf| normalized.ends_with(suf))
            || BLOCKED_ROOT_CDNS.iter().any(|cdn| normalized == *cdn)
        {
            continue;
        }
        if seen.insert(normalized.clone()) {
            safe.push(normalized);
            if safe.len() >= 24 {
                break;
            }
        }
    }
    safe
}

/// Extract JSON payload from markdown code fences or raw text.
pub fn extract_json_payload(raw: &str) -> &str {
    let s = raw.trim();
    let mut cursor = 0usize;
    let mut first_valid_json: Option<&str> = None;
    while let Some(rel_start) = s[cursor..].find("```") {
        let fence_start = cursor + rel_start + 3;
        let after_start = &s[fence_start..];
        let Some(rel_end) = after_start.find("```") else {
            break;
        };
        let block = &after_start[..rel_end];
        let (lang, inner) = if let Some(nl) = block.find('\n') {
            (block[..nl].trim(), block[nl + 1..].trim())
        } else {
            ("", block.trim())
        };
        if (inner.starts_with('{') || inner.starts_with('['))
            && serde_json::from_str::<serde_json::Value>(inner).is_ok()
        {
            if lang.eq_ignore_ascii_case("json") {
                return inner;
            }
            if first_valid_json.is_none() {
                first_valid_json = Some(inner);
            }
        }
        cursor = fence_start + rel_end + 3;
    }
    if let Some(valid) = first_valid_json {
        return valid;
    }
    // Fallback: find outermost { ... } respecting JSON string literals
    let mut depth = 0usize;
    let mut start_idx = None;
    let mut in_string = false;
    let mut escaped = false;
    for (i, ch) in s.char_indices() {
        if in_string {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        match ch {
            '"' if depth > 0 => in_string = true,
            '{' => {
                if depth == 0 {
                    start_idx = Some(i);
                }
                depth += 1;
            }
            '}' if depth > 0 => {
                depth -= 1;
                if depth == 0 {
                    if let Some(start) = start_idx {
                        return &s[start..=i];
                    }
                }
            }
            _ => {}
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_safe_tail_domains_blocks_root_cdns() {
        let domains = vec![
            "clients6.google.com".to_string(),
            "googleapis.com".to_string(),
            "d3c33hcgiwev3.cloudfront.net".to_string(),
            "cloudfront.net".to_string(),
            "yandex.ru".to_string(),
            "1.1.1.1".to_string(),
            "*.example.com".to_string(),
            "example.com/path".to_string(),
            "localhost".to_string(),
            "valid.example.com".to_string(),
        ];
        let (safe, blocked) = filter_safe_tail_domains(&domains);
        assert!(safe.contains(&"clients6.google.com".to_string()));
        assert!(safe.contains(&"d3c33hcgiwev3.cloudfront.net".to_string()));
        assert!(safe.contains(&"valid.example.com".to_string()));
        assert!(blocked.contains(&"googleapis.com".to_string()));
        assert!(blocked.contains(&"cloudfront.net".to_string()));
        assert!(!safe.iter().any(|d| d.ends_with(".ru")));
    }

    #[test]
    fn extract_json_payload_handles_code_fences() {
        let input = r#"```json
{
  "service": "discord",
  "verdict": "vpn",
  "dependencies": ["api.discord.com"],
  "reason": "test"
}
```"#;
        let extracted = extract_json_payload(input);
        assert!(extracted.starts_with('{'));
        assert!(extracted.ends_with('}'));
        let parsed: serde_json::Value = serde_json::from_str(extracted).unwrap();
        assert_eq!(parsed["service"], "discord");
    }

    #[test]
    fn extract_json_payload_handles_raw_json() {
        let input =
            r#"{"service": "test", "verdict": "vpn", "dependencies": [], "reason": "test"}"#;
        let extracted = extract_json_payload(input);
        assert_eq!(extracted, input);
    }

    #[test]
    fn extract_json_payload_skips_non_json_leading_fence() {
        let input = concat!(
            "```bash\n",
            "echo not json\n",
            "```\n\n",
            "```json\n",
            "{\"ok\": true}\n",
            "```"
        );
        let extracted = extract_json_payload(input);
        let parsed: serde_json::Value = serde_json::from_str(extracted).unwrap();
        assert_eq!(parsed["ok"], true);
    }
}
