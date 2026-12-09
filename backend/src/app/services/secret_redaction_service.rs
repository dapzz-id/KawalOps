use std::collections::HashSet;

pub const REDACTED_SECRET: &str = "[REDACTED_SECRET]";
pub const REDACTED_PII: &str = "[REDACTED_PII]";
pub const REDACTED_IP: &str = "[REDACTED_IP]";
pub const REDACTED_HOST: &str = "[REDACTED_HOST]";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactionReport {
    pub redacted: String,
    pub redactions_applied: usize,
}

/// Deterministic Data Loss Prevention (DLP) pipeline scrubbing secrets, credentials,
/// internal network identifiers, PII, and high-entropy tokens prior to any External LLM API
/// call or `copilot_semantic_cache` persistence.
pub struct SecretRedactionService;

impl SecretRedactionService {
    pub fn redact(input: &str) -> String {
        Self::redact_with_report(input).redacted
    }

    pub fn redact_with_report(input: &str) -> RedactionReport {
        let mut count = 0usize;
        let mut current = redact_pem_blocks(input, &mut count);
        current = redact_url_credentials(&current, &mut count);
        current = redact_auth_schemes(&current, &mut count);
        current = redact_key_value_secrets(&current, &mut count);
        current = redact_known_token_prefixes(&current, &mut count);
        current = redact_emails(&current, &mut count);
        current = redact_phone_numbers(&current, &mut count);
        current = redact_private_ipv4(&current, &mut count);
        current = redact_internal_hostnames(&current, &mut count);
        current = redact_high_entropy_tokens(&current, &mut count);

        RedactionReport {
            redacted: current,
            redactions_applied: count,
        }
    }

    /// Returns `true` when input still matches any secret/PII/internal-host pattern.
    pub fn contains_sensitive_pattern(input: &str) -> bool {
        Self::redact_with_report(input).redactions_applied > 0
    }
}

fn redact_pem_blocks(input: &str, count: &mut usize) -> String {
    let upper = input.to_ascii_uppercase();
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;

    while let Some(rel_start) = upper[pos..].find("-----BEGIN ") {
        let start = pos + rel_start;
        out.push_str(&input[pos..start]);

        let after_begin = start + "-----BEGIN ".len();
        let Some(rel_header_end) = upper[after_begin..].find("-----") else {
            out.push_str(&input[start..]);
            pos = input.len();
            break;
        };
        let header_label = &upper[after_begin..after_begin + rel_header_end];
        if !header_label.contains("KEY") {
            let keep_end = after_begin + rel_header_end + 5;
            out.push_str(&input[start..keep_end]);
            pos = keep_end;
            continue;
        }

        let body_start = after_begin + rel_header_end + 5;
        let end_marker = format!("-----END {header_label}-----");
        if let Some(rel_end) = upper[body_start..].find(&end_marker) {
            out.push_str(REDACTED_SECRET);
            *count += 1;
            pos = body_start + rel_end + end_marker.len();
        } else {
            out.push_str(REDACTED_SECRET);
            *count += 1;
            pos = input.len();
        }
    }
    if pos < input.len() {
        out.push_str(&input[pos..]);
    }
    out
}

fn redact_url_credentials(input: &str, count: &mut usize) -> String {
    let lower = input.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;

    while let Some(rel_sep) = lower[pos..].find("://") {
        let sep_idx = pos + rel_sep;
        let auth_start = sep_idx + 3;
        out.push_str(&input[pos..auth_start]);

        // Authority extends up to next whitespace, quote, slash, bracket, or end
        let authority_end = input[auth_start..]
            .find(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\'' | ',' | ')'))
            .map(|rel| auth_start + rel)
            .unwrap_or(input.len());

        let authority = &input[auth_start..authority_end];
        if let Some(at_rel) = authority.rfind('@') {
            let userinfo = &authority[..at_rel];
            if userinfo.contains(':') && !userinfo.contains(REDACTED_SECRET) {
                out.push_str(REDACTED_SECRET);
                out.push('@');
                out.push_str(&authority[at_rel + 1..]);
                *count += 1;
                pos = authority_end;
                continue;
            }
        }
        pos = auth_start;
    }
    if pos < input.len() {
        out.push_str(&input[pos..]);
    }
    out
}

fn redact_auth_schemes(input: &str, count: &mut usize) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        let boundary_before = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        if boundary_before {
            let rest = &input[i..];
            let scheme_len = if rest.len() >= 7 && rest[..7].eq_ignore_ascii_case("bearer ") {
                Some(("Bearer ", 7))
            } else if rest.len() >= 6 && rest[..6].eq_ignore_ascii_case("basic ") {
                Some(("Basic ", 6))
            } else {
                None
            };

            if let Some((prefix_label, plen)) = scheme_len {
                let mut val_start = i + plen;
                while val_start < bytes.len() && bytes[val_start].is_ascii_whitespace() {
                    val_start += 1;
                }
                let mut val_end = val_start;
                while val_end < bytes.len()
                    && !bytes[val_end].is_ascii_whitespace()
                    && !matches!(bytes[val_end], b'"' | b'\'' | b',' | b';' | b')')
                {
                    val_end += 1;
                }
                let token = &input[val_start..val_end];
                if token.len() >= 8 && token != REDACTED_SECRET {
                    out.push_str(prefix_label);
                    out.push_str(REDACTED_SECRET);
                    *count += 1;
                    i = val_end;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_key_value_secrets(input: &str, count: &mut usize) -> String {
    const SECRET_KEYS: &[&str] = &[
        "aws_secret_access_key",
        "aws_session_token",
        "client_secret",
        "private_key",
        "signing_key",
        "webhook_secret",
        "secret_key",
        "access_token",
        "refresh_token",
        "auth_token",
        "api_key",
        "apikey",
        "password",
        "passwd",
        "secret",
        "token",
        "pwd",
    ];

    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let bytes = input.as_bytes();

    while i < bytes.len() {
        let boundary_before = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
        if boundary_before {
            let mut matched: Option<&str> = None;
            for key in SECRET_KEYS {
                if bytes.len() >= i + key.len() && input[i..i + key.len()].eq_ignore_ascii_case(key) {
                    let after_key = i + key.len();
                    if after_key == bytes.len()
                        || !(bytes[after_key].is_ascii_alphanumeric() || bytes[after_key] == b'_')
                    {
                        matched = Some(&input[i..after_key]);
                        break;
                    }
                }
            }

            if let Some(key_slice) = matched {
                let mut cursor = i + key_slice.len();
                // Skip optional closing quote in JSON like `"password": "..."`
                let had_closing_quote = cursor < bytes.len() && matches!(bytes[cursor], b'"' | b'\'');
                if had_closing_quote {
                    cursor += 1;
                }
                while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                    cursor += 1;
                }
                if cursor < bytes.len() && matches!(bytes[cursor], b'=' | b':') {
                    let op = bytes[cursor] as char;
                    cursor += 1;
                    while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                        cursor += 1;
                    }
                    if cursor < bytes.len() {
                        let quote = if matches!(bytes[cursor], b'"' | b'\'') {
                            let q = bytes[cursor];
                            cursor += 1;
                            Some(q)
                        } else {
                            None
                        };
                        let val_start = cursor;
                        let mut val_end = cursor;
                        if quote.is_none() && input[val_start..].starts_with("[REDACTED_") {
                            if let Some(close_rel) = input[val_start..].find(']') {
                                val_end = val_start + close_rel + 1;
                            }
                        } else {
                            while val_end < bytes.len() {
                                if let Some(q) = quote {
                                    if bytes[val_end] == q {
                                        break;
                                    }
                                } else if bytes[val_end].is_ascii_whitespace()
                                    || matches!(bytes[val_end], b',' | b';' | b')' | b'}' | b']')
                                {
                                    break;
                                }
                                val_end += 1;
                            }
                        }
                        let raw_val = input[val_start..val_end].trim();
                        if !raw_val.is_empty() && raw_val != REDACTED_SECRET && raw_val != "null" {
                            out.push_str(key_slice);
                            if had_closing_quote {
                                out.push('"');
                            }
                            out.push(op);
                            if let Some(q) = quote {
                                if op == ':' {
                                    out.push(' ');
                                }
                                out.push(q as char);
                            }
                            out.push_str(REDACTED_SECRET);
                            if let Some(q) = quote {
                                out.push(q as char);
                                if val_end < bytes.len() && bytes[val_end] == q {
                                    val_end += 1;
                                }
                            }
                            *count += 1;
                            i = val_end;
                            continue;
                        }
                    }
                }
            }
        }

        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn redact_known_token_prefixes(input: &str, count: &mut usize) -> String {
    const PREFIXES: &[&str] = &[
        "github_pat_",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "xoxb-",
        "xoxa-",
        "xoxp-",
        "xoxr-",
        "xoxs-",
        "sk_live_",
        "sk_test_",
        "byr_live_",
        "byr_test_",
        "AIza",
        "AKIA",
        "ASIA",
        "sk-",
        "eyJ",
    ];

    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        let boundary_before = i == 0 || !is_token_char(bytes[i - 1]);
        if boundary_before {
            let rest = &input[i..];
            if let Some(&prefix) = PREFIXES.iter().find(|p| rest.starts_with(**p)) {
                let mut end = i + prefix.len();
                while end < bytes.len() && is_token_char(bytes[end]) {
                    end += 1;
                }
                let candidate = &input[i..end];
                let looks_secret = match prefix {
                    "eyJ" => {
                        let dots = candidate.bytes().filter(|&b| b == b'.').count();
                        dots == 2 && candidate.len() >= 24
                    }
                    "AKIA" | "ASIA" => candidate.len() == 20 && candidate[4..].bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()),
                    "AIza" => candidate.len() >= 24,
                    "sk-" => candidate.len() >= 20,
                    _ => candidate.len() >= prefix.len() + 8,
                };
                if looks_secret {
                    out.push_str(REDACTED_SECRET);
                    *count += 1;
                    i = end;
                    continue;
                }
            }
        }

        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'+' | b'/' | b'=')
}

fn redact_emails(input: &str, count: &mut usize) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'@' {
            // Walk back in `out` for local part
            let local_start_in_out = out
                .rfind(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '%' | '+' | '-')))
                .map(|idx| idx + 1)
                .unwrap_or(0);
            let local = &out[local_start_in_out..];

            let mut domain_end = i + 1;
            while domain_end < bytes.len()
                && (bytes[domain_end].is_ascii_alphanumeric() || matches!(bytes[domain_end], b'.' | b'-'))
            {
                domain_end += 1;
            }
            let domain = &input[i + 1..domain_end];
            let valid_domain = domain.contains('.')
                && !domain.starts_with('.')
                && !domain.ends_with('.')
                && domain
                    .rsplit('.')
                    .next()
                    .is_some_and(|tld| tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic()));

            if !local.is_empty() && valid_domain && !local.contains(REDACTED_SECRET) {
                out.truncate(local_start_in_out);
                out.push_str(REDACTED_PII);
                *count += 1;
                i = domain_end;
                continue;
            }
        }

        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn redact_phone_numbers(input: &str, count: &mut usize) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        let valid_before = i == 0 || bytes[i - 1].is_ascii_whitespace() || matches!(bytes[i - 1], b':' | b'=' | b'(' | b'"' | b'\'' | b',');
        let starts_phone = valid_before
            && ((bytes[i] == b'+' && bytes.get(i + 1).is_some_and(u8::is_ascii_digit))
                || (bytes.get(i..i + 2) == Some(b"08")));

        if starts_phone {
            let mut end = i;
            let mut digits = 0usize;
            while end < bytes.len()
                && (bytes[end].is_ascii_digit()
                    || matches!(bytes[end], b'+' | b'-' | b' ' | b'(' | b')'))
            {
                if bytes[end].is_ascii_digit() {
                    digits += 1;
                }
                // Stop on double spaces or newline
                if bytes[end] == b'\n' || bytes[end] == b'\r' {
                    break;
                }
                end += 1;
            }
            while end > i && matches!(bytes[end - 1], b' ' | b'-' | b'(' | b')') {
                end -= 1;
            }
            let after_ok = end == bytes.len()
                || !(bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'.' | b'_'));
            if after_ok && (9..=15).contains(&digits) {
                out.push_str(REDACTED_PII);
                *count += 1;
                i = end;
                continue;
            }
        }

        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn redact_private_ipv4(input: &str, count: &mut usize) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        let before_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || matches!(bytes[i - 1], b'.' | b':'));
        if before_ok && bytes[i].is_ascii_digit() {
            let mut end = i;
            while end < bytes.len() && (bytes[end].is_ascii_digit() || bytes[end] == b'.') {
                end += 1;
            }
            let after_ok = end == bytes.len() || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'.');
            let candidate = &input[i..end];
            if after_ok && is_private_or_loopback_ipv4(candidate) {
                out.push_str(REDACTED_IP);
                *count += 1;
                i = end;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_private_or_loopback_ipv4(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return false;
    }
    let mut octets = [0u8; 4];
    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty() || (part.len() > 1 && part.starts_with('0')) {
            return false;
        }
        let Ok(v) = part.parse::<u8>() else {
            return false;
        };
        octets[idx] = v;
    }
    octets[0] == 10
        || octets[0] == 127
        || (octets[0] == 192 && octets[1] == 168)
        || (octets[0] == 172 && (16..=31).contains(&octets[1]))
}

fn redact_internal_hostnames(input: &str, count: &mut usize) -> String {
    const INTERNAL_SUFFIXES: &[&str] = &[".internal", ".local", ".corp", ".lan", ".home.arpa"];
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        let before_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || matches!(bytes[i - 1], b'-' | b'.' | b'_'));
        if before_ok && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
            let mut end = i;
            while end < bytes.len()
                && (bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'-' | b'.'))
            {
                end += 1;
            }
            let host = &input[i..end];
            let lower = host.to_ascii_lowercase();
            let matches_internal = INTERNAL_SUFFIXES
                .iter()
                .any(|suffix| lower.ends_with(suffix) && lower.len() > suffix.len() + 1)
                && !host.ends_with('.')
                && host.contains('.');
            if matches_internal {
                out.push_str(REDACTED_HOST);
                *count += 1;
                i = end;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_high_entropy_tokens(input: &str, count: &mut usize) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'-' | b'+' | b'/' | b'=' | b'[' | b']') {
            let mut end = i;
            while end < bytes.len()
                && !bytes[end].is_ascii_whitespace()
                && !matches!(
                    bytes[end],
                    b',' | b';' | b'"' | b'\'' | b'`' | b'*' | b'(' | b')' | b'{' | b'}' | b'<' | b'>'
                )
            {
                end += 1;
            }
            let raw_token = &input[i..end];
            let trimmed_len = raw_token.trim_end_matches([':', '.', '?', '!']).len();
            let token_end = if trimmed_len > 0 { i + trimmed_len } else { end };
            let token = &input[i..token_end];
            if is_high_entropy_secret_token(token) {
                out.push_str(REDACTED_SECRET);
                *count += 1;
                i = token_end;
                continue;
            }
            out.push_str(raw_token);
            i = end;
            continue;
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn is_high_entropy_secret_token(token: &str) -> bool {
    if token.len() < 24 || token.contains("[REDACTED_") {
        return false;
    }
    let upper = token.to_ascii_uppercase();
    // Preserve technical identifiers, filesystem paths, and URLs already scrubbed of userinfo
    if upper.starts_with("CVE-")
        || upper.starts_with("GHSA-")
        || upper.starts_with("USN-")
        || upper.starts_with("DSA-")
        || upper.starts_with("RHSA-")
        || upper.starts_with("CIS:")
        || upper.starts_with("CPE:")
        || token.starts_with("http://")
        || token.starts_with("https://")
        || (token.starts_with('/') && !token.contains('='))
    {
        return false;
    }
    if token.contains("://") || is_hyphenated_technical_label(token) {
        return false;
    }

    let has_upper = token.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = token.bytes().any(|b| b.is_ascii_lowercase());
    let has_digit = token.bytes().any(|b| b.is_ascii_digit());
    let has_sym = token.bytes().any(|b| matches!(b, b'+' | b'/' | b'=' | b'_' | b'-' | b'#'));
    let classes = [has_upper, has_lower, has_digit, has_sym]
        .into_iter()
        .filter(|&v| v)
        .count();

    let is_long_hex = token.len() >= 32 && token.bytes().all(|b| b.is_ascii_hexdigit());
    if !is_long_hex && classes < 3 {
        return false;
    }

    // Do not flag normal hyphenated Debian/RPM versions like `1:9.6p1-3ubuntu13.4`
    if token.contains(':') && token.contains('.') && !token.ends_with('=') {
        return false;
    }

    let entropy = shannon_entropy(token);
    if is_long_hex {
        entropy >= 3.2
    } else {
        entropy >= 3.6
    }
}

/// Preserves standard hyphenated HTTP header & config names (e.g. `Strict-Transport-Security`,
/// `Access-Control-Allow-Credentials`, `Cross-Origin-Opener-Policy`) while still flagging random
/// mixed-case or alphanumeric secrets.
fn is_hyphenated_technical_label(token: &str) -> bool {
    let mut seg_count = 0usize;
    for seg in token.split('-') {
        if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_alphabetic()) {
            return false;
        }
        let mut chars = seg.chars();
        let first = chars.next().expect("non-empty segment");
        let is_title = first.is_ascii_uppercase() && chars.all(|c| c.is_ascii_lowercase());
        let is_lower = seg.bytes().all(|b| b.is_ascii_lowercase());
        let is_short_upper = seg.len() <= 5 && seg.bytes().all(|b| b.is_ascii_uppercase());
        if !(is_title || is_lower || is_short_upper) {
            return false;
        }
        seg_count += 1;
    }
    seg_count >= 3
}

fn shannon_entropy(s: &str) -> f64 {
    let len = s.len() as f64;
    if len == 0.0 {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    let mut unique = HashSet::new();
    for b in s.bytes() {
        counts[b as usize] += 1;
        unique.insert(b);
    }
    let mut h = 0.0;
    for b in unique {
        let p = counts[b as usize] as f64 / len;
        h -= p * p.log2();
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_comprehensive_secret_and_pii_corpus_deterministically() {
        let samples = [
            (
                "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
                "eyJhbGciOi",
                REDACTED_SECRET,
            ),
            (
                "DB URI postgres://kawalops_admin:S3cr3tPass!99@db-prod.internal:5432/kawalops",
                "S3cr3tPass!99",
                REDACTED_SECRET,
            ),
            (
                "AWS key AKIAIOSFODNN7EXAMPLE and Google AIzaSyDummyKeyValue1234567890ABCD",
                "AKIAIOSFODNN7EXAMPLE",
                REDACTED_SECRET,
            ),
            (
                "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA7V5secretkeybody\n-----END RSA PRIVATE KEY-----",
                "MIIEowIBAAKCAQEA7V5secretkeybody",
                REDACTED_SECRET,
            ),
            (
                "Config password=\"UltraSecretP@ssw0rd!\" token=my_secret_value_123",
                "UltraSecretP@ssw0rd!",
                REDACTED_SECRET,
            ),
            (
                "Admin contact devops.lead@company.co.id phone +62 812-3456-7890",
                "devops.lead@company.co.id",
                REDACTED_PII,
            ),
            (
                "On-call WA 081234567890 reported internal host 10.24.18.9 and app01.corp",
                "10.24.18.9",
                REDACTED_IP,
            ),
            (
                "Opaque entropy secret xK9mP2vQ8zL4nR7wT5bY1cF3hJ6aD0eG",
                "xK9mP2vQ8zL4nR7wT5bY1cF3hJ6aD0eG",
                REDACTED_SECRET,
            ),
            (
                "BeliBayar live key byr_live_987654321abcdef and webhook 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
                "byr_live_987654321abcdef",
                REDACTED_SECRET,
            ),
        ];

        for (raw, must_hide, expected_marker) in samples {
            let redacted = SecretRedactionService::redact(raw);
            assert!(
                !redacted.contains(must_hide),
                "Original sensitive value `{must_hide}` leaked in: `{redacted}`"
            );
            assert!(
                redacted.contains(expected_marker),
                "Expected marker `{expected_marker}` in: `{redacted}`"
            );
            // Redacting an already-redacted string is strictly idempotent
            assert_eq!(SecretRedactionService::redact(&redacted), redacted);
        }

        // Also ensure internal hostnames are masked
        let host_redacted = SecretRedactionService::redact("connect to db-01.internal and web.local");
        assert!(!host_redacted.contains("db-01.internal"));
        assert!(!host_redacted.contains("web.local"));
        assert!(host_redacted.contains(REDACTED_HOST));
    }

    #[test]
    fn preserves_clean_cve_cis_and_package_version_metadata() {
        let clean = "CVE-2024-6387 affecting openssh-server version 1:9.6p1-3ubuntu13.4 on Ubuntu 24.04; check /etc/ssh/sshd_config PermitRootLogin";
        let report = SecretRedactionService::redact_with_report(clean);
        assert_eq!(report.redactions_applied, 0);
        assert_eq!(report.redacted, clean);
    }

    #[test]
    fn preserves_http_security_headers_while_catching_hyphenated_secrets() {
        let safe_advice = "Tambahkan header `Content-Security-Policy`: frame-ancestors 'self', `Strict-Transport-Security`: max-age=31536000, Access-Control-Allow-Credentials, Cross-Origin-Opener-Policy, dan X-Permitted-Cross-Domain-Policies.";
        let report = SecretRedactionService::redact_with_report(safe_advice);
        assert_eq!(report.redactions_applied, 0);
        assert_eq!(report.redacted, safe_advice);
        assert!(!SecretRedactionService::contains_sensitive_pattern(safe_advice));

        // Real random mixed-case / alphanumeric secrets must still be detected & redacted cleanly
        let leaky = "Secret `AbCdEfGh-IjKlMnOp-QrStUvWx` and opaque token aB3d-eF9g-hI2j-kL7m-nP4q.";
        let redacted = SecretRedactionService::redact(leaky);
        assert!(!redacted.contains("AbCdEfGh-IjKlMnOp-QrStUvWx"));
        assert!(!redacted.contains("aB3d-eF9g-hI2j-kL7m-nP4q"));
        assert!(redacted.ends_with('.'));
        assert!(SecretRedactionService::contains_sensitive_pattern(leaky));
    }
}
