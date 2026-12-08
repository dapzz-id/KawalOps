use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::app::services::{
    finding_risk::Severity,
    mobile_archive_guard::{
        is_ios_bundle_info_plist, ArchiveViolation, GuardedArchiveContents, MobileArchiveGuard,
        MobilePlatform,
    },
    secret_redaction_service::SecretRedactionService,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MobileFindingCandidate {
    pub title: String,
    pub fingerprint: String,
    pub base_cvss: Option<f64>,
    pub source_severity: Severity,
    pub evidence_redacted: String,
}

#[derive(Debug, Clone)]
pub struct MobileStaticAnalysisResult {
    pub package_identifier: Option<String>,
    pub version_name: Option<String>,
    pub findings: Vec<MobileFindingCandidate>,
    pub summary_counts: Value,
    pub metrics: Value,
}

#[derive(Debug, Default)]
struct ParsedAndroidManifest {
    package_name: Option<String>,
    version_name: Option<String>,
    debuggable: bool,
    allow_backup: bool,
    uses_cleartext_traffic: bool,
    permissions: Vec<String>,
}

#[derive(Debug, Default)]
struct ParsedIosPlist {
    bundle_id: Option<String>,
    version: Option<String>,
    allows_arbitrary_loads: bool,
    allows_insecure_http_loads: bool,
    privacy_keys: Vec<String>,
}

/// Pure-Rust static security analyzer for `.apk` (Android AXML / XML / DEX strings) and
/// `.ipa` (`Payload/*.app/Info.plist` XML & binary plist strings) with mandatory DLP masking.
pub struct MobileStaticAnalyzerService;

impl MobileStaticAnalyzerService {
    pub fn analyze_archive(
        archive_bytes: &[u8],
        platform: MobilePlatform,
    ) -> Result<MobileStaticAnalysisResult, ArchiveViolation> {
        let extracted = MobileArchiveGuard::inspect_and_extract(archive_bytes, platform)?;
        Ok(match platform {
            MobilePlatform::Android => Self::analyze_android(&extracted),
            MobilePlatform::Ios => Self::analyze_ios(&extracted),
        })
    }

    fn analyze_android(extracted: &GuardedArchiveContents) -> MobileStaticAnalysisResult {
        let mut findings = Vec::new();
        let manifest_bytes = extracted
            .files
            .get("AndroidManifest.xml")
            .map(|v| v.as_slice())
            .unwrap_or(&[]);

        let manifest = parse_android_manifest(manifest_bytes);
        if manifest.debuggable {
            findings.push(MobileFindingCandidate {
                title: "Android application built with `android:debuggable=\"true\"`".to_string(),
                fingerprint: "mob:android:debuggable".to_string(),
                base_cvss: Some(7.5),
                source_severity: Severity::High,
                evidence_redacted: "AndroidManifest.xml <application android:debuggable=\"true\">".to_string(),
            });
        }
        if manifest.allow_backup {
            findings.push(MobileFindingCandidate {
                title: "Android application enables ADB data backup (`android:allowBackup=\"true\"`)".to_string(),
                fingerprint: "mob:android:allow-backup".to_string(),
                base_cvss: Some(5.3),
                source_severity: Severity::Medium,
                evidence_redacted: "AndroidManifest.xml <application android:allowBackup=\"true\">".to_string(),
            });
        }
        if manifest.uses_cleartext_traffic {
            findings.push(MobileFindingCandidate {
                title: "Android manifest allows unencrypted HTTP (`android:usesCleartextTraffic=\"true\"`)".to_string(),
                fingerprint: "mob:android:cleartext-traffic".to_string(),
                base_cvss: Some(7.1),
                source_severity: Severity::High,
                evidence_redacted: "AndroidManifest.xml usesCleartextTraffic=true".to_string(),
            });
        }

        if let Some(nsc_bytes) = extracted.files.get("res/xml/network_security_config.xml") {
            let nsc_text = extract_utf8_or_binary_strings(nsc_bytes);
            if nsc_text.contains("cleartextTrafficPermitted=\"true\"") {
                findings.push(MobileFindingCandidate {
                    title: "Android Network Security Config permits cleartext HTTP traffic".to_string(),
                    fingerprint: "mob:android:nsc-cleartext".to_string(),
                    base_cvss: Some(6.8),
                    source_severity: Severity::Medium,
                    evidence_redacted: "res/xml/network_security_config.xml cleartextTrafficPermitted=true".to_string(),
                });
            }
        }

        let mut permissions_flagged = 0usize;
        let mut seen_perms = HashSet::new();
        for perm in &manifest.permissions {
            if let Some((label, sev, cvss)) = classify_android_dangerous_permission(perm) {
                if seen_perms.insert(perm.clone()) {
                    permissions_flagged += 1;
                    findings.push(MobileFindingCandidate {
                        title: format!("High-risk Android permission requested: `{perm}` ({label})"),
                        fingerprint: format!("mob:android:perm:{perm}"),
                        base_cvss: Some(cvss),
                        source_severity: sev,
                        evidence_redacted: format!("uses-permission {perm}"),
                    });
                }
            }
        }

        let (secrets_count, cleartext_count) =
            scan_extracted_binary_strings(extracted, "android", &mut findings);

        summarize_analysis(
            manifest.package_name,
            manifest.version_name,
            findings,
            permissions_flagged,
            secrets_count,
            cleartext_count,
            json!({
                "platform": "android",
                "entries_count": extracted.total_entries,
                "uncompressed_bytes": extracted.total_declared_uncompressed,
                "debuggable": manifest.debuggable,
                "allow_backup": manifest.allow_backup,
                "uses_cleartext_traffic": manifest.uses_cleartext_traffic,
                "permissions_count": manifest.permissions.len(),
                "dlp_masked": true,
            }),
        )
    }

    fn analyze_ios(extracted: &GuardedArchiveContents) -> MobileStaticAnalysisResult {
        let mut findings = Vec::new();
        let plist_entry = extracted
            .files
            .iter()
            .find(|(k, _)| is_ios_bundle_info_plist(k))
            .map(|(_, v)| v.as_slice());

        let has_drm_marker = extracted
            .entry_names
            .iter()
            .any(|n| n.contains("/SC_Info/") || n.ends_with(".sinf"));

        let plist = match plist_entry {
            Some(bytes) => parse_ios_info_plist(bytes),
            None => ParsedIosPlist::default(),
        };

        if has_drm_marker || plist_entry.is_none() {
            findings.push(MobileFindingCandidate {
                title: "iOS IPA appears encrypted (FairPlay DRM) or omits readable Info.plist; upload unencrypted Ad-Hoc/Developer build for full code scan".to_string(),
                fingerprint: "mob:ios:fairplay-drm-or-missing-plist".to_string(),
                base_cvss: Some(0.0),
                source_severity: Severity::Info,
                evidence_redacted: "Payload/*.app SC_Info or unreadable Info.plist".to_string(),
            });
        }

        if plist.allows_arbitrary_loads {
            findings.push(MobileFindingCandidate {
                title: "iOS App Transport Security disabled globally (`NSAllowsArbitraryLoads = true`)".to_string(),
                fingerprint: "mob:ios:ats-arbitrary-loads".to_string(),
                base_cvss: Some(7.1),
                source_severity: Severity::High,
                evidence_redacted: "Info.plist NSAppTransportSecurity.NSAllowsArbitraryLoads=true".to_string(),
            });
        } else if plist.allows_insecure_http_loads {
            findings.push(MobileFindingCandidate {
                title: "iOS ATS permits insecure HTTP exception domain (`NSExceptionAllowsInsecureHTTPLoads`)".to_string(),
                fingerprint: "mob:ios:ats-insecure-exception".to_string(),
                base_cvss: Some(5.9),
                source_severity: Severity::Medium,
                evidence_redacted: "Info.plist NSExceptionAllowsInsecureHTTPLoads=true".to_string(),
            });
        }

        let mut permissions_flagged = 0usize;
        for key in &plist.privacy_keys {
            permissions_flagged += 1;
            findings.push(MobileFindingCandidate {
                title: format!("Sensitive iOS privacy entitlement/usage declared: `{key}`"),
                fingerprint: format!("mob:ios:privacy:{key}"),
                base_cvss: Some(2.6),
                source_severity: Severity::Low,
                evidence_redacted: format!("Info.plist {key}"),
            });
        }

        let (secrets_count, cleartext_count) =
            scan_extracted_binary_strings(extracted, "ios", &mut findings);

        summarize_analysis(
            plist.bundle_id,
            plist.version,
            findings,
            permissions_flagged,
            secrets_count,
            cleartext_count,
            json!({
                "platform": "ios",
                "entries_count": extracted.total_entries,
                "uncompressed_bytes": extracted.total_declared_uncompressed,
                "ats_arbitrary_loads": plist.allows_arbitrary_loads,
                "fairplay_drm_detected": has_drm_marker,
                "dlp_masked": true,
            }),
        )
    }
}

fn summarize_analysis(
    package_identifier: Option<String>,
    version_name: Option<String>,
    findings: Vec<MobileFindingCandidate>,
    permissions_flagged: usize,
    secrets_redacted_count: usize,
    cleartext_endpoints_count: usize,
    metrics: Value,
) -> MobileStaticAnalysisResult {
    let mut crit = 0usize;
    let mut high = 0usize;
    let mut med = 0usize;
    let mut low = 0usize;
    let mut info = 0usize;
    for f in &findings {
        match f.source_severity {
            Severity::Critical => crit += 1,
            Severity::High => high += 1,
            Severity::Medium => med += 1,
            Severity::Low => low += 1,
            Severity::Info => info += 1,
        }
    }

    MobileStaticAnalysisResult {
        package_identifier: package_identifier.map(|s| SecretRedactionService::redact(&s)),
        version_name: version_name.map(|s| SecretRedactionService::redact(&s)),
        findings,
        summary_counts: json!({
            "critical": crit,
            "high": high,
            "medium": med,
            "low": low,
            "info": info,
            "permissions_flagged": permissions_flagged,
            "secrets_redacted_count": secrets_redacted_count,
            "cleartext_endpoints_count": cleartext_endpoints_count,
        }),
        metrics,
    }
}

fn scan_extracted_binary_strings(
    extracted: &GuardedArchiveContents,
    platform_label: &str,
    findings: &mut Vec<MobileFindingCandidate>,
) -> (usize, usize) {
    let mut seen_fingerprints: HashSet<String> = HashSet::new();
    let mut secrets_count = 0usize;
    let mut cleartext_count = 0usize;
    let mut weak_crypto_seen = HashSet::new();

    // Sort paths deterministically for repeatable digests and tests
    let ordered: BTreeMap<&String, &Vec<u8>> = extracted.files.iter().collect();

    for (entry_path, raw_bytes) in ordered {
        for line in extract_printable_lines(raw_bytes) {
            let trimmed = line.trim();
            if trimmed.len() < 8 {
                continue;
            }

            // 1. Cleartext HTTP URL endpoints
            if let Some(http_idx) = trimmed.find("http://") {
                let url_slice: String = trimmed[http_idx..]
                    .split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ')' | ';'))
                    .next()
                    .unwrap_or("")
                    .to_string();
                if is_actionable_cleartext_url(&url_slice) {
                    let host = url::Url::parse(&url_slice)
                        .ok()
                        .and_then(|u| u.host_str().map(|s| s.to_ascii_lowercase()))
                        .unwrap_or_else(|| "endpoint".to_string());
                    let fp = format!("mob:{platform_label}:cleartext-url:{host}");
                    if seen_fingerprints.insert(fp.clone()) {
                        cleartext_count += 1;
                        let safe_url = SecretRedactionService::redact(&url_slice);
                        findings.push(MobileFindingCandidate {
                            title: format!("Cleartext `http://` endpoint hardcoded in `{entry_path}` ({safe_url})"),
                            fingerprint: fp,
                            base_cvss: Some(5.9),
                            source_severity: Severity::Medium,
                            evidence_redacted: format!("{entry_path}: {safe_url}"),
                        });
                    }
                }
            }

            // 2. Weak cryptographic algorithms
            for alg in ["AES/ECB", "DES/ECB", "Blowfish/ECB", "RC4", "MD5withRSA"] {
                if trimmed.contains(alg) && weak_crypto_seen.insert(alg) {
                    findings.push(MobileFindingCandidate {
                        title: format!("Weak cryptographic cipher or hash pattern `{alg}` detected in `{entry_path}`"),
                        fingerprint: format!("mob:{platform_label}:weak-crypto:{alg}"),
                        base_cvss: Some(5.3),
                        source_severity: Severity::Medium,
                        evidence_redacted: format!("{entry_path}: contains `{alg}`"),
                    });
                }
            }

            // 3. Hardcoded secrets -> MUST ALWAYS pass through SecretRedactionService before creating findings
            if contains_hardcoded_mobile_secret(trimmed) && !is_placeholder_secret(trimmed) {
                let redacted = SecretRedactionService::redact_with_report(trimmed);
                let safe_excerpt: String = redacted.redacted.chars().take(120).collect();
                let fp_hash = short_sha256(&format!("{entry_path}:{trimmed}"));
                let fp = format!("mob:{platform_label}:hardcoded-secret:{fp_hash}");
                if seen_fingerprints.insert(fp.clone()) {
                    secrets_count += 1;
                    findings.push(MobileFindingCandidate {
                        title: format!("Hardcoded secret/API key detected in `{entry_path}` (masked: {safe_excerpt})"),
                        fingerprint: fp,
                        base_cvss: Some(8.2),
                        source_severity: Severity::High,
                        evidence_redacted: format!("{entry_path}: {safe_excerpt}"),
                    });
                }
            }
        }
    }

    (secrets_count, cleartext_count)
}

fn contains_hardcoded_mobile_secret(line: &str) -> bool {
    if SecretRedactionService::contains_sensitive_pattern(line) {
        // Guard against URL-only false positives like `https://example.id` triggering high-entropy
        let lower = line.to_ascii_lowercase();
        if line.contains("AIza")
            || line.contains("AKIA")
            || line.contains("ghp_")
            || line.contains("xoxb-")
            || line.contains("xoxp-")
            || line.contains("byr_live_")
            || line.contains("-----BEGIN ")
            || line.contains("eyJ")
            || lower.contains("api_key")
            || lower.contains("apikey")
            || lower.contains("secret")
            || lower.contains("password")
            || lower.contains("private_key")
            || lower.contains("bearer ")
            || lower.contains("://") && line.contains('@')
        {
            return true;
        }
    }
    false
}

fn is_placeholder_secret(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    lower.contains("your_api_key")
        || lower.contains("example_key")
        || lower.contains("placeholder")
        || lower.contains("changeme")
        || lower.contains("[redacted")
}

fn is_actionable_cleartext_url(url_str: &str) -> bool {
    let Ok(parsed) = url::Url::parse(url_str) else {
        return false;
    };
    if parsed.scheme() != "http" {
        return false;
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let h = host.to_ascii_lowercase();
    !matches!(
        h.as_str(),
        "schemas.android.com"
            | "www.w3.org"
            | "ns.adobe.com"
            | "purl.org"
            | "www.apple.com"
            | "ns.apple.com"
            | "apache.org"
            | "xmlpull.org"
            | "localhost"
            | "127.0.0.1"
    )
}

fn short_sha256(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    digest.iter().take(6).map(|b| format!("{b:02x}")).collect()
}

fn classify_android_dangerous_permission(perm: &str) -> Option<(&'static str, Severity, f64)> {
    let short = perm.rsplit('.').next().unwrap_or(perm);
    match short {
        "READ_SMS" | "RECEIVE_SMS" | "SEND_SMS" => {
            Some(("SMS Access", Severity::High, 7.1))
        }
        "ACCESS_BACKGROUND_LOCATION" => Some(("Background Location", Severity::Medium, 5.5)),
        "ACCESS_FINE_LOCATION" => Some(("Precise Location", Severity::Low, 3.3)),
        "READ_CONTACTS" | "READ_CALL_LOG" => Some(("Contacts/Call Log", Severity::Medium, 4.9)),
        "RECORD_AUDIO" | "CAMERA" => Some(("Audio/Camera Sensor", Severity::Low, 3.1)),
        "REQUEST_INSTALL_PACKAGES" => Some(("App Install Capability", Severity::Medium, 6.2)),
        _ => None,
    }
}

/// Parses both real compiled Android Binary XML (`AXML` magic `0x0003`) and UTF-8 XML manifests.
fn parse_android_manifest(bytes: &[u8]) -> ParsedAndroidManifest {
    if bytes.len() >= 8 && u16::from_le_bytes([bytes[0], bytes[1]]) == 0x0003 {
        if let Some(axml) = decode_android_axml_manifest(bytes) {
            return axml;
        }
    }
    let text = extract_utf8_or_binary_strings(bytes);
    parse_plaintext_android_xml(&text)
}

fn parse_plaintext_android_xml(text: &str) -> ParsedAndroidManifest {
    let mut out = ParsedAndroidManifest::default();
    if let Some(pkg) = extract_xml_attr(text, "package") {
        out.package_name = Some(pkg);
    }
    if let Some(ver) = extract_xml_attr(text, "android:versionName") {
        out.version_name = Some(ver);
    }
    out.debuggable = text.contains("android:debuggable=\"true\"");
    out.allow_backup = text.contains("android:allowBackup=\"true\"");
    out.uses_cleartext_traffic = text.contains("android:usesCleartextTraffic=\"true\"");

    let mut pos = 0usize;
    while let Some(rel) = text[pos..].find("uses-permission") {
        let start = pos + rel;
        let end = text[start..].find('>').map(|i| start + i + 1).unwrap_or(text.len());
        if let Some(name) = extract_xml_attr(&text[start..end], "android:name") {
            out.permissions.push(name);
        }
        pos = end;
    }
    out
}

/// Minimal safe pure-Rust decoder for Android compiled binary XML (`AXML`, ResChunk format).
fn decode_android_axml_manifest(bytes: &[u8]) -> Option<ParsedAndroidManifest> {
    let mut out = ParsedAndroidManifest::default();
    if bytes.len() < 8 {
        return None;
    }
    let header_size = u16::from_le_bytes([bytes[2], bytes[3]]) as usize;
    let file_size = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
    let bound = file_size.min(bytes.len());
    let mut pos = header_size.max(8);
    let mut string_pool: Vec<String> = Vec::new();

    while pos + 8 <= bound {
        let chunk_type = u16::from_le_bytes([bytes[pos], bytes[pos + 1]]);
        let chunk_hdr = u16::from_le_bytes([bytes[pos + 2], bytes[pos + 3]]) as usize;
        let chunk_size = u32::from_le_bytes([
            bytes[pos + 4],
            bytes[pos + 5],
            bytes[pos + 6],
            bytes[pos + 7],
        ]) as usize;
        if chunk_size < 8 || pos + chunk_size > bound {
            break;
        }
        let chunk_end = pos + chunk_size;

        if chunk_type == 0x0001 && pos + 28 <= chunk_end {
            // RES_STRING_POOL_TYPE
            let str_count = u32::from_le_bytes([bytes[pos + 8], bytes[pos + 9], bytes[pos + 10], bytes[pos + 11]]) as usize;
            let flags = u32::from_le_bytes([bytes[pos + 16], bytes[pos + 17], bytes[pos + 18], bytes[pos + 19]]);
            let strings_start = pos + u32::from_le_bytes([bytes[pos + 20], bytes[pos + 21], bytes[pos + 22], bytes[pos + 23]]) as usize;
            let is_utf8 = (flags & (1 << 8)) != 0;
            let offsets_base = pos + chunk_hdr;

            string_pool.clear();
            for i in 0..str_count.min(4096) {
                let off_pos = offsets_base + i * 4;
                if off_pos + 4 > chunk_end {
                    break;
                }
                let rel_off = u32::from_le_bytes([
                    bytes[off_pos],
                    bytes[off_pos + 1],
                    bytes[off_pos + 2],
                    bytes[off_pos + 3],
                ]) as usize;
                let str_pos = strings_start + rel_off;
                if str_pos >= chunk_end {
                    string_pool.push(String::new());
                    continue;
                }
                string_pool.push(read_axml_pool_string(bytes, str_pos, chunk_end, is_utf8));
            }
        } else if chunk_type == 0x0102 && pos + 36 <= chunk_end {
            // RES_XML_START_ELEMENT_TYPE
            let name_idx = u32::from_le_bytes([bytes[pos + 20], bytes[pos + 21], bytes[pos + 22], bytes[pos + 23]]) as usize;
            let attr_start = u16::from_le_bytes([bytes[pos + 24], bytes[pos + 25]]) as usize;
            let attr_size = u16::from_le_bytes([bytes[pos + 26], bytes[pos + 27]]) as usize;
            let attr_count = u16::from_le_bytes([bytes[pos + 28], bytes[pos + 29]]) as usize;
            let elem_name = string_pool.get(name_idx).map(|s| s.as_str()).unwrap_or("");

            // attr_start is relative to ResXMLTree_node header end (`pos + chunk_hdr`)
            let attrs_base = pos + chunk_hdr + attr_start.saturating_sub(20).max(16);
            // Fallback safe attribute base: ResXMLTree_attrExt starts at pos + chunk_hdr (16..36 -> pos + 36)
            let safe_attrs_base = if pos + 36 <= chunk_end { pos + 36 } else { attrs_base };

            if attr_size >= 20 {
                for a_i in 0..attr_count.min(64) {
                    let ap = safe_attrs_base + a_i * attr_size;
                    if ap + 20 > chunk_end {
                        break;
                    }
                    let a_name_idx = u32::from_le_bytes([bytes[ap + 4], bytes[ap + 5], bytes[ap + 6], bytes[ap + 7]]) as usize;
                    let a_raw_val_idx = u32::from_le_bytes([bytes[ap + 8], bytes[ap + 9], bytes[ap + 10], bytes[ap + 11]]) as usize;
                    let data_type = bytes[ap + 15];
                    let data_val = u32::from_le_bytes([bytes[ap + 16], bytes[ap + 17], bytes[ap + 18], bytes[ap + 19]]);
                    let attr_name = string_pool.get(a_name_idx).map(|s| s.as_str()).unwrap_or("");
                    let str_val = string_pool.get(a_raw_val_idx).cloned().or_else(|| {
                        if data_type == 0x03 {
                            string_pool.get(data_val as usize).cloned()
                        } else {
                            None
                        }
                    });
                    let bool_val = data_type == 0x12 && data_val != 0;

                    match (elem_name, attr_name) {
                        ("manifest", "package") => out.package_name = str_val,
                        ("manifest", "versionName") => out.version_name = str_val,
                        ("application", "debuggable") => out.debuggable = bool_val,
                        ("application", "allowBackup") => out.allow_backup = bool_val,
                        ("application", "usesCleartextTraffic") => out.uses_cleartext_traffic = bool_val,
                        ("uses-permission", "name") => {
                            if let Some(p) = str_val {
                                out.permissions.push(p);
                            }
                        }
                        _ => {}
                    }
                }
            }
        }

        pos = chunk_end;
    }

    Some(out)
}

fn read_axml_pool_string(bytes: &[u8], pos: usize, end: usize, is_utf8: bool) -> String {
    if is_utf8 {
        let mut p = pos;
        // Skip utf16 char len (1-2 bytes), read utf8 byte len (1-2 bytes)
        if p >= end {
            return String::new();
        }
        if (bytes[p] & 0x80) != 0 {
            p += 2;
        } else {
            p += 1;
        }
        if p >= end {
            return String::new();
        }
        let byte_len = if (bytes[p] & 0x80) != 0 && p + 1 < end {
            let l = (((bytes[p] & 0x7F) as usize) << 8) | (bytes[p + 1] as usize);
            p += 2;
            l
        } else {
            let l = bytes[p] as usize;
            p += 1;
            l
        };
        let slice_end = p.saturating_add(byte_len).min(end);
        String::from_utf8_lossy(&bytes[p..slice_end]).to_string()
    } else {
        if pos + 2 > end {
            return String::new();
        }
        let mut p = pos;
        let char_len = if (u16::from_le_bytes([bytes[p], bytes[p + 1]]) & 0x8000) != 0 && p + 4 <= end {
            let hi = u16::from_le_bytes([bytes[p], bytes[p + 1]]) & 0x7FFF;
            let lo = u16::from_le_bytes([bytes[p + 2], bytes[p + 3]]);
            p += 4;
            ((hi as usize) << 16) | (lo as usize)
        } else {
            let l = u16::from_le_bytes([bytes[p], bytes[p + 1]]) as usize;
            p += 2;
            l
        };
        let mut units = Vec::with_capacity(char_len.min(512));
        for _ in 0..char_len.min(512) {
            if p + 2 > end {
                break;
            }
            units.push(u16::from_le_bytes([bytes[p], bytes[p + 1]]));
            p += 2;
        }
        String::from_utf16_lossy(&units)
    }
}

/// Parses both XML `Info.plist` and binary `bplist00` property lists safely in pure Rust.
fn parse_ios_info_plist(bytes: &[u8]) -> ParsedIosPlist {
    let mut out = ParsedIosPlist::default();
    let text = if bytes.starts_with(b"bplist00") {
        extract_bplist_strings(bytes).join("\n")
    } else {
        String::from_utf8_lossy(bytes).to_string()
    };

    out.bundle_id = extract_plist_string_after_key(&text, "CFBundleIdentifier");
    out.version = extract_plist_string_after_key(&text, "CFBundleShortVersionString");
    out.allows_arbitrary_loads = check_plist_bool_after_key(&text, "NSAllowsArbitraryLoads");
    out.allows_insecure_http_loads =
        check_plist_bool_after_key(&text, "NSExceptionAllowsInsecureHTTPLoads");

    for key in [
        "NSLocationAlwaysAndWhenInUseUsageDescription",
        "NSContactsUsageDescription",
        "NSMicrophoneUsageDescription",
        "NSCameraUsageDescription",
    ] {
        if text.contains(key) {
            out.privacy_keys.push(key.to_string());
        }
    }
    out
}

fn extract_plist_string_after_key(text: &str, key: &str) -> Option<String> {
    let idx = text.find(key)?;
    let rest = &text[idx + key.len()..];
    if let Some(s) = rest.find("<string>") {
        let val_start = s + "<string>".len();
        if let Some(e) = rest[val_start..].find("</string>") {
            return Some(rest[val_start..val_start + e].trim().to_string());
        }
    }
    // bplist extracted lines fallback: next non-empty line
    for line in rest.lines().skip(1).take(3) {
        let t = line.trim();
        if !t.is_empty() && !t.starts_with('<') {
            return Some(t.to_string());
        }
    }
    None
}

fn check_plist_bool_after_key(text: &str, key: &str) -> bool {
    if let Some(idx) = text.find(key) {
        let window: String = text[idx..].chars().take(160).collect();
        return window.contains("<true") || window.contains("= true");
    }
    false
}

fn extract_bplist_strings(bytes: &[u8]) -> Vec<String> {
    extract_printable_lines(bytes)
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| s.len() >= 3)
        .collect()
}

fn extract_xml_attr(tag: &str, attr: &str) -> Option<String> {
    let pattern = format!("{attr}=\"");
    let start = tag.find(&pattern)? + pattern.len();
    let end = tag[start..].find('"')?;
    Some(tag[start..start + end].trim().to_string())
}

fn extract_utf8_or_binary_strings(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_string(),
        Err(_) => extract_printable_lines(bytes).join("\n"),
    }
}

fn extract_printable_lines(bytes: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = Vec::new();
    for &b in bytes {
        if (0x20..=0x7E).contains(&b) {
            cur.push(b);
            if cur.len() > 1024 {
                if let Ok(s) = String::from_utf8(cur.clone()) {
                    out.push(s);
                }
                cur.clear();
            }
        } else if b == b'\n' || b == b'\r' || b == 0 {
            if cur.len() >= 4 {
                if let Ok(s) = String::from_utf8(cur.clone()) {
                    out.push(s);
                }
            }
            cur.clear();
        } else if cur.len() >= 8 {
            if let Ok(s) = String::from_utf8(cur.clone()) {
                out.push(s);
            }
            cur.clear();
        } else {
            cur.clear();
        }
    }
    if cur.len() >= 4 {
        if let Ok(s) = String::from_utf8(cur) {
            out.push(s);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::services::mobile_archive_guard::test_helpers::build_zip_from_entries;

    #[test]
    fn analyzes_apk_manifest_cleartext_and_redacts_hardcoded_secrets_via_dlp() {
        let manifest = br#"<manifest package="id.kawalops.fintech" android:versionName="2.4.1">
            <uses-permission android:name="android.permission.READ_SMS"/>
            <uses-permission android:name="android.permission.ACCESS_FINE_LOCATION"/>
            <application android:debuggable="true" android:allowBackup="true" android:usesCleartextTraffic="true" />
        </manifest>"#;
        let fake_dex = b"dex\n035\x00http://legacy-api.fintech.example/v1/pay\x00AIzaSyD-ExampleFakeGoogleKey1234567890123\x00AES/ECB/PKCS5Padding\x00";
        let apk = build_zip_from_entries(&[
            ("AndroidManifest.xml", manifest),
            ("classes.dex", fake_dex),
        ]);

        let result = MobileStaticAnalyzerService::analyze_archive(&apk, MobilePlatform::Android)
            .expect("apk analysis should succeed");

        assert_eq!(result.package_identifier.as_deref(), Some("id.kawalops.fintech"));
        assert_eq!(result.version_name.as_deref(), Some("2.4.1"));
        assert!(result.findings.iter().any(|f| f.fingerprint == "mob:android:debuggable"));
        assert!(result.findings.iter().any(|f| f.fingerprint == "mob:android:allow-backup"));
        assert!(result.findings.iter().any(|f| f.fingerprint == "mob:android:cleartext-traffic"));
        assert!(result.findings.iter().any(|f| f.fingerprint == "mob:android:perm:android.permission.READ_SMS"));
        assert!(result.findings.iter().any(|f| f.fingerprint == "mob:android:cleartext-url:legacy-api.fintech.example"));
        assert!(result.findings.iter().any(|f| f.fingerprint == "mob:android:weak-crypto:AES/ECB"));

        let secret_finding = result
            .findings
            .iter()
            .find(|f| f.fingerprint.starts_with("mob:android:hardcoded-secret:"))
            .expect("hardcoded secret finding must exist");
        assert!(!secret_finding.title.contains("ExampleFakeGoogleKey1234567890123"));
        assert!(!secret_finding.evidence_redacted.contains("ExampleFakeGoogleKey1234567890123"));
        assert!(secret_finding.evidence_redacted.contains("[REDACTED_SECRET]"));
    }

    #[test]
    fn analyzes_ipa_info_plist_ats_permissions_and_secrets() {
        let plist = br#"<?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict>
            <key>CFBundleIdentifier</key><string>id.kawalops.iosapp</string>
            <key>CFBundleShortVersionString</key><string>1.9.0</string>
            <key>NSAppTransportSecurity</key><dict><key>NSAllowsArbitraryLoads</key><true/></dict>
            <key>NSCameraUsageDescription</key><string>Scan QR</string>
        </dict></plist>"#;
        let cfg = br#"api_key=byr_live_supersecret9876543210abcdef"#.as_slice();
        let ipa = build_zip_from_entries(&[
            ("Payload/KawalPay.app/Info.plist", plist),
            ("Payload/KawalPay.app/config.json", cfg),
        ]);

        let result = MobileStaticAnalyzerService::analyze_archive(&ipa, MobilePlatform::Ios)
            .expect("ipa analysis should succeed");

        assert_eq!(result.package_identifier.as_deref(), Some("id.kawalops.iosapp"));
        assert_eq!(result.version_name.as_deref(), Some("1.9.0"));
        assert!(result.findings.iter().any(|f| f.fingerprint == "mob:ios:ats-arbitrary-loads"));
        assert!(result.findings.iter().any(|f| f.fingerprint == "mob:ios:privacy:NSCameraUsageDescription"));
        let secret = result
            .findings
            .iter()
            .find(|f| f.fingerprint.starts_with("mob:ios:hardcoded-secret:"))
            .expect("ios secret finding must exist");
        assert!(!secret.title.contains("byr_live_supersecret"));
        assert!(!secret.evidence_redacted.contains("byr_live_supersecret"));
    }
}
