use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};

use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::app::{
    models::finding::{record, NewFinding},
    services::finding_risk::{
        asset_posture_score, contextual_risk, Environment, Exposure, Severity,
    },
};

#[derive(Debug, Clone, Deserialize)]
struct SnapshotPackageKey {
    ecosystem: String,
    name: String,
}

#[derive(Debug, Clone, Deserialize)]
struct SnapshotPackage {
    key: SnapshotPackageKey,
    version: String,
    active: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
struct AdvisoryRange {
    introduced: Option<String>,
    fixed: Option<String>,
    last_affected: Option<String>,
    less_than: Option<String>,
    less_than_or_equal: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct AdvisoryDocument {
    cve_id: Option<String>,
    #[serde(default)]
    aliases: Vec<String>,
    summary: Option<String>,
    base_cvss: Option<f64>,
    severity: Option<String>,
    #[serde(default)]
    ranges: Vec<AdvisoryRange>,
    #[serde(default)]
    affected_versions: Vec<String>,
}

#[derive(Debug, sqlx::FromRow)]
struct StoredAdvisoryRow {
    advisory_id: String,
    ecosystem: String,
    package_name: String,
    advisory: Value,
}

#[derive(Debug, sqlx::FromRow)]
struct ExistingCveFinding {
    id: Uuid,
    fingerprint: String,
    status: String,
    exposure: String,
    contextual_risk_score: f64,
    severity: String,
    base_cvss: Option<f64>,
    title: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CveMatchSummary {
    pub matched_count: usize,
    pub created_count: usize,
    pub updated_count: usize,
    pub reopened_count: usize,
    pub auto_resolved_count: usize,
    pub asset_posture_score: u32,
}

#[derive(Debug, Clone)]
struct CandidateMatch {
    canonical_id: String,
    fingerprint: String,
    title: String,
    base_cvss: Option<f64>,
    source_severity: Severity,
    exposure: Exposure,
    score: f64,
    severity: Severity,
}

pub struct CveMatcherService;

impl CveMatcherService {
    /// Matches the latest SBOM snapshot of `agent_id` inside an active tenant RLS transaction.
    /// - Deduplicates across advisory sources (OSV/NVD/vendor) via canonical `cve:...` fingerprints.
    /// - Updates `last_seen_at` without creating duplicate tickets on repeated cycles.
    /// - Adjusts risk score when package `active` execution context changes (`InternalOnly` vs `InactivePackageConfirmed`).
    /// - Auto-resolves `open` / `in_progress` CVE findings when a package is patched or removed.
    pub async fn match_agent(
        tx: &mut Transaction<'_, Postgres>,
        agent_id: Uuid,
    ) -> Result<CveMatchSummary, sqlx::Error> {
        let agent_row: Option<(Uuid, String, Option<chrono::DateTime<chrono::Utc>>)> =
            sqlx::query_as(
                "SELECT a.id, a.environment, sa.revoked_at
                 FROM server_agents sa
                 JOIN assets a ON (a.tenant_id, a.id) = (sa.tenant_id, sa.asset_id)
                 WHERE sa.id = $1
                 FOR SHARE OF a",
            )
            .bind(agent_id)
            .fetch_optional(&mut **tx)
            .await?;

        let Some((asset_id, env_raw, revoked_at)) = agent_row else {
            return Ok(CveMatchSummary {
                matched_count: 0,
                created_count: 0,
                updated_count: 0,
                reopened_count: 0,
                auto_resolved_count: 0,
                asset_posture_score: 100,
            });
        };
        if revoked_at.is_some() {
            return Ok(CveMatchSummary {
                matched_count: 0,
                created_count: 0,
                updated_count: 0,
                reopened_count: 0,
                auto_resolved_count: 0,
                asset_posture_score: 100,
            });
        }

        let environment = Environment::from_database(&env_raw)
            .ok_or_else(|| sqlx::Error::Protocol("Invalid asset environment".to_owned()))?;

        let snapshot: Option<sqlx::types::Json<Vec<SnapshotPackage>>> =
            sqlx::query_scalar("SELECT packages FROM sbom_snapshots WHERE agent_id = $1")
                .bind(agent_id)
                .fetch_optional(&mut **tx)
                .await?;

        let packages = snapshot.map(|s| s.0).unwrap_or_default();

        let pkg_names_lower: Vec<String> = packages
            .iter()
            .map(|p| p.key.name.to_ascii_lowercase())
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();

        let advisories: Vec<StoredAdvisoryRow> = if pkg_names_lower.is_empty() {
            Vec::new()
        } else {
            sqlx::query_as(
                "SELECT advisory_id, ecosystem, package_name, advisory
                 FROM cve_advisories
                 WHERE lower(package_name) = ANY($1::text[])",
            )
            .bind(&pkg_names_lower)
            .fetch_all(&mut **tx)
            .await?
        };

        let mut adv_by_pkg: HashMap<String, Vec<StoredAdvisoryRow>> = HashMap::new();
        for row in advisories {
            adv_by_pkg
                .entry(row.package_name.to_ascii_lowercase())
                .or_default()
                .push(row);
        }

        let mut candidates: BTreeMap<String, CandidateMatch> = BTreeMap::new();
        for pkg in &packages {
            let pkg_lower = pkg.key.name.to_ascii_lowercase();
            let Some(rows) = adv_by_pkg.get(&pkg_lower) else {
                continue;
            };
            let pkg_eco_lower = pkg.key.ecosystem.to_ascii_lowercase();

            for row in rows {
                let row_eco_lower = row.ecosystem.to_ascii_lowercase();
                let ecosystem_matches = row_eco_lower == pkg_eco_lower
                    || (row_eco_lower == "cpe"
                        && matches!(pkg_eco_lower.as_str(), "runtime" | "pypi" | "npm"));
                if !ecosystem_matches {
                    continue;
                }

                let Ok(doc) = serde_json::from_value::<AdvisoryDocument>(row.advisory.clone())
                else {
                    continue;
                };
                if !advisory_affects_version(&pkg.version, &doc) {
                    continue;
                }

                let canonical_id = canonical_advisory_id(&row.advisory_id, &doc);
                let fingerprint = format!(
                    "cve:{canonical_id}:{}:{}",
                    pkg.key.ecosystem, pkg.key.name
                );
                let source_severity = parse_severity(doc.severity.as_deref(), doc.base_cvss);
                let exposure = if pkg.active {
                    Exposure::InternalOnly
                } else {
                    Exposure::InactivePackageConfirmed
                };
                let Some((score, severity)) =
                    contextual_risk(doc.base_cvss, source_severity, environment, exposure)
                else {
                    continue;
                };

                let title = build_finding_title(
                    &canonical_id,
                    &pkg.key.name,
                    &pkg.version,
                    doc.summary.as_deref(),
                );

                let candidate = CandidateMatch {
                    canonical_id,
                    fingerprint: fingerprint.clone(),
                    title,
                    base_cvss: doc.base_cvss,
                    source_severity,
                    exposure,
                    score,
                    severity,
                };

                match candidates.get_mut(&fingerprint) {
                    Some(existing) => {
                        if candidate.score > existing.score
                            || (candidate.exposure == Exposure::InternalOnly
                                && existing.exposure != Exposure::InternalOnly)
                        {
                            *existing = candidate;
                        }
                    }
                    None => {
                        candidates.insert(fingerprint, candidate);
                    }
                }
            }
        }

        let existing_rows: Vec<ExistingCveFinding> = sqlx::query_as(
            "SELECT id, fingerprint, status, exposure, contextual_risk_score::float8,
                    severity, base_cvss::float8, title
             FROM findings
             WHERE asset_id = $1 AND fingerprint LIKE 'cve:%'
             FOR UPDATE",
        )
        .bind(asset_id)
        .fetch_all(&mut **tx)
        .await?;

        let existing_by_fp: HashMap<String, ExistingCveFinding> = existing_rows
            .into_iter()
            .map(|row| (row.fingerprint.clone(), row))
            .collect();

        let mut created_count = 0usize;
        let mut updated_count = 0usize;
        let mut reopened_count = 0usize;

        for candidate in candidates.values() {
            match existing_by_fp.get(&candidate.fingerprint) {
                None => {
                    let inserted = record(
                        tx,
                        asset_id,
                        NewFinding {
                            title: &candidate.title,
                            fingerprint: &candidate.fingerprint,
                            base_cvss: candidate.base_cvss,
                            source_severity: candidate.source_severity,
                            exposure: candidate.exposure,
                        },
                    )
                    .await?;
                    if inserted.is_some() {
                        created_count += 1;
                    }
                }
                Some(existing) => match existing.status.as_str() {
                    "open" | "in_progress" => {
                        let context_changed = existing.exposure != candidate.exposure.as_str()
                            || (existing.contextual_risk_score - candidate.score).abs() > 1e-6
                            || existing.severity != candidate.severity.as_str()
                            || existing.base_cvss != candidate.base_cvss
                            || existing.title != candidate.title;

                        if context_changed {
                            sqlx::query(
                                "UPDATE findings
                                 SET title = $2,
                                     base_cvss = $3::float8::numeric,
                                     source_severity = $4,
                                     exposure = $5,
                                     contextual_risk_score = $6::float8::numeric,
                                     severity = $7,
                                     last_seen_at = now(),
                                     updated_at = now()
                                 WHERE id = $1",
                            )
                            .bind(existing.id)
                            .bind(&candidate.title)
                            .bind(candidate.base_cvss)
                            .bind(candidate.source_severity.as_str())
                            .bind(candidate.exposure.as_str())
                            .bind(candidate.score)
                            .bind(candidate.severity.as_str())
                            .execute(&mut **tx)
                            .await?;
                        } else {
                            sqlx::query(
                                "UPDATE findings SET last_seen_at = now() WHERE id = $1",
                            )
                            .bind(existing.id)
                            .execute(&mut **tx)
                            .await?;
                        }
                        updated_count += 1;
                    }
                    "resolved" => {
                        sqlx::query(
                            "UPDATE findings
                             SET status = 'open',
                                 reason = NULL,
                                 expires_at = NULL,
                                 title = $2,
                                 base_cvss = $3::float8::numeric,
                                 source_severity = $4,
                                 exposure = $5,
                                 contextual_risk_score = $6::float8::numeric,
                                 severity = $7,
                                 last_seen_at = now(),
                                 updated_at = now()
                             WHERE id = $1",
                        )
                        .bind(existing.id)
                        .bind(&candidate.title)
                        .bind(candidate.base_cvss)
                        .bind(candidate.source_severity.as_str())
                        .bind(candidate.exposure.as_str())
                        .bind(candidate.score)
                        .bind(candidate.severity.as_str())
                        .execute(&mut **tx)
                        .await?;

                        sqlx::query(
                            "INSERT INTO audit_logs (tenant_id, action, target_id, details)
                             VALUES (app_current_tenant_id(), 'finding.status_changed', $1, $2)",
                        )
                        .bind(existing.id)
                        .bind(json!({
                            "actor_id": Value::Null,
                            "old_status": "resolved",
                            "new_status": "open",
                            "reason": "vulnerable_version_detected",
                            "cve_id": candidate.canonical_id,
                        }))
                        .execute(&mut **tx)
                        .await?;
                        reopened_count += 1;
                    }
                    "false_positive" | "accepted_risk" => {
                        sqlx::query("UPDATE findings SET last_seen_at = now() WHERE id = $1")
                            .bind(existing.id)
                            .execute(&mut **tx)
                            .await?;
                        updated_count += 1;
                    }
                    _ => {}
                },
            }
        }

        let mut to_resolve: Vec<(Uuid, String)> = Vec::new();
        for existing in existing_by_fp.values() {
            if matches!(existing.status.as_str(), "open" | "in_progress")
                && !candidates.contains_key(&existing.fingerprint)
            {
                to_resolve.push((existing.id, existing.status.clone()));
            }
        }

        let auto_resolved_count = to_resolve.len();
        if !to_resolve.is_empty() {
            let resolve_ids: Vec<Uuid> = to_resolve.iter().map(|(id, _)| *id).collect();
            sqlx::query(
                "UPDATE findings
                 SET status = 'resolved', updated_at = now()
                 WHERE id = ANY($1::uuid[])",
            )
            .bind(&resolve_ids)
            .execute(&mut **tx)
            .await?;
        }

        let posture_counts: (i64, i64, i64, i64) = sqlx::query_as(
            "SELECT
                count(*) FILTER (WHERE severity = 'critical'),
                count(*) FILTER (WHERE severity = 'high'),
                count(*) FILTER (WHERE severity = 'medium'),
                count(*) FILTER (WHERE severity = 'low')
             FROM findings
             WHERE asset_id = $1 AND status IN ('open', 'in_progress')",
        )
        .bind(asset_id)
        .fetch_one(&mut **tx)
        .await?;

        let clamp_u32 = |v: i64| u32::try_from(v.max(0)).unwrap_or(u32::MAX);
        let score_after = asset_posture_score(
            clamp_u32(posture_counts.0),
            clamp_u32(posture_counts.1),
            clamp_u32(posture_counts.2),
            clamp_u32(posture_counts.3),
        );

        for (finding_id, old_status) in to_resolve {
            sqlx::query(
                "INSERT INTO audit_logs (tenant_id, action, target_id, details)
                 VALUES (app_current_tenant_id(), 'finding.status_changed', $1, $2)",
            )
            .bind(finding_id)
            .bind(json!({
                "actor_id": Value::Null,
                "old_status": old_status,
                "new_status": "resolved",
                "reason": "package_patched_or_removed",
                "asset_posture_score": score_after,
            }))
            .execute(&mut **tx)
            .await?;
        }

        Ok(CveMatchSummary {
            matched_count: candidates.len(),
            created_count,
            updated_count,
            reopened_count,
            auto_resolved_count,
            asset_posture_score: score_after,
        })
    }
}

fn canonical_advisory_id(advisory_id: &str, doc: &AdvisoryDocument) -> String {
    if let Some(cve) = doc.cve_id.as_deref().filter(|id| !id.trim().is_empty()) {
        return cve.trim().to_ascii_uppercase();
    }
    if let Some(cve_alias) = doc
        .aliases
        .iter()
        .find(|alias| alias.trim().to_ascii_uppercase().starts_with("CVE-"))
    {
        return cve_alias.trim().to_ascii_uppercase();
    }
    advisory_id.trim().to_owned()
}

fn parse_severity(raw: Option<&str>, base_cvss: Option<f64>) -> Severity {
    match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("critical") => Severity::Critical,
        Some("high") => Severity::High,
        Some("medium" | "moderate") => Severity::Medium,
        Some("low") => Severity::Low,
        Some("info" | "none") => Severity::Info,
        _ => match base_cvss {
            Some(s) if s >= 9.0 => Severity::Critical,
            Some(s) if s >= 7.0 => Severity::High,
            Some(s) if s >= 4.0 => Severity::Medium,
            Some(s) if s > 0.0 => Severity::Low,
            _ => Severity::Medium,
        },
    }
}

fn build_finding_title(
    canonical_id: &str,
    package_name: &str,
    version: &str,
    summary: Option<&str>,
) -> String {
    let base = format!("{canonical_id} in {package_name} ({version})");
    match summary.map(str::trim).filter(|s| !s.is_empty()) {
        Some(text) => {
            let truncated: String = text.chars().take(160).collect();
            format!("{base}: {truncated}")
        }
        None => base,
    }
}

fn advisory_affects_version(installed_version: &str, doc: &AdvisoryDocument) -> bool {
    if doc
        .affected_versions
        .iter()
        .any(|v| v.trim() == installed_version.trim())
    {
        return true;
    }

    for range in &doc.ranges {
        let has_upper_bound = range.fixed.is_some()
            || range.less_than.is_some()
            || range.last_affected.is_some()
            || range.less_than_or_equal.is_some();
        if !has_upper_bound {
            continue;
        }

        if let Some(intro) = range.introduced.as_deref().filter(|v| *v != "0") {
            if compare_package_versions(installed_version, intro) == Ordering::Less {
                continue;
            }
        }
        if let Some(fixed) = range.fixed.as_deref() {
            if compare_package_versions(installed_version, fixed) != Ordering::Less {
                continue;
            }
        }
        if let Some(lt) = range.less_than.as_deref() {
            if compare_package_versions(installed_version, lt) != Ordering::Less {
                continue;
            }
        }
        if let Some(last_aff) = range.last_affected.as_deref() {
            if compare_package_versions(installed_version, last_aff) == Ordering::Greater {
                continue;
            }
        }
        if let Some(lte) = range.less_than_or_equal.as_deref() {
            if compare_package_versions(installed_version, lte) == Ordering::Greater {
                continue;
            }
        }
        return true;
    }

    false
}

/// Compares Debian/RPM/SemVer package versions using dpkg/EVR comparison rules:
/// - Optional `<epoch>:` prefix compared numerically (defaults to 0).
/// - Optional `-<revision>` split at the final `-` (empty if absent).
/// - Within each part, alternating non-digit and numeric segments; `~` sorts BEFORE
///   everything (including empty string, e.g. `1.0~rc1 < 1.0`).
pub fn compare_package_versions(left: &str, right: &str) -> Ordering {
    let (l_epoch, l_up, l_rev) = split_evr(left.trim());
    let (r_epoch, r_up, r_rev) = split_evr(right.trim());

    match l_epoch.cmp(&r_epoch) {
        Ordering::Equal => {}
        ord => return ord,
    }
    match compare_dpkg_segment(l_up, r_up) {
        Ordering::Equal => {}
        ord => return ord,
    }
    compare_dpkg_segment(l_rev, r_rev)
}

fn split_evr(ver: &str) -> (u64, &str, &str) {
    let (epoch, rest) = match ver.split_once(':') {
        Some((e, r)) if !e.is_empty() && e.bytes().all(|b| b.is_ascii_digit()) => {
            (e.parse::<u64>().unwrap_or(0), r)
        }
        _ => (0, ver),
    };
    match rest.rsplit_once('-') {
        Some((up, rev)) => (epoch, up, rev),
        None => (epoch, rest, ""),
    }
}

fn dpkg_char_rank(b: u8) -> u16 {
    if b == b'~' {
        0
    } else if b.is_ascii_alphabetic() {
        u16::from(b) + 1
    } else {
        u16::from(b) + 256
    }
}

fn compare_dpkg_segment(a: &str, b: &str) -> Ordering {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    let mut i = 0usize;
    let mut j = 0usize;

    while i < ab.len() || j < bb.len() {
        // 1. Compare non-digit prefixes byte by byte using Debian tilde/alpha/punct rank
        while (i < ab.len() && !ab[i].is_ascii_digit())
            || (j < bb.len() && !bb[j].is_ascii_digit())
        {
            let ac = if i < ab.len() && !ab[i].is_ascii_digit() {
                let r = dpkg_char_rank(ab[i]);
                i += 1;
                Some(r)
            } else {
                None
            };
            let bc = if j < bb.len() && !bb[j].is_ascii_digit() {
                let r = dpkg_char_rank(bb[j]);
                j += 1;
                Some(r)
            } else {
                None
            };

            let ord = match (ac, bc) {
                (Some(x), Some(y)) => x.cmp(&y),
                (Some(0), None) => Ordering::Less,    // '~' sorts before end-of-string
                (None, Some(0)) => Ordering::Greater, // end-of-string sorts after '~'
                (Some(_), None) => Ordering::Greater,
                (None, Some(_)) => Ordering::Less,
                (None, None) => Ordering::Equal,
            };
            if ord != Ordering::Equal {
                return ord;
            }
        }

        // 2. Compare numeric runs ignoring leading zeros
        while i < ab.len() && ab[i] == b'0' {
            i += 1;
        }
        while j < bb.len() && bb[j] == b'0' {
            j += 1;
        }
        let i_start = i;
        while i < ab.len() && ab[i].is_ascii_digit() {
            i += 1;
        }
        let j_start = j;
        while j < bb.len() && bb[j].is_ascii_digit() {
            j += 1;
        }
        let a_digits = &ab[i_start..i];
        let b_digits = &bb[j_start..j];
        match a_digits.len().cmp(&b_digits.len()) {
            Ordering::Equal => {}
            ord => return ord,
        }
        match a_digits.cmp(b_digits) {
            Ordering::Equal => {}
            ord => return ord,
        }
    }

    Ordering::Equal
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpkg_and_rpm_version_comparisons_are_accurate() {
        assert_eq!(
            compare_package_versions("1:9.6p1-3ubuntu13.3", "1:9.6p1-3ubuntu13.4"),
            Ordering::Less
        );
        assert_eq!(
            compare_package_versions("9.8p1-1", "1:9.6p1-3ubuntu13.3"),
            Ordering::Less
        );
        assert_eq!(
            compare_package_versions("1.0~rc1", "1.0"),
            Ordering::Less
        );
        assert_eq!(
            compare_package_versions("3.0.2-0ubuntu1.15", "3.0.2-0ubuntu1.15"),
            Ordering::Equal
        );
        assert_eq!(
            compare_package_versions("1.24.0-2.el9", "1.24.0-1.el9"),
            Ordering::Greater
        );
    }

    #[test]
    fn advisory_range_matching_respects_fixed_and_last_affected() {
        let doc = AdvisoryDocument {
            cve_id: Some("CVE-2024-6387".into()),
            aliases: vec![],
            summary: Some("OpenSSH regreSSHion".into()),
            base_cvss: Some(8.1),
            severity: Some("high".into()),
            ranges: vec![AdvisoryRange {
                introduced: Some("1:8.5p1".into()),
                fixed: Some("1:9.6p1-3ubuntu13.4".into()),
                ..Default::default()
            }],
            affected_versions: vec![],
        };
        assert!(advisory_affects_version("1:9.6p1-3ubuntu13.3", &doc));
        assert!(!advisory_affects_version("1:9.6p1-3ubuntu13.4", &doc));
        assert!(!advisory_affects_version("1:8.2p1-4ubuntu0.11", &doc));
    }
}
