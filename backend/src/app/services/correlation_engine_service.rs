use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::app::{
    models::finding::{record, NewFinding},
    services::{
        external_scanner_service::ExternalFindingCandidate,
        finding_risk::{asset_posture_score, contextual_risk, Environment, Exposure},
        ownership_verification_service::OwnershipVerificationService,
    },
};

#[derive(Debug, Clone, Deserialize)]
struct SnapshotPackageKey {
    name: String,
}

#[derive(Debug, Clone, Deserialize)]
struct SnapshotPackage {
    key: SnapshotPackageKey,
    #[serde(default)]
    active: bool,
}

#[derive(Debug, sqlx::FromRow)]
struct ActiveAgentSbomRow {
    agent_id: Uuid,
    server_identifier: String,
    server_name: String,
    packages: sqlx::types::Json<Vec<SnapshotPackage>>,
}

#[derive(Debug, sqlx::FromRow)]
struct ExistingFindingRow {
    id: Uuid,
    fingerprint: String,
    status: String,
    exposure: String,
    contextual_risk_score: f64,
    severity: String,
    base_cvss: Option<f64>,
    title: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CorrelationSummary {
    pub total_candidates: usize,
    pub created_count: usize,
    pub updated_count: usize,
    pub reopened_count: usize,
    pub correlated_findings: usize,
    pub active_agent_matches: Vec<String>,
    pub asset_posture_score: u32,
}

/// Cross-correlates external scan findings (`domain` / `api_endpoint`) with active
/// tenant Server Agents (`server_agents` + `sbom_snapshots`), boosting exposure to
/// `public_and_active_confirmed` when confirmed running on the server, and deduplicates
/// findings strictly on `(tenant_id, asset_id, fingerprint)`.
pub struct CorrelationEngineService;

impl CorrelationEngineService {
    pub async fn correlate_and_persist(
        tx: &mut Transaction<'_, Postgres>,
        asset_id: Uuid,
        target_identifier: &str,
        pinned_ip: Option<&str>,
        candidates: &[ExternalFindingCandidate],
    ) -> Result<CorrelationSummary, sqlx::Error> {
        let env_raw: String =
            sqlx::query_scalar("SELECT environment FROM assets WHERE id = $1 FOR SHARE")
                .bind(asset_id)
                .fetch_one(&mut **tx)
                .await?;
        let environment = Environment::from_database(&env_raw)
            .ok_or_else(|| sqlx::Error::Protocol("Invalid asset environment".to_owned()))?;

        // Load active (non-revoked) Server Agent SBOM snapshots within the current tenant RLS context
        let agent_rows: Vec<ActiveAgentSbomRow> = sqlx::query_as(
            "SELECT
                sa.id AS agent_id,
                a.identifier AS server_identifier,
                a.name AS server_name,
                ss.packages
             FROM server_agents sa
             JOIN assets a ON (a.tenant_id, a.id) = (sa.tenant_id, sa.asset_id)
             JOIN sbom_snapshots ss ON (ss.tenant_id, ss.agent_id) = (sa.tenant_id, sa.id)
             WHERE sa.revoked_at IS NULL
               AND a.status IS DISTINCT FROM 'revoked'",
        )
        .fetch_all(&mut **tx)
        .await?;

        let target_host = OwnershipVerificationService::parse_target_endpoint(target_identifier)
            .map(|(_, h, _)| h)
            .unwrap_or_else(|_| target_identifier.trim().to_ascii_lowercase());

        // Prefer agents matching host/IP if multiple agents exist; fall back to all active tenant agents
        // for reverse-proxy / LB architectures serving tenant external domains.
        let direct_matches: Vec<&ActiveAgentSbomRow> = agent_rows
            .iter()
            .filter(|row| {
                let id_l = row.server_identifier.trim().to_ascii_lowercase();
                id_l == target_host
                    || pinned_ip.is_some_and(|ip| id_l == ip)
                    || id_l.contains(&target_host)
            })
            .collect();

        let relevant_agents: Vec<&ActiveAgentSbomRow> = if direct_matches.is_empty() {
            agent_rows.iter().collect()
        } else {
            direct_matches
        };

        let mut active_packages: HashSet<String> = HashSet::new();
        let mut inactive_only_packages: HashSet<String> = HashSet::new();
        let mut active_agent_matches = HashSet::new();

        for row in &relevant_agents {
            for pkg in &row.packages.0 {
                let pkg_name = pkg.key.name.trim().to_ascii_lowercase();
                if pkg_name.is_empty() {
                    continue;
                }
                if pkg.active {
                    active_packages.insert(pkg_name.clone());
                    inactive_only_packages.remove(&pkg_name);
                } else if !active_packages.contains(&pkg_name) {
                    inactive_only_packages.insert(pkg_name);
                }
            }
        }

        // Deduplicate candidates within this scan batch by fingerprint before DB upsert
        let mut deduped: HashMap<&str, &ExternalFindingCandidate> = HashMap::new();
        for c in candidates {
            deduped.entry(c.fingerprint.as_str()).or_insert(c);
        }

        let existing_rows: Vec<ExistingFindingRow> = sqlx::query_as(
            "SELECT id, fingerprint, status, exposure, contextual_risk_score::float8,
                    severity, base_cvss::float8, title
             FROM findings
             WHERE asset_id = $1
             FOR UPDATE",
        )
        .bind(asset_id)
        .fetch_all(&mut **tx)
        .await?;

        let existing_by_fp: HashMap<String, ExistingFindingRow> = existing_rows
            .into_iter()
            .map(|r| (r.fingerprint.clone(), r))
            .collect();

        let mut created_count = 0usize;
        let mut updated_count = 0usize;
        let mut reopened_count = 0usize;
        let mut correlated_findings = 0usize;

        for candidate in deduped.values() {
            let (exposure, correlated_service) = classify_exposure(
                candidate,
                &active_packages,
                &inactive_only_packages,
            );
            if let Some(svc) = correlated_service {
                correlated_findings += 1;
                for row in &relevant_agents {
                    if row.packages.0.iter().any(|p| {
                        p.active && service_matches_package(&svc, &p.key.name.to_ascii_lowercase())
                    }) {
                        active_agent_matches.insert(format!(
                            "{}:{} ({})",
                            row.server_name, svc, row.agent_id
                        ));
                    }
                }
            }

            let Some((score, severity)) = contextual_risk(
                candidate.base_cvss,
                candidate.source_severity,
                environment,
                exposure,
            ) else {
                continue;
            };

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
                            exposure,
                        },
                    )
                    .await?;
                    if inserted.is_some() {
                        created_count += 1;
                    }
                }
                Some(existing) => match existing.status.as_str() {
                    "open" | "in_progress" => {
                        let changed = existing.exposure != exposure.as_str()
                            || (existing.contextual_risk_score - score).abs() > 1e-6
                            || existing.severity != severity.as_str()
                            || existing.base_cvss != candidate.base_cvss
                            || existing.title != candidate.title;
                        if changed {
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
                            .bind(exposure.as_str())
                            .bind(score)
                            .bind(severity.as_str())
                            .execute(&mut **tx)
                            .await?;
                        } else {
                            sqlx::query("UPDATE findings SET last_seen_at = now() WHERE id = $1")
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
                        .bind(exposure.as_str())
                        .bind(score)
                        .bind(severity.as_str())
                        .execute(&mut **tx)
                        .await?;

                        sqlx::query(
                            "INSERT INTO audit_logs (tenant_id, action, target_id, details)
                             VALUES (app_current_tenant_id(), 'finding.status_changed', $1, $2)",
                        )
                        .bind(existing.id)
                        .bind(json!({
                            "old_status": "resolved",
                            "new_status": "open",
                            "reason": "external_scan_reopened",
                            "fingerprint": candidate.fingerprint,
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

        let asset_score = asset_posture_score(
            posture_counts.0.max(0) as u32,
            posture_counts.1.max(0) as u32,
            posture_counts.2.max(0) as u32,
            posture_counts.3.max(0) as u32,
        );

        let mut agent_list: Vec<String> = active_agent_matches.into_iter().collect();
        agent_list.sort();

        Ok(CorrelationSummary {
            total_candidates: deduped.len(),
            created_count,
            updated_count,
            reopened_count,
            correlated_findings,
            active_agent_matches: agent_list,
            asset_posture_score: asset_score,
        })
    }
}

fn classify_exposure(
    candidate: &ExternalFindingCandidate,
    active_packages: &HashSet<String>,
    inactive_only_packages: &HashSet<String>,
) -> (Exposure, Option<String>) {
    if let Some(ref svc) = candidate.matched_service {
        let svc_lower = svc.trim().to_ascii_lowercase();
        if !svc_lower.is_empty() {
            if active_packages
                .iter()
                .any(|pkg| service_matches_package(&svc_lower, pkg))
            {
                return (Exposure::PublicAndActiveConfirmed, Some(svc_lower));
            }
            if candidate.matched_port.is_none()
                && inactive_only_packages
                    .iter()
                    .any(|pkg| service_matches_package(&svc_lower, pkg))
            {
                return (Exposure::InactivePackageConfirmed, Some(svc_lower));
            }
        }
    }
    (Exposure::PublicExposed, None)
}

fn service_matches_package(service: &str, package_name: &str) -> bool {
    package_name == service
        || package_name.starts_with(&format!("{service}-"))
        || package_name.starts_with(&format!("{service}."))
        || (service == "postgresql" && package_name.starts_with("postgres"))
        || (service == "postgres" && package_name.starts_with("postgresql"))
        || (service == "openssh" && package_name.contains("openssh"))
        || (service == "openssl" && package_name.starts_with("libssl"))
        || (service == "redis" && package_name.starts_with("redis"))
}
