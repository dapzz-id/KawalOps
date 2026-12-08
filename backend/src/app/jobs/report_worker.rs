use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tracing::{info, warn};
use uuid::Uuid;

use crate::app::{
    http::middleware::tenant_rls::begin_tenant_rls_transaction,
    jobs::worker::JobQueueWorker,
    services::{
        compliance_mapper_service::{
            ComplianceFindingInput, ComplianceFramework, ComplianceMapperService,
            ComplianceRemediationInput, ComplianceSnapshotInput,
        },
        finding_risk::{asset_posture_score, weighted_posture, Environment},
        pdf_report_generator_service::PdfReportGeneratorService,
        r2_presign_service::R2ObjectClient,
        secret_redaction_service::SecretRedactionService,
    },
};

#[derive(Clone)]
pub struct ReportWorkerDeps {
    pub pool: PgPool,
    pub worker_id: String,
    pub r2_object_client: Arc<dyn R2ObjectClient>,
}

#[derive(Debug, sqlx::FromRow)]
struct ClaimedReportJob {
    id: Uuid,
    payload: Value,
    attempts: i32,
    max_attempts: i32,
}

#[derive(Debug, sqlx::FromRow)]
struct ReportRowMeta {
    id: Uuid,
    framework: String,
    title: String,
    plan_code_snapshot: String,
    retention_days: i32,
    expires_at: DateTime<Utc>,
    created_by_user_id: Uuid,
}

#[derive(Debug, sqlx::FromRow)]
struct TenantInfoRow {
    name: String,
    slug: String,
}

#[derive(Debug, sqlx::FromRow)]
struct AssetPostureCountRow {
    asset_type: String,
    environment: String,
    status: Option<String>,
    verification_status: Option<String>,
    critical: i64,
    high: i64,
    medium: i64,
    low: i64,
}

#[derive(Debug, sqlx::FromRow)]
struct SnapshotFindingRow {
    id: Uuid,
    asset_name: String,
    asset_identifier: String,
    asset_type: String,
    title: String,
    fingerprint: String,
    severity: String,
    exposure: String,
    status: String,
    contextual_risk_score: f64,
    reason: Option<String>,
}

#[derive(Debug, sqlx::FromRow)]
struct SnapshotRemediationRow {
    playbook_id: String,
    status: String,
    rollback_performed: bool,
    before_state: Option<String>,
    after_state: Option<String>,
    completed_at: Option<DateTime<Utc>>,
}

pub struct ReportWorker;

impl ReportWorker {
    /// Polls stale `compliance_pdf.generate` leases and executes at most one queued report job
    /// inside strict PostgreSQL 16 tenant RLS transactions.
    pub async fn tick(deps: &ReportWorkerDeps) -> Result<Option<Uuid>, sqlx::Error> {
        let reaped: Vec<(Uuid, Option<Uuid>, Option<Uuid>)> =
            sqlx::query_as("SELECT job_id, tenant_id, report_id FROM reap_stale_report_jobs($1)")
                .bind(300_i32)
                .fetch_all(&deps.pool)
                .await?;
        for (job_id, _, report_id) in reaped {
            warn!(job_id = %job_id, report_id = ?report_id, "Reaped stale timed-out compliance report job");
        }

        let next: Option<(Uuid, Uuid)> =
            sqlx::query_as("SELECT job_id, tenant_id FROM peek_next_report_job()")
                .fetch_optional(&deps.pool)
                .await?;
        let Some((job_id, tenant_id)) = next else {
            return Ok(None);
        };

        Self::execute_job_by_id(deps, tenant_id, job_id).await
    }

    pub async fn execute_job_by_id(
        deps: &ReportWorkerDeps,
        tenant_id: Uuid,
        job_id: Uuid,
    ) -> Result<Option<Uuid>, sqlx::Error> {
        let mut claim_tx = begin_tenant_rls_transaction(&deps.pool, tenant_id).await?;
        let claimed: Option<ClaimedReportJob> = sqlx::query_as(
            "UPDATE jobs
             SET status = 'running',
                 attempts = attempts + 1,
                 locked_at = now(),
                 locked_by = $2,
                 updated_at = now()
             WHERE id = $1
               AND job_type = 'compliance_pdf.generate'
               AND status = 'pending'
               AND attempts < max_attempts
             RETURNING id, payload, attempts, max_attempts",
        )
        .bind(job_id)
        .bind(&deps.worker_id)
        .fetch_optional(&mut *claim_tx)
        .await?;

        let Some(job) = claimed else {
            claim_tx.commit().await?;
            return Ok(None);
        };

        let report_id = job
            .payload
            .get("report_id")
            .and_then(|v| v.as_str())
            .and_then(|s| Uuid::parse_str(s).ok());

        let Some(report_id) = report_id else {
            let mut fail_tx = claim_tx;
            mark_report_job_failed(
                &mut fail_tx,
                &job,
                None,
                tenant_id,
                None,
                "Missing valid report_id in job payload",
                true,
            )
            .await?;
            fail_tx.commit().await?;
            return Ok(Some(job.id));
        };

        let report_meta: Option<ReportRowMeta> = sqlx::query_as(
            "UPDATE compliance_reports
             SET status = 'rendering',
                 updated_at = now()
             WHERE id = $1
               AND status IN ('pending', 'rendering')
             RETURNING id, framework, title, plan_code_snapshot, retention_days, expires_at, created_by_user_id",
        )
        .bind(report_id)
        .fetch_optional(&mut *claim_tx)
        .await?;

        let Some(report_meta) = report_meta else {
            sqlx::query(
                "UPDATE jobs SET status = 'completed', locked_at = NULL, locked_by = NULL, updated_at = now() WHERE id = $1",
            )
            .bind(job.id)
            .execute(&mut *claim_tx)
            .await?;
            claim_tx.commit().await?;
            return Ok(Some(job.id));
        };
        claim_tx.commit().await?;

        let outcome = render_and_upload(deps, tenant_id, &report_meta).await;

        let mut finish_tx = begin_tenant_rls_transaction(&deps.pool, tenant_id).await?;
        match outcome {
            Ok((compiled_summary, compiled_mappings, object_key, file_size_bytes, sha256_digest)) => {
                sqlx::query(
                    "UPDATE compliance_reports
                     SET status = 'ready',
                         object_key = $2,
                         file_size_bytes = $3,
                         sha256_digest = $4,
                         summary_metrics = $5,
                         control_mappings = $6,
                         last_error = NULL,
                         generated_at = now(),
                         updated_at = now()
                     WHERE id = $1",
                )
                .bind(report_meta.id)
                .bind(&object_key)
                .bind(file_size_bytes)
                .bind(&sha256_digest)
                .bind(compiled_summary)
                .bind(compiled_mappings)
                .execute(&mut *finish_tx)
                .await?;

                sqlx::query(
                    "UPDATE jobs
                     SET status = 'completed',
                         locked_at = NULL,
                         locked_by = NULL,
                         last_error = NULL,
                         updated_at = now()
                     WHERE id = $1",
                )
                .bind(job.id)
                .execute(&mut *finish_tx)
                .await?;

                sqlx::query(
                    "INSERT INTO audit_logs (tenant_id, actor_user_id, action, target_id, details)
                     VALUES ($1, $2, 'report.generated', $3, $4)",
                )
                .bind(tenant_id)
                .bind(report_meta.created_by_user_id)
                .bind(report_meta.id)
                .bind(json!({
                    "framework": report_meta.framework,
                    "object_key": object_key,
                    "file_size_bytes": file_size_bytes,
                    "sha256_digest": sha256_digest,
                }))
                .execute(&mut *finish_tx)
                .await?;

                info!(
                    tenant_id = %tenant_id,
                    report_id = %report_meta.id,
                    framework = %report_meta.framework,
                    bytes = file_size_bytes,
                    "Compliance PDF generated and uploaded cleanly to Cloudflare R2"
                );
            }
            Err(err_msg) => {
                let terminal = job.attempts >= job.max_attempts;
                mark_report_job_failed(
                    &mut finish_tx,
                    &job,
                    Some(report_meta.id),
                    tenant_id,
                    Some(report_meta.created_by_user_id),
                    &err_msg,
                    terminal,
                )
                .await?;
            }
        }
        finish_tx.commit().await?;

        Ok(Some(job.id))
    }
}

async fn render_and_upload(
    deps: &ReportWorkerDeps,
    tenant_id: Uuid,
    report_meta: &ReportRowMeta,
) -> Result<(Value, Value, String, i64, String), String> {
    let Some(framework) = ComplianceFramework::parse(&report_meta.framework) else {
        return Err(format!("Unsupported compliance framework `{}`", report_meta.framework));
    };

    // Snapshot DB data inside a brief RLS read transaction, then release DB connection BEFORE R2 network I/O.
    let mut read_tx = begin_tenant_rls_transaction(&deps.pool, tenant_id)
        .await
        .map_err(|e| e.to_string())?;

    let tenant_info = sqlx::query_as::<_, TenantInfoRow>(
        "SELECT name, slug FROM tenants WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .fetch_one(&mut *read_tx)
    .await
    .map_err(|e| e.to_string())?;

    let asset_rows = sqlx::query_as::<_, AssetPostureCountRow>(
        "SELECT
            a.asset_type,
            a.environment,
            a.status,
            a.verification_status,
            count(*) FILTER (WHERE f.severity = 'critical') AS critical,
            count(*) FILTER (WHERE f.severity = 'high') AS high,
            count(*) FILTER (WHERE f.severity = 'medium') AS medium,
            count(*) FILTER (WHERE f.severity = 'low') AS low
         FROM assets a
         LEFT JOIN findings f
           ON (a.tenant_id, a.id) = (f.tenant_id, f.asset_id)
          AND f.status IN ('open', 'in_progress')
         WHERE a.status IS DISTINCT FROM 'revoked'
         GROUP BY a.tenant_id, a.id",
    )
    .fetch_all(&mut *read_tx)
    .await
    .map_err(|e| e.to_string())?;

    let mut active_servers = 0i64;
    let mut offline_servers = 0i64;
    let mut verified_domains = 0i64;
    let mut verified_apis = 0i64;
    let mut mobile_apps = 0i64;
    let mut scores = Vec::with_capacity(asset_rows.len());

    for row in asset_rows {
        match (
            row.asset_type.as_str(),
            row.status.as_deref(),
            row.verification_status.as_deref(),
        ) {
            ("server", Some("active"), _) => active_servers += 1,
            ("server", Some("offline"), _) => offline_servers += 1,
            ("domain", _, Some("verified")) => verified_domains += 1,
            ("api_endpoint", _, Some("verified")) => verified_apis += 1,
            ("mobile_app", _, _) => mobile_apps += 1,
            _ => {}
        }

        let is_counted = matches!(row.status.as_deref(), Some("active" | "offline"))
            || row.verification_status.as_deref() == Some("verified")
            || row.asset_type == "mobile_app";
        if is_counted {
            if let Some(env) = Environment::from_database(&row.environment) {
                let limited = |c: i64| u32::try_from(c).unwrap_or(u32::MAX);
                scores.push((
                    env,
                    asset_posture_score(
                        limited(row.critical),
                        limited(row.high),
                        limited(row.medium),
                        limited(row.low),
                    ),
                ));
            }
        }
    }
    let (posture_score, _) = weighted_posture(scores);

    let external_scans_completed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM external_scan_runs WHERE status = 'completed'",
    )
    .fetch_one(&mut *read_tx)
    .await
    .map_err(|e| e.to_string())?;

    let mobile_scans_completed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM mobile_static_scans WHERE status = 'completed'",
    )
    .fetch_one(&mut *read_tx)
    .await
    .map_err(|e| e.to_string())?;

    let findings = sqlx::query_as::<_, SnapshotFindingRow>(
        "SELECT
            f.id,
            a.name AS asset_name,
            a.identifier AS asset_identifier,
            a.asset_type,
            f.title,
            f.fingerprint,
            f.severity,
            f.exposure,
            f.status,
            f.contextual_risk_score::float8 AS contextual_risk_score,
            f.reason
         FROM findings f
         JOIN assets a ON (a.tenant_id, a.id) = (f.tenant_id, f.asset_id)
         ORDER BY
            CASE WHEN f.status IN ('open', 'in_progress') THEN 0 ELSE 1 END ASC,
            f.contextual_risk_score DESC,
            f.created_at DESC
         LIMIT 200",
    )
    .fetch_all(&mut *read_tx)
    .await
    .map_err(|e| e.to_string())?;

    let remediations = sqlx::query_as::<_, SnapshotRemediationRow>(
        "SELECT
            playbook_id,
            status,
            rollback_performed,
            before_state,
            after_state,
            completed_at
         FROM remediation_jobs
         ORDER BY created_at DESC
         LIMIT 50",
    )
    .fetch_all(&mut *read_tx)
    .await
    .map_err(|e| e.to_string())?;

    read_tx.commit().await.map_err(|e| e.to_string())?;

    let now = Utc::now();
    let compiled = ComplianceMapperService::compile(ComplianceSnapshotInput {
        tenant_id,
        tenant_name: tenant_info.name,
        tenant_slug: tenant_info.slug,
        report_id: report_meta.id,
        title: report_meta.title.clone(),
        framework,
        plan_code: report_meta.plan_code_snapshot.clone(),
        retention_days: report_meta.retention_days,
        generated_at: now,
        expires_at: report_meta.expires_at,
        active_servers,
        offline_servers,
        verified_domains,
        verified_apis,
        mobile_apps,
        posture_score,
        external_scans_completed,
        mobile_scans_completed,
        findings: findings
            .into_iter()
            .map(|f| ComplianceFindingInput {
                id: f.id,
                asset_name: f.asset_name,
                asset_identifier: f.asset_identifier,
                asset_type: f.asset_type,
                title: f.title,
                fingerprint: f.fingerprint,
                severity: f.severity,
                exposure: f.exposure,
                status: f.status,
                contextual_risk_score: f.contextual_risk_score,
                reason: f.reason,
            })
            .collect(),
        remediations: remediations
            .into_iter()
            .map(|r| ComplianceRemediationInput {
                playbook_id: r.playbook_id,
                status: r.status,
                rollback_performed: r.rollback_performed,
                before_state: r.before_state,
                after_state: r.after_state,
                completed_at: r.completed_at,
            })
            .collect(),
    });

    let pdf_bytes = PdfReportGeneratorService::render_pdf(&compiled);
    let size_bytes = i64::try_from(pdf_bytes.len()).map_err(|_| "PDF exceeds i64 size".to_string())?;
    let sha256_hex = hex_lower(&Sha256::digest(&pdf_bytes));
    let object_key = format!("{tenant_id}/reports/{}.pdf", report_meta.id);

    deps.r2_object_client
        .put_object_bytes(tenant_id, &object_key, "application/pdf", pdf_bytes)
        .await?;

    let summary_json = serde_json::to_value(&compiled.summary).map_err(|e| e.to_string())?;
    let mappings_json =
        serde_json::to_value(&compiled.control_mappings).map_err(|e| e.to_string())?;

    Ok((summary_json, mappings_json, object_key, size_bytes, sha256_hex))
}

async fn mark_report_job_failed(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    job: &ClaimedReportJob,
    report_id: Option<Uuid>,
    tenant_id: Uuid,
    actor_user_id: Option<Uuid>,
    raw_error: &str,
    terminal: bool,
) -> Result<(), sqlx::Error> {
    let scrubbed = SecretRedactionService::redact(raw_error);
    let err_short: String = scrubbed.chars().take(500).collect();

    if terminal {
        sqlx::query(
            "UPDATE jobs
             SET status = 'failed',
                 last_error = $2,
                 locked_at = NULL,
                 locked_by = NULL,
                 updated_at = now()
             WHERE id = $1",
        )
        .bind(job.id)
        .bind(&err_short)
        .execute(&mut **tx)
        .await?;

        if let Some(rid) = report_id {
            sqlx::query(
                "UPDATE compliance_reports
                 SET status = 'failed',
                     last_error = $2,
                     updated_at = now()
                 WHERE id = $1",
            )
            .bind(rid)
            .bind(&err_short)
            .execute(&mut **tx)
            .await?;

            sqlx::query(
                "INSERT INTO audit_logs (tenant_id, actor_user_id, action, target_id, details)
                 VALUES ($1, $2, 'report.failed', $3, $4)",
            )
            .bind(tenant_id)
            .bind(actor_user_id)
            .bind(rid)
            .bind(json!({ "error": err_short }))
            .execute(&mut **tx)
            .await?;
        }
    } else {
        let backoff = JobQueueWorker::compute_backoff_seconds(job.attempts);
        sqlx::query(
            "UPDATE jobs
             SET status = 'pending',
                 available_at = now() + make_interval(secs => $2::float8),
                 last_error = $3,
                 locked_at = NULL,
                 locked_by = NULL,
                 updated_at = now()
             WHERE id = $1",
        )
        .bind(job.id)
        .bind(backoff as f64)
        .bind(&err_short)
        .execute(&mut **tx)
        .await?;

        if let Some(rid) = report_id {
            sqlx::query(
                "UPDATE compliance_reports
                 SET status = 'pending',
                     last_error = $2,
                     updated_at = now()
                 WHERE id = $1",
            )
            .bind(rid)
            .bind(&err_short)
            .execute(&mut **tx)
            .await?;
        }
    }
    Ok(())
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}
