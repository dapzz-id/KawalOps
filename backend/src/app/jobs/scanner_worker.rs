use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Transaction};
use tracing::{info, warn};
use uuid::Uuid;

use crate::app::{
    http::middleware::tenant_rls::begin_tenant_rls_transaction,
    http::requests::presign_request::R2DownloadPresignRequest,
    models::finding::{record, NewFinding},
    services::{
        api_dast_service::{ApiDastService, R2SchemaFetcher},
        correlation_engine_service::CorrelationEngineService,
        external_scanner_service::{
            ExternalFindingCandidate, ExternalScannerService, NetworkTlsProbe,
        },
        finding_risk::{contextual_risk, Environment, Exposure},
        mfa_service::MfaService,
        mobile_archive_guard::{EphemeralScanWorkdir, MobilePlatform},
        mobile_static_analyzer_service::{MobileFindingCandidate, MobileStaticAnalyzerService},
        ownership_verification_service::OwnershipVerificationService,
        r2_presign_service::{R2ObjectClient, R2PresignService, MAX_MOBILE_UPLOAD_BYTES},
        secret_redaction_service::SecretRedactionService,
        ssrf_guard_service::{DnsResolver, HttpScannerFetcher, SsrfGuardService},
    },
};

#[derive(Clone)]
pub struct ScannerWorkerDeps {
    pub pool: PgPool,
    pub worker_id: String,
    pub r2_presign: Arc<R2PresignService>,
    pub r2_object_client: Arc<dyn R2ObjectClient>,
    pub r2_schema_fetcher: Arc<dyn R2SchemaFetcher>,
    pub dns_resolver: Arc<dyn DnsResolver>,
    pub http_fetcher: Arc<dyn HttpScannerFetcher>,
    pub network_probe: Arc<dyn NetworkTlsProbe>,
    pub mfa: Option<MfaService>,
    pub default_timeout_seconds: u64,
    pub use_systemd_run: bool,
    pub systemd_run_script: String,
}

#[derive(Debug, sqlx::FromRow)]
struct ClaimedScannerJob {
    id: Uuid,
    job_type: String,
    payload: Value,
    attempts: i32,
    max_attempts: i32,
}

#[derive(Debug, sqlx::FromRow)]
struct MobileScanRow {
    asset_id: Uuid,
    platform: String,
    object_key: String,
    sha256_digest: Option<String>,
}

#[derive(Debug, sqlx::FromRow)]
struct AssetScanTarget {
    identifier: String,
    environment: String,
}

#[derive(Debug, sqlx::FromRow)]
struct ApiSchemaRow {
    schema_type: String,
    object_key: String,
    sha256_digest: String,
    encrypted_auth_headers: Option<Vec<u8>>,
}

pub struct ScannerWorker;

impl ScannerWorker {
    /// Periodic scheduler tick enforcing `concurrency = 1` across tenants on the 4 GB VPS.
    pub async fn tick(deps: &ScannerWorkerDeps) -> Result<Option<Uuid>, sqlx::Error> {
        let stale_after_secs = (deps.default_timeout_seconds as i32).saturating_add(60).max(120);
        let reaped: Vec<(Uuid, Option<Uuid>, Option<Uuid>)> =
            sqlx::query_as("SELECT job_id, tenant_id, scan_run_id FROM reap_stale_scanner_jobs($1)")
                .bind(stale_after_secs)
                .fetch_all(&deps.pool)
                .await?;
        for (job_id, _, run_id) in reaped {
            warn!(job_id = %job_id, scan_run_id = ?run_id, "Reaped stale timed-out scanner job");
        }

        let next: Option<(Uuid, Uuid)> =
            sqlx::query_as("SELECT job_id, tenant_id FROM peek_next_scanner_job()")
                .fetch_optional(&deps.pool)
                .await?;
        let Some((job_id, tenant_id)) = next else {
            return Ok(None);
        };

        if deps.use_systemd_run {
            let script = deps.systemd_run_script.clone();
            let jid = job_id.to_string();
            let tid = tenant_id.to_string();
            let status = tokio::task::spawn_blocking(move || {
                std::process::Command::new("bash")
                    .arg(&script)
                    .arg("--run-scanner-job")
                    .arg(&jid)
                    .arg("--tenant-id")
                    .arg(&tid)
                    .status()
            })
            .await;

            return match status {
                Ok(Ok(exit)) if exit.success() => Ok(Some(job_id)),
                Ok(Ok(exit)) => {
                    warn!(job_id = %job_id, code = ?exit.code(), "Ephemeral systemd-run scanner exited non-zero");
                    Ok(Some(job_id))
                }
                Ok(Err(err)) => {
                    warn!(job_id = %job_id, error = %err, "Failed spawning systemd-run scanner wrapper");
                    Ok(None)
                }
                Err(err) => {
                    warn!(job_id = %job_id, error = %err, "Join error invoking systemd-run scanner");
                    Ok(None)
                }
            };
        }

        Self::execute_job_by_id(deps, tenant_id, job_id).await
    }

    /// Executes one queued scanner job inside strict tenant RLS transactions (with network/TLS
    /// probes executed *outside* any active DB transaction to avoid locking or holding connections).
    pub async fn execute_job_by_id(
        deps: &ScannerWorkerDeps,
        tenant_id: Uuid,
        job_id: Uuid,
    ) -> Result<Option<Uuid>, sqlx::Error> {
        let mut claim_tx = begin_tenant_rls_transaction(&deps.pool, tenant_id).await?;
        let claimed: Result<Option<ClaimedScannerJob>, sqlx::Error> = sqlx::query_as(
            "UPDATE jobs
             SET status = 'running',
                 attempts = attempts + 1,
                 locked_at = now(),
                 locked_by = $2,
                 updated_at = now()
             WHERE id = $1
               AND queue_name = 'scanner'
               AND status = 'pending'
               AND attempts < max_attempts
             RETURNING id, job_type, payload, attempts, max_attempts",
        )
        .bind(job_id)
        .bind(&deps.worker_id)
        .fetch_optional(&mut *claim_tx)
        .await;

        let claimed = match claimed {
            Ok(Some(job)) => job,
            Ok(None) => {
                claim_tx.rollback().await?;
                return Ok(None);
            }
            Err(err) => {
                // `idx_jobs_single_active_scanner` guarantees `concurrency = 1` if racing
                if err
                    .as_database_error()
                    .is_some_and(|d| d.code().as_deref() == Some("23505"))
                {
                    claim_tx.rollback().await?;
                    return Ok(None);
                }
                return Err(err);
            }
        };

        if claimed.job_type == "mobile_static_scan" {
            return Self::execute_mobile_static_scan(deps, tenant_id, claim_tx, claimed).await;
        }

        let Some(scan_run_id) = claimed
            .payload
            .get("scan_run_id")
            .and_then(|v| v.as_str())
            .and_then(|s| Uuid::parse_str(s).ok())
        else {
            Self::fail_job_tx(&mut claim_tx, claimed.id, None, "missing_scan_run_id").await?;
            claim_tx.commit().await?;
            return Ok(Some(claimed.id));
        };

        let Some(asset_id) = claimed
            .payload
            .get("asset_id")
            .and_then(|v| v.as_str())
            .and_then(|s| Uuid::parse_str(s).ok())
        else {
            Self::fail_job_tx(
                &mut claim_tx,
                claimed.id,
                Some(scan_run_id),
                "missing_asset_id",
            )
            .await?;
            claim_tx.commit().await?;
            return Ok(Some(claimed.id));
        };

        let schema_id = claimed
            .payload
            .get("schema_id")
            .and_then(|v| v.as_str())
            .and_then(|s| Uuid::parse_str(s).ok());
        let scan_scope = claimed
            .payload
            .get("scan_scope")
            .and_then(|v| v.as_str())
            .unwrap_or("full")
            .to_string();
        let timeout_secs = claimed
            .payload
            .get("timeout_seconds")
            .and_then(|v| v.as_u64())
            .unwrap_or(deps.default_timeout_seconds)
            .clamp(30, 1800);

        // Stage 1: Verifying
        sqlx::query(
            "UPDATE external_scan_runs
             SET status = 'running',
                 stage = 'verifying',
                 progress_percent = 10,
                 started_at = COALESCE(started_at, now()),
                 updated_at = now()
             WHERE id = $1",
        )
        .bind(scan_run_id)
        .execute(&mut *claim_tx)
        .await?;

        let target: Option<AssetScanTarget> = sqlx::query_as(
            "SELECT identifier, environment
             FROM assets
             WHERE id = $1 AND status IS DISTINCT FROM 'revoked'
             FOR SHARE",
        )
        .bind(asset_id)
        .fetch_optional(&mut *claim_tx)
        .await?;

        let Some(target) = target else {
            Self::fail_job_tx(&mut claim_tx, claimed.id, Some(scan_run_id), "asset_not_found")
                .await?;
            claim_tx.commit().await?;
            return Ok(Some(claimed.id));
        };

        if !crate::app::http::controllers::server_domain_proof_controller::eligible_for_scan(
                &mut claim_tx, asset_id, &target.identifier, deps.http_fetcher.as_ref(), deps.dns_resolver.as_ref(),
            ).await? {
            sqlx::query(
                "INSERT INTO audit_logs (tenant_id, action, target_id, details)
                 VALUES (app_current_tenant_id(), 'external_scan.blocked_unverified', $1, $2)",
            )
            .bind(asset_id)
            .bind(json!({ "scan_run_id": scan_run_id, "job_id": claimed.id }))
            .execute(&mut *claim_tx)
            .await?;

            Self::fail_job_tx(
                &mut claim_tx,
                claimed.id,
                Some(scan_run_id),
                "target_ownership_not_verified",
            )
            .await?;
            claim_tx.commit().await?;
            return Ok(Some(claimed.id));
        }

        // Load optional OpenAPI/Postman schema metadata while still in short claim transaction
        let schema_meta = if let Some(sid) = schema_id {
            sqlx::query_as::<_, ApiSchemaRow>(
                "SELECT schema_type, object_key, sha256_digest, encrypted_auth_headers
                 FROM api_scan_schemas
                 WHERE id = $1 AND asset_id = $2",
            )
            .bind(sid)
            .bind(asset_id)
            .fetch_optional(&mut *claim_tx)
            .await?
        } else {
            None
        };

        // Advance stage -> preparing before releasing claim_tx
        sqlx::query(
            "UPDATE external_scan_runs
             SET stage = 'preparing',
                 progress_percent = 25,
                 updated_at = now()
             WHERE id = $1",
        )
        .bind(scan_run_id)
        .execute(&mut *claim_tx)
        .await?;
        claim_tx.commit().await?;

        // Stage 2 & 3: Preparing + Scanning outside DB transactions
        let run_result = tokio::time::timeout(
            Duration::from_secs(timeout_secs),
            Self::run_probes(
                deps,
                tenant_id,
                scan_run_id,
                schema_id,
                schema_meta,
                &target,
                &scan_scope,
            ),
        )
        .await;

        let (candidates, combined_metrics, pinned_ip_str) = match run_result {
            Ok(Ok(data)) => data,
            Ok(Err(err_msg)) => {
                Self::record_failure(
                    &deps.pool,
                    tenant_id,
                    claimed.id,
                    scan_run_id,
                    asset_id,
                    claimed.attempts,
                    claimed.max_attempts,
                    &err_msg,
                )
                .await?;
                return Ok(Some(claimed.id));
            }
            Err(_) => {
                Self::record_failure(
                    &deps.pool,
                    tenant_id,
                    claimed.id,
                    scan_run_id,
                    asset_id,
                    claimed.max_attempts, // timeout stops retries immediately
                    claimed.max_attempts,
                    "scanner_worker_timeout",
                )
                .await?;
                return Ok(Some(claimed.id));
            }
        };

        // Stage 4: Correlating & persisting findings inside tenant RLS transaction
        let mut persist_tx = begin_tenant_rls_transaction(&deps.pool, tenant_id).await?;
        sqlx::query(
            "UPDATE external_scan_runs
             SET stage = 'correlating',
                 progress_percent = 85,
                 updated_at = now()
             WHERE id = $1",
        )
        .bind(scan_run_id)
        .execute(&mut *persist_tx)
        .await?;

        let correlation = CorrelationEngineService::correlate_and_persist(
            &mut persist_tx,
            asset_id,
            &target.identifier,
            pinned_ip_str.as_deref(),
            &candidates,
        )
        .await?;

        let summary_json = json!({
            "total_candidates": correlation.total_candidates,
            "created_count": correlation.created_count,
            "updated_count": correlation.updated_count,
            "reopened_count": correlation.reopened_count,
            "correlated_findings": correlation.correlated_findings,
            "active_agent_matches": correlation.active_agent_matches,
            "asset_posture_score": correlation.asset_posture_score,
        });

        sqlx::query(
            "UPDATE external_scan_runs
             SET status = 'completed',
                 stage = 'completed',
                 progress_percent = 100,
                 findings_created = $2,
                 findings_updated = $3,
                 correlated_findings = $4,
                 metrics = $5,
                 summary = $6,
                 last_error = NULL,
                 completed_at = now(),
                 updated_at = now()
             WHERE id = $1",
        )
        .bind(scan_run_id)
        .bind(correlation.created_count as i32)
        .bind((correlation.updated_count + correlation.reopened_count) as i32)
        .bind(correlation.correlated_findings as i32)
        .bind(combined_metrics)
        .bind(summary_json.clone())
        .execute(&mut *persist_tx)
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
        .bind(claimed.id)
        .execute(&mut *persist_tx)
        .await?;

        sqlx::query(
            "INSERT INTO audit_logs (tenant_id, action, target_id, details)
             VALUES (app_current_tenant_id(), 'external_scan.completed', $1, $2)",
        )
        .bind(scan_run_id)
        .bind(summary_json)
        .execute(&mut *persist_tx)
        .await?;

        persist_tx.commit().await?;
        info!(tenant_id = %tenant_id, scan_run_id = %scan_run_id, "External scanner job completed");
        Ok(Some(claimed.id))
    }

    async fn run_probes(
        deps: &ScannerWorkerDeps,
        tenant_id: Uuid,
        scan_run_id: Uuid,
        schema_id: Option<Uuid>,
        schema_meta: Option<ApiSchemaRow>,
        target: &AssetScanTarget,
        scan_scope: &str,
    ) -> Result<(Vec<ExternalFindingCandidate>, Value, Option<String>), String> {
        let environment = Environment::from_database(&target.environment)
            .ok_or_else(|| "invalid asset environment".to_string())?;
        let (_, host, port) =
            OwnershipVerificationService::parse_target_endpoint(&target.identifier)
                .map_err(|e| e.2.to_string())?;
        let pinned = SsrfGuardService::resolve_and_pin_host(deps.dns_resolver.as_ref(), &host, port)
            .await
            .map_err(|e| e.to_string())?;
        let pinned_ip_str = Some(pinned.ip().to_string());

        // Advance stage -> scanning
        {
            let mut st_tx = begin_tenant_rls_transaction(&deps.pool, tenant_id)
                .await
                .map_err(|e| e.to_string())?;
            sqlx::query(
                "UPDATE external_scan_runs
                 SET stage = 'scanning',
                     progress_percent = 50,
                     updated_at = now()
                 WHERE id = $1",
            )
            .bind(scan_run_id)
            .execute(&mut *st_tx)
            .await
            .map_err(|e| e.to_string())?;
            st_tx.commit().await.map_err(|e| e.to_string())?;
        }

        let mut all_findings = Vec::new();
        let mut network_metrics = json!(null);
        let mut dast_metrics = json!(null);

        if matches!(scan_scope, "full" | "network_tls_http") {
            let outcome = ExternalScannerService::scan_target(
                &target.identifier,
                environment,
                deps.dns_resolver.as_ref(),
                deps.http_fetcher.as_ref(),
                deps.network_probe.as_ref(),
            )
            .await?;
            all_findings.extend(outcome.findings);
            network_metrics = outcome.metrics;
        }

        if matches!(scan_scope, "full" | "api_dast") {
            if let Some(meta) = schema_meta {
                let sid = schema_id.unwrap_or_else(Uuid::nil);
                let presigned = deps
                    .r2_presign
                    .presign_download(&R2DownloadPresignRequest {
                        tenant_id,
                        object_key: meta.object_key.clone(),
                        ttl_seconds: Some(300),
                    })
                    .map_err(|e| e.to_string())?;
                let schema_bytes = deps
                    .r2_schema_fetcher
                    .fetch_schema_bytes(&presigned.url)
                    .await?;

                // Verify schema digest integrity matches registration record
                use sha2::{Digest, Sha256};
                let digest = hex_lower(&Sha256::digest(&schema_bytes));
                if !meta.sha256_digest.is_empty() && digest != meta.sha256_digest {
                    return Err("R2 API schema SHA-256 digest mismatch".to_string());
                }

                let mut decrypted_headers: Vec<(String, String)> = Vec::new();
                if let Some(enc) = meta.encrypted_auth_headers {
                    if let Some(ref mfa) = deps.mfa {
                        let ctx = format!("api_schema:{tenant_id}:{sid}");
                        if let Ok(plain) = mfa.decrypt(&enc, ctx.as_bytes()) {
                            if let Ok(parsed) =
                                serde_json::from_slice::<Vec<(String, String)>>(&plain)
                            {
                                decrypted_headers = parsed;
                            }
                        }
                    }
                }

                let dast = ApiDastService::run_dast(
                    &target.identifier,
                    environment,
                    &meta.schema_type,
                    &schema_bytes,
                    &decrypted_headers,
                    deps.dns_resolver.as_ref(),
                    deps.http_fetcher.as_ref(),
                )
                .await?;
                all_findings.extend(dast.findings);
                dast_metrics = dast.metrics;
            }
        }

        Ok((
            all_findings,
            json!({
                "network_tls_http": network_metrics,
                "api_dast": dast_metrics,
            }),
            pinned_ip_str,
        ))
    }

    async fn fail_job_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        job_id: Uuid,
        scan_run_id: Option<Uuid>,
        reason: &str,
    ) -> Result<(), sqlx::Error> {
        let clean_err = SecretRedactionService::redact(reason);
        sqlx::query(
            "UPDATE jobs
             SET status = 'failed',
                 locked_at = NULL,
                 locked_by = NULL,
                 last_error = $2,
                 updated_at = now()
             WHERE id = $1",
        )
        .bind(job_id)
        .bind(&clean_err)
        .execute(&mut **tx)
        .await?;

        if let Some(rid) = scan_run_id {
            sqlx::query(
                "UPDATE external_scan_runs
                 SET status = 'failed',
                     stage = 'failed',
                     last_error = $2,
                     completed_at = now(),
                     updated_at = now()
                 WHERE id = $1",
            )
            .bind(rid)
            .bind(&clean_err)
            .execute(&mut **tx)
            .await?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn record_failure(
        pool: &PgPool,
        tenant_id: Uuid,
        job_id: Uuid,
        scan_run_id: Uuid,
        asset_id: Uuid,
        attempts: i32,
        max_attempts: i32,
        reason: &str,
    ) -> Result<(), sqlx::Error> {
        let clean_err = SecretRedactionService::redact(reason);
        let non_retryable = clean_err.contains("SSRF")
            || clean_err.contains("Blocked")
            || clean_err.contains("ownership")
            || clean_err.contains("SHA-256")
            || clean_err.contains("timeout");
        let permanent = non_retryable || attempts >= max_attempts;

        let mut tx = begin_tenant_rls_transaction(pool, tenant_id).await?;
        if permanent {
            Self::fail_job_tx(&mut tx, job_id, Some(scan_run_id), &clean_err).await?;
            sqlx::query(
                "INSERT INTO audit_logs (tenant_id, action, target_id, details)
                 VALUES (app_current_tenant_id(), 'external_scan.failed', $1, $2)",
            )
            .bind(asset_id)
            .bind(json!({ "scan_run_id": scan_run_id, "error": clean_err }))
            .execute(&mut *tx)
            .await?;
        } else {
            sqlx::query(
                "UPDATE jobs
                 SET status = 'pending',
                     available_at = now() + interval '10 seconds',
                     locked_at = NULL,
                     locked_by = NULL,
                     last_error = $2,
                     updated_at = now()
                 WHERE id = $1",
            )
            .bind(job_id)
            .bind(&clean_err)
            .execute(&mut *tx)
            .await?;
            sqlx::query(
                "UPDATE external_scan_runs
                 SET stage = 'queued',
                     last_error = $2,
                     updated_at = now()
                 WHERE id = $1",
            )
            .bind(scan_run_id)
            .bind(&clean_err)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    async fn execute_mobile_static_scan(
        deps: &ScannerWorkerDeps,
        tenant_id: Uuid,
        mut claim_tx: Transaction<'_, Postgres>,
        claimed: ClaimedScannerJob,
    ) -> Result<Option<Uuid>, sqlx::Error> {
        let Some(mobile_scan_id) = claimed
            .payload
            .get("mobile_scan_id")
            .and_then(|v| v.as_str())
            .and_then(|s| Uuid::parse_str(s).ok())
        else {
            Self::fail_job_tx(&mut claim_tx, claimed.id, None, "missing_mobile_scan_id").await?;
            claim_tx.commit().await?;
            return Ok(Some(claimed.id));
        };

        let timeout_secs = claimed
            .payload
            .get("timeout_seconds")
            .and_then(|v| v.as_u64())
            .unwrap_or(deps.default_timeout_seconds)
            .clamp(30, 1800);

        let scan_row: Option<MobileScanRow> = sqlx::query_as(
            "UPDATE mobile_static_scans
             SET status = 'downloading',
                 started_at = COALESCE(started_at, now()),
                 updated_at = now()
             WHERE id = $1
             RETURNING asset_id, platform, object_key, sha256_digest",
        )
        .bind(mobile_scan_id)
        .fetch_optional(&mut *claim_tx)
        .await?;

        let Some(scan_meta) = scan_row else {
            Self::fail_job_tx(&mut claim_tx, claimed.id, None, "mobile_scan_not_found").await?;
            claim_tx.commit().await?;
            return Ok(Some(claimed.id));
        };
        claim_tx.commit().await?;

        let Some(platform) = MobilePlatform::from_str_opt(&scan_meta.platform) else {
            let purged = Self::purge_mobile_r2_with_retry(deps, tenant_id, &scan_meta.object_key).await;
            Self::finish_mobile_scan_failed(
                &deps.pool,
                tenant_id,
                claimed.id,
                mobile_scan_id,
                scan_meta.asset_id,
                &scan_meta.object_key,
                "unsupported mobile platform",
                purged,
            )
            .await?;
            return Ok(Some(claimed.id));
        };

        // RAII ephemeral working dir guarantees cleanup even if static inspection exits early
        let _workdir = match EphemeralScanWorkdir::create(mobile_scan_id) {
            Ok(w) => Some(w),
            Err(err) => {
                warn!(mobile_scan_id = %mobile_scan_id, error = %err, "Failed creating ephemeral workdir");
                None
            }
        };

        let analysis_res = tokio::time::timeout(Duration::from_secs(timeout_secs), async {
            let bytes = deps
                .r2_object_client
                .download_bounded_bytes(
                    tenant_id,
                    &scan_meta.object_key,
                    MAX_MOBILE_UPLOAD_BYTES as usize,
                )
                .await?;

            if let Some(ref expected_sha) = scan_meta.sha256_digest {
                let actual_sha = hex_lower(&Sha256::digest(&bytes));
                if !expected_sha.trim().is_empty() && actual_sha != expected_sha.trim().to_ascii_lowercase() {
                    return Err("Uploaded mobile binary SHA-256 digest mismatch".to_string());
                }
            }

            {
                let mut tx_stage = begin_tenant_rls_transaction(&deps.pool, tenant_id)
                    .await
                    .map_err(|e| e.to_string())?;
                sqlx::query(
                    "UPDATE mobile_static_scans
                     SET status = 'analyzing', updated_at = now()
                     WHERE id = $1",
                )
                .bind(mobile_scan_id)
                .execute(&mut *tx_stage)
                .await
                .map_err(|e| e.to_string())?;
                tx_stage.commit().await.map_err(|e| e.to_string())?;
            }

            MobileStaticAnalyzerService::analyze_archive(&bytes, platform).map_err(|e| e.to_string())
        })
        .await;

        let outcome = match analysis_res {
            Ok(res) => res,
            Err(_) => Err("scanner_worker_timeout".to_string()),
        };

        // Mandatory immediate R2 auto-purge on BOTH completion AND permanent failure
        let purged = Self::purge_mobile_r2_with_retry(deps, tenant_id, &scan_meta.object_key).await;

        match outcome {
            Ok(report) => {
                let mut tx = begin_tenant_rls_transaction(&deps.pool, tenant_id).await?;
                let (created_count, updated_count) = Self::persist_mobile_findings(
                    &mut tx,
                    scan_meta.asset_id,
                    &report.findings,
                )
                .await?;

                sqlx::query(
                    "UPDATE mobile_static_scans
                     SET status = 'completed',
                         package_identifier = $2,
                         version_name = $3,
                         findings_created = $4,
                         findings_updated = $5,
                         summary_counts = $6,
                         metrics = $7,
                         last_error = NULL,
                         purged_at = CASE WHEN $8 THEN now() ELSE purged_at END,
                         purge_pending = CASE WHEN $8 THEN false ELSE true END,
                         completed_at = now(),
                         updated_at = now()
                     WHERE id = $1",
                )
                .bind(mobile_scan_id)
                .bind(&report.package_identifier)
                .bind(&report.version_name)
                .bind(created_count as i32)
                .bind(updated_count as i32)
                .bind(&report.summary_counts)
                .bind(&report.metrics)
                .bind(purged)
                .execute(&mut *tx)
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
                .bind(claimed.id)
                .execute(&mut *tx)
                .await?;

                Self::audit_mobile_purge_and_status(
                    &mut tx,
                    mobile_scan_id,
                    scan_meta.asset_id,
                    &scan_meta.object_key,
                    "completed",
                    purged,
                    None,
                )
                .await?;

                tx.commit().await?;
                info!(tenant_id = %tenant_id, mobile_scan_id = %mobile_scan_id, "Mobile static scan completed and binary purged");
            }
            Err(reason) => {
                Self::finish_mobile_scan_failed(
                    &deps.pool,
                    tenant_id,
                    claimed.id,
                    mobile_scan_id,
                    scan_meta.asset_id,
                    &scan_meta.object_key,
                    &reason,
                    purged,
                )
                .await?;
            }
        }

        Ok(Some(claimed.id))
    }

    async fn purge_mobile_r2_with_retry(
        deps: &ScannerWorkerDeps,
        tenant_id: Uuid,
        object_key: &str,
    ) -> bool {
        for attempt in 0..2 {
            match deps.r2_object_client.delete_object(tenant_id, object_key).await {
                Ok(()) => return true,
                Err(err) => {
                    warn!(
                        tenant_id = %tenant_id,
                        object_key = %object_key,
                        attempt,
                        error = %err,
                        "R2 auto-purge DeleteObject failed"
                    );
                }
            }
        }
        false
    }

    #[allow(clippy::too_many_arguments)]
    async fn finish_mobile_scan_failed(
        pool: &PgPool,
        tenant_id: Uuid,
        job_id: Uuid,
        mobile_scan_id: Uuid,
        asset_id: Uuid,
        object_key: &str,
        reason: &str,
        purged: bool,
    ) -> Result<(), sqlx::Error> {
        let clean_err = SecretRedactionService::redact(reason);
        let mut tx = begin_tenant_rls_transaction(pool, tenant_id).await?;
        Self::fail_job_tx(&mut tx, job_id, None, &clean_err).await?;

        sqlx::query(
            "UPDATE mobile_static_scans
             SET status = 'failed',
                 last_error = $2,
                 purged_at = CASE WHEN $3 THEN now() ELSE purged_at END,
                 purge_pending = CASE WHEN $3 THEN false ELSE true END,
                 completed_at = now(),
                 updated_at = now()
             WHERE id = $1",
        )
        .bind(mobile_scan_id)
        .bind(&clean_err)
        .bind(purged)
        .execute(&mut *tx)
        .await?;

        Self::audit_mobile_purge_and_status(
            &mut tx,
            mobile_scan_id,
            asset_id,
            object_key,
            "failed",
            purged,
            Some(&clean_err),
        )
        .await?;

        tx.commit().await?;
        Ok(())
    }

    async fn audit_mobile_purge_and_status(
        tx: &mut Transaction<'_, Postgres>,
        mobile_scan_id: Uuid,
        asset_id: Uuid,
        object_key: &str,
        scan_status: &str,
        purged: bool,
        error_msg: Option<&str>,
    ) -> Result<(), sqlx::Error> {
        let purge_action = if purged {
            "mobile_scan.binary_purged"
        } else {
            "mobile_scan.binary_purge_deferred"
        };
        sqlx::query(
            "INSERT INTO audit_logs (tenant_id, action, target_id, details)
             VALUES (app_current_tenant_id(), $1, $2, $3)",
        )
        .bind(purge_action)
        .bind(mobile_scan_id)
        .bind(json!({
            "asset_id": asset_id,
            "object_key": object_key,
            "scan_status": scan_status,
        }))
        .execute(&mut **tx)
        .await?;

        let status_action = if scan_status == "completed" {
            "mobile_scan.completed"
        } else {
            "mobile_scan.failed"
        };
        sqlx::query(
            "INSERT INTO audit_logs (tenant_id, action, target_id, details)
             VALUES (app_current_tenant_id(), $1, $2, $3)",
        )
        .bind(status_action)
        .bind(mobile_scan_id)
        .bind(json!({
            "asset_id": asset_id,
            "error": error_msg,
        }))
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    async fn persist_mobile_findings(
        tx: &mut Transaction<'_, Postgres>,
        asset_id: Uuid,
        candidates: &[MobileFindingCandidate],
    ) -> Result<(usize, usize), sqlx::Error> {
        let env_raw: String =
            sqlx::query_scalar("SELECT environment FROM assets WHERE id = $1 FOR SHARE")
                .bind(asset_id)
                .fetch_one(&mut **tx)
                .await?;
        let environment = Environment::from_database(&env_raw)
            .ok_or_else(|| sqlx::Error::Protocol("Invalid asset environment".to_owned()))?;

        let mut deduped: HashMap<&str, &MobileFindingCandidate> = HashMap::new();
        for c in candidates {
            deduped.entry(c.fingerprint.as_str()).or_insert(c);
        }

        let existing: Vec<(Uuid, String, String)> = sqlx::query_as(
            "SELECT id, fingerprint, status FROM findings WHERE asset_id = $1 FOR UPDATE",
        )
        .bind(asset_id)
        .fetch_all(&mut **tx)
        .await?;
        let existing_map: HashMap<String, (Uuid, String)> = existing
            .into_iter()
            .map(|(id, fp, st)| (fp, (id, st)))
            .collect();

        let mut created = 0usize;
        let mut updated = 0usize;

        for c in deduped.values() {
            let safe_title = SecretRedactionService::redact(&c.title);
            let exposure = Exposure::PublicExposed;
            let Some((score, severity)) =
                contextual_risk(c.base_cvss, c.source_severity, environment, exposure)
            else {
                continue;
            };

            match existing_map.get(&c.fingerprint) {
                None => {
                    let inserted = record(
                        tx,
                        asset_id,
                        NewFinding {
                            title: &safe_title,
                            fingerprint: &c.fingerprint,
                            base_cvss: c.base_cvss,
                            source_severity: c.source_severity,
                            exposure,
                        },
                    )
                    .await?;
                    if inserted.is_some() {
                        created += 1;
                    }
                }
                Some((fid, st)) if matches!(st.as_str(), "open" | "in_progress") => {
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
                    .bind(fid)
                    .bind(&safe_title)
                    .bind(c.base_cvss)
                    .bind(c.source_severity.as_str())
                    .bind(exposure.as_str())
                    .bind(score)
                    .bind(severity.as_str())
                    .execute(&mut **tx)
                    .await?;
                    updated += 1;
                }
                Some((fid, st)) if st == "resolved" => {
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
                    .bind(fid)
                    .bind(&safe_title)
                    .bind(c.base_cvss)
                    .bind(c.source_severity.as_str())
                    .bind(exposure.as_str())
                    .bind(score)
                    .bind(severity.as_str())
                    .execute(&mut **tx)
                    .await?;
                    updated += 1;
                }
                Some((fid, _)) => {
                    sqlx::query("UPDATE findings SET last_seen_at = now() WHERE id = $1")
                        .bind(fid)
                        .execute(&mut **tx)
                        .await?;
                    updated += 1;
                }
            }
        }

        Ok((created, updated))
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
