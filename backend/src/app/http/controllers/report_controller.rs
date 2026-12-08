use axum::{
    extract::{Path, Query, State},
    Json,
};
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::{
    app::{
        http::{
            controllers::auth_controller::audit,
            middleware::{auth_jwt::AuthJwt, rbac_guard::allows},
            requests::report_request::{CreateComplianceReportRequest, ReportFilter},
            resources::control_plane::{success, ApiError, ApiResult},
        },
        jobs::worker::JobQueueWorker,
        models::job::JobQueueKind,
        services::{
            compliance_mapper_service::{ComplianceFramework, DISCLAIMER_VERSION},
            secret_redaction_service::SecretRedactionService,
            subscription_quota_guard::SubscriptionQuotaGuard,
        },
    },
    bootstrap::app_state::AppState,
};

#[derive(Debug, sqlx::FromRow)]
struct ReportDownloadRow {
    id: Uuid,
    framework: String,
    status: String,
    object_key: Option<String>,
    file_size_bytes: Option<i64>,
    sha256_digest: Option<String>,
    expires_at: DateTime<Utc>,
}

pub async fn create(
    State(_state): State<AppState>,
    mut session: AuthJwt,
    Json(input): Json<CreateComplianceReportRequest>,
) -> ApiResult<Value> {
    session.require("report.generate")?;

    let Some(framework) = ComplianceFramework::parse(&input.framework) else {
        return Err(ApiError::invalid(
            "Invalid compliance report framework (must be technical_summary, executive_technical, uu_pdp, iso_27001, or ojk_bi)",
        ));
    };

    let title = match input.title.as_deref().map(str::trim) {
        Some(custom) if !custom.is_empty() => {
            if custom.chars().count() > 200 {
                return Err(ApiError::invalid("Report title must not exceed 200 characters"));
            }
            SecretRedactionService::redact(custom)
        }
        _ => framework.display_name().to_string(),
    };

    let tenant_id = session.claims.active_tenant_id;
    let actor = session.claims.sub;

    let plan_entitlement = match SubscriptionQuotaGuard::check_compliance_report_access(
        &mut session.tx,
        tenant_id,
        framework.as_str(),
    )
    .await
    {
        Ok(ent) => ent,
        Err(err) => {
            audit(
                &mut session.tx,
                tenant_id,
                actor,
                "report.quota_rejected",
                None,
                json!({
                    "framework": framework.as_str(),
                    "code": err.1,
                    "reason": err.2.as_ref(),
                }),
            )
            .await?;
            session.tx.commit().await?;
            return Err(err);
        }
    };

    let report_id = Uuid::new_v4();
    let job_id = JobQueueWorker::enqueue_with_priority_in_tx(
        &mut session.tx,
        JobQueueKind::Default,
        "compliance_pdf.generate",
        Some(tenant_id),
        json!({
            "report_id": report_id,
            "framework": framework.as_str(),
        }),
        20,
        3,
    )
    .await?;

    let created: Value = sqlx::query_scalar(
        "INSERT INTO compliance_reports (
            tenant_id, id, framework, title, status, plan_code_snapshot,
            disclaimer_version, job_id, created_by_user_id, retention_days, expires_at
         )
         VALUES ($1, $2, $3, $4, 'pending', $5, $6, $7, $8, $9, now() + make_interval(days => $9))
         RETURNING to_jsonb(compliance_reports)",
    )
    .bind(tenant_id)
    .bind(report_id)
    .bind(framework.as_str())
    .bind(&title)
    .bind(&plan_entitlement.plan_code)
    .bind(DISCLAIMER_VERSION)
    .bind(job_id)
    .bind(actor)
    .bind(plan_entitlement.retention_days)
    .fetch_one(&mut *session.tx)
    .await?;

    audit(
        &mut session.tx,
        tenant_id,
        actor,
        "report.requested",
        Some(report_id),
        json!({
            "framework": framework.as_str(),
            "plan_code": plan_entitlement.plan_code,
            "retention_days": plan_entitlement.retention_days,
            "job_id": job_id,
        }),
    )
    .await?;

    session.tx.commit().await?;
    success(created)
}

pub async fn list(
    mut session: AuthJwt,
    Query(filter): Query<ReportFilter>,
) -> ApiResult<Vec<Value>> {
    let technical_only = ensure_report_read_access(&session)?;

    if let Some(ref fw) = filter.framework {
        if ComplianceFramework::parse(fw).is_none() {
            return Err(ApiError::invalid("Invalid compliance report framework filter"));
        }
        if technical_only && fw != "technical_summary" {
            return Err(ApiError::FORBIDDEN);
        }
    }
    if let Some(ref st) = filter.status {
        if !matches!(st.as_str(), "pending" | "rendering" | "ready" | "failed") {
            return Err(ApiError::invalid("Invalid report status filter"));
        }
    }

    let framework_filter = if technical_only {
        Some("technical_summary".to_string())
    } else {
        filter.framework
    };

    let rows: Vec<Value> = sqlx::query_scalar(
        "SELECT to_jsonb(cr)
         FROM compliance_reports cr
         WHERE ($1::text IS NULL OR cr.framework = $1)
           AND ($2::text IS NULL OR cr.status = $2)
         ORDER BY cr.created_at DESC, cr.id DESC
         LIMIT 100",
    )
    .bind(framework_filter)
    .bind(filter.status)
    .fetch_all(&mut *session.tx)
    .await?;

    success(rows)
}

pub async fn detail(mut session: AuthJwt, Path(id): Path<Uuid>) -> ApiResult<Value> {
    let technical_only = ensure_report_read_access(&session)?;

    let row: Value = sqlx::query_scalar("SELECT to_jsonb(cr) FROM compliance_reports cr WHERE cr.id = $1")
        .bind(id)
        .fetch_optional(&mut *session.tx)
        .await?
        .ok_or(ApiError::NOT_FOUND)?;

    if technical_only
        && row.get("framework").and_then(|v| v.as_str()) != Some("technical_summary")
    {
        return Err(ApiError::FORBIDDEN);
    }

    success(row)
}

pub async fn download(
    State(state): State<AppState>,
    mut session: AuthJwt,
    Path(id): Path<Uuid>,
) -> ApiResult<Value> {
    let technical_only = ensure_report_read_access(&session)?;

    let report = sqlx::query_as::<_, ReportDownloadRow>(
        "SELECT id, framework, status, object_key, file_size_bytes, sha256_digest, expires_at
         FROM compliance_reports
         WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(&mut *session.tx)
    .await?
    .ok_or(ApiError::NOT_FOUND)?;

    if technical_only && report.framework != "technical_summary" {
        return Err(ApiError::FORBIDDEN);
    }

    if report.status != "ready" {
        return Err(ApiError::conflict(format!(
            "Compliance PDF report is not ready for download (status: {})",
            report.status
        )));
    }
    if report.expires_at <= Utc::now() {
        return Err(ApiError::gone(
            "report_expired",
            "This compliance PDF report has passed its plan retention window",
        ));
    }

    let Some(object_key) = report.object_key else {
        return Err(ApiError::UNAVAILABLE);
    };

    let tenant_id = session.claims.active_tenant_id;
    let actor = session.claims.sub;
    let presigned = state
        .r2_presign
        .presign_report_download(tenant_id, &object_key, None)
        .map_err(|err| ApiError::invalid(err.to_string()))?;

    audit(
        &mut session.tx,
        tenant_id,
        actor,
        "report.downloaded",
        Some(report.id),
        json!({
            "framework": report.framework,
            "object_key": presigned.object_key,
            "expires_in_seconds": presigned.expires_in_seconds,
        }),
    )
    .await?;

    session.tx.commit().await?;

    success(json!({
        "report_id": report.id,
        "framework": report.framework,
        "status": report.status,
        "download_url": presigned.url,
        "method": presigned.method,
        "object_key": presigned.object_key,
        "expires_in_seconds": presigned.expires_in_seconds,
        "file_size_bytes": report.file_size_bytes,
        "sha256_digest": report.sha256_digest,
        "report_expires_at": report.expires_at,
    }))
}

fn ensure_report_read_access(session: &AuthJwt) -> Result<bool, ApiError> {
    if !session.claims.mfa {
        return Err(ApiError::MFA_REQUIRED);
    }
    let role = session.claims.role.as_str();
    if allows(role, "report.read") {
        Ok(false)
    } else if allows(role, "report.read_technical") {
        Ok(true)
    } else {
        Err(ApiError::FORBIDDEN)
    }
}
