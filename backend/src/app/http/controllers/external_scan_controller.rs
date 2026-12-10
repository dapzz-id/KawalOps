use std::borrow::Cow;

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::{
    app::{
        http::{
            controllers::auth_controller::audit,
            middleware::auth_jwt::AuthJwt,
            requests::{
                external_scan_request::{
                    ChallengeVerificationRequest, ConfirmVerificationRequest,
                    CreateExternalScanRequest, ExternalScanFilter, PresignSchemaUploadRequest,
                    RegisterSchemaRequest,
                },
                presign_request::R2UploadPresignRequest,
            },
            resources::control_plane::{success, ApiError, ApiResult},
        },
        jobs::worker::JobQueueWorker,
        models::job::JobQueueKind,
        services::{
            api_dast_service::MAX_API_SCHEMA_BYTES,
            ownership_verification_service::{OwnershipVerificationService, VerificationMethod},
            r2_presign_service::R2PresignService,
            ssrf_guard_service::SsrfGuardService,
            subscription_quota_guard::SubscriptionQuotaGuard,
        },
    },
    bootstrap::app_state::AppState,
};

#[derive(Debug, sqlx::FromRow)]
struct AssetVerificationTarget {
    asset_type: String,
    identifier: String,
    verification_status: Option<String>,
}

pub async fn verify_challenge(
    mut session: AuthJwt,
    Path(asset_id): Path<Uuid>,
    Json(input): Json<ChallengeVerificationRequest>,
) -> ApiResult<Value> {
    session.require("asset.verify")?;
    let method = VerificationMethod::from_str_opt(&input.method).ok_or_else(|| {
        ApiError::invalid("Invalid verification method (must be dns_txt, http_file, or agent_host)")
    })?;
    let tenant_id = session.claims.active_tenant_id;

    let record =
        OwnershipVerificationService::issue_challenge(&mut session.tx, tenant_id, asset_id, method)
            .await?;
    session.tx.commit().await?;
    success(serde_json::to_value(record).unwrap_or_else(|_| json!({})))
}

pub async fn verify_confirm(
    State(state): State<AppState>,
    mut session: AuthJwt,
    Path(asset_id): Path<Uuid>,
    Json(input): Json<ConfirmVerificationRequest>,
) -> ApiResult<Value> {
    session.require("asset.verify")?;
    let tenant_id = session.claims.active_tenant_id;
    let actor = session.claims.sub;

    let record = OwnershipVerificationService::confirm_verification(
        &mut session.tx,
        tenant_id,
        actor,
        asset_id,
        input.verification_id,
        state.dns_resolver.as_ref(),
        state.scanner_http_fetcher.as_ref(),
    )
    .await?;

    // Commit so `failed`/`expired` status and `audit_logs` are durably preserved even on 400 error
    session.tx.commit().await?;

    if record.status != "verified" {
        return Err(ApiError::invalid(
            record
                .last_error
                .unwrap_or_else(|| "Target ownership verification did not match challenge".to_string()),
        ));
    }

    success(serde_json::to_value(record).unwrap_or_else(|_| json!({})))
}

pub async fn presign_schema_upload(
    State(state): State<AppState>,
    mut session: AuthJwt,
    Json(input): Json<PresignSchemaUploadRequest>,
) -> ApiResult<Value> {
    session.require("asset.write")?;
    if !matches!(input.schema_type.as_str(), "openapi" | "postman") {
        return Err(ApiError::invalid("schema_type must be `openapi` or `postman`"));
    }
    if input.content_length == 0 || input.content_length > MAX_API_SCHEMA_BYTES as u64 {
        return Err(ApiError::invalid(
            "API schema upload content_length must be between 1 byte and 5 MiB",
        ));
    }
    let lower_ct = input.content_type.trim().to_ascii_lowercase();
    if !matches!(
        lower_ct.as_str(),
        "application/json" | "application/yaml" | "application/x-yaml"
    ) {
        return Err(ApiError::invalid(
            "schema content_type must be application/json, application/yaml, or application/x-yaml",
        ));
    }

    let tenant_id = session.claims.active_tenant_id;
    let valid_asset: bool = sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1 FROM assets
            WHERE id = $1
              AND asset_type IN ('domain', 'api_endpoint')
              AND status IS DISTINCT FROM 'revoked'
        )",
    )
    .bind(input.asset_id)
    .fetch_one(&mut *session.tx)
    .await?;
    if !valid_asset {
        return Err(ApiError::NOT_FOUND);
    }

    let presigned = state
        .r2_presign
        .presign_upload(&R2UploadPresignRequest {
            tenant_id,
            category: "schemas".to_string(),
            file_name: input.file_name,
            content_type: lower_ct,
            content_length: input.content_length,
            ttl_seconds: Some(600),
        })
        .map_err(|e| ApiError::invalid(e.to_string()))?;

    session.tx.commit().await?;
    success(serde_json::to_value(presigned).unwrap_or_else(|_| json!({})))
}

pub async fn register_schema(
    State(state): State<AppState>,
    mut session: AuthJwt,
    Json(input): Json<RegisterSchemaRequest>,
) -> ApiResult<Value> {
    session.require("asset.write")?;
    if !matches!(input.schema_type.as_str(), "openapi" | "postman") {
        return Err(ApiError::invalid("schema_type must be `openapi` or `postman`"));
    }
    if input.file_size_bytes <= 0 || input.file_size_bytes > MAX_API_SCHEMA_BYTES as i64 {
        return Err(ApiError::invalid(
            "file_size_bytes must be between 1 byte and 5 MiB",
        ));
    }
    let digest = input.sha256_digest.trim().to_ascii_lowercase();
    if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ApiError::invalid("sha256_digest must be a 64-char hex string"));
    }

    let tenant_id = session.claims.active_tenant_id;
    let actor = session.claims.sub;
    R2PresignService::verify_existing_tenant_key(tenant_id, &input.object_key)
        .map_err(|e| ApiError::invalid(e.to_string()))?;
    if !input.object_key.starts_with(&format!("{tenant_id}/schemas/")) {
        return Err(ApiError::invalid(
            "object_key must reside inside tenant `schemas/` prefix",
        ));
    }

    let valid_asset: bool = sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1 FROM assets
            WHERE id = $1
              AND asset_type IN ('domain', 'api_endpoint')
              AND status IS DISTINCT FROM 'revoked'
        )",
    )
    .bind(input.asset_id)
    .fetch_one(&mut *session.tx)
    .await?;
    if !valid_asset {
        return Err(ApiError::NOT_FOUND);
    }

    let schema_id = Uuid::new_v4();
    let encrypted_headers = if let Some(ref hdrs) = input.auth_headers {
        if hdrs.len() > 16 {
            return Err(ApiError::invalid("At most 16 auth headers may be attached"));
        }
        let encoded = serde_json::to_vec(hdrs)
            .map_err(|_| ApiError::invalid("Invalid auth headers payload"))?;
        if encoded.len() > 8192 {
            return Err(ApiError::invalid("Encrypted auth headers exceed 8 KiB limit"));
        }
        let mfa = state.mfa.as_ref().ok_or(ApiError::UNAVAILABLE)?;
        let ctx = format!("api_schema:{tenant_id}:{schema_id}");
        Some(
            mfa.encrypt(&encoded, ctx.as_bytes())
                .map_err(|_| ApiError::UNAVAILABLE)?,
        )
    } else {
        None
    };

    let row: Value = sqlx::query_scalar(
        "INSERT INTO api_scan_schemas
            (tenant_id, id, asset_id, schema_type, object_key, file_size_bytes, sha256_digest, encrypted_auth_headers, created_by_user_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
         RETURNING jsonb_build_object(
             'id', id,
             'tenant_id', tenant_id,
             'asset_id', asset_id,
             'schema_type', schema_type,
             'object_key', object_key,
             'file_size_bytes', file_size_bytes,
             'sha256_digest', sha256_digest,
             'has_auth_headers', encrypted_auth_headers IS NOT NULL,
             'created_at', created_at
         )",
    )
    .bind(tenant_id)
    .bind(schema_id)
    .bind(input.asset_id)
    .bind(&input.schema_type)
    .bind(&input.object_key)
    .bind(input.file_size_bytes)
    .bind(&digest)
    .bind(encrypted_headers)
    .bind(actor)
    .fetch_one(&mut *session.tx)
    .await?;

    audit(
        &mut session.tx,
        tenant_id,
        actor,
        "api_schema.registered",
        Some(schema_id),
        json!({
            "asset_id": input.asset_id,
            "schema_type": input.schema_type,
            "file_size_bytes": input.file_size_bytes,
        }),
    )
    .await?;

    session.tx.commit().await?;
    success(row)
}

pub async fn create_scan(
    State(state): State<AppState>,
    mut session: AuthJwt,
    Json(input): Json<CreateExternalScanRequest>,
) -> ApiResult<Value> {
    session.require("asset.write")?;
    let tenant_id = session.claims.active_tenant_id;
    let actor = session.claims.sub;

    let scan_scope = input.scan_scope.as_deref().unwrap_or("full");
    if !matches!(scan_scope, "network_tls_http" | "api_dast" | "full") {
        return Err(ApiError::invalid(
            "scan_scope must be `network_tls_http`, `api_dast`, or `full`",
        ));
    }
    let timeout_seconds = input.timeout_seconds.unwrap_or(600);
    if !(30..=1800).contains(&timeout_seconds) {
        return Err(ApiError::invalid("timeout_seconds must be between 30 and 1800"));
    }

    let asset: AssetVerificationTarget = sqlx::query_as(
        "SELECT asset_type, identifier, verification_status
         FROM assets
         WHERE id = $1 AND status IS DISTINCT FROM 'revoked'
         FOR SHARE",
    )
    .bind(input.asset_id)
    .fetch_optional(&mut *session.tx)
    .await?
    .ok_or(ApiError::NOT_FOUND)?;

    if !matches!(asset.asset_type.as_str(), "domain" | "api_endpoint") {
        return Err(ApiError::invalid(
            "External scans are supported only for `domain` and `api_endpoint` assets",
        ));
    }

    // Strictly reject unverified external targets AND persist audit log atomically
    if !super::server_domain_proof_controller::eligible_for_scan(&mut session.tx, input.asset_id, &asset.identifier,
            state.scanner_http_fetcher.as_ref(), state.dns_resolver.as_ref()).await? {
        audit(
            &mut session.tx,
            tenant_id,
            actor,
            "external_scan.rejected_unverified",
            Some(input.asset_id),
            json!({
                "asset_type": asset.asset_type,
                "verification_status": asset.verification_status,
            }),
        )
        .await?;
        session.tx.commit().await?;
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "asset_not_verified",
            Cow::Borrowed(
                "Target domain/API ownership must be verified via DNS TXT, HTTP file, or active agent before scanning",
            ),
        ));
    }

    // Strict SSRF literal & DNS resolution check before queueing job
    let (_scheme, host, port) = OwnershipVerificationService::parse_target_endpoint(&asset.identifier)?;
    if let Err(ssrf_err) =
        SsrfGuardService::resolve_and_pin_host(state.dns_resolver.as_ref(), &host, port).await
    {
        audit(
            &mut session.tx,
            tenant_id,
            actor,
            "external_scan.rejected_ssrf",
            Some(input.asset_id),
            json!({ "reason": ssrf_err.to_string() }),
        )
        .await?;
        session.tx.commit().await?;
        return Err(ApiError::invalid(format!(
            "Target rejected by SSRF guard: {ssrf_err}"
        )));
    }

    if let Some(sid) = input.schema_id {
        let valid_schema: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                SELECT 1 FROM api_scan_schemas
                WHERE id = $1 AND asset_id = $2
            )",
        )
        .bind(sid)
        .bind(input.asset_id)
        .fetch_one(&mut *session.tx)
        .await?;
        if !valid_schema {
            return Err(ApiError::invalid("Invalid schema_id for target asset"));
        }
    } else if scan_scope == "api_dast" {
        return Err(ApiError::invalid(
            "schema_id is required when scan_scope is `api_dast`",
        ));
    }

    let tier_priority =
        SubscriptionQuotaGuard::enforce_and_consume_external_scan_quota(&mut session.tx, tenant_id)
            .await?;

    let scan_run_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO external_scan_runs
            (tenant_id, id, asset_id, schema_id, trigger_mode, scan_scope, stage, status, tier_priority, timeout_seconds, triggered_by_user_id)
         VALUES ($1, $2, $3, $4, 'on_demand', $5, 'queued', 'pending', $6, $7, $8)",
    )
    .bind(tenant_id)
    .bind(scan_run_id)
    .bind(input.asset_id)
    .bind(input.schema_id)
    .bind(scan_scope)
    .bind(tier_priority)
    .bind(timeout_seconds)
    .bind(actor)
    .execute(&mut *session.tx)
    .await?;

    let job_id = JobQueueWorker::enqueue_with_priority_in_tx(
        &mut session.tx,
        JobQueueKind::Scanner,
        "external_scan",
        Some(tenant_id),
        json!({
            "scan_run_id": scan_run_id,
            "asset_id": input.asset_id,
            "schema_id": input.schema_id,
            "scan_scope": scan_scope,
            "timeout_seconds": timeout_seconds,
        }),
        tier_priority,
        1,
    )
    .await?;

    let scan_run: Value = sqlx::query_scalar(
        "UPDATE external_scan_runs
         SET job_id = $2, updated_at = now()
         WHERE id = $1
         RETURNING to_jsonb(external_scan_runs.*)",
    )
    .bind(scan_run_id)
    .bind(job_id)
    .fetch_one(&mut *session.tx)
    .await?;

    audit(
        &mut session.tx,
        tenant_id,
        actor,
        "external_scan.queued",
        Some(scan_run_id),
        json!({
            "asset_id": input.asset_id,
            "scan_scope": scan_scope,
            "tier_priority": tier_priority,
            "job_id": job_id,
        }),
    )
    .await?;

    session.tx.commit().await?;
    success(scan_run)
}

pub async fn list_scans(
    mut session: AuthJwt,
    Query(filter): Query<ExternalScanFilter>,
) -> ApiResult<Vec<Value>> {
    session.require("asset.read")?;
    let rows: Vec<Value> = sqlx::query_scalar(
        "SELECT to_jsonb(r)
         FROM external_scan_runs r
         WHERE ($1::uuid IS NULL OR r.asset_id = $1)
         ORDER BY r.created_at DESC, r.id DESC
         LIMIT 100",
    )
    .bind(filter.asset_id)
    .fetch_all(&mut *session.tx)
    .await?;
    success(rows)
}

pub async fn get_scan(mut session: AuthJwt, Path(id): Path<Uuid>) -> ApiResult<Value> {
    session.require("asset.read")?;
    let row: Value = sqlx::query_scalar(
        "SELECT to_jsonb(r) FROM external_scan_runs r WHERE r.id = $1",
    )
    .bind(id)
    .fetch_optional(&mut *session.tx)
    .await?
    .ok_or(ApiError::NOT_FOUND)?;
    success(row)
}
