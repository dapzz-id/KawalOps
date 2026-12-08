use axum::{
    extract::{Path, Query, State},
    Json,
};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::{
    app::{
        http::{
            controllers::auth_controller::audit,
            middleware::auth_jwt::AuthJwt,
            requests::mobile_scan_request::{
                MobileScanFilter, PresignMobileScanRequest, SubmitMobileScanRequest,
            },
            resources::control_plane::{success, ApiError, ApiResult},
        },
        jobs::worker::JobQueueWorker,
        models::job::JobQueueKind,
        services::{
            mobile_archive_guard::MobilePlatform,
            r2_presign_service::MAX_MOBILE_UPLOAD_BYTES,
            subscription_quota_guard::SubscriptionQuotaGuard,
        },
    },
    bootstrap::app_state::AppState,
};

#[derive(Debug, sqlx::FromRow)]
struct SubmittedMobileScanRow {
    asset_id: Uuid,
    object_key: String,
    status: String,
}

pub async fn presign_upload(
    State(state): State<AppState>,
    mut session: AuthJwt,
    Json(input): Json<PresignMobileScanRequest>,
) -> ApiResult<Value> {
    session.require("asset.write")?;
    let tenant_id = session.claims.active_tenant_id;
    let actor = session.claims.sub;

    let Some(platform) = MobilePlatform::from_str_opt(&input.platform) else {
        return Err(ApiError::invalid(
            "Invalid mobile platform (must be `android` or `ios`)",
        ));
    };

    if input.content_length == 0 || input.content_length > MAX_MOBILE_UPLOAD_BYTES {
        return Err(ApiError::invalid(
            "file size (`content_length`) must be between 1 byte and 150 MiB",
        ));
    }

    // Strict quota & Trial lock BEFORE issuing any R2 Presigned Upload URL
    if let Err(quota_err) =
        SubscriptionQuotaGuard::check_mobile_scan_presign_quota(&mut session.tx, tenant_id).await
    {
        audit(
            &mut session.tx,
            tenant_id,
            actor,
            "mobile_scan.quota_rejected",
            Some(input.asset_id),
            json!({
                "stage": "presign_upload",
                "platform": platform.as_str(),
                "reason": quota_err.2.as_ref(),
            }),
        )
        .await?;
        session.tx.commit().await?;
        return Err(quota_err);
    }

    let valid_asset: bool = sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1 FROM assets
            WHERE id = $1
              AND asset_type = 'mobile_app'
              AND status IS DISTINCT FROM 'revoked'
        )",
    )
    .bind(input.asset_id)
    .fetch_one(&mut *session.tx)
    .await?;
    if !valid_asset {
        return Err(ApiError::invalid(
            "Mobile scan asset_id must reference an active `mobile_app` asset",
        ));
    }

    let scan_id = Uuid::new_v4();
    let presigned = state
        .r2_presign
        .presign_mobile_scan_upload(
            tenant_id,
            scan_id,
            platform.as_str(),
            &input.file_name,
            &input.content_type,
            input.content_length,
            Some(600),
        )
        .map_err(|e| ApiError::invalid(e.to_string()))?;

    let scan_row: Value = sqlx::query_scalar(
        "INSERT INTO mobile_static_scans
            (tenant_id, id, asset_id, platform, file_name, object_key, file_size_bytes, status, created_by_user_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, 'awaiting_upload', $8)
         RETURNING to_jsonb(mobile_static_scans.*)",
    )
    .bind(tenant_id)
    .bind(scan_id)
    .bind(input.asset_id)
    .bind(platform.as_str())
    .bind(input.file_name.trim())
    .bind(&presigned.object_key)
    .bind(input.content_length as i64)
    .bind(actor)
    .fetch_one(&mut *session.tx)
    .await?;

    audit(
        &mut session.tx,
        tenant_id,
        actor,
        "mobile_scan.presigned",
        Some(scan_id),
        json!({
            "asset_id": input.asset_id,
            "platform": platform.as_str(),
            "file_size_bytes": input.content_length,
        }),
    )
    .await?;

    session.tx.commit().await?;
    success(json!({
        "scan": scan_row,
        "upload": presigned,
    }))
}

pub async fn submit(
    State(state): State<AppState>,
    mut session: AuthJwt,
    Path(id): Path<Uuid>,
    body: Option<Json<SubmitMobileScanRequest>>,
) -> ApiResult<Value> {
    session.require("asset.write")?;
    let tenant_id = session.claims.active_tenant_id;
    let actor = session.claims.sub;
    let payload = body.map(|b| b.0).unwrap_or_default();

    let clean_sha = if let Some(ref raw) = payload.sha256_digest {
        let hex = raw.trim().to_ascii_lowercase();
        if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ApiError::invalid("sha256_digest must be a 64-char hex digest"));
        }
        Some(hex)
    } else {
        None
    };

    let scan: SubmittedMobileScanRow = sqlx::query_as(
        "SELECT asset_id, object_key, status
         FROM mobile_static_scans
         WHERE id = $1
         FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(&mut *session.tx)
    .await?
    .ok_or(ApiError::NOT_FOUND)?;

    if scan.status != "awaiting_upload" {
        return Err(ApiError::conflict(format!(
            "Mobile scan `{id}` is already in `{}` state",
            scan.status
        )));
    }

    // Verify uploaded object presence and size bounds on R2 via HEAD before queueing worker
    let meta = state
        .r2_object_client
        .head_object(tenant_id, &scan.object_key)
        .await
        .map_err(|e| ApiError::invalid(format!("Failed verifying R2 object: {e}")))?;

    if !meta.exists {
        return Err(ApiError::invalid(
            "Uploaded .apk/.ipa binary not found in Cloudflare R2; finish PUT upload before submit",
        ));
    }
    if let Some(len) = meta.content_length {
        if len == 0 || len > MAX_MOBILE_UPLOAD_BYTES {
            return Err(ApiError::invalid(
                "Uploaded R2 binary size is invalid or exceeds 150 MiB limit",
            ));
        }
    }

    let tier_priority = match SubscriptionQuotaGuard::enforce_and_consume_mobile_scan_quota(
        &mut session.tx,
        tenant_id,
    )
    .await
    {
        Ok(p) => p,
        Err(quota_err) => {
            audit(
                &mut session.tx,
                tenant_id,
                actor,
                "mobile_scan.quota_rejected",
                Some(id),
                json!({
                    "stage": "submit",
                    "asset_id": scan.asset_id,
                    "reason": quota_err.2.as_ref(),
                }),
            )
            .await?;
            session.tx.commit().await?;
            return Err(quota_err);
        }
    };

    let job_id = JobQueueWorker::enqueue_with_priority_in_tx(
        &mut session.tx,
        JobQueueKind::Scanner,
        "mobile_static_scan",
        Some(tenant_id),
        json!({
            "mobile_scan_id": id,
            "asset_id": scan.asset_id,
            "timeout_seconds": 600,
        }),
        tier_priority,
        1,
    )
    .await?;

    let updated: Value = sqlx::query_scalar(
        "UPDATE mobile_static_scans
         SET status = 'queued',
             sha256_digest = COALESCE($2, sha256_digest),
             job_id = $3,
             updated_at = now()
         WHERE id = $1
         RETURNING to_jsonb(mobile_static_scans.*)",
    )
    .bind(id)
    .bind(&clean_sha)
    .bind(job_id)
    .fetch_one(&mut *session.tx)
    .await?;

    audit(
        &mut session.tx,
        tenant_id,
        actor,
        "mobile_scan.submitted",
        Some(id),
        json!({
            "asset_id": scan.asset_id,
            "job_id": job_id,
            "tier_priority": tier_priority,
        }),
    )
    .await?;

    session.tx.commit().await?;
    success(updated)
}

pub async fn list_scans(
    mut session: AuthJwt,
    Query(filter): Query<MobileScanFilter>,
) -> ApiResult<Vec<Value>> {
    session.require("asset.read")?;
    let rows: Vec<Value> = sqlx::query_scalar(
        "SELECT to_jsonb(m)
         FROM mobile_static_scans m
         WHERE ($1::uuid IS NULL OR m.asset_id = $1)
         ORDER BY m.created_at DESC, m.id DESC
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
        "SELECT to_jsonb(m) FROM mobile_static_scans m WHERE m.id = $1",
    )
    .bind(id)
    .fetch_optional(&mut *session.tx)
    .await?
    .ok_or(ApiError::NOT_FOUND)?;
    success(row)
}
