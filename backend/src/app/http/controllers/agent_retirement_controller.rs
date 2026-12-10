use axum::{
    extract::{Path, State},
    http::HeaderMap,
    Json,
};
use chrono::{Duration, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::{
    app::{
        http::{
            controllers::auth_controller::{audit, consume_fresh_totp},
            middleware::auth_jwt::AuthJwt,
            resources::control_plane::{success, ApiError, ApiResult},
        },
        services::{asset_credential_revoker, remediation_catalog_service::encode_hex},
    },
    bootstrap::app_state::AppState,
};

const KIND: &str = "agent.retire";

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum RetirementAction {
    Uninstall,
    RevokeNow,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetirementRequest {
    action: RetirementAction,
    confirmed: bool,
    mfa_code: String,
}

async fn current(
    tx: &mut Transaction<'_, Postgres>,
    asset: Uuid,
) -> Result<Option<Value>, ApiError> {
    sqlx::query_scalar(
        "SELECT jsonb_build_object('id', r.id, 'status', r.status, 'result_code', r.result_code,
           'expires_at', r.expires_at, 'completed_at', r.completed_at)
         FROM agent_retirements r WHERE r.asset_id = $1",
    )
    .bind(asset)
    .fetch_optional(&mut **tx)
    .await
    .map_err(Into::into)
}

pub async fn status(mut session: AuthJwt, Path(asset): Path<Uuid>) -> ApiResult<Option<Value>> {
    session.require("asset.read")?;
    success(current(&mut session.tx, asset).await?)
}

pub async fn begin(
    State(state): State<AppState>,
    mut session: AuthJwt,
    Path(asset): Path<Uuid>,
    Json(input): Json<RetirementRequest>,
) -> ApiResult<Value> {
    session.require("agent.revoke")?;
    session.require("asset.delete")?;
    if !input.confirmed {
        return Err(ApiError::invalid("Konfirmasi server diperlukan."));
    }
    let actor = session.claims.sub;
    let tenant = session.claims.active_tenant_id;
    sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM assets WHERE id = $1 AND asset_type = 'server' FOR UPDATE",
    )
    .bind(asset)
    .fetch_optional(&mut *session.tx)
    .await?
    .ok_or(ApiError::NOT_FOUND)?;
    let existing = current(&mut session.tx, asset).await?;
    if let Some(value) = &existing {
        if input.action != RetirementAction::RevokeNow || value["status"] != "pending" {
            return success(value.clone());
        }
    }
    if !state
        .auth_rate_limit
        .allow(format!("agent-retirement:{actor}"))
    {
        return Err(ApiError::RATE_LIMITED);
    }
    if !consume_fresh_totp(&state, &mut session, &input.mfa_code).await? {
        return Err(ApiError::STEP_UP_FAILED);
    }
    if existing.is_some() {
        finish(
            &mut session.tx,
            tenant,
            asset,
            Some(actor),
            "manual_required",
            "emergency_revoke",
            None,
        )
        .await?;
    } else {
        let target: Option<(Uuid, bool, Option<String>)> = sqlx::query_as(
            "SELECT id, retirement_ready, remediation_key_fingerprint
             FROM server_agents WHERE asset_id = $1 AND revoked_at IS NULL FOR UPDATE",
        )
        .bind(asset)
        .fetch_optional(&mut *session.tx)
        .await?;
        let id = Uuid::new_v4();
        let expires = (Utc::now() + Duration::minutes(15)).timestamp();
        let mut nonce_bytes = [0_u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = encode_hex(&nonce_bytes);
        let signature = match (
            &input.action,
            target.as_ref(),
            state.remediation_signer.as_ref(),
        ) {
            (RetirementAction::Uninstall, Some((agent, true, Some(key))), Some(signer))
                if *key == signer.public_key_fingerprint() =>
            {
                Some(signer.sign_job(id, tenant, *agent, KIND, "{}", &nonce, expires))
            }
            _ => None,
        };
        let pending = signature.is_some();
        sqlx::query(
            "INSERT INTO agent_retirements
             (tenant_id, asset_id, id, agent_id, requested_by, status, result_code, nonce, signature, expires_at, completed_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, to_timestamp($10), CASE WHEN $6 = 'pending' THEN NULL ELSE now() END)",
        ).bind(tenant).bind(asset).bind(id).bind(target.map(|(agent, _, _)| agent)).bind(actor)
            .bind(if pending { "pending" } else { "manual_required" })
            .bind((!pending).then_some(if input.action == RetirementAction::RevokeNow {
                "emergency_revoke"
            } else {
                "local_cleanup_not_authorized"
            }))
            .bind(nonce).bind(signature).bind(expires as f64).execute(&mut *session.tx).await?;
        sqlx::query(
            "UPDATE server_agents SET remediation_execute_enabled = false, retirement_only = true WHERE asset_id = $1",
        ).bind(asset).execute(&mut *session.tx).await?;
        sqlx::query(
            "UPDATE assets SET archived_at = now(), updated_at = now(), status = CASE WHEN status IN ('active', 'offline') THEN 'revoked' ELSE status END WHERE id = $1",
        ).bind(asset).execute(&mut *session.tx).await?;
        revoke_operational_access(&mut session.tx, asset).await?;
        if !pending {
            asset_credential_revoker::revoke_agent_credentials(&mut session.tx, asset).await?;
        }
        audit(
            &mut session.tx,
            tenant,
            actor,
            "agent.retirement_requested",
            Some(asset),
            json!({ "retirement_id": id, "cleanup_pending": pending }),
        )
        .await?;
    }
    let result = current(&mut session.tx, asset)
        .await?
        .ok_or(ApiError::NOT_FOUND)?;
    session.tx.commit().await?;
    success(result)
}

async fn revoke_operational_access(
    tx: &mut Transaction<'_, Postgres>,
    asset: Uuid,
) -> Result<(), ApiError> {
    asset_credential_revoker::revoke_managed_ssh(tx, asset).await?;
    sqlx::query("UPDATE agent_enrollment_tokens SET revoked_at = now(), ssh_passphrase_hash = NULL WHERE asset_id = $1 AND revoked_at IS NULL")
        .bind(asset).execute(&mut **tx).await?;
    sqlx::query("DELETE FROM server_ssh_profiles WHERE asset_id = $1")
        .bind(asset)
        .execute(&mut **tx)
        .await?;
    sqlx::query("DELETE FROM asset_credentials WHERE asset_id = $1")
        .bind(asset)
        .execute(&mut **tx)
        .await?;
    sqlx::query("DELETE FROM jobs WHERE status = 'pending' AND payload->>'asset_id' = $1")
        .bind(asset.to_string())
        .execute(&mut **tx)
        .await?;
    sqlx::query(
        "UPDATE remediation_jobs SET status = 'rejected', updated_at = now(), error_message = 'server_retired'
         WHERE asset_id = $1 AND status = 'pending'",
    ).bind(asset).execute(&mut **tx).await?;
    Ok(())
}

pub(crate) async fn task(
    tx: &mut Transaction<'_, Postgres>,
    agent: Uuid,
) -> Result<Option<Value>, ApiError> {
    sqlx::query_scalar(
        "SELECT jsonb_build_object('id', id, 'tenant_id', tenant_id, 'agent_id', agent_id,
             'nonce', nonce, 'signature', signature, 'expires_at', floor(extract(epoch FROM expires_at))::bigint)
         FROM agent_retirements WHERE agent_id = $1 AND status = 'pending' AND expires_at > now()",
    ).bind(agent).fetch_optional(&mut **tx).await.map_err(Into::into)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetirementReport {
    id: Uuid,
    result: RetirementResult,
    cleanup: CleanupEvidence,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CleanupEvidence {
    service: bool,
    credentials: bool,
    grants: bool,
    web_artifacts: bool,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum RetirementResult {
    Cleaned,
    ManagedFilesRemain,
    CannotStop,
    LocalPermissionMissing,
}

pub async fn report(
    State(state): State<AppState>,
    Path((tenant, agent)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    Json(input): Json<RetirementReport>,
) -> ApiResult<Value> {
    let (mut tx, _) =
        super::agent_controller::authenticated_agent(&state, &headers, tenant, agent).await?;
    let asset: Uuid = sqlx::query_scalar(
        "SELECT asset_id FROM agent_retirements
         WHERE id = $1 AND agent_id = $2 AND status = 'pending' AND expires_at > now() FOR UPDATE",
    )
    .bind(input.id)
    .bind(agent)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(ApiError::FORBIDDEN)?;
    let code = match input.result {
        RetirementResult::Cleaned => "host_reported_cleanup",
        RetirementResult::ManagedFilesRemain => "managed_files_remain",
        RetirementResult::CannotStop => "cannot_stop_agent",
        RetirementResult::LocalPermissionMissing => "local_permission_missing",
    };
    let complete = input.cleanup.service
        && input.cleanup.credentials
        && input.cleanup.grants
        && input.cleanup.web_artifacts;
    if complete != (input.result == RetirementResult::Cleaned) {
        return Err(ApiError::invalid(
            "Hasil pembersihan tidak sesuai dengan laporan komponen.",
        ));
    }
    let status = if complete {
        "cleaned"
    } else {
        "manual_required"
    };
    finish(
        &mut tx,
        tenant,
        asset,
        None,
        status,
        code,
        Some(input.cleanup),
    )
    .await?;
    tx.commit().await?;
    success(json!({ "accepted": true }))
}

async fn finish(
    tx: &mut Transaction<'_, Postgres>,
    tenant: Uuid,
    asset: Uuid,
    actor: Option<Uuid>,
    status: &str,
    result: &str,
    cleanup: Option<CleanupEvidence>,
) -> Result<(), ApiError> {
    sqlx::query(
        "UPDATE agent_retirements SET status = $2, result_code = $3, completed_at = now()
         WHERE asset_id = $1 AND status = 'pending'",
    )
    .bind(asset)
    .bind(status)
    .bind(result)
    .execute(&mut **tx)
    .await?;
    asset_credential_revoker::revoke_agent_credentials(tx, asset).await?;
    if let Some(actor) = actor {
        audit(
            tx,
            tenant,
            actor,
            "agent.retirement_completed",
            Some(asset),
            json!({ "result": result }),
        )
        .await?;
    } else {
        sqlx::query("INSERT INTO audit_logs (tenant_id, action, target_id, details) VALUES ($1, 'agent.retirement_reported', $2, $3)")
            .bind(tenant).bind(asset).bind(json!({ "result": result, "cleanup": cleanup })).execute(&mut **tx).await?;
    }
    Ok(())
}
