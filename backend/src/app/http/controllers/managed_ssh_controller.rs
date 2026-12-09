use axum::extract::{Path, State};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ring::signature::{UnparsedPublicKey, ED25519};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::{
    app::http::{
        controllers::{
            asset_controller::ensure_writable,
            auth_controller::{audit, consume_fresh_totp},
        },
        middleware::auth_jwt::AuthJwt,
        resources::control_plane::{success, ApiError, ApiResult},
    },
    bootstrap::app_state::AppState,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentProof {
    pub challenge_id: Uuid,
    pub device_id: Uuid,
    pub public_key: String,
    pub signature: String,
}

fn challenge_message(
    tenant: Uuid,
    asset: Uuid,
    operator: Uuid,
    session: Uuid,
    challenge: Uuid,
) -> String {
    format!("kawalops-managed-ssh-enrollment-v1|{tenant}|{asset}|{operator}|{session}|{challenge}|")
}

pub async fn challenge(
    State(state): State<AppState>,
    mut session: AuthJwt,
    Path(asset): Path<Uuid>,
) -> ApiResult<Value> {
    session.require("agent.enroll")?;
    ensure_writable(&mut session).await?;
    let tenant = session.claims.active_tenant_id;
    let actor = session.claims.sub;
    let sid = session.claims.sid;
    if !state
        .auth_rate_limit
        .allow(format!("managed-ssh-challenge:{actor}"))
    {
        return Err(ApiError::RATE_LIMITED);
    }
    let challenge: Uuid = sqlx::query_scalar(
        "INSERT INTO managed_ssh_enrollment_challenges (tenant_id, asset_id, operator_id, session_id)
         SELECT tenant_id, id, $2, $3 FROM assets
         WHERE id = $1 AND asset_type = 'server' AND status = 'pending_enrollment'
         ON CONFLICT (tenant_id, asset_id, operator_id) DO UPDATE
         SET id = gen_random_uuid(), session_id = EXCLUDED.session_id, expires_at = EXCLUDED.expires_at
         RETURNING id",
    ).bind(asset).bind(actor).bind(sid).fetch_optional(&mut *session.tx).await?.ok_or(ApiError::NOT_FOUND)?;
    session.tx.commit().await?;
    success(
        json!({"id": challenge, "message": challenge_message(tenant, asset, actor, sid, challenge), "expires_in_seconds": 300}),
    )
}

pub(super) async fn bind_enrollment(
    state: &AppState,
    session: &mut AuthJwt,
    asset: Uuid,
    mfa_code: Option<&str>,
    proof: &EnrollmentProof,
) -> Result<Uuid, ApiError> {
    let tenant = session.claims.active_tenant_id;
    let actor = session.claims.sub;
    let sid = session.claims.sid;
    if !state
        .auth_rate_limit
        .allow(format!("managed-ssh-registration:{actor}"))
    {
        return Err(ApiError::RATE_LIMITED);
    }
    if proof.public_key.len() != 43 || proof.signature.len() != 86 || proof.device_id.is_nil() {
        return Err(ApiError::invalid("Invalid managed SSH key proof"));
    }
    let public = URL_SAFE_NO_PAD
        .decode(&proof.public_key)
        .map_err(|_| ApiError::invalid("Invalid SSH public key"))?;
    let signature = URL_SAFE_NO_PAD
        .decode(&proof.signature)
        .map_err(|_| ApiError::invalid("Invalid SSH signature"))?;
    let message = format!(
        "{}{}",
        challenge_message(tenant, asset, actor, sid, proof.challenge_id),
        proof.device_id
    );
    UnparsedPublicKey::new(&ED25519, &public)
        .verify(message.as_bytes(), &signature)
        .map_err(|_| ApiError::invalid("SSH key possession proof failed"))?;
    sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM assets WHERE id = $1 AND asset_type = 'server' AND status = 'pending_enrollment' FOR UPDATE",
    ).bind(asset).fetch_optional(&mut *session.tx).await?.ok_or(ApiError::NOT_FOUND)?;
    let removed = sqlx::query(
        "DELETE FROM managed_ssh_enrollment_challenges WHERE asset_id = $1 AND operator_id = $2
         AND id = $3 AND session_id = $4 AND expires_at > now()",
    )
    .bind(asset)
    .bind(actor)
    .bind(proof.challenge_id)
    .bind(sid)
    .execute(&mut *session.tx)
    .await?;
    if removed.rows_affected() != 1 {
        return Err(ApiError::conflict(
            "SSH enrollment challenge is no longer valid",
        ));
    }
    if !consume_fresh_totp(state, session, mfa_code.ok_or(ApiError::MFA_REQUIRED)?).await? {
        return Err(ApiError::STEP_UP_FAILED);
    }
    let device: Uuid = sqlx::query_scalar(
        "INSERT INTO managed_ssh_devices (tenant_id, asset_id, id, operator_id, public_key)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (tenant_id, asset_id, id) DO UPDATE SET public_key = EXCLUDED.public_key
         WHERE managed_ssh_devices.operator_id = EXCLUDED.operator_id
           AND managed_ssh_devices.public_key = EXCLUDED.public_key
           AND managed_ssh_devices.revoked_at IS NULL
         RETURNING id",
    )
    .bind(tenant)
    .bind(asset)
    .bind(proof.device_id)
    .bind(actor)
    .bind(public)
    .fetch_optional(&mut *session.tx)
    .await?
    .ok_or_else(|| ApiError::conflict("SSH device is unavailable"))?;
    audit(
        &mut session.tx,
        tenant,
        actor,
        "managed_ssh.device_registered",
        Some(asset),
        json!({"device_id": device}),
    )
    .await?;
    Ok(device)
}
