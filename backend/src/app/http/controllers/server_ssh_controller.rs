use std::net::IpAddr;

use axum::{
    extract::{Path, State},
    http::header::CACHE_CONTROL,
    response::IntoResponse,
    Json,
};
use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::{
    app::http::{
        controllers::{asset_controller::ensure_writable, auth_controller::audit},
        middleware::auth_jwt::AuthJwt,
        resources::control_plane::{success, ApiError, ApiResult},
    },
    bootstrap::app_state::AppState,
};

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq, sqlx::FromRow)]
#[serde(deny_unknown_fields)]
pub(crate) struct SshProfile {
    host: String,
    port: i32,
    username: String,
    host_key_fingerprint: String,
}

impl SshProfile {
    fn validate(mut self) -> Result<Self, ApiError> {
        self.host = self.host.trim().to_ascii_lowercase();
        let host_valid = valid_ssh_host(&self.host);
        let user_valid = (1..=64).contains(&self.username.len())
            && self
                .username
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            && !self.username.starts_with('-');
        let fingerprint_valid = self
            .host_key_fingerprint
            .strip_prefix("SHA256:")
            .filter(|tail| tail.len() == 43)
            .is_some_and(|tail| {
                STANDARD_NO_PAD
                    .decode(tail)
                    .is_ok_and(|bytes| bytes.len() == 32)
            });
        if !host_valid || !(1..=65535).contains(&self.port) || !user_valid || !fingerprint_valid {
            return Err(ApiError::invalid(
                "Provide a valid SSH host, port, user and SHA256 host key fingerprint",
            ));
        }
        Ok(self)
    }
}

pub(crate) fn valid_ssh_host(host: &str) -> bool {
    host.parse::<IpAddr>().is_ok() || valid_hostname(host)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AgentSshHost {
    username: String,
    port: i32,
    host_key_fingerprint: String,
}

pub(crate) async fn complete_enrollment_profile(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tenant: Uuid,
    agent: Uuid,
    asset: Uuid,
    metadata: AgentSshHost,
) -> Result<(), ApiError> {
    let pending: Option<(Uuid, String, String)> = sqlx::query_as(
        "SELECT t.ssh_operator_id, t.ssh_passphrase_hash, a.identifier
         FROM agent_enrollment_tokens t
         JOIN assets a ON (a.tenant_id, a.id) = (t.tenant_id, t.asset_id)
         JOIN tenant_memberships m ON (m.tenant_id, m.user_id) = (t.tenant_id, t.ssh_operator_id)
         WHERE t.ssh_agent_id = $1 AND t.asset_id = $2 AND t.consumed_at > now() - interval '30 minutes'
           AND t.ssh_passphrase_hash IS NOT NULL AND t.revoked_at IS NULL AND m.status = 'active'
         FOR UPDATE OF t",
    ).bind(agent).bind(asset).fetch_optional(&mut **tx).await?;
    let Some((operator, hash, host)) = pending else { return Ok(()) };
    let profile = SshProfile {
        host, username: metadata.username, port: metadata.port, host_key_fingerprint: metadata.host_key_fingerprint,
    }.validate()?;
    let created = sqlx::query(
        "INSERT INTO server_ssh_profiles (tenant_id, asset_id, host, port, username, host_key_fingerprint)
         VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING",
    ).bind(tenant).bind(asset).bind(profile.host).bind(profile.port).bind(profile.username)
        .bind(profile.host_key_fingerprint).execute(&mut **tx).await?;
    if created.rows_affected() == 1 {
        sqlx::query("INSERT INTO server_ssh_verifiers (tenant_id, asset_id, user_id, passphrase_hash) VALUES ($1, $2, $3, $4)")
            .bind(tenant).bind(asset).bind(operator).bind(hash).execute(&mut **tx).await?;
        audit(tx, tenant, operator, "server_ssh.enrollment_profile_configured", Some(asset), json!({ "agent_id": agent })).await?;
    }
    sqlx::query(
        "UPDATE agent_enrollment_tokens SET ssh_operator_id = NULL, ssh_passphrase_hash = NULL, ssh_agent_id = NULL
         WHERE ssh_agent_id = $1 AND ssh_passphrase_hash IS NOT NULL",
    ).bind(agent).execute(&mut **tx).await?;
    Ok(())
}

pub(crate) fn valid_hostname(host: &str) -> bool {
    (1..=253).contains(&host.len())
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshCredentials {
    passphrase: String,
    mfa_code: String,
    profile: Option<SshProfile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshRevoke {
    mfa_code: String,
}

async fn server_status(session: &mut AuthJwt, asset: Uuid) -> Result<String, ApiError> {
    session.require("agent.enroll")?;
    sqlx::query_scalar(
        "SELECT status FROM assets WHERE id = $1 AND asset_type = 'server' AND archived_at IS NULL
           AND status IN ('active', 'offline', 'pending_enrollment') FOR SHARE",
    )
    .bind(asset)
    .fetch_optional(&mut *session.tx)
    .await?
    .ok_or(ApiError::NOT_FOUND)
}

async fn audit_ssh(session: &mut AuthJwt, asset: Uuid, action: &str) -> Result<(), ApiError> {
    audit(
        &mut session.tx,
        session.claims.active_tenant_id,
        session.claims.sub,
        action,
        Some(asset),
        json!({}),
    )
    .await
}

async fn check_attempt(
    state: &AppState,
    session: &mut AuthJwt,
    asset: Uuid,
) -> Result<(), ApiError> {
    if !state
        .auth_rate_limit
        .allow(format!("ssh:{}", session.claims.sub))
    {
        audit_ssh(session, asset, "server_ssh.rate_limited").await?;
        return Err(ApiError::RATE_LIMITED);
    }
    Ok(())
}

pub(crate) fn validate_passphrase(input: &str) -> Result<(), ApiError> {
    if !(12..=256).contains(&input.len()) || input.trim().is_empty() {
        return Err(ApiError::invalid(
            "Enter a new passphrase of 12 to 256 bytes",
        ));
    }
    Ok(())
}

pub async fn status(mut session: AuthJwt, Path(asset): Path<Uuid>) -> ApiResult<Value> {
    let status = server_status(&mut session, asset).await?;
    let (configured, passphrase_set): (bool, bool) = sqlx::query_as(
        "SELECT EXISTS (SELECT 1 FROM server_ssh_profiles WHERE asset_id = $1),
                EXISTS (SELECT 1 FROM server_ssh_verifiers WHERE asset_id = $1 AND user_id = $2)",
    )
    .bind(asset)
    .bind(session.claims.sub)
    .fetch_one(&mut *session.tx)
    .await?;
    success(
        json!({ "configured": configured, "passphrase_set": passphrase_set, "active": status == "active" }),
    )
}

pub async fn configure(
    State(state): State<AppState>,
    mut session: AuthJwt,
    Path(asset): Path<Uuid>,
    Json(input): Json<SshCredentials>,
) -> ApiResult<Value> {
    server_status(&mut session, asset).await?;
    ensure_writable(&mut session).await?;
    if input.profile.is_some() {
        session.require("agent.revoke")?;
    }
    if let Err(error) = check_attempt(&state, &mut session, asset).await {
        session.tx.commit().await?;
        return Err(error);
    }
    validate_passphrase(&input.passphrase)?;
    let profile = input.profile.map(SshProfile::validate).transpose()?;
    if !super::auth_controller::consume_fresh_totp(&state, &mut session, &input.mfa_code).await? {
        audit_ssh(&mut session, asset, "server_ssh.rejected_mfa").await?;
        session.tx.commit().await?;
        return Err(ApiError::STEP_UP_FAILED);
    }
    let tenant = session.claims.active_tenant_id;
    let hash = state
        .auth
        .as_ref()
        .ok_or(ApiError::UNAVAILABLE)?
        .hash_password(input.passphrase)
        .await
        .ok_or(ApiError::UNAVAILABLE)?;
    if let Some(profile) = profile {
        // A changed destination invalidates every verifier for the previous destination.
        let changed = sqlx::query(
            "INSERT INTO server_ssh_profiles (tenant_id, asset_id, host, port, username, host_key_fingerprint)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (tenant_id, asset_id) DO UPDATE SET host = $3, port = $4, username = $5, host_key_fingerprint = $6
             WHERE (server_ssh_profiles.host, server_ssh_profiles.port, server_ssh_profiles.username, server_ssh_profiles.host_key_fingerprint)
                IS DISTINCT FROM ($3, $4, $5, $6)",
        ).bind(tenant).bind(asset).bind(profile.host).bind(profile.port).bind(profile.username)
            .bind(profile.host_key_fingerprint).execute(&mut *session.tx).await?;
        if changed.rows_affected() != 0 {
            sqlx::query("DELETE FROM server_ssh_verifiers WHERE asset_id = $1")
                .bind(asset)
                .execute(&mut *session.tx)
                .await?;
        }
    }
    sqlx::query_scalar::<_, Uuid>(
        "SELECT asset_id FROM server_ssh_profiles WHERE asset_id = $1 FOR SHARE",
    )
    .bind(asset)
    .fetch_optional(&mut *session.tx)
    .await?
    .ok_or(ApiError::NOT_FOUND)?;
    sqlx::query(
        "INSERT INTO server_ssh_verifiers (tenant_id, asset_id, user_id, passphrase_hash)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (tenant_id, asset_id, user_id) DO UPDATE SET passphrase_hash = EXCLUDED.passphrase_hash",
    ).bind(tenant).bind(asset).bind(session.claims.sub).bind(hash)
        .execute(&mut *session.tx).await?;
    audit_ssh(&mut session, asset, "server_ssh.configured").await?;
    session.tx.commit().await?;
    success(json!({ "configured": true }))
}

pub async fn open(
    State(state): State<AppState>,
    mut session: AuthJwt,
    Path(asset): Path<Uuid>,
    Json(input): Json<SshCredentials>,
) -> Result<impl IntoResponse, ApiError> {
    if server_status(&mut session, asset).await? != "active" {
        return Err(ApiError::conflict(
            "SSH access requires an active server agent",
        ));
    }
    sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM server_agents WHERE asset_id = $1 AND revoked_at IS NULL FOR SHARE",
    )
    .bind(asset)
    .fetch_optional(&mut *session.tx)
    .await?
    .ok_or(ApiError::NOT_FOUND)?;
    if let Err(error) = check_attempt(&state, &mut session, asset).await {
        session.tx.commit().await?;
        return Err(error);
    }
    if input.profile.is_some() {
        return Err(ApiError::invalid(
            "The SSH profile cannot be changed while opening access",
        ));
    }
    validate_passphrase(&input.passphrase)?;
    if !super::auth_controller::consume_fresh_totp(&state, &mut session, &input.mfa_code).await? {
        audit_ssh(&mut session, asset, "server_ssh.rejected_mfa").await?;
        session.tx.commit().await?;
        return Err(ApiError::STEP_UP_FAILED);
    }
    let profile: SshProfile = sqlx::query_as(
        "SELECT host, port, username, host_key_fingerprint FROM server_ssh_profiles WHERE asset_id = $1 FOR SHARE",
    ).bind(asset).fetch_optional(&mut *session.tx).await?.ok_or(ApiError::NOT_FOUND)?;
    let hash: String = sqlx::query_scalar(
        "SELECT passphrase_hash FROM server_ssh_verifiers WHERE asset_id = $1 AND user_id = $2 FOR SHARE",
    ).bind(asset).bind(session.claims.sub).fetch_optional(&mut *session.tx).await?.ok_or(ApiError::FORBIDDEN)?;
    let passphrase_ok = state
        .auth
        .as_ref()
        .ok_or(ApiError::UNAVAILABLE)?
        .verify_password(input.passphrase, hash)
        .await
        .ok_or(ApiError::UNAVAILABLE)?;
    let action = if passphrase_ok {
        "server_ssh.profile_opened"
    } else {
        "server_ssh.rejected"
    };
    audit_ssh(&mut session, asset, action).await?;
    session.tx.commit().await?;
    if !passphrase_ok {
        return Err(ApiError::STEP_UP_FAILED);
    }
    Ok(([(CACHE_CONTROL, "no-store")], success(profile)?))
}

pub async fn revoke(
    State(state): State<AppState>,
    mut session: AuthJwt,
    Path(asset): Path<Uuid>,
    Json(input): Json<SshRevoke>,
) -> ApiResult<Value> {
    server_status(&mut session, asset).await?;
    session.require("agent.revoke")?;
    if let Err(error) = check_attempt(&state, &mut session, asset).await {
        session.tx.commit().await?;
        return Err(error);
    }
    if !super::auth_controller::consume_fresh_totp(&state, &mut session, &input.mfa_code).await? {
        audit_ssh(&mut session, asset, "server_ssh.rejected_mfa").await?;
        session.tx.commit().await?;
        return Err(ApiError::STEP_UP_FAILED);
    }
    sqlx::query("DELETE FROM server_ssh_profiles WHERE asset_id = $1")
        .bind(asset)
        .execute(&mut *session.tx)
        .await?;
    audit_ssh(&mut session, asset, "server_ssh.revoked").await?;
    session.tx.commit().await?;
    success(json!({ "revoked": true }))
}
