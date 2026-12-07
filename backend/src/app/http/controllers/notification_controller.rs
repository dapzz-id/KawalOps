use axum::{
    extract::{Path, State},
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::{
    app::{
        http::{
            controllers::{asset_controller::ensure_writable, auth_controller::audit},
            middleware::auth_jwt::AuthJwt,
            resources::control_plane::{success, ApiError, ApiResult},
        },
        services::notification_service::NotificationService,
    },
    bootstrap::app_state::AppState,
};

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ChannelInput {
    Email { address: String, enabled: bool },
    Slack { webhook_url: String, enabled: bool },
}

impl ChannelInput {
    fn storage(self, state: &AppState, tenant: Uuid, id: Uuid) -> Result<ChannelStorage, ApiError> {
        match self {
            Self::Email { address, enabled } => {
                let parsed: lettre::Address = address
                    .trim()
                    .parse()
                    .map_err(|_| ApiError::invalid("Invalid email address"))?;
                Ok(ChannelStorage {
                    kind: "email",
                    email: Some(parsed.to_string()),
                    encrypted_slack: None,
                    enabled,
                })
            }
            Self::Slack {
                webhook_url,
                enabled,
            } => {
                if webhook_url.len() > 1024
                    || !NotificationService::valid_slack_webhook(&webhook_url)
                {
                    return Err(ApiError::invalid("Invalid Slack incoming webhook URL"));
                }
                let mfa = state.mfa.as_ref().ok_or(ApiError::UNAVAILABLE)?;
                let context = NotificationService::slack_context(tenant, id);
                let encrypted = mfa
                    .encrypt(webhook_url.as_bytes(), context.as_bytes())
                    .map_err(|_| ApiError::UNAVAILABLE)?;
                Ok(ChannelStorage {
                    kind: "slack",
                    email: None,
                    encrypted_slack: Some(encrypted),
                    enabled,
                })
            }
        }
    }
}

struct ChannelStorage {
    kind: &'static str,
    email: Option<String>,
    encrypted_slack: Option<Vec<u8>>,
    enabled: bool,
}

pub async fn list(mut session: AuthJwt) -> ApiResult<Vec<Value>> {
    session.require("notification.read")?;
    let rows = sqlx::query_scalar("SELECT to_jsonb(c) - 'slack_webhook_encrypted' FROM notification_channels c ORDER BY created_at, id LIMIT 200")
        .fetch_all(&mut *session.tx).await?;
    success(rows)
}

pub async fn create(
    State(state): State<AppState>,
    mut session: AuthJwt,
    Json(input): Json<ChannelInput>,
) -> ApiResult<Value> {
    session.require("notification.manage")?;
    ensure_writable(&mut session).await?;
    let tenant = session.claims.active_tenant_id;
    let id = Uuid::new_v4();
    let channel = input.storage(&state, tenant, id)?;
    let created = sqlx::query_scalar("INSERT INTO notification_channels AS c (tenant_id, id, channel_type, email_address, slack_webhook_encrypted, enabled) VALUES ($1, $2, $3, $4, $5, $6) RETURNING to_jsonb(c) - 'slack_webhook_encrypted'")
        .bind(tenant).bind(id).bind(channel.kind).bind(channel.email).bind(channel.encrypted_slack).bind(channel.enabled)
        .fetch_one(&mut *session.tx).await?;
    audit(
        &mut session.tx,
        tenant,
        session.claims.sub,
        "notification.channel_created",
        Some(id),
        json!({"channel_type": channel.kind}),
    )
    .await?;
    session.tx.commit().await?;
    success(created)
}

pub async fn update(
    State(state): State<AppState>,
    mut session: AuthJwt,
    Path(id): Path<Uuid>,
    Json(input): Json<ChannelInput>,
) -> ApiResult<Value> {
    session.require("notification.manage")?;
    ensure_writable(&mut session).await?;
    let tenant = session.claims.active_tenant_id;
    let channel = input.storage(&state, tenant, id)?;
    let updated = sqlx::query_scalar("UPDATE notification_channels AS c SET channel_type = $2, email_address = $3, slack_webhook_encrypted = $4, enabled = $5, updated_at = now() WHERE id = $1 RETURNING to_jsonb(c) - 'slack_webhook_encrypted'")
        .bind(id).bind(channel.kind).bind(channel.email).bind(channel.encrypted_slack).bind(channel.enabled)
        .fetch_optional(&mut *session.tx).await?.ok_or(ApiError::NOT_FOUND)?;
    audit(
        &mut session.tx,
        tenant,
        session.claims.sub,
        "notification.channel_updated",
        Some(id),
        json!({"channel_type": channel.kind}),
    )
    .await?;
    session.tx.commit().await?;
    success(updated)
}

pub async fn delete(mut session: AuthJwt, Path(id): Path<Uuid>) -> ApiResult<Value> {
    session.require("notification.manage")?;
    ensure_writable(&mut session).await?;
    let deleted = sqlx::query("DELETE FROM notification_channels WHERE id = $1")
        .bind(id)
        .execute(&mut *session.tx)
        .await?
        .rows_affected();
    if deleted == 0 {
        return Err(ApiError::NOT_FOUND);
    }
    audit(
        &mut session.tx,
        session.claims.active_tenant_id,
        session.claims.sub,
        "notification.channel_deleted",
        Some(id),
        json!({}),
    )
    .await?;
    session.tx.commit().await?;
    success(json!({"deleted": true}))
}

pub async fn test(mut session: AuthJwt, Path(id): Path<Uuid>) -> ApiResult<Value> {
    session.require("notification.manage")?;
    ensure_writable(&mut session).await?;
    let tenant = session.claims.active_tenant_id;
    let channel_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM notification_channels WHERE id = $1 AND enabled)",
    )
    .bind(id)
    .fetch_one(&mut *session.tx)
    .await?;
    if !channel_exists {
        return Err(ApiError::NOT_FOUND);
    }
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 6))")
        .bind(tenant.to_string())
        .execute(&mut *session.tx)
        .await?;
    let recently_tested: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM jobs WHERE queue_name = 'notification' AND job_type = 'notification.test' AND payload->>'channel_id' = $1 AND created_at > now() - interval '1 minute')")
        .bind(id.to_string()).fetch_one(&mut *session.tx).await?;
    if recently_tested {
        return Err(ApiError::RATE_LIMITED);
    }
    sqlx::query("INSERT INTO jobs (queue_name, job_type, tenant_id, payload) VALUES ('notification', 'notification.test', $1, $2)")
        .bind(tenant).bind(json!({"channel_id": id})).execute(&mut *session.tx).await?;
    audit(
        &mut session.tx,
        tenant,
        session.claims.sub,
        "notification.channel_tested",
        Some(id),
        json!({}),
    )
    .await?;
    session.tx.commit().await?;
    success(json!({"queued": true}))
}
