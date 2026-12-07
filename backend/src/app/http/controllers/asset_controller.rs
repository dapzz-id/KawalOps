use axum::{
    extract::{Path, Query},
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::app::{
    http::{
        controllers::auth_controller::audit,
        middleware::auth_jwt::AuthJwt,
        resources::control_plane::{success, ApiError, ApiResult},
    },
    models::finding::recompute_for_environment,
    services::{asset_credential_revoker, finding_risk::Environment},
};

#[derive(Deserialize)]
pub struct AssetFilter {
    environment: Option<String>,
}

#[derive(Deserialize)]
pub struct AssetWrite {
    name: String,
    identifier: String,
    environment: String,
    #[serde(default)]
    labels: Vec<String>,
}

impl AssetWrite {
    fn validate(&self) -> Result<(), ApiError> {
        if !matches!(self.environment.as_str(), "Production" | "Staging" | "QA") {
            return Err(ApiError::invalid("Invalid asset environment"));
        }
        if self.name.trim().is_empty()
            || self.name.len() > 160
            || self.identifier.trim().is_empty()
            || self.identifier.len() > 1024
            || self.labels.len() > 32
            || self
                .labels
                .iter()
                .any(|label| label.trim().is_empty() || label.len() > 64)
        {
            return Err(ApiError::invalid(
                "Invalid asset name, identifier, or labels",
            ));
        }
        Ok(())
    }
}

#[derive(Deserialize)]
pub struct CreateAsset {
    asset_type: String,
    #[serde(flatten)]
    asset: AssetWrite,
}

#[derive(Deserialize)]
pub struct ConfirmDelete {
    confirm: bool,
}

pub async fn list(mut session: AuthJwt, Query(input): Query<AssetFilter>) -> ApiResult<Vec<Value>> {
    session.require("asset.read")?;
    if input
        .environment
        .as_deref()
        .is_some_and(|env| !matches!(env, "Production" | "Staging" | "QA"))
    {
        return Err(ApiError::invalid("Invalid asset environment"));
    }
    let assets = sqlx::query_scalar("SELECT to_jsonb(a) FROM assets a WHERE ($1::text IS NULL OR environment = $1) ORDER BY created_at DESC, id DESC LIMIT 200")
        .bind(input.environment).fetch_all(&mut *session.tx).await?;
    success(assets)
}

pub async fn detail(mut session: AuthJwt, Path(id): Path<Uuid>) -> ApiResult<Value> {
    session.require("asset.read")?;
    let asset = sqlx::query_scalar("SELECT to_jsonb(a) FROM assets a WHERE id = $1")
        .bind(id)
        .fetch_optional(&mut *session.tx)
        .await?
        .ok_or(ApiError::NOT_FOUND)?;
    success(asset)
}

pub async fn create(mut session: AuthJwt, Json(input): Json<CreateAsset>) -> ApiResult<Value> {
    session.require("asset.write")?;
    input.asset.validate()?;
    let tenant = session.claims.active_tenant_id;
    let actor = session.claims.sub;
    if !matches!(
        input.asset_type.as_str(),
        "server" | "domain" | "api_endpoint" | "mobile_app"
    ) {
        return Err(ApiError::invalid("Invalid asset type"));
    }
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 2))")
        .bind(tenant.to_string())
        .execute(&mut *session.tx)
        .await?;
    ensure_writable(&mut session).await?;
    let tier: Option<String> = sqlx::query_scalar("SELECT plan_tier FROM tenants")
        .fetch_one(&mut *session.tx)
        .await?;
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM assets WHERE asset_type = $1 AND status IS DISTINCT FROM 'revoked'",
    )
    .bind(&input.asset_type)
    .fetch_one(&mut *session.tx)
    .await?;
    let limit = match (tier.as_deref(), input.asset_type.as_str()) {
        (None, "mobile_app") => Some(0),
        (None, _) => Some(1),
        (Some("lite"), "server") => Some(2),
        (Some("standar"), "server") => Some(5),
        (Some("plus"), "server") => Some(12),
        (Some("pro"), "server") => Some(35),
        (Some("ultra"), "server") => Some(80),
        (Some("lite"), "domain") => Some(1),
        (Some("standar"), "domain") => Some(3),
        (Some("plus"), "domain") => Some(8),
        (Some("pro"), "domain") => Some(25),
        (Some("ultra"), "domain") => Some(60),
        _ => None,
    };
    if limit.is_some_and(|limit| count >= limit) {
        return Err(ApiError::conflict("Asset quota reached"));
    }
    let id = Uuid::new_v4();
    let server = input.asset_type == "server";
    let asset: Value = sqlx::query_scalar(
        "INSERT INTO assets AS a (tenant_id, id, name, identifier, asset_type, environment, labels, status, verification_status)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING to_jsonb(a) || jsonb_build_object('asset_score', 100)",
    ).bind(tenant).bind(id).bind(input.asset.name.trim()).bind(input.asset.identifier.trim())
        .bind(input.asset_type).bind(input.asset.environment).bind(input.asset.labels)
        .bind(server.then_some("pending_enrollment")).bind((!server).then_some("pending_verification"))
        .fetch_one(&mut *session.tx).await?;
    audit(
        &mut session.tx,
        tenant,
        actor,
        "asset.created",
        Some(id),
        json!({}),
    )
    .await?;
    session.tx.commit().await?;
    success(asset)
}

pub async fn update(
    mut session: AuthJwt,
    Path(id): Path<Uuid>,
    Json(input): Json<AssetWrite>,
) -> ApiResult<Value> {
    session.require("asset.write")?;
    ensure_writable(&mut session).await?;
    input.validate()?;
    let (old_identifier, old_environment): (String, String) =
        sqlx::query_as("SELECT identifier, environment FROM assets WHERE id = $1 FOR UPDATE")
            .bind(id)
            .fetch_optional(&mut *session.tx)
            .await?
            .ok_or(ApiError::NOT_FOUND)?;
    if old_identifier != input.identifier.trim() {
        sqlx::query("DELETE FROM asset_credentials WHERE asset_id = $1 AND credential_kind IN ('dns_txt', 'http')")
            .bind(id).execute(&mut *session.tx).await?;
    }
    if old_environment != input.environment {
        let environment =
            Environment::from_database(&input.environment).ok_or(ApiError::UNAVAILABLE)?;
        recompute_for_environment(&mut session.tx, id, environment).await?;
    }
    let asset = sqlx::query_scalar(
        "UPDATE assets a SET name = $2, identifier = $3, environment = $4, labels = $5, updated_at = now()
         WHERE id = $1 RETURNING to_jsonb(a)",
    ).bind(id).bind(input.name.trim()).bind(input.identifier.trim()).bind(input.environment).bind(input.labels)
        .fetch_optional(&mut *session.tx).await?.ok_or(ApiError::NOT_FOUND)?;
    audit(
        &mut session.tx,
        session.claims.active_tenant_id,
        session.claims.sub,
        "asset.updated",
        Some(id),
        json!({}),
    )
    .await?;
    session.tx.commit().await?;
    success(asset)
}

pub async fn delete(
    mut session: AuthJwt,
    Path(id): Path<Uuid>,
    Json(input): Json<ConfirmDelete>,
) -> ApiResult<Value> {
    session.require("asset.delete")?;
    ensure_writable(&mut session).await?;
    if !input.confirm {
        return Err(ApiError::invalid("Permanent deletion must be confirmed"));
    }
    let snapshot: Value = sqlx::query_scalar("SELECT jsonb_build_object('asset_id', id, 'asset_name', name, 'asset_type', asset_type, 'environment', environment, 'deleted_at', now()) FROM assets WHERE id = $1 FOR UPDATE")
        .bind(id).fetch_optional(&mut *session.tx).await?.ok_or(ApiError::NOT_FOUND)?;
    let findings: Value = sqlx::query_scalar(
        "SELECT jsonb_build_object('critical', count(*) FILTER (WHERE severity = 'critical'),
         'high', count(*) FILTER (WHERE severity = 'high'), 'medium', count(*) FILTER (WHERE severity = 'medium'),
         'low', count(*) FILTER (WHERE severity = 'low'), 'info', count(*) FILTER (WHERE severity = 'info'))
         FROM (SELECT severity FROM findings WHERE asset_id = $1 AND status IN ('open', 'in_progress')
               ORDER BY id FOR UPDATE) AS active_findings",
    ).bind(id).fetch_one(&mut *session.tx).await?;
    let mut snapshot = snapshot;
    snapshot["active_findings"] = findings;
    snapshot["actor_id"] = json!(session.claims.sub);
    asset_credential_revoker::revoke(&mut session.tx, id).await?;
    audit(
        &mut session.tx,
        session.claims.active_tenant_id,
        session.claims.sub,
        "asset.deleted",
        Some(id),
        snapshot,
    )
    .await?;
    sqlx::query("DELETE FROM assets WHERE id = $1")
        .bind(id)
        .execute(&mut *session.tx)
        .await?;
    session.tx.commit().await?;
    success(json!({"deleted": true, "id": id}))
}

pub(crate) async fn ensure_writable(session: &mut AuthJwt) -> Result<(), ApiError> {
    let trial_active: bool = sqlx::query_scalar(
        "SELECT plan_tier IS NOT NULL OR trial_ends_at > now() FROM tenants WHERE tenant_id = $1",
    )
    .bind(session.claims.active_tenant_id)
    .fetch_one(&mut *session.tx)
    .await?;
    if !trial_active {
        return Err(ApiError(
            axum::http::StatusCode::FORBIDDEN,
            "trial_expired",
            "Trial expired. The tenant is read-only.",
        ));
    }
    Ok(())
}
