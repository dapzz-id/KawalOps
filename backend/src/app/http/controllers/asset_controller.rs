use axum::{
    extract::{Path, Query, State},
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
    services::{
        asset_credential_revoker, finding_risk::Environment,
        subscription_quota_guard::SubscriptionQuotaGuard,
    },
};
use chrono::{DateTime, Utc};
use crate::bootstrap::app_state::AppState;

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
    let assets = sqlx::query_scalar("SELECT (to_jsonb(a) - 'domain_agent_proof_id') || CASE WHEN a.domain_agent_proof_id IS NOT NULL AND NOT app_current_server_domain_proof(a.id,a.domain_agent_proof_id) THEN jsonb_build_object('verification_status','pending_verification') WHEN a.domain_agent_proof_id IS NOT NULL THEN jsonb_build_object('verified_via_agent',true) ELSE '{}'::jsonb END FROM assets a WHERE ($1::text IS NULL OR environment = $1) ORDER BY created_at DESC, id DESC LIMIT 200")
        .bind(input.environment).fetch_all(&mut *session.tx).await?;
    success(assets)
}

pub async fn detail(mut session: AuthJwt, Path(id): Path<Uuid>) -> ApiResult<Value> {
    session.require("asset.read")?;
    let asset = sqlx::query_scalar("SELECT (to_jsonb(a) - 'domain_agent_proof_id') || CASE WHEN a.domain_agent_proof_id IS NOT NULL AND NOT app_current_server_domain_proof(a.id,a.domain_agent_proof_id) THEN jsonb_build_object('verification_status','pending_verification') WHEN a.domain_agent_proof_id IS NOT NULL THEN jsonb_build_object('verified_via_agent',true) ELSE '{}'::jsonb END FROM assets a WHERE id = $1")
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
    SubscriptionQuotaGuard::enforce_asset_creation_quota(
        &mut session.tx,
        tenant,
        &input.asset_type,
    )
    .await?;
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
        sqlx::query_as("SELECT identifier, environment FROM assets WHERE id = $1 AND archived_at IS NULL FOR UPDATE")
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
        "UPDATE assets a SET name = $2, identifier = $3, environment = $4, labels = $5, updated_at = now(),
            domain_agent_proof_id = CASE WHEN identifier IS DISTINCT FROM $3 THEN NULL ELSE domain_agent_proof_id END
         WHERE id = $1 RETURNING to_jsonb(a) - 'domain_agent_proof_id'",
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
    if snapshot["asset_type"] == "server" {
        return Err(ApiError::conflict("Archive servers using the retirement endpoint."));
    }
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

#[derive(sqlx::FromRow, serde::Serialize)]
struct TelemetryPoint {
    recorded_at: DateTime<Utc>,
    cpu_usage_pct: f64,
    ram_usage_pct: f64,
    disk_usage_pct: f64,
    disk_read_bps: i64,
    disk_write_bps: i64,
    load_avg_1m: f64,
    services_healthy: bool,
}

#[derive(sqlx::FromRow)]
struct TelemetryAgentRow {
    id: Uuid,
    enrolled_at: DateTime<Utc>,
    last_heartbeat_at: DateTime<Utc>,
    heartbeat_interval_seconds: i32,
    revoked_at: Option<DateTime<Utc>>,
    remediation_mode: String,
    remediation_key_fingerprint: Option<String>,
    remediation_execute_enabled: bool,
}

pub async fn telemetry(State(state): State<AppState>, mut session: AuthJwt, Path(id): Path<Uuid>) -> ApiResult<Value> {
    session.require("asset.read")?;
    let (asset_name, asset_type, asset_status, archived_at): (String, String, Option<String>, Option<DateTime<Utc>>) =
        sqlx::query_as("SELECT name, asset_type, status, archived_at FROM assets WHERE id = $1")
            .bind(id)
            .fetch_optional(&mut *session.tx)
            .await?
            .ok_or(ApiError::NOT_FOUND)?;

    let agent = sqlx::query_as::<_, TelemetryAgentRow>(
        "SELECT id, enrolled_at, last_heartbeat_at, heartbeat_interval_seconds, revoked_at, remediation_mode, remediation_key_fingerprint, remediation_execute_enabled
         FROM server_agents
         WHERE asset_id = $1
         ORDER BY enrolled_at DESC
         LIMIT 1",
    )
    .bind(id)
    .fetch_optional(&mut *session.tx)
    .await?;
    let plan_eligible = if agent.is_some() {
        let tenant = session.claims.active_tenant_id;
        SubscriptionQuotaGuard::resolve_entitlement(&mut session.tx, tenant).await?.allows_execution()
    } else { false };
    let expected_key = state.remediation_signer.as_ref().map(|signer| signer.public_key_fingerprint());

    let sbom_packages_count: Option<i64> = if let Some(ref ag) = agent {
        sqlx::query_scalar(
            "SELECT jsonb_array_length(packages)::bigint FROM sbom_snapshots WHERE agent_id = $1",
        )
        .bind(ag.id)
        .fetch_optional(&mut *session.tx)
        .await?
    } else {
        None
    };

    let series = sqlx::query_as::<_, TelemetryPoint>(
        "SELECT
            recorded_at,
            cpu_usage_pct::float8 AS cpu_usage_pct,
            ram_usage_pct::float8 AS ram_usage_pct,
            disk_usage_pct::float8 AS disk_usage_pct,
            disk_read_bps,
            disk_write_bps,
            load_avg_1m::float8 AS load_avg_1m,
            services_healthy
         FROM server_metrics
         WHERE server_id = $1
         ORDER BY recorded_at DESC
         LIMIT 30",
    )
    .bind(id)
    .fetch_all(&mut *session.tx)
    .await?;

    let latest = series.first().and_then(|p| serde_json::to_value(p).ok());

    success(json!({
        "asset_id": id,
        "name": asset_name,
        "asset_type": asset_type,
        "status": asset_status,
        "archived_at": archived_at,
        "agent": agent.map(|a| json!({
            "id": a.id,
            "enrolled_at": a.enrolled_at,
            "last_heartbeat_at": a.last_heartbeat_at,
            "heartbeat_interval_seconds": a.heartbeat_interval_seconds,
            "revoked_at": a.revoked_at,
            "remediation_mode": a.remediation_mode,
            "remediation_key_fingerprint": a.remediation_key_fingerprint,
            "remediation_plan_eligible": plan_eligible,
            "remediation_local_ready": a.revoked_at.is_none() && a.remediation_mode == "remediate_allowlisted"
                && a.remediation_key_fingerprint.is_some() && a.remediation_key_fingerprint == expected_key
                && a.last_heartbeat_at > Utc::now() - chrono::Duration::seconds(i64::from(a.heartbeat_interval_seconds) * 3),
            "remediation_execute_enabled": a.remediation_execute_enabled && plan_eligible && a.revoked_at.is_none(),
        })),
        "sbom_package_count": sbom_packages_count.unwrap_or(0),
        "latest": latest,
        "series": series,
    }))
}

pub(crate) async fn ensure_writable(session: &mut AuthJwt) -> Result<(), ApiError> {
    SubscriptionQuotaGuard::ensure_writable(&mut session.tx, session.claims.active_tenant_id)
        .await
        .map(|_| ())
}
