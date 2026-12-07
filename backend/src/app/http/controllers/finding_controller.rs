use axum::{
    extract::{Path, Query},
    Json,
};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::app::{
    http::{
        controllers::{asset_controller::ensure_writable, auth_controller::audit},
        middleware::auth_jwt::AuthJwt,
        resources::control_plane::{success, ApiError, ApiResult},
    },
    models::finding::{FindingStatus, TriageError},
    services::finding_risk::{asset_posture_score, weighted_posture, Environment},
};

#[derive(Deserialize)]
pub struct FindingFilter {
    asset_id: Option<Uuid>,
    status: Option<FindingStatus>,
    severity: Option<String>,
}

#[derive(Deserialize)]
pub struct Triage {
    status: FindingStatus,
    reason: Option<String>,
    expires_at: Option<DateTime<Utc>>,
}

pub async fn list(
    mut session: AuthJwt,
    Query(filter): Query<FindingFilter>,
) -> ApiResult<Vec<Value>> {
    session.require("finding.read")?;
    if filter.severity.as_deref().is_some_and(|severity| {
        !matches!(severity, "critical" | "high" | "medium" | "low" | "info")
    }) {
        return Err(ApiError::invalid("Invalid severity"));
    }
    let findings = sqlx::query_scalar(
        "SELECT to_jsonb(f) FROM findings f WHERE ($1::uuid IS NULL OR asset_id = $1)
         AND ($2::text IS NULL OR status = $2) AND ($3::text IS NULL OR severity = $3)
         ORDER BY created_at DESC, id DESC LIMIT 200",
    )
    .bind(filter.asset_id)
    .bind(filter.status.map(FindingStatus::as_str))
    .bind(filter.severity)
    .fetch_all(&mut *session.tx)
    .await?;
    success(findings)
}

pub async fn detail(mut session: AuthJwt, Path(id): Path<Uuid>) -> ApiResult<Value> {
    session.require("finding.read")?;
    let finding = sqlx::query_scalar("SELECT to_jsonb(f) FROM findings f WHERE id = $1")
        .bind(id)
        .fetch_optional(&mut *session.tx)
        .await?
        .ok_or(ApiError::NOT_FOUND)?;
    success(finding)
}

pub async fn triage(
    mut session: AuthJwt,
    Path(id): Path<Uuid>,
    Json(input): Json<Triage>,
) -> ApiResult<Value> {
    session.require("finding.triage")?;
    ensure_writable(&mut session).await?;
    let reason = input.reason.as_deref().map(str::trim);
    if reason.is_some_and(|reason| reason.len() > 4096)
        || input.expires_at.is_some_and(|expiry| {
            input.status != FindingStatus::AcceptedRisk || expiry <= Utc::now()
        })
    {
        return Err(ApiError::invalid("Invalid triage reason or expiration"));
    }
    let exists: Option<Uuid> = sqlx::query_scalar("SELECT a.id FROM assets a JOIN findings f ON (a.tenant_id, a.id) = (f.tenant_id, f.asset_id) WHERE f.id = $1 FOR KEY SHARE OF a")
        .bind(id).fetch_optional(&mut *session.tx).await?;
    if exists.is_none() {
        return Err(ApiError::NOT_FOUND);
    }
    let old_status: String =
        sqlx::query_scalar("SELECT status FROM findings WHERE id = $1 FOR UPDATE")
            .bind(id)
            .fetch_optional(&mut *session.tx)
            .await?
            .ok_or(ApiError::NOT_FOUND)?;
    let current = FindingStatus::from_database(&old_status).ok_or(ApiError::UNAVAILABLE)?;
    let changed = current
        .validate_transition(input.status, &session.claims.role, reason)
        .map_err(|error| match error {
            TriageError::Forbidden => ApiError::FORBIDDEN,
            TriageError::InvalidTransition => ApiError::conflict("Status transition is invalid"),
            TriageError::ReasonRequired => ApiError::invalid("A written reason is required"),
        })?;
    if !changed {
        return detail(session, Path(id)).await;
    }
    let finding = sqlx::query_scalar("UPDATE findings AS f SET status = $2, reason = $3, expires_at = $4, updated_at = now() WHERE id = $1 RETURNING to_jsonb(f)")
        .bind(id).bind(input.status.as_str()).bind(reason).bind(input.expires_at).fetch_one(&mut *session.tx).await?;
    audit(&mut session.tx, session.claims.active_tenant_id, session.claims.sub, "finding.status_changed", Some(id),
          json!({"actor_id": session.claims.sub, "old_status": old_status, "new_status": input.status, "reason": reason})).await?;
    session.tx.commit().await?;
    success(finding)
}

#[derive(sqlx::FromRow)]
struct AssetPosture {
    environment: String,
    status: Option<String>,
    critical: i64,
    high: i64,
    medium: i64,
    low: i64,
    info: i64,
}

pub async fn dashboard(mut session: AuthJwt) -> ApiResult<Value> {
    session.require("asset.read")?;
    let rows = sqlx::query_as::<_, AssetPosture>(
        "SELECT a.environment, a.status,
         count(*) FILTER (WHERE f.severity = 'critical') AS critical,
         count(*) FILTER (WHERE f.severity = 'high') AS high,
         count(*) FILTER (WHERE f.severity = 'medium') AS medium,
         count(*) FILTER (WHERE f.severity = 'low') AS low,
         count(*) FILTER (WHERE f.severity = 'info') AS info
         FROM assets a LEFT JOIN findings f ON (a.tenant_id, a.id) = (f.tenant_id, f.asset_id)
             AND f.status IN ('open', 'in_progress')
         WHERE a.status IN ('active', 'offline') OR a.verification_status = 'verified'
         GROUP BY a.tenant_id, a.id",
    )
    .fetch_all(&mut *session.tx)
    .await?;
    let mut severity = [0; 5];
    let mut active_servers = 0;
    let mut offline_servers = 0;
    let mut scores = Vec::with_capacity(rows.len());
    for row in rows {
        match row.status.as_deref() {
            Some("active") => active_servers += 1,
            Some("offline") => offline_servers += 1,
            _ => {}
        }
        let environment = match row.environment.as_str() {
            "Production" => Environment::Production,
            "Staging" => Environment::Staging,
            "QA" => Environment::QA,
            _ => return Err(ApiError::UNAVAILABLE),
        };
        for (total, count) in
            severity
                .iter_mut()
                .zip([row.critical, row.high, row.medium, row.low, row.info])
        {
            *total += count;
        }
        let limited = |count: i64| u32::try_from(count).unwrap_or(u32::MAX);
        scores.push((
            environment,
            asset_posture_score(
                limited(row.critical),
                limited(row.high),
                limited(row.medium),
                limited(row.low),
            ),
        ));
    }
    let count = scores.len();
    let (score, has_data) = weighted_posture(scores);
    success(
        json!({"security_posture_score": score, "has_data": has_data, "counted_assets": count,
        "servers": {"active": active_servers, "offline": offline_servers},
        "findings": {"critical": severity[0], "high": severity[1], "medium": severity[2], "low": severity[3], "info": severity[4]}}),
    )
}
