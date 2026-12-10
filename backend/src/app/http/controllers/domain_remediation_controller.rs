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
            controllers::auth_controller::{audit, consume_fresh_totp},
            middleware::auth_jwt::AuthJwt,
            resources::control_plane::{success, ApiError, ApiResult},
        },
        services::{
            external_scanner_service::clickjacking_fingerprint,
            ownership_verification_service::OwnershipVerificationService,
            remediation_catalog_service::NginxClickjackingParams,
        },
    },
    bootstrap::app_state::AppState,
};

async fn domain_for_finding(
    session: &mut AuthJwt,
    finding: Uuid,
) -> Result<(Uuid, String, String, bool), ApiError> {
    let (asset, identifier, fingerprint, actionable): (Uuid, String, String, bool) =
        sqlx::query_as(
            "SELECT d.id, d.identifier, f.fingerprint, f.status IN ('open', 'in_progress')
         FROM findings f JOIN assets d ON (d.tenant_id, d.id) = (f.tenant_id, f.asset_id)
         WHERE f.id = $1 AND d.asset_type = 'domain'
           AND d.verification_status = 'verified' AND d.status IS DISTINCT FROM 'revoked'
           AND (d.domain_agent_proof_id IS NULL OR app_current_server_domain_proof(d.id,d.domain_agent_proof_id))
           FOR SHARE OF d, f",
        )
        .bind(finding)
        .fetch_optional(&mut *session.tx)
        .await?
        .ok_or(ApiError::NOT_FOUND)?;
    let (scheme, host, _) = OwnershipVerificationService::parse_target_endpoint(&identifier)?;
    if scheme != "https"
        || !super::server_ssh_controller::valid_hostname(&host)
        || fingerprint != clickjacking_fingerprint(&host)
    {
        return Err(ApiError::NOT_FOUND);
    }
    Ok((asset, identifier, host, actionable))
}

pub(crate) async fn validate_target(
    session: &mut AuthJwt,
    agent: Uuid,
    params: &NginxClickjackingParams,
) -> Result<(), ApiError> {
    let (domain, identifier, host, actionable) =
        domain_for_finding(session, params.finding_id).await?;
    if host != params.hostname || !actionable {
        return Err(ApiError::conflict(
            "Domain hostname changed since the preview",
        ));
    }
    sqlx::query_scalar::<_, Uuid>(
        "SELECT b.id FROM domain_remediation_targets b
         JOIN server_agents s ON (s.tenant_id, s.id) = (b.tenant_id, b.agent_id)
         WHERE b.id = $1 AND b.domain_id = $2 AND b.agent_id = $3 AND b.hostname = $4
           AND b.config_fingerprint = $5 AND b.revoked_at IS NULL
           AND b.domain_identifier = $6 AND s.nginx_targets->>$4 = $5 FOR SHARE OF b",
    )
    .bind(params.binding_id)
    .bind(domain)
    .bind(agent)
    .bind(host)
    .bind(&params.config_fingerprint)
    .bind(identifier)
    .fetch_optional(&mut *session.tx)
    .await?
    .ok_or_else(|| ApiError::conflict("Domain origin changed or is no longer authorized"))?;
    Ok(())
}

pub async fn targets(
    State(state): State<AppState>,
    mut session: AuthJwt,
    Path(finding): Path<Uuid>,
) -> ApiResult<Value> {
    session.require("remediation.read")?;
    let (domain, identifier, host, actionable) = domain_for_finding(&mut session, finding).await?;
    let expected_fingerprint = state
        .remediation_signer
        .as_ref()
        .map(|signer| signer.public_key_fingerprint());
    let candidates: Vec<Value> = sqlx::query_scalar(
        "SELECT jsonb_build_object('agent_id', s.id, 'name', a.name,
                   'config_fingerprint', CASE WHEN a.status = 'active' AND s.revoked_at IS NULL
                       AND s.last_heartbeat_at > now() - s.heartbeat_interval_seconds * interval '3 seconds'
                       THEN s.nginx_targets->>$2 END,
                   'binding_id', b.id, 'bound_fingerprint', CASE WHEN b.domain_identifier = $4 THEN b.config_fingerprint END,
                   'mode', s.remediation_mode,
                   'execute_enabled', s.remediation_execute_enabled,
                   'key_ready', COALESCE(s.remediation_key_fingerprint = $3, false))
         FROM server_agents s JOIN assets a ON (a.tenant_id, a.id) = (s.tenant_id, s.asset_id)
         LEFT JOIN domain_remediation_targets b ON (b.tenant_id, b.agent_id) = (s.tenant_id, s.id)
           AND b.domain_id = $1 AND b.revoked_at IS NULL
         WHERE ((s.nginx_targets ? $2 AND s.revoked_at IS NULL AND a.status = 'active'
                  AND s.last_heartbeat_at > now() - s.heartbeat_interval_seconds * interval '3 seconds')
               OR b.id IS NOT NULL)
         ORDER BY a.name, s.id",
    ).bind(domain).bind(&host).bind(expected_fingerprint).bind(&identifier)
        .fetch_all(&mut *session.tx).await?;
    let port = OwnershipVerificationService::parse_target_endpoint(&identifier)?.2;
    let setup_servers: Vec<Value> = sqlx::query_scalar(
        "SELECT jsonb_build_object('id',a.id,'name',a.name)
         FROM server_agents s JOIN assets a ON (a.tenant_id,a.id)=(s.tenant_id,s.asset_id)
         WHERE a.status='active' AND a.archived_at IS NULL AND s.revoked_at IS NULL AND NOT s.retirement_only
           AND s.domain_inventory_at > now()-interval '10 minutes'
           AND s.domain_inventory @> jsonb_build_array(jsonb_build_object('hostname',$1,'server','nginx','tls',true,'port',$2::integer))
           AND NOT (s.nginx_targets ? $1)
         ORDER BY a.name,a.id LIMIT 32",
    ).bind(&host).bind(i32::from(port)).fetch_all(&mut *session.tx).await?;
    let jobs: Vec<Value> = sqlx::query_scalar(
        "SELECT jsonb_build_object('id', j.id, 'status', j.status, 'created_at', j.created_at,
                       'public_verification', CASE
                         WHEN evidence.policy = j.params_json->>'framing' THEN 'verified'
                         WHEN evidence.policy IS NOT NULL THEN 'not_confirmed'
                         ELSE 'pending' END)
         FROM remediation_jobs j
         LEFT JOIN LATERAL (
             SELECT s.metrics #>> '{network_tls_http,clickjacking_policy}' AS policy
             FROM external_scan_runs s
             WHERE s.asset_id = $2 AND s.started_at >= j.completed_at AND j.status = 'completed'
               AND s.status = 'completed' AND s.metrics #>> '{network_tls_http,target_host}' = $3
               AND s.metrics #>> '{network_tls_http,clickjacking_policy}' IS NOT NULL
             ORDER BY s.started_at DESC, s.id DESC LIMIT 1
         ) evidence ON true
         WHERE j.finding_id = $1 AND j.params_json ? 'binding_id'
         ORDER BY j.created_at DESC, j.id DESC LIMIT 5",
    )
    .bind(finding)
    .bind(domain)
    .bind(&host)
    .fetch_all(&mut *session.tx)
    .await?;
    let entitlement = crate::app::services::subscription_quota_guard::SubscriptionQuotaGuard::resolve_entitlement(&mut session.tx, session.claims.active_tenant_id).await?;
    let eligible = entitlement.allows_execution();
    success(
        json!({ "hostname": host, "domain_id": domain, "setup_servers": setup_servers, "targets": candidates, "jobs": jobs, "plan_eligible": eligible, "finding_actionable": actionable }),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BindingChange {
    agent_id: Uuid,
    config_fingerprint: Option<String>,
    mfa_code: String,
}

pub async fn change_binding(
    State(state): State<AppState>,
    mut session: AuthJwt,
    Path(finding): Path<Uuid>,
    Json(input): Json<BindingChange>,
) -> ApiResult<Value> {
    session.require("remediation.execute")?;
    session.require("asset.verify")?;
    let (domain, identifier, host, actionable) = domain_for_finding(&mut session, finding).await?;
    let tenant = session.claims.active_tenant_id;
    let actor = session.claims.sub;
    if !state
        .auth_rate_limit
        .allow(format!("domain-binding:{actor}"))
    {
        return Err(ApiError::RATE_LIMITED);
    }
    if let Some(version) = input.config_fingerprint.as_deref() {
        if !actionable {
            return Err(ApiError::conflict("Finding is no longer open"));
        }
        sqlx::query_scalar::<_, Uuid>(
            "SELECT s.id FROM server_agents s
             JOIN assets a ON (a.tenant_id, a.id) = (s.tenant_id, s.asset_id)
             WHERE s.id = $1 AND s.revoked_at IS NULL AND a.status = 'active'
               AND s.last_heartbeat_at > now() - s.heartbeat_interval_seconds * interval '3 seconds'
               AND s.nginx_targets->>$2 = $3 FOR SHARE OF s",
        )
        .bind(input.agent_id)
        .bind(&host)
        .bind(version)
        .fetch_optional(&mut *session.tx)
        .await?
        .ok_or_else(|| ApiError::conflict("Nginx origin authorization is missing or stale"))?;
    }
    if !consume_fresh_totp(&state, &mut session, &input.mfa_code).await? {
        return Err(ApiError::STEP_UP_FAILED);
    }
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 130))")
        .bind(format!("{tenant}:{domain}:{}", input.agent_id))
        .execute(&mut *session.tx)
        .await?;
    sqlx::query(
        "UPDATE domain_remediation_targets SET revoked_at = now()
         WHERE domain_id = $1 AND agent_id = $2 AND revoked_at IS NULL
           AND ($3::text IS DISTINCT FROM config_fingerprint OR hostname <> $4 OR domain_identifier <> $5)",
    ).bind(domain).bind(input.agent_id).bind(&input.config_fingerprint).bind(&host).bind(&identifier)
        .execute(&mut *session.tx).await?;
    if let Some(version) = input.config_fingerprint {
        sqlx::query(
            "INSERT INTO domain_remediation_targets (tenant_id, domain_id, agent_id, hostname, config_fingerprint, domain_identifier)
             VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING",
        ).bind(tenant).bind(domain).bind(input.agent_id).bind(&host).bind(version).bind(identifier)
            .execute(&mut *session.tx).await?;
    }
    audit(
        &mut session.tx,
        tenant,
        actor,
        "remediation.domain_binding_changed",
        Some(domain),
        json!({ "agent_id": input.agent_id, "hostname": host }),
    )
    .await?;
    session.tx.commit().await?;
    success(json!({ "updated": true }))
}
