use std::borrow::Cow;

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use chrono::{Duration, Utc};
use rand::RngCore;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::{
    app::{
        http::{
            controllers::auth_controller::{audit, consume_fresh_totp},
            middleware::auth_jwt::AuthJwt,
            requests::remediation_request::{CreateRemediationRequest, RemediationFilter},
            resources::control_plane::{success, ApiError, ApiResult},
        },
        services::{
            remediation_catalog_service::{encode_hex, PlaybookSpec, RemediationCatalogService},
            subscription_quota_guard::SubscriptionQuotaGuard,
        },
    },
    bootstrap::app_state::AppState,
};

#[derive(Debug, sqlx::FromRow)]
struct AgentTargetRow {
    asset_id: Uuid,
    remediation_mode: String,
    revoked_at: Option<chrono::DateTime<Utc>>,
    active: bool,
    remediation_key_fingerprint: Option<String>,
    remediation_execute_enabled: bool,
}

pub async fn create(
    State(state): State<AppState>,
    mut session: AuthJwt,
    Json(input): Json<CreateRemediationRequest>,
) -> ApiResult<Value> {
    session.require("remediation.execute")?;
    if !input.confirm_pessimistic {
        return Err(ApiError::invalid(
            "Explicit pessimistic confirmation (`confirm_pessimistic: true`) is required",
        ));
    }

    let tenant_id = session.claims.active_tenant_id;
    let actor = session.claims.sub;
    let signer = state
        .remediation_signer
        .as_ref()
        .ok_or(ApiError::UNAVAILABLE)?;

    // 1. Validate hardcoded allowlisted playbook & strict anti-RCE parameter schema FIRST;
    // log security anomaly if caller injects illegal playbook or shell metacharacters.
    let spec = match RemediationCatalogService::parse_and_validate(&input.playbook_id, &input.params)
    {
        Ok(valid) => valid,
        Err(err) => {
            audit(
                &mut session.tx,
                tenant_id,
                actor,
                "remediation.rejected_illegal_payload",
                Some(input.agent_id),
                json!({
                    "playbook_id": input.playbook_id,
                    "reason": err.2.as_ref(),
                }),
            )
            .await?;
            session.tx.commit().await?;
            return Err(err);
        }
    };

    // 2. Verify target server agent exists, is active, and opted-in locally to `--mode=remediate-allowlisted`
    let agent: AgentTargetRow = sqlx::query_as(
        "SELECT sa.asset_id, sa.remediation_mode, sa.revoked_at, sa.remediation_key_fingerprint, sa.remediation_execute_enabled,
                COALESCE(a.status = 'active' AND
                sa.last_heartbeat_at > now() - sa.heartbeat_interval_seconds * interval '3 seconds', false) AS active
         FROM server_agents sa
         JOIN assets a ON (a.tenant_id, a.id) = (sa.tenant_id, sa.asset_id)
         WHERE sa.id = $1 AND a.status IS DISTINCT FROM 'revoked'
         FOR SHARE OF sa",
    )
    .bind(input.agent_id)
    .fetch_optional(&mut *session.tx)
    .await?
    .ok_or(ApiError::NOT_FOUND)?;

    if agent.revoked_at.is_some() {
        return Err(ApiError::conflict("Server agent certificate has been revoked"));
    }
    if agent.remediation_mode != "remediate_allowlisted" {
        audit(
            &mut session.tx,
            tenant_id,
            actor,
            "remediation.rejected_readonly_agent",
            Some(input.agent_id),
            json!({ "remediation_mode": agent.remediation_mode }),
        )
        .await?;
        session.tx.commit().await?;
        return Err(ApiError(
            StatusCode::CONFLICT,
            "agent_readonly_mode",
            Cow::Borrowed(
                "Agent is running in --mode=readonly. Restart kawalops-agent locally on the host with --mode=remediate-allowlisted.",
            ),
        ));
    }

    if let PlaybookSpec::NginxClickjacking(params) = &spec {
        if !agent.active || agent.remediation_key_fingerprint.as_deref() != Some(signer.public_key_fingerprint().as_str()) {
            return Err(ApiError::conflict("Agent heartbeat or remediation public key is not ready"));
        }
        if input.finding_id != Some(params.finding_id) {
            return Err(ApiError::invalid("Domain remediation requires the approved finding"));
        }
        let request_id = input.request_id.ok_or_else(|| ApiError::invalid("request_id is required"))?;
        super::domain_remediation_controller::validate_target(&mut session, input.agent_id, params).await?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 131))")
            .bind(format!("{tenant_id}:{request_id}")).execute(&mut *session.tx).await?;
        if let Some((owner, target, previous_params, job)) = sqlx::query_as::<_, (Uuid, Uuid, Value, Value)>(
            "SELECT j.approved_by_user_id, j.agent_id, j.params_json, to_jsonb(j) FROM remediation_jobs j WHERE j.request_id = $1",
        ).bind(request_id).fetch_optional(&mut *session.tx).await? {
            if owner != actor || target != input.agent_id || previous_params != spec.canonical_params_value() {
                return Err(ApiError::conflict("request_id was already used"));
            }
            return success(job);
        }
    } else if let Some(fid) = input.finding_id {
        let valid_finding: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM findings WHERE id = $1 AND asset_id = $2)",
        )
        .bind(fid)
        .bind(agent.asset_id)
        .fetch_one(&mut *session.tx)
        .await?;
        if !valid_finding {
            return Err(ApiError::invalid("finding_id does not belong to target agent asset"));
        }
    }

    // 3. Enforce subscription quota BEFORE consuming user's single-use TOTP code
    if let Err(quota_err) =
        SubscriptionQuotaGuard::check_remediation_quota(&mut session.tx, tenant_id).await
    {
        audit(
            &mut session.tx,
            tenant_id,
            actor,
            "remediation.quota_rejected",
            Some(input.agent_id),
            json!({
                "playbook_id": spec.id(),
                "reason": quota_err.2.as_ref(),
            }),
        )
        .await?;
        session.tx.commit().await?;
        return Err(quota_err);
    }

    if !agent.remediation_execute_enabled || !agent.active
        || agent.remediation_key_fingerprint.as_deref() != Some(signer.public_key_fingerprint().as_str()) {
        return Err(ApiError::conflict("Execute belum aktif atau agent belum siap"));
    }

    // 4. Enforce fresh HITL TOTP MFA check before consuming quota or signing command
    if !consume_fresh_totp(&state, &mut session, &input.mfa_code).await? {
        audit(
            &mut session.tx,
            tenant_id,
            actor,
            "remediation.rejected_invalid_mfa",
            Some(input.agent_id),
            json!({ "playbook_id": spec.id() }),
        )
        .await?;
        session.tx.commit().await?;
        return Err(ApiError::UNAUTHORIZED);
    }

    SubscriptionQuotaGuard::consume_remediation_quota(&mut session.tx, tenant_id).await?;

    // 5. Generate cryptographic nonce + Ed25519 signature over canonical payload
    let job_id = Uuid::new_v4();
    let mut nonce_raw = [0_u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut nonce_raw);
    let nonce = encode_hex(&nonce_raw);
    let expires_at_unix = (Utc::now() + Duration::minutes(15)).timestamp();
    let expires_at = chrono::DateTime::from_timestamp(expires_at_unix, 0).expect("valid unix timestamp");
    let canonical_params = spec.canonical_params_json();
    let params_val = spec.canonical_params_value();
    let signature_ed25519 = signer.sign_job(
        job_id,
        tenant_id,
        input.agent_id,
        spec.id(),
        &canonical_params,
        &nonce,
        expires_at_unix,
    );

    let job_row: Value = sqlx::query_scalar(
        "INSERT INTO remediation_jobs
            (tenant_id, id, asset_id, finding_id, agent_id, playbook_id, params_json, nonce, signature_ed25519, expires_at, approved_by_user_id, request_id, status)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, 'pending')
         RETURNING to_jsonb(remediation_jobs.*)",
    )
    .bind(tenant_id)
    .bind(job_id)
    .bind(agent.asset_id)
    .bind(input.finding_id)
    .bind(input.agent_id)
    .bind(spec.id())
    .bind(params_val)
    .bind(&nonce)
    .bind(&signature_ed25519)
    .bind(expires_at)
    .bind(actor)
    .bind(matches!(spec, PlaybookSpec::NginxClickjacking(_)).then_some(input.request_id).flatten())
    .fetch_one(&mut *session.tx)
    .await?;

    audit(
        &mut session.tx,
        tenant_id,
        actor,
        "remediation.approved",
        Some(job_id),
        json!({
            "agent_id": input.agent_id,
            "asset_id": agent.asset_id,
            "finding_id": input.finding_id,
            "playbook_id": spec.id(),
            "expires_at": expires_at.to_rfc3339(),
        }),
    )
    .await?;

    session.tx.commit().await?;
    success(job_row)
}

pub async fn list(
    mut session: AuthJwt,
    Query(filter): Query<RemediationFilter>,
) -> ApiResult<Vec<Value>> {
    session.require("remediation.read")?;
    let rows: Vec<Value> = sqlx::query_scalar(
        "SELECT to_jsonb(r)
         FROM remediation_jobs r
         WHERE ($1::uuid IS NULL OR r.agent_id = $1)
           AND ($2::text IS NULL OR r.status = $2)
         ORDER BY r.created_at DESC, r.id DESC
         LIMIT 100",
    )
    .bind(filter.agent_id)
    .bind(filter.status)
    .fetch_all(&mut *session.tx)
    .await?;
    success(rows)
}

pub async fn detail(mut session: AuthJwt, Path(id): Path<Uuid>) -> ApiResult<Value> {
    session.require("remediation.read")?;
    let row: Value = sqlx::query_scalar("SELECT to_jsonb(r) FROM remediation_jobs r WHERE r.id = $1")
        .bind(id)
        .fetch_optional(&mut *session.tx)
        .await?
        .ok_or(ApiError::NOT_FOUND)?;
    success(row)
}
