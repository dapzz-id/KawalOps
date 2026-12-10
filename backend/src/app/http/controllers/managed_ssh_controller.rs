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
         WHERE id = $1 AND asset_type = 'server' AND status IN ('pending_enrollment','active')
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
    bind_device(state, session, asset, mfa_code, proof, "pending_enrollment").await
}

async fn bind_device(
    state: &AppState,
    session: &mut AuthJwt,
    asset: Uuid,
    mfa_code: Option<&str>,
    proof: &EnrollmentProof,
    expected_status: &str,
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
        "SELECT id FROM assets WHERE id = $1 AND asset_type = 'server' AND status = $2 FOR UPDATE",
    )
    .bind(asset)
    .bind(expected_status)
    .fetch_optional(&mut *session.tx)
    .await?
    .ok_or(ApiError::NOT_FOUND)?;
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

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct IssuerProfile {
    username: String,
    port: u16,
    host_public_key: String,
    host_key_fingerprint: String,
    ca_fingerprint: String,
}

impl IssuerProfile {
    fn checked(self) -> Result<Self, ApiError> {
        use ssh_key::{Algorithm, Fingerprint, HashAlg, PublicKey};
        let host = PublicKey::from_openssh(&self.host_public_key)
            .map_err(|_| ApiError::invalid("Invalid managed SSH host key"))?;
        if host.algorithm() != Algorithm::Ed25519
            || self.port == 0
            || !valid_username(&self.username)
            || host.fingerprint(HashAlg::Sha256).to_string() != self.host_key_fingerprint
            || !self
                .ca_fingerprint
                .parse::<Fingerprint>()
                .is_ok_and(|fp| fp.algorithm() == HashAlg::Sha256)
            || self.ca_fingerprint == self.host_key_fingerprint
        {
            return Err(ApiError::invalid("Invalid managed SSH issuer profile"));
        }
        Ok(self)
    }
}

fn valid_username(value: &str) -> bool {
    !value.eq_ignore_ascii_case("root")
        && (1..=64).contains(&value.len())
        && !value.starts_with('-')
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

pub(super) async fn heartbeat(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    agent: Uuid,
    issuer: Option<IssuerProfile>,
    signing_key_matches: bool,
    browser_relay: bool,
) -> Result<Vec<Value>, ApiError> {
    let issuer = if signing_key_matches {
        issuer.map(IssuerProfile::checked).transpose()?
    } else {
        None
    };
    let value = issuer
        .as_ref()
        .map(serde_json::to_value)
        .transpose()
        .map_err(|_| ApiError::UNAVAILABLE)?;
    sqlx::query(
        "UPDATE server_agents SET managed_ssh_issuer=$2, browser_ssh_agent_relay=$3,
            browser_ssh_host_pin=CASE WHEN $3 THEN COALESCE(browser_ssh_host_pin,$2->>'host_key_fingerprint')
                 ELSE browser_ssh_host_pin END
         WHERE id=$1 AND (managed_ssh_issuer IS DISTINCT FROM $2 OR browser_ssh_agent_relay IS DISTINCT FROM $3)",
    ).bind(agent).bind(value.as_ref()).bind(browser_relay && issuer.is_some()).execute(&mut **tx).await?;
    if issuer.is_none() {
        return Ok(Vec::new());
    }
    sqlx::query_scalar(
        "SELECT jsonb_build_object('id', c.id, 'tenant_id', c.tenant_id, 'agent_id', c.agent_id,
             'username', c.issuer->>'username', 'public_key', encode(d.public_key, 'hex'),
             'nonce', c.nonce, 'signature', c.signature, 'expires_at', floor(extract(epoch FROM c.expires_at))::bigint)
         FROM managed_ssh_connections c
         JOIN managed_ssh_devices d ON (d.tenant_id,d.asset_id,d.id) = (c.tenant_id,c.asset_id,c.device_id)
         JOIN tenant_memberships m ON (m.tenant_id,m.user_id) = (c.tenant_id,c.operator_id)
         WHERE c.agent_id = $1 AND c.issuer = $2 AND c.expires_at > now() AND c.certificate IS NULL
           AND d.revoked_at IS NULL AND m.status = 'active'
         ORDER BY c.expires_at, c.id LIMIT 2",
    ).bind(agent).bind(value).fetch_all(&mut **tx).await.map_err(Into::into)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectionStart {
    device_id: Uuid,
    #[serde(default)]
    browser: bool,
}

pub async fn start_connection(
    State(state): State<AppState>,
    mut session: AuthJwt,
    Path(asset): Path<Uuid>,
    axum::Json(input): axum::Json<ConnectionStart>,
) -> ApiResult<Value> {
    use crate::app::services::remediation_catalog_service::encode_hex;
    use rand::RngCore;
    session.require("agent.enroll")?;
    let tenant = session.claims.active_tenant_id;
    let actor = session.claims.sub;
    if !state
        .auth_rate_limit
        .allow(format!("managed-ssh-connect:{actor}"))
    {
        return Err(ApiError::RATE_LIMITED);
    }
    let signer = state
        .remediation_signer
        .as_ref()
        .ok_or(ApiError::UNAVAILABLE)?;
    let (agent, issuer, public, host, outbound): (Uuid, Value, String, String, bool) = sqlx::query_as(
        "SELECT s.id, s.managed_ssh_issuer, encode(d.public_key, 'hex'), a.identifier,
               COALESCE(s.browser_ssh_agent_relay AND s.browser_ssh_host_pin=s.managed_ssh_issuer->>'host_key_fingerprint', false)
         FROM assets a JOIN server_agents s ON (s.tenant_id,s.asset_id) = (a.tenant_id,a.id)
         JOIN managed_ssh_devices d ON (d.tenant_id,d.asset_id) = (a.tenant_id,a.id)
         WHERE a.id = $1 AND a.status = 'active' AND s.revoked_at IS NULL AND s.managed_ssh_issuer IS NOT NULL
           AND d.id = $2 AND d.operator_id = $3 AND d.revoked_at IS NULL
           AND d.agent_id = s.id
           AND s.last_heartbeat_at > now() - interval '3 minutes'
           AND s.remediation_key_fingerprint = $4
         LIMIT 1 FOR SHARE OF a, s, d",
    ).bind(asset).bind(input.device_id).bind(actor).bind(signer.public_key_fingerprint())
        .fetch_optional(&mut *session.tx).await?
        .ok_or_else(|| ApiError::conflict("Managed SSH issuer or device is unavailable"))?;
    let agent_relay = input.browser && outbound && state.browser_ssh.agent_relay_enabled();
    if input.browser && !agent_relay && !state.browser_ssh.has_endpoint(asset) {
        return Err(ApiError::conflict("Terminal SSH belum siap atau fingerprint host berubah"));
    }
    if !super::server_ssh_controller::valid_ssh_host(&host.trim().to_ascii_lowercase()) {
        return Err(ApiError::invalid("Server identifier is not an SSH host"));
    }
    let issuer_profile: IssuerProfile =
        serde_json::from_value(issuer.clone()).map_err(|_| ApiError::UNAVAILABLE)?;
    let id = Uuid::new_v4();
    let expiry = chrono::Utc::now().timestamp() + 180;
    let mut nonce = [0; 16];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let nonce = encode_hex(&nonce);
    let params =
        serde_json::to_string(&json!({"public_key": public, "username": issuer_profile.username}))
            .map_err(|_| ApiError::UNAVAILABLE)?;
    let signature = signer.sign_job(
        id,
        tenant,
        agent,
        "ssh.issue_user_certificate",
        &params,
        &nonce,
        expiry,
    );
    sqlx::query(
        "INSERT INTO managed_ssh_connections (tenant_id,id,asset_id,agent_id,device_id,operator_id,session_id,issuer,host,expires_at,nonce,signature,agent_relay)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,to_timestamp($10),$11,$12,$13)
         ON CONFLICT (tenant_id,asset_id,device_id) DO UPDATE SET id = EXCLUDED.id,
           agent_id = EXCLUDED.agent_id, session_id = EXCLUDED.session_id, issuer = EXCLUDED.issuer, host = EXCLUDED.host,
           expires_at = EXCLUDED.expires_at, nonce = EXCLUDED.nonce, signature = EXCLUDED.signature, certificate = NULL,
           browser_consumed_at = NULL, agent_relay=EXCLUDED.agent_relay",
    ).bind(tenant).bind(id).bind(asset).bind(agent).bind(input.device_id).bind(actor).bind(session.claims.sid)
        .bind(issuer).bind(host).bind(expiry as f64).bind(nonce).bind(signature).bind(agent_relay).execute(&mut *session.tx).await?;
    audit(
        &mut session.tx,
        tenant,
        actor,
        "managed_ssh.connection_requested",
        Some(asset),
        json!({"device_id":input.device_id,"connection_id":id}),
    )
    .await?;
    session.tx.commit().await?;
    success(json!({"id":id,"expires_at":expiry}))
}

pub async fn connection(
    mut session: AuthJwt,
    Path((asset, id)): Path<(Uuid, Uuid)>,
) -> ApiResult<Value> {
    session.require("agent.enroll")?;
    let (issuer, certificate, device, host): (Value, Option<String>, Uuid, String) = sqlx::query_as(
        "SELECT c.issuer, c.certificate, c.device_id, a.identifier
         FROM managed_ssh_connections c
         JOIN assets a ON (a.tenant_id,a.id) = (c.tenant_id,c.asset_id)
         JOIN server_agents s ON (s.tenant_id,s.id) = (c.tenant_id,c.agent_id)
         JOIN managed_ssh_devices d ON (d.tenant_id,d.asset_id,d.id) = (c.tenant_id,c.asset_id,c.device_id)
         WHERE c.id = $1 AND c.asset_id = $2 AND c.operator_id = $3 AND c.session_id = $4
           AND c.expires_at > now() AND a.status = 'active' AND s.revoked_at IS NULL
           AND d.revoked_at IS NULL AND s.managed_ssh_issuer = c.issuer AND c.host = a.identifier
         FOR SHARE OF a, s, d, c",
    ).bind(id).bind(asset).bind(session.claims.sub).bind(session.claims.sid)
        .fetch_optional(&mut *session.tx).await?.ok_or(ApiError::NOT_FOUND)?;
    let Some(certificate) = certificate else {
        return success(json!({"state":"pending"}));
    };
    let host = host.trim().to_ascii_lowercase();
    if !super::server_ssh_controller::valid_ssh_host(&host) {
        return Err(ApiError::invalid("Server identifier is not an SSH host"));
    }
    let mut profile = issuer;
    profile["host"] = json!(host);
    profile["device_id"] = json!(device);
    success(
        json!({"state":"ready","profile":profile,"ticket":{"device_id":device,"certificate":certificate}}),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuanceReport {
    id: Uuid,
    certificate: String,
}

pub async fn report(
    State(state): State<AppState>,
    Path((tenant, agent)): Path<(Uuid, Uuid)>,
    headers: axum::http::HeaderMap,
    axum::Json(input): axum::Json<IssuanceReport>,
) -> ApiResult<Value> {
    use ssh_key::{Certificate, Fingerprint};
    if input.certificate.len() > 4096
        || !input
            .certificate
            .bytes()
            .all(|byte| byte == b' ' || byte.is_ascii_graphic())
    {
        return Err(ApiError::invalid("Certificate text is invalid"));
    }
    let (mut tx, _) =
        super::agent_controller::authenticated(&state, &headers, tenant, agent).await?;
    let (asset, issuer, expected_key, expires, agent_relay): (Uuid, Value, Vec<u8>, i64, bool) = sqlx::query_as(
        "SELECT c.asset_id, c.issuer, d.public_key, floor(extract(epoch FROM c.expires_at))::bigint, c.agent_relay
         FROM managed_ssh_connections c
         JOIN server_agents s ON (s.tenant_id,s.id) = (c.tenant_id,c.agent_id)
         JOIN managed_ssh_devices d ON (d.tenant_id,d.asset_id,d.id) = (c.tenant_id,c.asset_id,c.device_id)
         WHERE c.id = $1 AND c.agent_id = $2 AND c.expires_at > now() AND c.certificate IS NULL
           AND d.revoked_at IS NULL AND c.issuer = s.managed_ssh_issuer FOR UPDATE OF c",
    ).bind(input.id).bind(agent).fetch_optional(&mut *tx).await?.ok_or(ApiError::FORBIDDEN)?;
    let profile: IssuerProfile =
        serde_json::from_value(issuer).map_err(|_| ApiError::UNAVAILABLE)?;
    let cert = Certificate::from_openssh(&input.certificate)
        .map_err(|_| ApiError::invalid("Invalid OpenSSH certificate"))?;
    let ca: Fingerprint = profile
        .ca_fingerprint
        .parse()
        .map_err(|_| ApiError::UNAVAILABLE)?;
    if !cert.cert_type().is_user()
        || cert.key_id() != format!("kawalops:{}", input.id)
        || cert.valid_principals() != [profile.username.as_str()]
        || cert.valid_before() != expires as u64
        || cert.valid_before().saturating_sub(cert.valid_after()) > 300
        || cert
            .public_key()
            .ed25519()
            .is_none_or(|key| key.as_ref().as_slice() != expected_key)
        || !cert.critical_options().is_empty()
        || cert
            .extensions()
            .iter()
            .any(|(k, v)| k != "permit-pty" || !v.is_empty())
        || cert
            .validate_at(chrono::Utc::now().timestamp() as u64, [&ca])
            .is_err()
    {
        return Err(ApiError::invalid(
            "OpenSSH certificate does not match the request",
        ));
    }
    sqlx::query("UPDATE managed_ssh_connections SET certificate = $2 WHERE id = $1")
        .bind(input.id)
        .bind(input.certificate)
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO audit_logs (tenant_id,action,target_id,details) VALUES ($1,'managed_ssh.certificate_issued',$2,$3)")
        .bind(tenant).bind(asset).bind(json!({"connection_id":input.id})).execute(&mut *tx).await?;
    tx.commit().await?;
    success(json!({"accepted":true,"agent_relay":agent_relay && state.browser_ssh.agent_relay_enabled()}))
}

pub async fn devices(State(state): State<AppState>, mut session: AuthJwt, Path(asset): Path<Uuid>) -> ApiResult<Value> {
    session.require("agent.enroll")?;
    let available: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM assets a JOIN server_agents s ON (a.tenant_id,a.id) = (s.tenant_id,s.asset_id)
         WHERE a.id = $1 AND a.status = 'active' AND s.revoked_at IS NULL AND s.managed_ssh_issuer IS NOT NULL
           AND s.last_heartbeat_at > now() - interval '3 minutes')",
    ).bind(asset).fetch_one(&mut *session.tx).await?;
    let devices: Vec<Value> = sqlx::query_scalar(
        "SELECT DISTINCT jsonb_build_object('id', d.id, 'created_at', d.created_at)
         FROM managed_ssh_devices d
         JOIN assets a ON (a.tenant_id,a.id) = (d.tenant_id,d.asset_id)
         JOIN server_agents s ON (s.tenant_id,s.id) = (d.tenant_id,d.agent_id)
         WHERE d.asset_id = $1 AND d.operator_id = $2 AND d.revoked_at IS NULL AND a.status = 'active'
           AND s.revoked_at IS NULL
           AND s.managed_ssh_issuer IS NOT NULL AND s.last_heartbeat_at > now() - interval '3 minutes'",
    ).bind(asset).bind(session.claims.sub).fetch_all(&mut *session.tx).await?;
    let outbound: bool = if available && state.browser_ssh.agent_relay_enabled() {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM server_agents WHERE asset_id=$1 AND revoked_at IS NULL
                AND NOT retirement_only AND browser_ssh_agent_relay
                AND browser_ssh_host_pin=managed_ssh_issuer->>'host_key_fingerprint')",
        ).bind(asset).fetch_one(&mut *session.tx).await?
    } else {
        false
    };
    success(json!({"devices":devices,"available":available, "browser_available": outbound || state.browser_ssh.has_endpoint(asset)}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceRegistration {
    mfa_code: String,
    managed_ssh: EnrollmentProof,
}

pub async fn register_device(
    State(state): State<AppState>,
    mut session: AuthJwt,
    Path(asset): Path<Uuid>,
    axum::Json(input): axum::Json<DeviceRegistration>,
) -> ApiResult<Value> {
    session.require("agent.enroll")?;
    ensure_writable(&mut session).await?;
    let device = bind_device(
        &state,
        &mut session,
        asset,
        Some(&input.mfa_code),
        &input.managed_ssh,
        "active",
    )
    .await?;
    let target: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM server_agents WHERE asset_id = $1 AND revoked_at IS NULL AND managed_ssh_issuer IS NOT NULL
         AND last_heartbeat_at > now() - interval '3 minutes' FOR SHARE",
    ).bind(asset).fetch_optional(&mut *session.tx).await?;
    let target = target.ok_or_else(|| ApiError::conflict("Managed SSH issuer is unavailable"))?;
    sqlx::query("UPDATE managed_ssh_devices SET agent_id = $3 WHERE asset_id = $1 AND id = $2")
        .bind(asset)
        .bind(device)
        .bind(target)
        .execute(&mut *session.tx)
        .await?;
    session.tx.commit().await?;
    success(json!({"device_id":device}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceRevoke {
    mfa_code: String,
}

pub async fn revoke_device(
    State(state): State<AppState>,
    mut session: AuthJwt,
    Path((asset, device)): Path<(Uuid, Uuid)>,
    axum::Json(input): axum::Json<DeviceRevoke>,
) -> ApiResult<Value> {
    session.require("agent.enroll")?;
    let actor = session.claims.sub;
    let tenant = session.claims.active_tenant_id;
    if !state
        .auth_rate_limit
        .allow(format!("managed-ssh-device-revoke:{actor}"))
    {
        return Err(ApiError::RATE_LIMITED);
    }
    sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM assets WHERE id = $1 AND asset_type = 'server' FOR UPDATE",
    )
    .bind(asset)
    .fetch_optional(&mut *session.tx)
    .await?
    .ok_or(ApiError::NOT_FOUND)?;
    if !consume_fresh_totp(&state, &mut session, &input.mfa_code).await? {
        return Err(ApiError::STEP_UP_FAILED);
    }
    let updated = sqlx::query(
        "UPDATE managed_ssh_devices SET revoked_at = now()
        WHERE asset_id = $1 AND id = $2 AND operator_id = $3 AND revoked_at IS NULL",
    )
    .bind(asset)
    .bind(device)
    .bind(actor)
    .execute(&mut *session.tx)
    .await?;
    if updated.rows_affected() != 1 {
        return Err(ApiError::NOT_FOUND);
    }
    sqlx::query("DELETE FROM managed_ssh_connections WHERE asset_id = $1 AND device_id = $2")
        .bind(asset)
        .bind(device)
        .execute(&mut *session.tx)
        .await?;
    audit(
        &mut session.tx,
        tenant,
        actor,
        "managed_ssh.device_revoked",
        Some(asset),
        json!({"device_id":device}),
    )
    .await?;
    session.tx.commit().await?;
    success(json!({"revoked":true}))
}
