use std::borrow::Cow;

use axum::{
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::{Postgres, Transaction};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::{
    app::{
        http::{
            controllers::{
                asset_controller::ensure_writable,
                auth_controller::{audit, consume_fresh_totp},
                server_ssh_controller::{complete_enrollment_profile, valid_ssh_host, validate_passphrase, AgentSshHost},
            },
            middleware::{auth_jwt::AuthJwt, tenant_rls::begin_tenant_rls_transaction},
            resources::control_plane::{success, ApiError, ApiResult},
        },
        services::{
            agent_mtls_service as mtls,
            ownership_verification_service::OwnershipVerificationService,
            remediation_catalog_service::valid_fingerprint,
            subscription_quota_guard::SubscriptionQuotaGuard,
        },
    },
    bootstrap::app_state::AppState,
};

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentInstallOptions {
    domain_asset_id: Option<Uuid>,
    ssh_passphrase: Option<String>,
    mfa_code: Option<String>,
    managed_ssh: Option<super::managed_ssh_controller::EnrollmentProof>,
    #[serde(default)]
    setup_managed_ssh: bool,
}

fn installer_options(body: &Bytes) -> Result<AgentInstallOptions, ApiError> {
    if body.is_empty() { return Ok(AgentInstallOptions::default()); }
    Ok(serde_json::from_slice::<Option<AgentInstallOptions>>(body)
            .map_err(|_| ApiError::invalid("Invalid agent installer options"))?
            .unwrap_or_default())
}

async fn installer_domain(session: &mut AuthJwt, domain: Option<Uuid>) -> Result<Option<(String, u16)>, ApiError> {
    let Some(domain) = domain else {
        return Ok(None);
    };
    session.require("asset.verify")?;
    let identifier: String = sqlx::query_scalar(
        "SELECT identifier FROM assets WHERE id = $1 AND asset_type = 'domain'
           AND verification_status = 'verified' AND status IS DISTINCT FROM 'revoked'
           AND (domain_agent_proof_id IS NULL OR app_current_server_domain_proof(id,domain_agent_proof_id)) FOR SHARE",
    )
    .bind(domain)
    .fetch_optional(&mut *session.tx)
    .await?
    .ok_or(ApiError::NOT_FOUND)?;
    let (scheme, hostname, port) = OwnershipVerificationService::parse_target_endpoint(&identifier)?;
    if scheme != "https" || !super::server_ssh_controller::valid_hostname(&hostname) || port == 0 {
        return Err(ApiError::invalid("Origin setup requires a verified HTTPS hostname"));
    }
    Ok(Some((hostname, port)))
}

enum InstallerAction<'a> {
    Enroll { token: &'a str, prepare_ssh: bool, managed_ssh: bool },
    Update { agent: Uuid, managed_ssh: bool },
}

pub async fn issue_token(
    State(state): State<AppState>,
    mut session: AuthJwt,
    Path(asset): Path<Uuid>,
    body: Bytes,
) -> ApiResult<Value> {
    session.require("agent.enroll")?;
    ensure_writable(&mut session).await?;
    let options = installer_options(&body)?;
    let domain = installer_domain(&mut session, options.domain_asset_id).await?;
    let device = if let Some(ref proof) = options.managed_ssh {
        if options.ssh_passphrase.is_some() {
            return Err(ApiError::invalid("Managed SSH private credentials stay on the device"));
        }
        Some(super::managed_ssh_controller::bind_enrollment(
            &state, &mut session, asset, options.mfa_code.as_deref(), proof,
        ).await?)
    } else {
        None
    };
    let hash = if let Some(passphrase) = options.ssh_passphrase {
        validate_passphrase(&passphrase)?;
        let hostname: String = sqlx::query_scalar(
            "SELECT identifier FROM assets WHERE id = $1 AND asset_type = 'server' AND status = 'pending_enrollment' AND archived_at IS NULL FOR UPDATE",
        ).bind(asset).fetch_optional(&mut *session.tx).await?.ok_or(ApiError::NOT_FOUND)?;
        if !valid_ssh_host(&hostname.trim().to_ascii_lowercase()) {
            return Err(ApiError::invalid("Server identifier must be an SSH hostname or IP address"));
        }
        let actor = session.claims.sub;
        if !state.auth_rate_limit.allow(format!("ssh:{actor}")) {
            return Err(ApiError::RATE_LIMITED);
        }
        let code = options.mfa_code.as_deref().ok_or(ApiError::MFA_REQUIRED)?;
        if !consume_fresh_totp(&state, &mut session, code).await? {
            return Err(ApiError::STEP_UP_FAILED);
        }
        Some(state.auth.as_ref().ok_or(ApiError::UNAVAILABLE)?
            .hash_password(passphrase).await.ok_or(ApiError::UNAVAILABLE)?)
    } else {
        None
    };
    let token = mtls::issue_enrollment_token(&mut session.tx, asset)
        .await?
        .ok_or(ApiError::NOT_FOUND)?;
    let tenant = session.claims.active_tenant_id;
    if let Some(device) = device {
        sqlx::query(
            "UPDATE agent_enrollment_tokens SET managed_ssh_device_id = $2
             WHERE token_hash = digest($1::text, 'sha256')",
        ).bind(&token).bind(device).execute(&mut *session.tx).await?;
    }
    if let Some(ref hash) = hash {
        sqlx::query(
            "UPDATE agent_enrollment_tokens SET ssh_operator_id = $2, ssh_passphrase_hash = $3
             WHERE token_hash = digest($1::text, 'sha256')",
        ).bind(&token).bind(session.claims.sub).bind(hash).execute(&mut *session.tx).await?;
        sqlx::query(
            "UPDATE agent_enrollment_tokens SET ssh_operator_id = NULL, ssh_passphrase_hash = NULL
             WHERE asset_id = $1 AND expires_at < now() AND ssh_agent_id IS NULL AND ssh_passphrase_hash IS NOT NULL",
        ).bind(asset).execute(&mut *session.tx).await?;
    }
    let mut payload = installer_command(&state, tenant, InstallerAction::Enroll { token: &token, prepare_ssh: hash.is_some(), managed_ssh: device.is_some() }, domain)?;
    if let Some(device) = device {
        payload["managed_ssh_device_id"] = json!(device);
    }
    session.tx.commit().await?;
    success(payload)
}

pub async fn issue_update(
    State(state): State<AppState>,
    mut session: AuthJwt,
    Path(asset): Path<Uuid>,
    body: Bytes,
) -> ApiResult<Value> {
    session.require("agent.enroll")?;
    ensure_writable(&mut session).await?;
    let options = installer_options(&body)?;
    if options.ssh_passphrase.is_some() || options.mfa_code.is_some() || options.managed_ssh.is_some() {
        return Err(ApiError::invalid("Set SSH preferences in Server Detail for an enrolled agent"));
    }
    let domain = installer_domain(&mut session, options.domain_asset_id).await?;
    let agent: Uuid = sqlx::query_scalar(
        "SELECT s.id FROM server_agents s
         JOIN assets a ON (a.tenant_id, a.id) = (s.tenant_id, s.asset_id)
         WHERE s.asset_id = $1 AND s.revoked_at IS NULL AND a.status IN ('active', 'offline')
         FOR SHARE OF s, a",
    )
    .bind(asset)
    .fetch_optional(&mut *session.tx)
    .await?
    .ok_or(ApiError::NOT_FOUND)?;
    let payload = installer_command(&state, session.claims.active_tenant_id, InstallerAction::Update { agent, managed_ssh: options.setup_managed_ssh || options.domain_asset_id.is_none() }, domain)?;
    session.tx.commit().await?;
    success(payload)
}

fn installer_command(
    state: &AppState,
    tenant: Uuid,
    action: InstallerAction<'_>,
    domain: Option<(String, u16)>,
) -> Result<Value, ApiError> {
    let signer = state.remediation_signer.as_ref().ok_or_else(|| {
        ApiError::conflict("Agent installer requires the remediation signing key on the control plane")
    })?;
    let remediation_public_key = signer.public_key_hex();
    let remediation_key_fingerprint = signer.public_key_fingerprint();
    let release_version = std::env::var("AGENT_RELEASE_VERSION")
        .ok()
        .filter(|s| !s.trim().is_empty() && !s.contains("..") && !s.contains('/'))
        .unwrap_or_else(|| "0.1.0".to_string());
    let ttl_900 = Some(900_u64);

    let installer_url = state
        .r2_presign
        .presign_agent_release_download(
            &format!("agent-releases/{release_version}/install-kawalops-agent.sh"),
            ttl_900,
        )
        .map(|o| o.url)
        .map_err(|_| ApiError::UNAVAILABLE)?;

    let presign_arch = |target: &str| -> Result<Value, ApiError> {
        let bin = state
            .r2_presign
            .presign_agent_release_download(
                &format!("agent-releases/{release_version}/{target}/kawalops-agent"),
                ttl_900,
            )
            .map_err(|_| ApiError::UNAVAILABLE)?;
        let sha = state
            .r2_presign
            .presign_agent_release_download(
                &format!("agent-releases/{release_version}/{target}/kawalops-agent.sha256"),
                ttl_900,
            )
            .map_err(|_| ApiError::UNAVAILABLE)?;
        let sig = state
            .r2_presign
            .presign_agent_release_download(
                &format!("agent-releases/{release_version}/{target}/kawalops-agent.sig"),
                ttl_900,
            )
            .map_err(|_| ApiError::UNAVAILABLE)?;
        Ok(json!({
            "binary_url": bin.url,
            "sha256_url": sha.url,
            "sig_url": sig.url,
        }))
    };

    let x86_64_urls = presign_arch("x86_64-unknown-linux-musl")?;
    let aarch64_urls = presign_arch("aarch64-unknown-linux-musl")?;
    let origin = state.config.app.api_base_url.trim_end_matches('/').to_string();
    let ed25519_pubkey_pem = std::env::var("AGENT_RELEASE_ED25519_PUBKEY_PEM")
        .ok()
        .map(|s| normalize_pem_multiline(&s))
        .filter(|s| !s.is_empty());

    let pubkey_env_segment = ed25519_pubkey_pem
        .as_deref()
        .and_then(format_pubkey_env_segment)
        .unwrap_or_default();

    let (credential, install_args, token, mode) = match action {
        InstallerAction::Enroll { token, prepare_ssh, managed_ssh } => (
            format!("KAWALOPS_ENROLLMENT_TOKEN='{token}'"),
            if managed_ssh { "--mode=readonly --prepare-managed-ssh" } else if prepare_ssh { "--mode=readonly --prepare-ssh" } else { "--mode=readonly" },
            Some(token),
            "readonly",
        ),
        InstallerAction::Update { agent, managed_ssh } => (format!("KAWALOPS_EXPECTED_AGENT_ID='{agent}'"), if managed_ssh { "--update --prepare-managed-ssh" } else { "--update" }, None, "preserve"),
    };
    let domain_args = domain.as_ref().map(|(host, port)| format!(" --nginx-origin '{host}' --nginx-port {port}")).unwrap_or_default();
    let one_line_command = format!(
        "curl -fsSL --proto '=https' '{installer_url}' | sudo KAWALOPS_ORIGIN='{origin}' KAWALOPS_TENANT_ID='{tenant}' {credential} KAWALOPS_REMEDIATION_PUBLIC_KEY='{remediation_public_key}' KAWALOPS_REMEDIATION_KEY_FINGERPRINT='{remediation_key_fingerprint}' KAWALOPS_X86_64_BINARY_URL='{}' KAWALOPS_X86_64_SHA256_URL='{}' KAWALOPS_X86_64_SIG_URL='{}' KAWALOPS_AARCH64_BINARY_URL='{}' KAWALOPS_AARCH64_SHA256_URL='{}' KAWALOPS_AARCH64_SIG_URL='{}'{pubkey_env_segment} bash -s -- {install_args}{domain_args}",
        x86_64_urls["binary_url"].as_str().unwrap_or(""),
        x86_64_urls["sha256_url"].as_str().unwrap_or(""),
        x86_64_urls["sig_url"].as_str().unwrap_or(""),
        aarch64_urls["binary_url"].as_str().unwrap_or(""),
        aarch64_urls["sha256_url"].as_str().unwrap_or(""),
        aarch64_urls["sig_url"].as_str().unwrap_or(""),
    );

    Ok(json!({
        "tenant_id": tenant,
        "token": token,
        "expires_in_seconds": 900,
        "install": {
            "mode": mode,
            "version": release_version,
            "origin": origin,
            "installer_url": installer_url,
            "ed25519_pubkey_pem": ed25519_pubkey_pem,
            "remediation_key_fingerprint": remediation_key_fingerprint,
            "arch_urls": {
                "x86_64": x86_64_urls,
                "aarch64": aarch64_urls,
            },
            "one_line_command": one_line_command,
        }
    }))
}

pub async fn revoke(mut session: AuthJwt, Path(asset): Path<Uuid>) -> ApiResult<Value> {
    session.require("agent.revoke")?;
    ensure_writable(&mut session).await?;
    let id: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM assets WHERE id = $1 AND asset_type = 'server' AND archived_at IS NULL FOR UPDATE",
    )
    .bind(asset)
    .fetch_optional(&mut *session.tx)
    .await?;
    id.ok_or(ApiError::NOT_FOUND)?;
    crate::app::services::asset_credential_revoker::revoke_agent_credentials(
        &mut session.tx,
        asset,
    )
    .await?;
    sqlx::query("DELETE FROM server_ssh_profiles WHERE asset_id = $1")
        .bind(asset)
        .execute(&mut *session.tx)
        .await?;
    sqlx::query(
        "UPDATE assets SET status = 'revoked', updated_at = now()
         WHERE id = $1 AND status IN ('active', 'offline')",
    )
    .bind(asset)
    .execute(&mut *session.tx)
    .await?;
    session.tx.commit().await?;
    success(json!({"revoked": true}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutePreference {
    enabled: bool,
    mfa_code: String,
}

pub async fn set_execution(
    State(state): State<AppState>,
    mut session: AuthJwt,
    Path(asset): Path<Uuid>,
    Json(input): Json<ExecutePreference>,
) -> ApiResult<Value> {
    session.require("remediation.execute")?;
    let tenant = session.claims.active_tenant_id;
    let actor = session.claims.sub;
    sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM assets WHERE id = $1 AND asset_type = 'server' AND status IN ('active', 'offline') FOR UPDATE",
    ).bind(asset).fetch_optional(&mut *session.tx).await?.ok_or(ApiError::NOT_FOUND)?;
    let (agent, local_ready, fingerprint): (Uuid, bool, Option<String>) = sqlx::query_as(
        "SELECT id,
                remediation_mode = 'remediate_allowlisted'
                AND last_heartbeat_at > now() - heartbeat_interval_seconds * interval '3 seconds',
                remediation_key_fingerprint
         FROM server_agents WHERE asset_id = $1 AND revoked_at IS NULL FOR UPDATE",
    ).bind(asset).fetch_optional(&mut *session.tx).await?.ok_or(ApiError::NOT_FOUND)?;
    if input.enabled {
        let entitlement = SubscriptionQuotaGuard::resolve_entitlement(&mut session.tx, tenant).await?;
        if !entitlement.allows_execution() {
            return Err(ApiError::payment_required("plan_feature_locked", "Execute memerlukan paket Standar atau lebih tinggi"));
        }
        let matches_signer = state.remediation_signer.as_ref().is_some_and(|signer| {
            fingerprint.as_deref() == Some(signer.public_key_fingerprint().as_str())
        });
        if !local_ready || !matches_signer {
            return Err(ApiError::conflict("Aktifkan izin lokal dan verifikasi public key agent terlebih dahulu"));
        }
    }
    if !state.auth_rate_limit.allow(format!("agent-execute:{actor}")) {
        return Err(ApiError::RATE_LIMITED);
    }
    if !consume_fresh_totp(&state, &mut session, &input.mfa_code).await? {
        return Err(ApiError::STEP_UP_FAILED);
    }
    sqlx::query("UPDATE server_agents SET remediation_execute_enabled = $2 WHERE id = $1")
        .bind(agent).bind(input.enabled).execute(&mut *session.tx).await?;
    if !input.enabled {
        cancel_pending_execution(&mut session.tx, agent).await?;
    }
    audit(&mut session.tx, tenant, actor, "remediation.execute_preference_changed", Some(agent),
        json!({ "enabled": input.enabled })).await?;
    session.tx.commit().await?;
    success(json!({ "enabled": input.enabled }))
}

async fn cancel_pending_execution(tx: &mut Transaction<'_, Postgres>, agent: Uuid) -> Result<(), ApiError> {
    sqlx::query(
        "UPDATE remediation_jobs SET status = 'rejected', updated_at = now(),
             error_message = 'agent_execution_disabled'
         WHERE agent_id = $1 AND status = 'pending'",
    ).bind(agent).execute(&mut **tx).await?;
    Ok(())
}

#[derive(Deserialize)]
pub struct Enrollment {
    tenant_id: Uuid,
    token: String,
    csr: String,
}

const UNAUTHORIZED: ApiError = ApiError(
    StatusCode::UNAUTHORIZED,
    "unauthorized_agent",
    Cow::Borrowed("Agent authentication failed"),
);
const UNAVAILABLE: ApiError = ApiError(
    StatusCode::SERVICE_UNAVAILABLE,
    "agent_unavailable",
    Cow::Borrowed("Agent service unavailable"),
);

pub async fn enroll(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<Enrollment>,
) -> ApiResult<Value> {
    let auth = state.agent_auth.as_ref().ok_or(UNAVAILABLE)?;
    auth.verify_proxy(&headers)?;
    let pool = state.db_pool.as_ref().ok_or(UNAVAILABLE)?;
    let mut tx = begin_tenant_rls_transaction(pool, input.tenant_id).await?;
    // Serialize enrollments without granting the runtime role UPDATE on billing data.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::uuid::text, 31))")
        .bind(input.tenant_id)
        .execute(&mut *tx)
        .await?;
    let asset: Option<Uuid> = sqlx::query_scalar(
        "SELECT a.id FROM assets a JOIN agent_enrollment_tokens t ON (t.tenant_id, t.asset_id) = (a.tenant_id, a.id)
         WHERE t.token_hash = digest($1::text, 'sha256') AND t.expires_at > now()
           AND t.consumed_at IS NULL AND t.revoked_at IS NULL AND a.status = 'pending_enrollment' AND a.archived_at IS NULL FOR UPDATE OF a",
    ).bind(&input.token).fetch_optional(&mut *tx).await?;
    let asset = asset.ok_or(UNAUTHORIZED)?;
    SubscriptionQuotaGuard::enforce_active_agent_enrollment_quota(&mut tx, input.tenant_id).await?;
    if mtls::consume_enrollment_token(&mut tx, &input.token).await? != Some(asset) {
        return Err(UNAUTHORIZED);
    }
    let agent: Uuid = sqlx::query_scalar(
        "INSERT INTO server_agents (tenant_id, asset_id) VALUES ($1, $2) RETURNING id",
    )
    .bind(input.tenant_id)
    .bind(asset)
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE agent_enrollment_tokens SET ssh_agent_id = $3
         WHERE token_hash = digest($1::text, 'sha256') AND asset_id = $2 AND (ssh_passphrase_hash IS NOT NULL OR managed_ssh_device_id IS NOT NULL)",
    ).bind(&input.token).bind(asset).bind(agent).execute(&mut *tx).await?;
    sqlx::query(
        "UPDATE managed_ssh_devices d SET agent_id = $2
         FROM agent_enrollment_tokens t WHERE t.token_hash = digest($1::text, 'sha256')
         AND (d.tenant_id,d.asset_id,d.id) = (t.tenant_id,t.asset_id,t.managed_ssh_device_id)
         AND d.revoked_at IS NULL",
    ).bind(&input.token).bind(agent).execute(&mut *tx).await?;
    let cert = auth
        .ca
        .sign(&input.csr, input.tenant_id, agent)
        .map_err(|_| ApiError::invalid("Invalid certificate request"))?;
    mtls::record_certificate(&mut tx, input.tenant_id, agent, &cert).await?;
    sqlx::query("UPDATE assets SET status = 'active', updated_at = now() WHERE id = $1")
        .bind(asset)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    success(json!({"tenant_id": input.tenant_id, "agent_id": agent, "certificate": cert.pem()}))
}

pub struct AgentAuth {
    pub ca: mtls::CertificateAuthority,
    proxy_token: String,
}

impl AgentAuth {
    pub fn new(ca: mtls::CertificateAuthority, proxy_token: String) -> Result<Self, &'static str> {
        if proxy_token.len() != 64 || !proxy_token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err("Agent proxy token must contain exactly 64 hexadecimal characters");
        }
        Ok(Self { ca, proxy_token })
    }

    fn verify_proxy(&self, headers: &HeaderMap) -> Result<(), ApiError> {
        let presented = headers.get("x-kawalops-agent-proxy").ok_or(UNAUTHORIZED)?;
        if !bool::from(presented.as_bytes().ct_eq(self.proxy_token.as_bytes())) {
            return Err(UNAUTHORIZED);
        }
        Ok(())
    }
}

pub(crate) async fn authenticated_agent(
    state: &AppState,
    headers: &HeaderMap,
    tenant: Uuid,
    agent: Uuid,
) -> Result<(Transaction<'static, Postgres>, [u8; 32]), ApiError> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    state
        .agent_auth
        .as_ref()
        .ok_or(UNAVAILABLE)?
        .verify_proxy(headers)?;
    let encoded = headers
        .get("x-kawalops-client-certificate")
        .and_then(|h| h.to_str().ok())
        .ok_or(UNAUTHORIZED)?;
    let decoded: String =
        url::form_urlencoded::parse(format!("cert={}", encoded.replace('+', "%2B")).as_bytes())
            .next()
            .ok_or(UNAUTHORIZED)?
            .1
            .into_owned();
    let pem = decoded
        .trim()
        .strip_prefix("-----BEGIN CERTIFICATE-----")
        .and_then(|v| v.strip_suffix("-----END CERTIFICATE-----"))
        .ok_or(UNAUTHORIZED)?;
    let der = STANDARD
        .decode(pem.split_whitespace().collect::<String>())
        .map_err(|_| UNAUTHORIZED)?;
    let fingerprint = Sha256::digest(der).into();
    let pool = state.db_pool.as_ref().ok_or(UNAVAILABLE)?;
    let mut tx = begin_tenant_rls_transaction(pool, tenant).await?;
    if !mtls::accept_certificate(&mut tx, agent, &fingerprint).await? {
        return Err(UNAUTHORIZED);
    }
    Ok((tx, fingerprint))
}

async fn retirement_only(tx: &mut Transaction<'_, Postgres>, agent: Uuid) -> Result<bool, ApiError> {
    Ok(sqlx::query_scalar("SELECT retirement_only FROM server_agents WHERE id = $1")
        .bind(agent).fetch_one(&mut **tx).await?)
}

pub(super) async fn authenticated(
    state: &AppState,
    headers: &HeaderMap,
    tenant: Uuid,
    agent: Uuid,
) -> Result<(Transaction<'static, Postgres>, [u8; 32]), ApiError> {
    let (mut tx, fingerprint) = authenticated_agent(state, headers, tenant, agent).await?;
    if retirement_only(&mut tx, agent).await? {
        return Err(UNAUTHORIZED);
    }
    Ok((tx, fingerprint))
}

#[derive(Deserialize)]
pub struct Rotation {
    csr: String,
}

pub async fn rotate(
    State(state): State<AppState>,
    Path((tenant, agent)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    Json(input): Json<Rotation>,
) -> ApiResult<Value> {
    let (mut tx, fingerprint) = authenticated(&state, &headers, tenant, agent).await?;
    let request_hash = Sha256::digest(input.csr.as_bytes());
    let previous: Option<String> = sqlx::query_scalar(
        "SELECT replacement_certificate_pem FROM agent_certificates
         WHERE agent_id = $1 AND fingerprint = $2 AND rotation_csr_hash = $3",
    )
    .bind(agent)
    .bind(fingerprint.as_slice())
    .bind(&request_hash[..])
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(cert) = previous {
        tx.commit().await?;
        return success(json!({"certificate": cert}));
    }
    let updated = sqlx::query(
        "UPDATE agent_certificates SET superseded_at = now()
         WHERE agent_id = $1 AND fingerprint = $2 AND superseded_at IS NULL
           AND expires_at <= now() + interval '7 days'",
    )
    .bind(agent)
    .bind(fingerprint.as_slice())
    .execute(&mut *tx)
    .await?;
    if updated.rows_affected() != 1 {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "rotation_unavailable",
            Cow::Borrowed("Certificate cannot be rotated"),
        ));
    }
    let cert = state
        .agent_auth
        .as_ref()
        .ok_or(UNAVAILABLE)?
        .ca
        .sign(&input.csr, tenant, agent)
        .map_err(|_| ApiError::invalid("Invalid certificate request"))?;
    mtls::record_certificate(&mut tx, tenant, agent, &cert).await?;
    sqlx::query(
        "UPDATE agent_certificates SET rotation_csr_hash = $3, replacement_certificate_pem = $4
         WHERE agent_id = $1 AND fingerprint = $2",
    )
    .bind(agent)
    .bind(fingerprint.as_slice())
    .bind(&request_hash[..])
    .bind(cert.pem())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    success(json!({"certificate": cert.pem()}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Heartbeat {
    interval_seconds: i32,
    cpu_usage_pct: f32,
    ram_usage_pct: f32,
    disk_usage_pct: f32,
    disk_read_bps: i64,
    disk_write_bps: i64,
    load_avg_1m: f32,
    services_healthy: bool,
    #[serde(default)]
    remediation_mode: Option<String>,
    #[serde(default)]
    remediation_key_fingerprint: Option<String>,
    #[serde(default)]
    nginx_targets: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    domain_inventory: Option<Vec<super::server_domains_controller::VirtualHost>>,
    #[serde(default)]
    domain_inventory_digest: Option<String>,
    #[serde(default)]
    domain_proof_ready: bool,
    #[serde(default)]
    published_domain_proofs: Vec<Uuid>,
    #[serde(default)]
    retirement_ready: bool,
    #[serde(default)]
    ssh_host: Option<AgentSshHost>,
    #[serde(default)]
    managed_ssh_issuer: Option<super::managed_ssh_controller::IssuerProfile>,
    #[serde(default)]
    browser_ssh_agent_relay: bool,
}

pub async fn heartbeat(
    State(state): State<AppState>,
    Path((tenant, agent)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    Json(input): Json<Heartbeat>,
) -> ApiResult<Value> {
    let (mut tx, _) = authenticated_agent(&state, &headers, tenant, agent).await?;
    if retirement_only(&mut tx, agent).await? {
        let task = super::agent_retirement_controller::task(&mut tx, agent).await?;
        tx.commit().await?;
        return success(json!({"retirement_task": task, "pending_remediations": []}));
    }
    let reported_mode = input
        .remediation_mode
        .as_deref()
        .unwrap_or("readonly")
        .trim();
    if !matches!(reported_mode, "readonly" | "remediate_allowlisted") {
        return Err(ApiError::invalid("Invalid agent remediation_mode"));
    }
    if input.remediation_key_fingerprint.as_deref().is_some_and(|fingerprint| !valid_fingerprint(fingerprint)) {
        return Err(ApiError::invalid("Invalid remediation key fingerprint"));
    }
    if input.nginx_targets.len() > 24 || input.nginx_targets.iter().any(|(host, fingerprint)| {
        !super::server_ssh_controller::valid_hostname(host) || !valid_fingerprint(fingerprint)
    }) {
        return Err(ApiError::invalid("Invalid Nginx target report"));
    }
    if !(30..=60).contains(&input.interval_seconds)
        || [
            input.cpu_usage_pct,
            input.ram_usage_pct,
            input.disk_usage_pct,
        ]
        .iter()
        .any(|value| !(0.0..=100.0).contains(value))
        || input.disk_read_bps < 0
        || input.disk_write_bps < 0
        || !input.load_avg_1m.is_finite()
        || input.load_avg_1m < 0.0
    {
        return Err(ApiError::invalid("Invalid agent heartbeat"));
    }
    let key_matches = state.remediation_signer.as_ref().is_some_and(|signer| {
        input.remediation_key_fingerprint.as_deref() == Some(signer.public_key_fingerprint().as_str())
    });
    let entitlement = SubscriptionQuotaGuard::resolve_entitlement(&mut tx, tenant).await?;
    let can_receive_execution = reported_mode == "remediate_allowlisted" && key_matches && entitlement.allows_execution();
    let (asset, execute_enabled): (Uuid, bool) = sqlx::query_as(
        "UPDATE server_agents
         SET last_heartbeat_at = now(),
             heartbeat_interval_seconds = $2,
             remediation_mode = $3,
             remediation_key_fingerprint = $4,
             nginx_targets = $5,
             remediation_execute_enabled = remediation_execute_enabled AND $6,
             retirement_ready = $7
         WHERE id = $1
         RETURNING asset_id, remediation_execute_enabled",
    )
    .bind(agent)
    .bind(input.interval_seconds)
    .bind(reported_mode)
    .bind(&input.remediation_key_fingerprint)
    .bind(json!(input.nginx_targets))
    .bind(can_receive_execution)
    .bind(input.retirement_ready && key_matches)
    .fetch_one(&mut *tx)
    .await?;
    let domain_inventory_digest = super::server_domains_controller::record(
        &mut tx, agent, input.domain_inventory.as_deref(), input.domain_inventory_digest.as_deref(),
    ).await?;
    if let Some(ssh_host) = input.ssh_host {
        complete_enrollment_profile(&mut tx, tenant, agent, asset, ssh_host).await?;
    }
    sqlx::query("UPDATE assets SET status = 'active', updated_at = now() WHERE id = $1 AND status = 'offline'")
        .bind(asset).execute(&mut *tx).await?;
    sqlx::query(
        "INSERT INTO server_metrics (tenant_id, server_id, recorded_at, cpu_usage_pct, ram_usage_pct,
          disk_usage_pct, disk_read_bps, disk_write_bps, load_avg_1m, services_healthy)
         VALUES ($1, $2, now(), $3, $4, $5, $6, $7, $8, $9)",
    ).bind(tenant).bind(asset).bind(input.cpu_usage_pct).bind(input.ram_usage_pct).bind(input.disk_usage_pct)
       .bind(input.disk_read_bps).bind(input.disk_write_bps).bind(input.load_avg_1m).bind(input.services_healthy)
       .execute(&mut *tx).await?;

    // Outbound-only mTLS polling: dispatch pending signed allowlisted jobs only when host runs
    // `--mode=remediate-allowlisted` locally.
    sqlx::query(
        "UPDATE remediation_jobs
         SET status = 'expired', updated_at = now()
         WHERE agent_id = $1 AND status IN ('pending', 'dispatched') AND expires_at <= now()",
    )
    .bind(agent)
    .execute(&mut *tx)
    .await?;

    if !execute_enabled {
        cancel_pending_execution(&mut tx, agent).await?;
    }
    sqlx::query(
        "UPDATE remediation_jobs j SET status = 'rejected', updated_at = now(),
             error_message = 'domain_target_no_longer_authorized'
         WHERE j.agent_id = $1 AND j.status = 'pending' AND j.params_json ? 'binding_id'
           AND (NOT $2 OR NOT EXISTS (
             SELECT 1 FROM domain_remediation_targets b
             JOIN findings f ON (f.tenant_id, f.asset_id) = (b.tenant_id, b.domain_id)
             JOIN assets d ON (d.tenant_id, d.id) = (b.tenant_id, b.domain_id)
             JOIN server_agents s ON (s.tenant_id, s.id) = (b.tenant_id, b.agent_id)
             WHERE b.id::text = j.params_json->>'binding_id' AND b.revoked_at IS NULL
               AND b.agent_id = j.agent_id AND j.finding_id = f.id
               AND d.verification_status = 'verified' AND d.status IS DISTINCT FROM 'revoked'
               AND d.identifier = b.domain_identifier
               AND f.fingerprint = 'ext:http:missing-xfo:' || b.hostname
               AND f.status IN ('open', 'in_progress')
               AND b.config_fingerprint = j.params_json->>'config_fingerprint'
               AND b.config_fingerprint = s.nginx_targets->>b.hostname))",
    ).bind(agent).bind(execute_enabled)
        .execute(&mut *tx).await?;

    let mut pending_remediations: Vec<Value> = Vec::new();
    if execute_enabled {
        let jobs: Vec<(Uuid, Uuid, Uuid, String, Value, String, String, i64)> = sqlx::query_as(
            "WITH next_jobs AS (
                SELECT id
                FROM remediation_jobs
                WHERE agent_id = $1
                  AND status = 'pending'
                  AND expires_at > now()
                ORDER BY created_at ASC
                LIMIT 2
                FOR UPDATE SKIP LOCKED
             )
             UPDATE remediation_jobs rj
             SET status = 'dispatched',
                 dispatched_at = now(),
                 updated_at = now()
             FROM next_jobs
             WHERE rj.id = next_jobs.id
             RETURNING
                 rj.id,
                 rj.tenant_id,
                 rj.agent_id,
                 rj.playbook_id,
                 rj.params_json,
                 rj.nonce,
                 rj.signature_ed25519,
                 floor(EXTRACT(EPOCH FROM rj.expires_at))::bigint",
        )
        .bind(agent)
        .fetch_all(&mut *tx)
        .await?;

        for (id, tid, aid, playbook_id, params_json, nonce, sig, expires_at_unix) in jobs {
            pending_remediations.push(json!({
                "job_id": id,
                "tenant_id": tid,
                "agent_id": aid,
                "playbook_id": playbook_id,
                "params": params_json,
                "nonce": nonce,
                "signature_ed25519": sig,
                "expires_at_unix": expires_at_unix,
            }));
        }
    }

    let managed_ssh_requests = super::managed_ssh_controller::heartbeat(
        &mut tx, agent, input.managed_ssh_issuer, key_matches, input.browser_ssh_agent_relay,
    ).await?;
    let (domain_proofs, published_proofs) = super::server_domain_proof_controller::heartbeat(
        &mut tx, tenant, agent,
        state.remediation_signer.as_ref().filter(|_| input.domain_proof_ready && key_matches),
        &input.published_domain_proofs,
    ).await?;
    tx.commit().await?;
    super::server_domain_proof_controller::confirm_public(&state, tenant, published_proofs);
    success(json!({
        "accepted": true,
        "domain_proofs": domain_proofs,
        "domain_inventory_digest": domain_inventory_digest,
        "managed_ssh_requests": managed_ssh_requests,
        "remediation_key_ready": key_matches,
        "server_time_unix": chrono::Utc::now().timestamp(),
        "pending_remediations": pending_remediations,
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemediationReportInput {
    status: String,
    before_state: Option<String>,
    after_state: Option<String>,
    rollback_performed: bool,
    error_message: Option<String>,
}

pub async fn report_remediation(
    State(state): State<AppState>,
    Path((tenant, agent, job_id)): Path<(Uuid, Uuid, Uuid)>,
    headers: HeaderMap,
    Json(input): Json<RemediationReportInput>,
) -> ApiResult<Value> {
    use crate::app::services::secret_redaction_service::SecretRedactionService;
    if !matches!(
        input.status.as_str(),
        "completed" | "failed" | "rolled_back" | "rejected"
    ) {
        return Err(ApiError::invalid("Invalid remediation report status"));
    }

    let (mut tx, _) = authenticated(&state, &headers, tenant, agent).await?;
    let safe_before = input
        .before_state
        .as_deref()
        .map(|s| SecretRedactionService::redact(&s.chars().take(4096).collect::<String>()));
    let safe_after = input
        .after_state
        .as_deref()
        .map(|s| SecretRedactionService::redact(&s.chars().take(4096).collect::<String>()));
    let safe_err = input
        .error_message
        .as_deref()
        .map(|s| SecretRedactionService::redact(&s.chars().take(1024).collect::<String>()));

    let updated: Option<(Uuid, String, Uuid)> = sqlx::query_as(
        "UPDATE remediation_jobs
         SET status = $3,
             before_state = $4,
             after_state = $5,
             rollback_performed = $6,
             error_message = $7,
             completed_at = now(),
             updated_at = now()
         WHERE id = $1
           AND agent_id = $2
           AND status IN ('pending', 'dispatched', 'running')
         RETURNING approved_by_user_id, playbook_id, asset_id",
    )
    .bind(job_id)
    .bind(agent)
    .bind(&input.status)
    .bind(&safe_before)
    .bind(&safe_after)
    .bind(input.rollback_performed)
    .bind(&safe_err)
    .fetch_optional(&mut *tx)
    .await?;

    let Some((actor_id, playbook_id, asset_id)) = updated else {
        return Err(ApiError::NOT_FOUND);
    };

    sqlx::query(
        "INSERT INTO audit_logs (tenant_id, actor_user_id, action, target_id, details)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(tenant)
    .bind(actor_id)
    .bind(format!("remediation.{}", input.status))
    .bind(job_id)
    .bind(json!({
        "agent_id": agent,
        "asset_id": asset_id,
        "playbook_id": playbook_id,
        "actor_id": actor_id,
        "before_state": safe_before,
        "after_state": safe_after,
        "rollback_performed": input.rollback_performed,
        "error_message": safe_err,
    }))
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    success(json!({ "recorded": true, "job_id": job_id, "status": input.status }))
}

pub async fn confirm(
    State(state): State<AppState>,
    Path((tenant, agent)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> ApiResult<Value> {
    let (tx, _) = authenticated(&state, &headers, tenant, agent).await?;
    tx.commit().await?;
    success(json!({"accepted": true}))
}

#[derive(Deserialize, Serialize, Eq, PartialEq, Ord, PartialOrd)]
#[serde(deny_unknown_fields)]
struct PackageKey {
    ecosystem: String,
    name: String,
    architecture: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Package {
    key: PackageKey,
    version: String,
    active: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Inventory {
    base_hash: Option<String>,
    upsert: Vec<Package>,
    remove: Vec<PackageKey>,
}

fn valid_inventory_field(field: &str) -> bool {
    !field.is_empty() && field.len() <= 256 && field.bytes().all(|byte| byte.is_ascii_graphic())
}

impl PackageKey {
    fn valid(&self) -> bool {
        [&self.ecosystem, &self.name, &self.architecture]
            .iter()
            .all(|value| valid_inventory_field(value))
    }
}

pub async fn sbom(
    State(state): State<AppState>,
    Path((tenant, agent)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    Json(input): Json<Inventory>,
) -> ApiResult<Value> {
    use data_encoding::HEXLOWER;
    use std::collections::BTreeMap;

    let (mut tx, _) = authenticated(&state, &headers, tenant, agent).await?;
    if input.upsert.len() + input.remove.len() > 20_000
        || input
            .upsert
            .iter()
            .any(|entry| !entry.key.valid() || !valid_inventory_field(&entry.version))
        || input.remove.iter().any(|key| !key.valid())
    {
        return Err(ApiError::invalid("Invalid package inventory"));
    }
    let snapshot: Option<(Vec<u8>, sqlx::types::Json<Vec<Package>>)> =
        sqlx::query_as("SELECT inventory_hash, packages FROM sbom_snapshots WHERE agent_id = $1")
            .bind(agent)
            .fetch_optional(&mut *tx)
            .await?;
    let mut packages = BTreeMap::new();
    if let Some(base_hash) = input.base_hash {
        let (hash, previous) = snapshot
            .as_ref()
            .ok_or(ApiError::conflict("Full inventory required"))?;
        if HEXLOWER.encode(hash) != base_hash {
            return Err(ApiError::conflict("Inventory base hash changed"));
        }
        packages.extend(previous.0.iter().map(|entry| (&entry.key, entry)));
    } else if !input.remove.is_empty() {
        return Err(ApiError::invalid("Full inventory cannot remove packages"));
    }
    for key in &input.remove {
        packages.remove(key);
    }
    for entry in &input.upsert {
        packages.insert(&entry.key, entry);
    }
    if packages.len() > 20_000 {
        return Err(ApiError::invalid("Package inventory is too large"));
    }
    let packages = packages.into_values().collect::<Vec<_>>();
    let json = serde_json::to_vec(&packages).map_err(|_| UNAVAILABLE)?;
    if json.len() > 2 * 1024 * 1024 {
        return Err(ApiError::invalid("Package inventory is too large"));
    }
    let asset_id: Uuid = sqlx::query_scalar("SELECT asset_id FROM server_agents WHERE id = $1")
        .bind(agent)
        .fetch_one(&mut *tx)
        .await?;
    let hash = Sha256::digest(&json);
    let upsert_res = sqlx::query(
        "INSERT INTO sbom_snapshots (tenant_id, agent_id, inventory_hash, packages)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (tenant_id, agent_id) DO UPDATE SET inventory_hash = excluded.inventory_hash,
         packages = excluded.packages, updated_at = now()
         WHERE sbom_snapshots.inventory_hash <> excluded.inventory_hash",
    )
    .bind(tenant)
    .bind(agent)
    .bind(&hash[..])
    .bind(sqlx::types::Json(packages))
    .execute(&mut *tx)
    .await?;
    if upsert_res.rows_affected() == 1 {
        sqlx::query(
            "INSERT INTO jobs (queue_name, job_type, tenant_id, payload, status)
             VALUES ('default', 'cve.match_agent', $1, $2, 'pending')
             ON CONFLICT (tenant_id, (payload->>'agent_id'))
             WHERE queue_name = 'default' AND job_type = 'cve.match_agent' AND status = 'pending'
             DO NOTHING",
        )
        .bind(tenant)
        .bind(json!({"agent_id": agent, "asset_id": asset_id}))
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    success(json!({"inventory_hash": HEXLOWER.encode(&hash)}))
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum CisRule {
    SshPermitRootLogin,
    CriticalFilePermissions,
    PasswordPolicy,
    LocalFirewall,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CisReport {
    failed: Vec<CisRule>,
}

pub async fn cis(
    State(state): State<AppState>,
    Path((tenant, agent)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    Json(input): Json<CisReport>,
) -> ApiResult<Value> {
    use crate::app::{
        models::finding::{record, NewFinding},
        services::finding_risk::{Exposure, Severity},
    };
    let (mut tx, _) = authenticated(&state, &headers, tenant, agent).await?;
    if input.failed.len() > 4 {
        return Err(ApiError::invalid("Invalid CIS report"));
    }
    let asset: Uuid = sqlx::query_scalar("SELECT asset_id FROM server_agents WHERE id = $1")
        .bind(agent)
        .fetch_one(&mut *tx)
        .await?;
    let mut failed_fingerprints = Vec::with_capacity(input.failed.len());
    for rule in input.failed {
        let (fingerprint, title) = match rule {
            CisRule::SshPermitRootLogin => (
                "cis:ssh-permit-root-login",
                "CIS SSH: set PermitRootLogin to no",
            ),
            CisRule::CriticalFilePermissions => (
                "cis:critical-file-permissions",
                "CIS file permissions: restrict access to critical system files",
            ),
            CisRule::PasswordPolicy => (
                "cis:password-policy",
                "CIS password policy: enable password quality enforcement",
            ),
            CisRule::LocalFirewall => (
                "cis:local-firewall",
                "CIS firewall: enable and configure the local firewall",
            ),
        };
        failed_fingerprints.push(fingerprint);
        let inserted = record(
            &mut tx,
            asset,
            NewFinding {
                title,
                fingerprint,
                base_cvss: None,
                source_severity: Severity::Medium,
                exposure: Exposure::InternalOnly,
            },
        )
        .await?;
        if inserted.is_none() {
            sqlx::query(
                "UPDATE findings SET last_seen_at = now()
                 WHERE asset_id = $1 AND fingerprint = $2",
            )
            .bind(asset)
            .bind(fingerprint)
            .execute(&mut *tx)
            .await?;
        }
    }
    let resolved: Vec<(Uuid, String)> = sqlx::query_as(
        "UPDATE findings
         SET status = 'resolved', updated_at = now()
         WHERE asset_id = $1
           AND fingerprint LIKE 'cis:%'
           AND status IN ('open', 'in_progress')
           AND NOT (fingerprint = ANY($2::text[]))
         RETURNING id, status",
    )
    .bind(asset)
    .bind(&failed_fingerprints)
    .fetch_all(&mut *tx)
    .await?;
    for (finding_id, _status) in resolved {
        sqlx::query(
            "INSERT INTO audit_logs (tenant_id, action, target_id, details)
             VALUES (app_current_tenant_id(), 'finding.status_changed', $1, $2)",
        )
        .bind(finding_id)
        .bind(json!({
            "actor_id": Value::Null,
            "new_status": "resolved",
            "reason": "cis_rule_passed",
        }))
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    success(json!({"accepted": true}))
}

fn normalize_pem_multiline(raw: &str) -> String {
    let trimmed = raw.trim();
    let unquoted = trimmed
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(trimmed);
    unquoted.replace("\r\n", "\n").replace("\\n", "\n").trim().to_string()
}

fn format_pubkey_env_segment(pem: &str) -> Option<String> {
    let escaped = pem.trim().replace('\r', "").replace('\n', "\\n");
    if escaped.is_empty() || escaped.contains('\'') {
        return None;
    }
    Some(format!(" KAWALOPS_RELEASE_PUBKEY_PEM='{escaped}'"))
}

#[cfg(test)]
mod tests {
    use super::{format_pubkey_env_segment, normalize_pem_multiline};

    #[test]
    fn normalizes_and_escapes_release_ed25519_pubkey_for_one_line_installer() {
        let env_style = "\"-----BEGIN PUBLIC KEY-----\\nMCowBQYDK2VwAyEAtest==\\n-----END PUBLIC KEY-----\"";
        let normalized = normalize_pem_multiline(env_style);
        assert_eq!(
            normalized,
            "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAtest==\n-----END PUBLIC KEY-----"
        );
        assert_eq!(
            format_pubkey_env_segment(&normalized),
            Some(
                " KAWALOPS_RELEASE_PUBKEY_PEM='-----BEGIN PUBLIC KEY-----\\nMCowBQYDK2VwAyEAtest==\\n-----END PUBLIC KEY-----'".to_string()
            )
        );
        assert_eq!(format_pubkey_env_segment("bad'quote"), None);
    }
}
