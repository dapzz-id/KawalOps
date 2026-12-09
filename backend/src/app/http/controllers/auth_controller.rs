use axum::{body::Bytes, extract::State, http::header, response::IntoResponse, Json};
use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::{
    app::{
        http::{
            middleware::{auth_jwt::AuthJwt, rbac_guard, tenant_rls::begin_tenant_rls_transaction},
            requests::control_plane_auth::{Login, Register, SwitchTenant, VerifyMfa},
            resources::control_plane::{success, ApiError, ApiResult},
        },
        services::{
            auth_service::{AuthService, SessionClaims, SessionPurpose},
            mfa_service::MfaService,
            notification_service::NotificationSender,
        },
    },
    bootstrap::app_state::AppState,
};

#[derive(Serialize)]
pub struct LoginToken {
    token: String,
    mfa_required: bool,
    mfa_step: Option<SessionPurpose>,
}

fn private_auth_response(data: impl Serialize) -> Result<impl IntoResponse, ApiError> {
    Ok(([(header::CACHE_CONTROL, "no-store")], success(data)?))
}

pub(crate) async fn consume_fresh_totp(
    state: &AppState,
    session: &mut AuthJwt,
    code: &str,
) -> Result<bool, ApiError> {
    let actor = session.claims.sub;
    let mfa = state.mfa.as_ref().ok_or(ApiError::UNAVAILABLE)?;
    let factor: Option<(Vec<u8>, bool, Option<i64>)> = sqlx::query_as(
        "SELECT secret_encrypted, enabled_at IS NOT NULL, last_used_step
         FROM mfa_factors WHERE user_id = $1 FOR UPDATE",
    )
    .bind(actor)
    .fetch_optional(&mut *session.tx)
    .await?;
    let (encrypted, enabled, previous) = factor.ok_or(ApiError::MFA_REQUIRED)?;
    if !enabled {
        return Err(ApiError::MFA_REQUIRED);
    }
    let secret = mfa.decrypt(&encrypted, format!("totp:{actor}").as_bytes())
        .map_err(|_| ApiError::UNAVAILABLE)?;
    let Some(step) = MfaService::verify_totp(
        &secret, code.trim(), Utc::now().timestamp() as u64, previous.map(|s| s as u64),
    ) else {
        return Ok(false);
    };
    sqlx::query("UPDATE mfa_factors SET last_used_step = $2 WHERE user_id = $1")
        .bind(actor)
        .bind(step as i64)
        .execute(&mut *session.tx)
        .await?;
    Ok(true)
}

pub async fn register(
    State(state): State<AppState>,
    Json(input): Json<Register>,
) -> Result<impl IntoResponse, ApiError> {
    let email = input.login.email()?;
    let name = input.organization_name.trim();
    let slug = &input.organization_slug;
    if name.is_empty()
        || name.len() > 160
        || slug.len() > 63
        || slug.split('-').any(|part| {
            part.is_empty()
                || !part
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        })
    {
        return Err(ApiError::invalid("Invalid organization name or slug"));
    }
    let auth = auth_service(&state)?;
    if !state.auth_rate_limit.allow(format!("registration:{email}")) {
        return Err(ApiError::RATE_LIMITED);
    }
    let password_hash = auth
        .hash_password(input.login.password)
        .await
        .ok_or(ApiError::RATE_LIMITED)?;
    let pool = state.db_pool.as_ref().ok_or(ApiError::UNAVAILABLE)?;
    let tenant_id = Uuid::new_v4();
    let user_id = Uuid::new_v4();
    let mut tx = begin_tenant_rls_transaction(pool, tenant_id).await?;
    sqlx::query("INSERT INTO tenants (tenant_id, name, slug) VALUES ($1, $2, $3)")
        .bind(tenant_id)
        .bind(name)
        .bind(slug)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO tenant_subscriptions (tenant_id, plan_code, status, trial_ends_at)
         SELECT tenant_id, NULL, 'trial', trial_ends_at FROM tenants WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query("INSERT INTO users (id, email, password_hash, tenant_locators, last_active_tenant_id) VALUES ($1, $2, $3, ARRAY[$4], $4)")
        .bind(user_id).bind(email).bind(password_hash).bind(tenant_id).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO tenant_memberships (tenant_id, user_id, role, status) VALUES ($1, $2, 'owner', 'active')")
        .bind(tenant_id).bind(user_id).execute(&mut *tx).await?;
    audit(
        &mut tx,
        tenant_id,
        user_id,
        "tenant.registered",
        Some(tenant_id),
        json!({}),
    )
    .await?;
    let token = issue_session(
        &mut tx,
        auth,
        tenant_id,
        user_id,
        "owner",
        0,
        SessionPurpose::Enroll,
    )
    .await?;
    tx.commit().await?;
    private_auth_response(token)
}

pub async fn login(
    State(state): State<AppState>,
    Json(input): Json<Login>,
) -> Result<impl IntoResponse, ApiError> {
    let email = input.email()?;
    let auth = auth_service(&state)?;
    if !state.auth_rate_limit.allow(format!("login:{email}")) {
        return Err(ApiError::RATE_LIMITED);
    }
    let pool = state.db_pool.as_ref().ok_or(ApiError::UNAVAILABLE)?;
    type LoginIdentity = (Uuid, String, Vec<Uuid>, Option<Uuid>, i64);
    let identity: Option<LoginIdentity> = sqlx::query_as(
        "SELECT id, password_hash, tenant_locators, last_active_tenant_id, session_version FROM users WHERE email = $1",
    ).bind(email).fetch_optional(pool).await?;
    let Some((user_id, hash, mut tenants, last_active, version)) = identity else {
        auth.hash_password(input.password)
            .await
            .ok_or(ApiError::RATE_LIMITED)?;
        return Err(ApiError::UNAUTHORIZED);
    };
    if !auth
        .verify_password(input.password, hash)
        .await
        .ok_or(ApiError::RATE_LIMITED)?
    {
        return Err(ApiError::UNAUTHORIZED);
    }
    tenants.sort_unstable_by_key(|tenant| Some(*tenant) != last_active);
    for tenant_id in tenants {
        let mut tx = begin_tenant_rls_transaction(pool, tenant_id).await?;
        let Some(role) = membership_role(&mut tx, user_id).await? else {
            continue;
        };
        if lock_user(&mut tx, user_id).await? != version {
            return Err(ApiError::UNAUTHORIZED);
        }
        let purpose = if has_active_factor(&mut tx, user_id).await? {
            SessionPurpose::Verify
        } else {
            SessionPurpose::Recover
        };
        let token =
            issue_session(&mut tx, auth, tenant_id, user_id, &role, version, purpose).await?;
        audit(
            &mut tx,
            tenant_id,
            user_id,
            "auth.mfa_challenged",
            None,
            json!({}),
        )
        .await?;
        tx.commit().await?;
        return private_auth_response(token);
    }
    Err(ApiError::UNAUTHORIZED)
}

pub async fn setup_mfa(
    State(state): State<AppState>,
    mut session: AuthJwt,
) -> Result<impl IntoResponse, ApiError> {
    if session.claims.mfa {
        return Err(ApiError::conflict("MFA is already active"));
    }
    if session.claims.purpose != Some(SessionPurpose::Enroll) {
        return Err(ApiError::FORBIDDEN);
    }
    let user_id = session.claims.sub;
    let tenant_id = session.claims.active_tenant_id;
    lock_user(&mut session.tx, user_id).await?;
    check_challenge(&mut session).await?;
    let service = mfa_service(&state)?;
    let secret = MfaService::generate_secret();
    let encrypted = service
        .encrypt(&secret, &mfa_context(user_id, "totp"))
        .map_err(|_| ApiError::UNAVAILABLE)?;
    let changed = sqlx::query(
        "INSERT INTO mfa_factors (user_id, secret_encrypted) VALUES ($1, $2)
         ON CONFLICT (user_id) DO UPDATE SET secret_encrypted = EXCLUDED.secret_encrypted WHERE mfa_factors.enabled_at IS NULL",
    ).bind(user_id).bind(encrypted).execute(&mut *session.tx).await?.rows_affected();
    if changed == 0 {
        return Err(ApiError::conflict("MFA is already active"));
    }
    audit(
        &mut session.tx,
        tenant_id,
        user_id,
        "auth.mfa_setup_started",
        None,
        json!({}),
    )
    .await?;
    session.tx.commit().await?;
    private_auth_response(json!({"totp_secret": data_encoding::BASE32_NOPAD.encode(&secret)}))
}

pub async fn send_mfa_recovery_link(
    State(state): State<AppState>,
    mut session: AuthJwt,
) -> ApiResult<Value> {
    if session.claims.purpose != Some(SessionPurpose::Recover) {
        return Err(ApiError::FORBIDDEN);
    }
    let user = session.claims.sub;
    if !state.auth_rate_limit.allow(format!("mfa-recovery:{user}")) {
        return Err(ApiError::RATE_LIMITED);
    }
    let sender = state.notification.as_ref().ok_or(ApiError::UNAVAILABLE)?;
    let tenant = session.claims.active_tenant_id;
    let version = lock_user(&mut session.tx, user).await?;
    check_challenge(&mut session).await?;
    if has_active_factor(&mut session.tx, user).await? {
        return Err(ApiError::FORBIDDEN);
    }
    let email: String = sqlx::query_scalar("SELECT email FROM users WHERE id = $1")
        .bind(user)
        .fetch_one(&mut *session.tx)
        .await?;
    let link_token = issue_session(
        &mut session.tx,
        auth_service(&state)?,
        tenant,
        user,
        &session.claims.role,
        version,
        SessionPurpose::EmailLink,
    )
    .await?;
    audit(
        &mut session.tx,
        tenant,
        user,
        "auth.mfa_recovery_requested",
        None,
        json!({}),
    )
    .await?;
    session.tx.commit().await?;

    let origin = state.config.app.frontend_url.trim_end_matches('/');
    let link = format!("{origin}/pemulihan-mfa#{}", link_token.token);
    let body = format!("Buka tautan ini untuk menyiapkan MFA KawalOps. Tautan berlaku 10 menit dan hanya dapat dipakai sekali.\n\n{link}\n\nJika Anda tidak meminta tautan ini, abaikan email ini.");
    sender
        .send_email(&email, "Lanjutkan penyiapan MFA KawalOps", &body)
        .await
        .map_err(|_| ApiError::UNAVAILABLE)?;
    success(json!({"sent": true}))
}

#[derive(Deserialize)]
pub struct MfaRecoveryLink {
    token: String,
}

pub async fn exchange_mfa_recovery_link(
    State(state): State<AppState>,
    Json(input): Json<MfaRecoveryLink>,
) -> Result<impl IntoResponse, ApiError> {
    let auth = auth_service(&state)?;
    let claims = auth
        .verify(&input.token)
        .map_err(|_| ApiError::UNAUTHORIZED)?;
    if claims.purpose != Some(SessionPurpose::EmailLink) || claims.mfa {
        return Err(ApiError::UNAUTHORIZED);
    }
    let user = claims.sub;
    let tenant = claims.active_tenant_id;
    let pool = state.db_pool.as_ref().ok_or(ApiError::UNAVAILABLE)?;
    let mut tx = begin_tenant_rls_transaction(pool, tenant).await?;
    let version = lock_user(&mut tx, user).await?;
    let role = membership_role(&mut tx, user)
        .await?
        .ok_or(ApiError::UNAUTHORIZED)?;
    if role != claims.role || has_active_factor(&mut tx, user).await? {
        return Err(ApiError::UNAUTHORIZED);
    }
    let consumed = sqlx::query(
        "UPDATE user_sessions SET revoked_at = now()
         WHERE id = $1 AND tenant_id = $2 AND user_id = $3 AND session_version = $4
           AND revoked_at IS NULL AND expires_at > now() AND mfa_verified_at IS NULL",
    )
    .bind(claims.sid)
    .bind(tenant)
    .bind(user)
    .bind(version)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if consumed != 1 {
        return Err(ApiError::UNAUTHORIZED);
    }
    sqlx::query(
        "UPDATE user_sessions SET revoked_at = now()
         WHERE tenant_id = $1 AND user_id = $2 AND mfa_verified_at IS NULL
           AND revoked_at IS NULL AND expires_at > now()",
    )
    .bind(tenant)
    .bind(user)
    .execute(&mut *tx)
    .await?;
    let token = issue_session(
        &mut tx,
        auth,
        tenant,
        user,
        &role,
        version,
        SessionPurpose::Enroll,
    )
    .await?;
    audit(
        &mut tx,
        tenant,
        user,
        "auth.mfa_recovery_confirmed",
        None,
        json!({}),
    )
    .await?;
    tx.commit().await?;
    private_auth_response(token)
}

pub async fn verify_mfa(
    State(state): State<AppState>,
    mut session: AuthJwt,
    Json(input): Json<VerifyMfa>,
) -> Result<impl IntoResponse, ApiError> {
    if session.claims.mfa || input.code.len() > 64 {
        return Err(ApiError::invalid("Invalid MFA challenge"));
    }
    let user_id = session.claims.sub;
    let tenant_id = session.claims.active_tenant_id;
    if !state.auth_rate_limit.allow(format!("mfa:{user_id}")) {
        return Err(ApiError::RATE_LIMITED);
    }
    let version = lock_user(&mut session.tx, user_id).await?;
    check_challenge(&mut session).await?;
    let service = mfa_service(&state)?;
    type MfaFactor = (Vec<u8>, Option<Vec<u8>>, bool, Option<i64>);
    let factor: Option<MfaFactor> = sqlx::query_as(
        "SELECT secret_encrypted, recovery_codes_encrypted, enabled_at IS NOT NULL, last_used_step FROM mfa_factors WHERE user_id = $1 FOR UPDATE",
    ).bind(user_id).fetch_optional(&mut *session.tx).await?;
    let (encrypted, recovery, active, previous_step) = factor.ok_or(ApiError::MFA_REQUIRED)?;
    let expected = if active {
        SessionPurpose::Verify
    } else {
        SessionPurpose::Enroll
    };
    if session.claims.purpose != Some(expected) && !(active && session.claims.purpose.is_none()) {
        return Err(ApiError::FORBIDDEN);
    }
    let secret = service
        .decrypt(&encrypted, &mfa_context(user_id, "totp"))
        .map_err(|_| ApiError::UNAVAILABLE)?;
    let recovery_context = mfa_context(user_id, "recovery");
    let mut codes: Vec<String> = match recovery {
        Some(ciphertext) => {
            let raw = service
                .decrypt(&ciphertext, &recovery_context)
                .map_err(|_| ApiError::UNAVAILABLE)?;
            serde_json::from_slice(&raw).map_err(|_| ApiError::UNAVAILABLE)?
        }
        None => Vec::new(),
    };
    let step = MfaService::verify_totp(
        &secret,
        &input.code,
        Utc::now().timestamp() as u64,
        previous_step.map(|step| step as u64),
    );
    if step.is_none() && !(active && MfaService::consume_recovery_code(&mut codes, &input.code)) {
        audit(
            &mut session.tx,
            tenant_id,
            user_id,
            "auth.mfa_rejected",
            None,
            json!({}),
        )
        .await?;
        session.tx.commit().await?;
        return Err(ApiError::UNAUTHORIZED);
    }
    if !active {
        codes = MfaService::generate_recovery_codes();
    }
    let raw = serde_json::to_vec(&codes).map_err(|_| ApiError::UNAVAILABLE)?;
    let encrypted_codes = service
        .encrypt(&raw, &recovery_context)
        .map_err(|_| ApiError::UNAVAILABLE)?;
    sqlx::query("UPDATE mfa_factors SET enabled_at = COALESCE(enabled_at, now()), recovery_codes_encrypted = $2, last_used_step = COALESCE($3, last_used_step) WHERE user_id = $1")
        .bind(user_id).bind(encrypted_codes).bind(step.map(|step| step as i64)).execute(&mut *session.tx).await?;
    sqlx::query("UPDATE user_sessions SET revoked_at = now() WHERE id = $1")
        .bind(session.claims.sid)
        .execute(&mut *session.tx)
        .await?;
    sqlx::query("UPDATE users SET last_active_tenant_id = $2 WHERE id = $1")
        .bind(user_id)
        .bind(tenant_id)
        .execute(&mut *session.tx)
        .await?;
    let token = issue_session(
        &mut session.tx,
        auth_service(&state)?,
        tenant_id,
        user_id,
        &session.claims.role,
        version,
        SessionPurpose::Session,
    )
    .await?;
    audit(
        &mut session.tx,
        tenant_id,
        user_id,
        if active {
            "auth.mfa_verified"
        } else {
            "auth.mfa_enabled"
        },
        None,
        json!({}),
    )
    .await?;
    session.tx.commit().await?;
    private_auth_response(if active {
        json!(token)
    } else {
        json!({"token": token.token, "mfa_required": false, "recovery_codes": codes})
    })
}

pub async fn switch_tenant(
    State(state): State<AppState>,
    mut session: AuthJwt,
    Json(input): Json<SwitchTenant>,
) -> ApiResult<LoginToken> {
    session.require("organization.read")?;
    let user = session.claims.sub;
    let version = lock_user(&mut session.tx, user).await?;
    let current: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM user_sessions WHERE id = $1 AND session_version = $2 AND revoked_at IS NULL AND expires_at > now())")
        .bind(session.claims.sid).bind(version).fetch_one(&mut *session.tx).await?;
    if !current {
        return Err(ApiError::UNAUTHORIZED);
    }
    session.tx.commit().await?;
    let pool = state.db_pool.as_ref().ok_or(ApiError::UNAVAILABLE)?;
    let mut tx = begin_tenant_rls_transaction(pool, input.tenant_id).await?;
    let role = membership_role(&mut tx, user)
        .await?
        .ok_or(ApiError::NOT_FOUND)?;
    if lock_user(&mut tx, user).await? != version {
        return Err(ApiError::UNAUTHORIZED);
    }
    sqlx::query("UPDATE users SET last_active_tenant_id = $2 WHERE id = $1")
        .bind(user)
        .bind(input.tenant_id)
        .execute(&mut *tx)
        .await?;
    audit(
        &mut tx,
        input.tenant_id,
        user,
        "auth.tenant_switched",
        None,
        json!({}),
    )
    .await?;
    let token = issue_session(
        &mut tx,
        auth_service(&state)?,
        input.tenant_id,
        user,
        &role,
        version,
        SessionPurpose::Session,
    )
    .await?;
    tx.commit().await?;
    success(token)
}

#[derive(Deserialize)]
struct LogoutInput {
    #[serde(default)]
    device_token: Option<String>,
}

pub async fn me(mut session: AuthJwt) -> ApiResult<Value> {
    session.require("organization.read")?;
    let user_id = session.claims.sub;
    let tenant_id = session.claims.active_tenant_id;

    let (email, tenant_locators): (String, Vec<Uuid>) =
        sqlx::query_as("SELECT email, tenant_locators FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_one(&mut *session.tx)
            .await?;

    let (tenant_name, tenant_slug): (String, String) =
        sqlx::query_as("SELECT name, slug FROM tenants WHERE tenant_id = $1")
            .bind(tenant_id)
            .fetch_one(&mut *session.tx)
            .await?;

    let permissions = rbac_guard::permissions_for_role(&session.claims.role);

    success(json!({
        "user_id": user_id,
        "email": email,
        "active_tenant_id": tenant_id,
        "tenant_name": tenant_name,
        "tenant_slug": tenant_slug,
        "role": session.claims.role,
        "mfa": session.claims.mfa,
        "permissions": permissions,
        "tenant_locators": tenant_locators,
    }))
}

pub async fn logout(mut session: AuthJwt, body: Bytes) -> ApiResult<Value> {
    if let Ok(Some(input)) = serde_json::from_slice::<Option<LogoutInput>>(&body) {
        if let Some(token) = input
            .device_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            sqlx::query(
                "UPDATE mobile_devices SET revoked_at = now(), updated_at = now()
                 WHERE user_id = $1 AND device_token = $2 AND revoked_at IS NULL",
            )
            .bind(session.claims.sub)
            .bind(token)
            .execute(&mut *session.tx)
            .await?;
        }
    }
    sqlx::query("UPDATE user_sessions SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL")
        .bind(session.claims.sid)
        .execute(&mut *session.tx)
        .await?;
    audit(
        &mut session.tx,
        session.claims.active_tenant_id,
        session.claims.sub,
        "auth.logout",
        None,
        json!({}),
    )
    .await?;
    session.tx.commit().await?;
    success(json!({"revoked": true}))
}

pub(crate) async fn audit(
    tx: &mut Transaction<'_, Postgres>,
    tenant: Uuid,
    actor: Uuid,
    action: &str,
    target: Option<Uuid>,
    details: Value,
) -> Result<(), ApiError> {
    sqlx::query("INSERT INTO audit_logs (tenant_id, actor_user_id, action, target_id, details) VALUES ($1, $2, $3, $4, $5)")
        .bind(tenant).bind(actor).bind(action).bind(target).bind(details).execute(&mut **tx).await?;
    Ok(())
}

async fn issue_session(
    tx: &mut Transaction<'_, Postgres>,
    auth: &AuthService,
    tenant: Uuid,
    user: Uuid,
    role: &str,
    version: i64,
    purpose: SessionPurpose,
) -> Result<LoginToken, ApiError> {
    let now = Utc::now();
    let mfa = purpose == SessionPurpose::Session;
    let expires = now
        + Duration::minutes(match purpose {
            SessionPurpose::Session => 60,
            SessionPurpose::EmailLink => 10,
            _ => 5,
        });
    let sid: Uuid = sqlx::query_scalar("INSERT INTO user_sessions (tenant_id, user_id, session_version, mfa_verified_at, expires_at) VALUES ($1, $2, $3, $4, $5) RETURNING id")
        .bind(tenant).bind(user).bind(version).bind(mfa.then_some(now)).bind(expires).fetch_one(&mut **tx).await?;
    let claims = SessionClaims {
        sub: user,
        active_tenant_id: tenant,
        sid,
        role: role.to_owned(),
        mfa,
        purpose: Some(purpose),
        exp: expires.timestamp(),
        iss: AuthService::ISSUER.to_owned(),
    };
    let token = auth.issue(&claims).map_err(|_| ApiError::UNAVAILABLE)?;
    Ok(LoginToken {
        token,
        mfa_required: !mfa,
        mfa_step: (!mfa).then_some(purpose),
    })
}

async fn has_active_factor(
    tx: &mut Transaction<'_, Postgres>,
    user: Uuid,
) -> Result<bool, ApiError> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM mfa_factors WHERE user_id = $1 AND enabled_at IS NOT NULL)",
    )
    .bind(user)
    .fetch_one(&mut **tx)
    .await?)
}

async fn membership_role(
    tx: &mut Transaction<'_, Postgres>,
    user: Uuid,
) -> Result<Option<String>, ApiError> {
    Ok(sqlx::query_scalar(
        "SELECT role FROM tenant_memberships WHERE user_id = $1 AND status = 'active'",
    )
    .bind(user)
    .fetch_optional(&mut **tx)
    .await?)
}

pub(crate) async fn lock_user(
    tx: &mut Transaction<'_, Postgres>,
    user: Uuid,
) -> Result<i64, ApiError> {
    Ok(
        sqlx::query_scalar("SELECT session_version FROM users WHERE id = $1 FOR UPDATE")
            .bind(user)
            .fetch_one(&mut **tx)
            .await?,
    )
}

async fn check_challenge(session: &mut AuthJwt) -> Result<(), ApiError> {
    let valid: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM user_sessions s JOIN users u ON u.id = s.user_id WHERE s.id = $1 AND s.session_version = u.session_version AND s.revoked_at IS NULL AND s.expires_at > now())")
        .bind(session.claims.sid).fetch_one(&mut *session.tx).await?;
    if !valid {
        return Err(ApiError::UNAUTHORIZED);
    }
    Ok(())
}

fn auth_service(state: &AppState) -> Result<&AuthService, ApiError> {
    state.auth.as_ref().ok_or(ApiError::UNAVAILABLE)
}

fn mfa_service(state: &AppState) -> Result<&MfaService, ApiError> {
    state.mfa.as_ref().ok_or(ApiError::UNAVAILABLE)
}

fn mfa_context(user: Uuid, purpose: &str) -> Vec<u8> {
    format!("{purpose}:{user}").into_bytes()
}
