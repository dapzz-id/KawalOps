use axum::{extract::Path, Json};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::app::{
    http::{
        controllers::{
            asset_controller::ensure_writable,
            auth_controller::{audit, lock_user},
        },
        middleware::{
            auth_jwt::AuthJwt, rbac_guard::can_manage_role,
            tenant_rls::begin_tenant_rls_transaction,
        },
        resources::control_plane::{success, ApiError, ApiResult},
    },
    services::subscription_quota_guard::SubscriptionQuotaGuard,
};
use crate::bootstrap::app_state::AppState;
use axum::extract::State;

#[derive(Deserialize)]
pub struct ChangeRole {
    role: String,
}

#[derive(Deserialize)]
pub struct TransferOwnership {
    new_owner_id: Uuid,
    former_owner_role: String,
    confirm: bool,
}

pub async fn transfer_ownership(
    mut session: AuthJwt,
    Json(input): Json<TransferOwnership>,
) -> ApiResult<Value> {
    session.require("organization.transfer")?;
    ensure_writable(&mut session).await?;
    let actor = session.claims.sub;
    let tenant = session.claims.active_tenant_id;
    if !input.confirm
        || input.new_owner_id == actor
        || input.former_owner_role == "owner"
        || !can_manage_role(&session.claims.role, &input.former_owner_role)
    {
        return Err(ApiError::invalid(
            "Confirm the transfer and provide a valid former owner role",
        ));
    }
    let members: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT user_id, role FROM tenant_memberships
        WHERE user_id IN ($1, $2) AND status = 'active' ORDER BY user_id FOR UPDATE",
    )
    .bind(actor)
    .bind(input.new_owner_id)
    .fetch_all(&mut *session.tx)
    .await?;
    if members.len() != 2 {
        return Err(ApiError::NOT_FOUND);
    }
    if !members
        .iter()
        .any(|(user, role)| *user == actor && role == "owner")
    {
        return Err(ApiError::FORBIDDEN);
    }
    sqlx::query("UPDATE tenant_memberships SET role = $2 WHERE user_id = $1")
        .bind(actor)
        .bind(&input.former_owner_role)
        .execute(&mut *session.tx)
        .await?;
    sqlx::query("UPDATE tenant_memberships SET role = 'owner' WHERE user_id = $1")
        .bind(input.new_owner_id)
        .execute(&mut *session.tx)
        .await?;
    sqlx::query("UPDATE user_sessions SET revoked_at = now() WHERE user_id IN ($1, $2) AND revoked_at IS NULL")
        .bind(actor).bind(input.new_owner_id).execute(&mut *session.tx).await?;
    audit(
        &mut session.tx,
        tenant,
        actor,
        "team.ownership_transferred",
        Some(input.new_owner_id),
        json!({"former_owner_role": input.former_owner_role}),
    )
    .await?;
    session.tx.commit().await?;
    success(json!({"owner_id": input.new_owner_id}))
}

#[derive(Deserialize)]
pub struct Invite {
    email: String,
    role: String,
}

pub async fn invite(mut session: AuthJwt, Json(input): Json<Invite>) -> ApiResult<Value> {
    session.require("team.read")?;
    if input.role == "owner" || !can_manage_role(&session.claims.role, &input.role) {
        return Err(ApiError::FORBIDDEN);
    }
    let tenant = session.claims.active_tenant_id;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 4))")
        .bind(tenant.to_string())
        .execute(&mut *session.tx)
        .await?;
    SubscriptionQuotaGuard::enforce_member_invite_quota(&mut session.tx, tenant).await?;
    let user: Uuid = sqlx::query_scalar("SELECT id FROM users WHERE email = $1")
        .bind(input.email.trim().to_lowercase())
        .fetch_optional(&mut *session.tx)
        .await?
        .ok_or(ApiError::NOT_FOUND)?;
    lock_user(&mut session.tx, user).await?;
    let existing_role: Option<String> =
        sqlx::query_scalar("SELECT role FROM tenant_memberships WHERE user_id = $1 FOR UPDATE")
            .bind(user)
            .fetch_optional(&mut *session.tx)
            .await?;
    if existing_role.is_some_and(|role| !can_manage_role(&session.claims.role, &role)) {
        return Err(ApiError::FORBIDDEN);
    }
    let invited = sqlx::query("INSERT INTO tenant_memberships (tenant_id, user_id, role, status) VALUES ($1, $2, $3, 'invited')
        ON CONFLICT (tenant_id, user_id) DO UPDATE SET role = EXCLUDED.role, status = 'invited' WHERE tenant_memberships.status = 'revoked'")
        .bind(tenant).bind(user).bind(&input.role).execute(&mut *session.tx).await?.rows_affected();
    if invited == 0 {
        return Err(ApiError::conflict("User is already a member or invited"));
    }
    sqlx::query("UPDATE users SET tenant_locators = array_append(tenant_locators, $2) WHERE id = $1 AND NOT $2 = ANY(tenant_locators)")
        .bind(user).bind(tenant).execute(&mut *session.tx).await?;
    audit(
        &mut session.tx,
        tenant,
        session.claims.sub,
        "team.member_invited",
        Some(user),
        json!({"role": input.role}),
    )
    .await?;
    session.tx.commit().await?;
    success(json!({"user_id": user, "status": "invited"}))
}

pub async fn remove(mut session: AuthJwt, Path(user): Path<Uuid>) -> ApiResult<Value> {
    session.require("team.read")?;
    ensure_writable(&mut session).await?;
    let tenant = session.claims.active_tenant_id;
    let role: String = sqlx::query_scalar(
        "SELECT role FROM tenant_memberships WHERE user_id = $1 AND status <> 'revoked'",
    )
    .bind(user)
    .fetch_optional(&mut *session.tx)
    .await?
    .ok_or(ApiError::NOT_FOUND)?;
    if role == "owner" || !can_manage_role(&session.claims.role, &role) {
        return Err(ApiError::FORBIDDEN);
    }
    lock_user(&mut session.tx, user).await?;
    let removed = sqlx::query("UPDATE tenant_memberships SET status = 'revoked' WHERE user_id = $1 AND role = $2 AND status <> 'revoked'")
        .bind(user).bind(role).execute(&mut *session.tx).await?.rows_affected();
    if removed == 0 {
        return Err(ApiError::conflict("Membership changed. Retry the request."));
    }
    sqlx::query(
        "UPDATE user_sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL",
    )
    .bind(user)
    .execute(&mut *session.tx)
    .await?;
    sqlx::query(
        "UPDATE mobile_devices SET revoked_at = now(), updated_at = now() WHERE user_id = $1 AND revoked_at IS NULL",
    )
    .bind(user)
    .execute(&mut *session.tx)
    .await?;
    sqlx::query("UPDATE users SET tenant_locators = array_remove(tenant_locators, $2),
        last_active_tenant_id = CASE WHEN last_active_tenant_id = $2 THEN NULL ELSE last_active_tenant_id END WHERE id = $1")
        .bind(user).bind(tenant).execute(&mut *session.tx).await?;
    audit(
        &mut session.tx,
        tenant,
        session.claims.sub,
        "team.member_removed",
        Some(user),
        json!({}),
    )
    .await?;
    session.tx.commit().await?;
    success(json!({"removed": true}))
}

pub async fn accept_invitation(
    State(state): State<AppState>,
    session: AuthJwt,
    Path(tenant): Path<Uuid>,
) -> ApiResult<Value> {
    session.require("team.read")?;
    let user = session.claims.sub;
    session.tx.commit().await?;
    let pool = state.db_pool.as_ref().ok_or(ApiError::UNAVAILABLE)?;
    let mut tx = begin_tenant_rls_transaction(pool, tenant).await?;
    lock_user(&mut tx, user).await?;
    let accepted = sqlx::query(
        "UPDATE tenant_memberships SET status = 'active' WHERE user_id = $1 AND status = 'invited'",
    )
    .bind(user)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if accepted == 0 {
        return Err(ApiError::NOT_FOUND);
    }
    audit(
        &mut tx,
        tenant,
        user,
        "team.invitation_accepted",
        Some(user),
        json!({}),
    )
    .await?;
    tx.commit().await?;
    success(json!({"accepted": true}))
}

pub async fn members(mut session: AuthJwt) -> ApiResult<Vec<Value>> {
    session.require("team.read")?;
    let rows = sqlx::query_scalar("SELECT jsonb_build_object('user_id', m.user_id, 'email', u.email, 'role', m.role, 'status', m.status) FROM tenant_memberships m JOIN users u ON u.id = m.user_id ORDER BY u.email LIMIT 200")
        .fetch_all(&mut *session.tx).await?;
    success(rows)
}

pub async fn change_role(
    mut session: AuthJwt,
    Path(user): Path<Uuid>,
    Json(input): Json<ChangeRole>,
) -> ApiResult<Value> {
    session.require("team.read")?;
    ensure_writable(&mut session).await?;
    let old_role: String = sqlx::query_scalar(
        "SELECT role FROM tenant_memberships WHERE user_id = $1 AND status = 'active' FOR UPDATE",
    )
    .bind(user)
    .fetch_optional(&mut *session.tx)
    .await?
    .ok_or(ApiError::NOT_FOUND)?;
    if !can_manage_role(&session.claims.role, &old_role)
        || !can_manage_role(&session.claims.role, &input.role)
    {
        return Err(ApiError::FORBIDDEN);
    }
    if old_role == "owner" || input.role == "owner" {
        return Err(ApiError::conflict(
            "Ownership changes require ownership transfer",
        ));
    }
    sqlx::query("UPDATE tenant_memberships SET role = $2 WHERE user_id = $1")
        .bind(user)
        .bind(&input.role)
        .execute(&mut *session.tx)
        .await?;
    sqlx::query(
        "UPDATE user_sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL",
    )
    .bind(user)
    .execute(&mut *session.tx)
    .await?;
    sqlx::query(
        "UPDATE mobile_devices SET revoked_at = now(), updated_at = now() WHERE user_id = $1 AND revoked_at IS NULL",
    )
    .bind(user)
    .execute(&mut *session.tx)
    .await?;
    audit(
        &mut session.tx,
        session.claims.active_tenant_id,
        session.claims.sub,
        "team.role_changed",
        Some(user),
        json!({"old_role": old_role, "new_role": input.role}),
    )
    .await?;
    session.tx.commit().await?;
    success(json!({"user_id": user, "role": input.role}))
}

pub async fn reset_mfa(mut session: AuthJwt, Path(user): Path<Uuid>) -> ApiResult<Value> {
    session.require("team.reset_mfa")?;
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM tenant_memberships WHERE user_id = $1 AND status = 'active')",
    )
    .bind(user)
    .fetch_one(&mut *session.tx)
    .await?;
    if !exists {
        return Err(ApiError::NOT_FOUND);
    }
    lock_user(&mut session.tx, user).await?;
    sqlx::query("DELETE FROM mfa_factors WHERE user_id = $1")
        .bind(user)
        .execute(&mut *session.tx)
        .await?;
    sqlx::query("UPDATE users SET session_version = session_version + 1 WHERE id = $1")
        .bind(user)
        .execute(&mut *session.tx)
        .await?;
    sqlx::query(
        "UPDATE user_sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL",
    )
    .bind(user)
    .execute(&mut *session.tx)
    .await?;
    sqlx::query(
        "UPDATE mobile_devices SET revoked_at = now(), updated_at = now() WHERE user_id = $1 AND revoked_at IS NULL",
    )
    .bind(user)
    .execute(&mut *session.tx)
    .await?;
    audit(
        &mut session.tx,
        session.claims.active_tenant_id,
        session.claims.sub,
        "team.mfa_reset",
        Some(user),
        json!({}),
    )
    .await?;
    session.tx.commit().await?;
    success(json!({"reset": true}))
}

pub async fn audit_logs(mut session: AuthJwt) -> ApiResult<Vec<Value>> {
    session.require("audit.read")?;
    let rows = sqlx::query_scalar(
        "SELECT to_jsonb(a) FROM audit_logs a ORDER BY created_at DESC, id DESC LIMIT 200",
    )
    .fetch_all(&mut *session.tx)
    .await?;
    success(rows)
}
