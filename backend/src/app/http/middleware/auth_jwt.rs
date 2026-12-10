use axum::{
    extract::FromRequestParts,
    http::{header, request::Parts},
};
use sqlx::{Postgres, Transaction};

use crate::{
    app::{
        http::resources::control_plane::ApiError,
        services::auth_service::{SessionClaims, SessionPurpose},
    },
    bootstrap::app_state::AppState,
};

use super::{rbac_guard, tenant_rls::begin_tenant_rls_transaction};

pub struct AuthJwt {
    pub claims: SessionClaims,
    pub tx: Transaction<'static, Postgres>,
}

impl AuthJwt {
    pub fn require(&self, permission: &str) -> Result<(), ApiError> {
        if !self.claims.mfa {
            return Err(ApiError::MFA_REQUIRED);
        }
        if !rbac_guard::allows(&self.claims.role, permission) {
            return Err(ApiError::FORBIDDEN);
        }
        Ok(())
    }
}

#[axum::async_trait]
impl FromRequestParts<AppState> for AuthJwt {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let jwt = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "))
            .ok_or(ApiError::UNAUTHORIZED)?;
        Self::from_bearer(state, jwt).await
    }
}

impl AuthJwt {
    pub(crate) async fn from_bearer(state: &AppState, jwt: &str) -> Result<Self, ApiError> {
        let service = state.auth.as_ref().ok_or(ApiError::UNAVAILABLE)?;
        let claims = service.verify(jwt).map_err(|_| ApiError::UNAUTHORIZED)?;
        if claims.purpose == Some(SessionPurpose::EmailLink) {
            return Err(ApiError::UNAUTHORIZED);
        }
        let pool = state.db_pool.as_ref().ok_or(ApiError::UNAVAILABLE)?;
        let mut tx = begin_tenant_rls_transaction(pool, claims.active_tenant_id).await?;
        let valid: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                SELECT 1 FROM user_sessions s
                JOIN tenant_memberships m ON (m.tenant_id, m.user_id) = (s.tenant_id, s.user_id)
                JOIN users u ON u.id = s.user_id
                WHERE s.id = $1 AND s.user_id = $2 AND s.revoked_at IS NULL AND s.expires_at > now()
                  AND s.session_version = u.session_version AND m.status = 'active' AND m.role = $3
                  AND (s.mfa_verified_at IS NOT NULL) = $4
            )",
        )
        .bind(claims.sid)
        .bind(claims.sub)
        .bind(&claims.role)
        .bind(claims.mfa)
        .fetch_one(&mut *tx)
        .await?;
        if !valid {
            return Err(ApiError::UNAUTHORIZED);
        }
        Ok(Self { claims, tx })
    }
}
