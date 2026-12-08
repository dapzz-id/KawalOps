use axum::Json;
use serde::Serialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::app::http::{
    controllers::auth_controller::audit,
    middleware::auth_jwt::AuthJwt,
    requests::mobile_device_request::{RegisterMobileDeviceRequest, RevokeMobileDeviceRequest},
    resources::control_plane::{success, ApiError, ApiResult},
};

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct MobileDeviceSummary {
    pub id: Uuid,
    pub platform: String,
    pub device_name: Option<String>,
    pub app_version: Option<String>,
    pub last_seen_at: chrono::DateTime<chrono::Utc>,
}

pub async fn register(
    mut session: AuthJwt,
    Json(mut input): Json<RegisterMobileDeviceRequest>,
) -> ApiResult<Value> {
    session.require("organization.read")?;
    input.validate()?;
    let tenant_id = session.claims.active_tenant_id;
    let user_id = session.claims.sub;

    let device_id: Uuid = sqlx::query_scalar(
        "INSERT INTO mobile_devices (
            tenant_id, user_id, device_token, platform, device_name, app_version, last_seen_at, revoked_at, updated_at
         ) VALUES (
            $1, $2, $3, $4, $5, $6, now(), NULL, now()
         )
         ON CONFLICT (tenant_id, user_id, device_token) DO UPDATE SET
            platform = EXCLUDED.platform,
            device_name = COALESCE(EXCLUDED.device_name, mobile_devices.device_name),
            app_version = COALESCE(EXCLUDED.app_version, mobile_devices.app_version),
            last_seen_at = now(),
            revoked_at = NULL,
            updated_at = now()
         RETURNING id",
    )
    .bind(tenant_id)
    .bind(user_id)
    .bind(&input.device_token)
    .bind(&input.platform)
    .bind(input.device_name.as_deref())
    .bind(input.app_version.as_deref())
    .fetch_one(&mut *session.tx)
    .await?;

    audit(
        &mut session.tx,
        tenant_id,
        user_id,
        "mobile.device_registered",
        Some(device_id),
        json!({ "platform": input.platform }),
    )
    .await?;
    session.tx.commit().await?;

    success(json!({
        "device_id": device_id,
        "platform": input.platform,
        "registered": true,
    }))
}

pub async fn list(mut session: AuthJwt) -> ApiResult<Vec<MobileDeviceSummary>> {
    session.require("organization.read")?;
    let rows = sqlx::query_as::<_, MobileDeviceSummary>(
        "SELECT id, platform, device_name, app_version, last_seen_at
         FROM mobile_devices
         WHERE user_id = $1 AND revoked_at IS NULL
         ORDER BY last_seen_at DESC
         LIMIT 20",
    )
    .bind(session.claims.sub)
    .fetch_all(&mut *session.tx)
    .await?;
    success(rows)
}

pub async fn revoke(
    mut session: AuthJwt,
    Json(input): Json<RevokeMobileDeviceRequest>,
) -> ApiResult<Value> {
    session.require("organization.read")?;
    let token = input.device_token.trim();
    if token.is_empty() || token.len() > 512 {
        return Err(ApiError::invalid("Invalid FCM device_token"));
    }

    let updated = sqlx::query(
        "UPDATE mobile_devices
         SET revoked_at = now(), updated_at = now()
         WHERE user_id = $1 AND device_token = $2 AND revoked_at IS NULL",
    )
    .bind(session.claims.sub)
    .bind(token)
    .execute(&mut *session.tx)
    .await?
    .rows_affected();

    audit(
        &mut session.tx,
        session.claims.active_tenant_id,
        session.claims.sub,
        "mobile.device_revoked",
        None,
        json!({ "revoked_count": updated }),
    )
    .await?;
    session.tx.commit().await?;

    success(json!({ "revoked": updated > 0 }))
}
