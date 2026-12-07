use axum::{extract::State, http::StatusCode};
use serde::{Deserialize, Serialize};

use crate::{
    app::http::resources::api_response::ApiResponse,
    bootstrap::app_state::AppState,
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HealthStatusResource {
    pub service: String,
    pub environment: String,
    pub status: String,
    pub database: String,
    pub scanner_max_concurrency: u8,
}

/// `GET /api/v1/health` — Returns uniform `ApiResponse<HealthStatusResource>` reporting
/// application status and PostgreSQL 16 connection pool readiness.
pub async fn health_check(
    State(state): State<AppState>,
) -> (StatusCode, ApiResponse<HealthStatusResource>) {
    let (http_status, app_status, db_status) = match &state.db_pool {
        Some(pool) => match sqlx::query_scalar::<_, i32>("SELECT 1")
            .fetch_one(pool)
            .await
        {
            Ok(1) => (StatusCode::OK, "healthy", "connected"),
            _ => (StatusCode::SERVICE_UNAVAILABLE, "degraded", "unreachable"),
        },
        None => (StatusCode::OK, "healthy", "unconfigured"),
    };

    let payload = HealthStatusResource {
        service: state.config.app.name.clone(),
        environment: state.config.app.env.clone(),
        status: app_status.to_string(),
        database: db_status.to_string(),
        scanner_max_concurrency: state.config.app.scanner_max_concurrency,
    };

    (http_status, ApiResponse::success(payload))
}
