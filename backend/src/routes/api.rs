use axum::{routing::get, Router};

use crate::{app::http::controllers::health_controller, bootstrap::app_state::AppState};

/// Control Plane REST API routes (`/api/v1/*`).
pub fn router() -> Router<AppState> {
    Router::new().route("/api/v1/health", get(health_controller::health_check))
}
