use axum::{routing::post, Router};
use tower_http::decompression::RequestDecompressionLayer;

use crate::app::http::controllers::agent_controller;
use crate::bootstrap::app_state::AppState;

/// KawalOps Server Security Agent outbound-only mTLS ingestion routes (`/agent/v1/*`).
pub fn router() -> Router<AppState> {
    let api = Router::new();
    #[cfg(target_os = "linux")]
    let api = api.route("/agent/v1/:tenant/:agent/ssh/browser/:connection",
        axum::routing::get(crate::app::http::controllers::browser_ssh_controller::agent_upgrade));
    api.route("/agent/v1/:tenant/:agent/ssh/report", post(crate::app::http::controllers::managed_ssh_controller::report))
        .route(
            "/agent/v1/:tenant/:agent/retirement/report",
            post(crate::app::http::controllers::agent_retirement_controller::report),
        )
        .route("/agent/v1/enroll", post(agent_controller::enroll))
        .route(
            "/agent/v1/:tenant/:agent/rotate",
            post(agent_controller::rotate),
        )
        .route(
            "/agent/v1/:tenant/:agent/confirm",
            post(agent_controller::confirm),
        )
        .route(
            "/agent/v1/:tenant/:agent/heartbeat",
            post(agent_controller::heartbeat),
        )
        .route(
            "/agent/v1/:tenant/:agent/sbom",
            post(agent_controller::sbom),
        )
        .route("/agent/v1/:tenant/:agent/cis", post(agent_controller::cis))
        .route(
            "/agent/v1/:tenant/:agent/remediations/:job_id/report",
            post(agent_controller::report_remediation),
        )
        .layer(RequestDecompressionLayer::new())
}
