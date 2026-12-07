use axum::Router;

use crate::bootstrap::app_state::AppState;

/// KawalOps Server Security Agent outbound-only mTLS ingestion routes (`/agent/v1/*`).
/// Endpoint handlers are populated in OpenSpec Change `03-kawalops-agent-readonly`.
pub fn router() -> Router<AppState> {
    Router::new()
}
