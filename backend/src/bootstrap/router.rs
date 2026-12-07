use axum::Router;
use tower_http::{limit::RequestBodyLimitLayer, trace::TraceLayer};

use super::app_state::AppState;
use crate::routes;

/// Default HTTP body limit (2 MiB) because large binary uploads (.apk/.ipa/OpenAPI)
/// MUST bypass the 4 GB VPS directly to Cloudflare R2 via Direct Presigned URLs.
pub const MAX_API_JSON_BODY_BYTES: usize = 2 * 1024 * 1024;

pub fn build_router(state: AppState) -> Router {
    let webhook_routes = routes::webhooks::router(state.clone());
    Router::new()
        .merge(routes::api::router())
        .merge(routes::agent_ingest::router())
        .merge(webhook_routes)
        .layer(RequestBodyLimitLayer::new(MAX_API_JSON_BODY_BYTES))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}
