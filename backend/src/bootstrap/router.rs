use std::time::Duration;

use axum::{
    http::{header, HeaderName, HeaderValue, Method},
    Router,
};
use tower_http::{
    cors::{AllowOrigin, CorsLayer},
    limit::RequestBodyLimitLayer,
    trace::TraceLayer,
};

use super::app_state::AppState;
use crate::routes;

/// Default HTTP body limit (2 MiB) because large binary uploads (.apk/.ipa/OpenAPI)
/// MUST bypass the 4 GB VPS directly to Cloudflare R2 via Direct Presigned URLs.
pub const MAX_API_JSON_BODY_BYTES: usize = 2 * 1024 * 1024;

pub fn build_router(state: AppState) -> Router {
    let allowed_origins: Vec<HeaderValue> = state
        .config
        .app
        .cors_allowed_origins
        .iter()
        .filter_map(|origin| HeaderValue::from_str(origin).ok())
        .collect();

    let cors_layer = CorsLayer::new()
        .allow_origin(AllowOrigin::list(allowed_origins))
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([
            header::AUTHORIZATION,
            header::CONTENT_TYPE,
            header::ACCEPT,
            HeaderName::from_static("x-kawalops-client"),
        ])
        .max_age(Duration::from_secs(600));

    let api_routes = routes::api::router().layer(cors_layer);
    let webhook_routes = routes::webhooks::router(state.clone());
    Router::new()
        .merge(api_routes)
        .merge(routes::agent_ingest::router())
        .merge(webhook_routes)
        .layer(RequestBodyLimitLayer::new(MAX_API_JSON_BODY_BYTES))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}
