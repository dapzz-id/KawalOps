use axum::{middleware, routing::post, Router};

use crate::{
    app::http::{
        controllers::billing_controller,
        middleware::webhook_signature_verifier::verify_belibayar_signature,
    },
    bootstrap::app_state::AppState,
};

/// External payment gateway webhook routes (`/webhooks/*`).
///
/// Mounted with `verify_belibayar_signature` middleware enforcing constant-time
/// HMAC-SHA256 verification on exact raw bytes prior to transaction execution.
pub fn router(state: AppState) -> Router<AppState> {
    Router::new()
        .route("/webhooks/belibayar", post(billing_controller::belibayar_webhook))
        .route_layer(middleware::from_fn_with_state(
            state,
            verify_belibayar_signature,
        ))
}
