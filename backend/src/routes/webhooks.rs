use axum::Router;

use crate::bootstrap::app_state::AppState;

/// External payment gateway webhook routes (`/webhooks/*`).
/// BeliBayar signature-verified idempotent webhook handler is populated in Change `04-billing-belibayar-dynamic`.
pub fn router() -> Router<AppState> {
    Router::new()
}
