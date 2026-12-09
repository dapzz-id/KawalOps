use axum::{
    body::Body,
    extract::{Request, State},
    http::{header::HeaderName, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use tracing::warn;

use crate::{
    app::{
        http::resources::api_response::ApiResponse,
        services::belibayar_client::verify_hmac_sha256_hex_constant_time,
    },
    bootstrap::{app_state::AppState, router::MAX_API_JSON_BODY_BYTES},
};

/// Axum middleware enforcing constant-time HMAC-SHA256 verification on exact raw BeliBayar
/// webhook request bytes prior to JSON deserialization and database locking.
pub async fn verify_belibayar_signature(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let (parts, body) = request.into_parts();

    let header_name =
        match HeaderName::from_bytes(state.config.belibayar.webhook_signature_header.as_bytes()) {
            Ok(name) => name,
            Err(_) => {
                warn!("Configured BELIBAYAR_WEBHOOK_SIGNATURE_HEADER is not a valid HTTP header name");
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(ApiResponse::error(
                        "webhook_misconfigured",
                        "Webhook signature verification unavailable",
                    )),
                )
                    .into_response();
            }
        };

    let provided_sig = parts
        .headers
        .get(&header_name)
        .and_then(|value| value.to_str().ok())
        .or_else(|| {
            if header_name.as_str() != "x-signature" {
                return None;
            }
            let fallback = parts
                .headers
                .get("x-belibayar-signature")
                .and_then(|value| value.to_str().ok());
            if fallback.is_some() {
                warn!(
                    configured_header = %header_name,
                    "Accepted fallback X-Belibayar-Signature header; update BELIBAYAR_WEBHOOK_SIGNATURE_HEADER=X-Belibayar-Signature"
                );
            }
            fallback
        });

    let Some(provided_sig) = provided_sig else {
        warn!(
            expected_header = %header_name,
            "Rejected BeliBayar webhook without cryptographic signature header"
        );
        return (
            StatusCode::UNAUTHORIZED,
            Json(ApiResponse::error(
                "invalid_webhook_signature",
                "Missing BeliBayar webhook signature",
            )),
        )
            .into_response();
    };

    let raw_bytes = match axum::body::to_bytes(body, MAX_API_JSON_BODY_BYTES).await {
        Ok(bytes) => bytes,
        Err(_) => {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(ApiResponse::error(
                    "payload_too_large",
                    "Webhook payload exceeds maximum allowed size",
                )),
            )
                .into_response();
        }
    };

    if !verify_hmac_sha256_hex_constant_time(
        &state.config.belibayar.webhook_secret,
        raw_bytes.as_ref(),
        provided_sig,
    ) {
        warn!(
            expected_header = %header_name,
            body_bytes = raw_bytes.len(),
            "Rejected BeliBayar webhook with mismatched HMAC-SHA256 signature"
        );
        return (
            StatusCode::UNAUTHORIZED,
            Json(ApiResponse::error(
                "invalid_webhook_signature",
                "Invalid BeliBayar webhook signature",
            )),
        )
            .into_response();
    }

    let reconstructed = Request::from_parts(parts, Body::from(raw_bytes));
    next.run(reconstructed).await
}
