use std::borrow::Cow;

use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use serde::Serialize;

use super::api_response::ApiResponse;

#[derive(Debug)]
pub struct ApiError(
    pub StatusCode,
    pub &'static str,
    pub Cow<'static, str>,
);

impl ApiError {
    pub const UNAUTHORIZED: Self = Self(
        StatusCode::UNAUTHORIZED,
        "unauthorized",
        Cow::Borrowed("Invalid credentials or session"),
    );
    pub const FORBIDDEN: Self = Self(
        StatusCode::FORBIDDEN,
        "forbidden",
        Cow::Borrowed("This operation is forbidden"),
    );
    pub const MFA_REQUIRED: Self = Self(
        StatusCode::FORBIDDEN,
        "mfa_required",
        Cow::Borrowed("Complete MFA before continuing"),
    );
    pub const STEP_UP_FAILED: Self = Self(
        StatusCode::FORBIDDEN,
        "step_up_failed",
        Cow::Borrowed("Verification failed. Check the credentials and use a fresh MFA code."),
    );
    pub const NOT_FOUND: Self = Self(
        StatusCode::NOT_FOUND,
        "not_found",
        Cow::Borrowed("Resource not found"),
    );
    pub const UNAVAILABLE: Self = Self(
        StatusCode::SERVICE_UNAVAILABLE,
        "unavailable",
        Cow::Borrowed("Control plane unavailable"),
    );
    pub const RATE_LIMITED: Self = Self(
        StatusCode::TOO_MANY_REQUESTS,
        "rate_limited",
        Cow::Borrowed("Try again later"),
    );

    pub fn invalid(message: impl Into<Cow<'static, str>>) -> Self {
        Self(StatusCode::BAD_REQUEST, "invalid_request", message.into())
    }

    pub fn conflict(message: impl Into<Cow<'static, str>>) -> Self {
        Self(StatusCode::CONFLICT, "conflict", message.into())
    }

    pub fn payment_required(code: &'static str, message: impl Into<Cow<'static, str>>) -> Self {
        Self(StatusCode::PAYMENT_REQUIRED, code, message.into())
    }

    pub fn gone(code: &'static str, message: impl Into<Cow<'static, str>>) -> Self {
        Self(StatusCode::GONE, code, message.into())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(ApiResponse::error(self.1, self.2))).into_response()
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(error: sqlx::Error) -> Self {
        if let sqlx::Error::Database(ref database_error) = error {
            if database_error.is_unique_violation() {
                return Self::conflict("Resource already exists");
            }
        }
        tracing::error!("Control-plane database operation failed");
        Self::UNAVAILABLE
    }
}

pub type ApiResult<T> = Result<ApiResponse<T>, ApiError>;

pub fn success<T: Serialize>(data: T) -> ApiResult<T> {
    Ok(ApiResponse::success(data))
}
