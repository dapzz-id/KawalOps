use serde_json::Value;

use crate::app::{
    http::resources::control_plane::ApiError,
    models::billing::BillingCycle,
};

#[derive(Debug, Clone)]
pub struct ValidatedCheckoutRequest {
    pub plan_code: String,
    pub billing_cycle: BillingCycle,
    pub channel_code: String,
}

/// Strictly parses Web Checkout preview/session requests and rejects ANY client-supplied
/// price, discount, or fee override parameter to prevent nominal tampering.
pub fn parse_checkout_request(raw: Value) -> Result<ValidatedCheckoutRequest, ApiError> {
    let Some(obj) = raw.as_object() else {
        return Err(ApiError::invalid("Checkout payload must be a JSON object"));
    };

    for key in obj.keys() {
        if !matches!(key.as_str(), "plan_code" | "billing_cycle" | "channel_code") {
            return Err(ApiError::invalid(
                "Client-supplied price, fee, or unknown checkout parameters are forbidden; pricing is computed server-side",
            ));
        }
    }

    let plan_code = obj
        .get("plan_code")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| matches!(s.as_str(), "lite" | "standar" | "plus" | "pro" | "ultra"))
        .ok_or_else(|| {
            ApiError::invalid("Invalid plan_code (expected lite, standar, plus, pro, or ultra)")
        })?;

    let billing_cycle = obj
        .get("billing_cycle")
        .and_then(Value::as_str)
        .and_then(BillingCycle::from_input)
        .ok_or_else(|| ApiError::invalid("Invalid billing_cycle (expected monthly or annual)"))?;

    let channel_code = obj
        .get("channel_code")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 64)
        .map(ToOwned::to_owned)
        .ok_or_else(|| ApiError::invalid("Invalid or missing channel_code"))?;

    Ok(ValidatedCheckoutRequest {
        plan_code,
        billing_cycle,
        channel_code,
    })
}
