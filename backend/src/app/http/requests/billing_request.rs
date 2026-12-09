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
    pub customer_phone: Option<String>,
}

/// Validates and normalizes an Indonesian mobile number (`08...`, `+628...`, `628...`)
/// into `628...` format required by BeliBayar e-Wallet Direct Charge.
pub fn normalize_indonesian_phone(raw: &str) -> Result<String, ApiError> {
    let mut digits = String::with_capacity(raw.len());
    for (idx, ch) in raw.trim().chars().enumerate() {
        if ch.is_ascii_digit() {
            digits.push(ch);
        } else if ch == '+' && idx == 0 {
            continue;
        } else if matches!(ch, ' ' | '-' | '(' | ')') {
            continue;
        } else {
            return Err(ApiError::invalid(
                "Invalid customer_phone format (expected Indonesian number, e.g. 081234567890)",
            ));
        }
    }

    let normalized = if let Some(rest) = digits.strip_prefix("08") {
        format!("628{rest}")
    } else {
        digits
    };

    if !normalized.starts_with("628") || !(10..=15).contains(&normalized.len()) {
        return Err(ApiError::invalid(
            "Invalid customer_phone: Indonesian mobile number (08... / 628..., 10-15 digits) required",
        ));
    }

    Ok(normalized)
}

/// Strictly parses Web Checkout preview/session requests and rejects ANY client-supplied
/// price, discount, or fee override parameter to prevent nominal tampering.
pub fn parse_checkout_request(raw: Value) -> Result<ValidatedCheckoutRequest, ApiError> {
    let Some(obj) = raw.as_object() else {
        return Err(ApiError::invalid("Checkout payload must be a JSON object"));
    };

    for key in obj.keys() {
        if !matches!(
            key.as_str(),
            "plan_code" | "billing_cycle" | "channel_code" | "customer_phone"
        ) {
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

    let customer_phone = match obj.get("customer_phone") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s.trim().is_empty() => None,
        Some(Value::String(s)) => Some(normalize_indonesian_phone(s)?),
        Some(_) => {
            return Err(ApiError::invalid(
                "Invalid customer_phone (expected phone number string)",
            ))
        }
    };

    Ok(ValidatedCheckoutRequest {
        plan_code,
        billing_cycle,
        channel_code,
        customer_phone,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn normalizes_valid_indonesian_phones_and_rejects_foreign_or_malformed() {
        assert_eq!(normalize_indonesian_phone("0812-3456-789").unwrap(), "628123456789");
        assert_eq!(normalize_indonesian_phone("+62 812 3456 7890").unwrap(), "6281234567890");
        assert_eq!(normalize_indonesian_phone("628123456789").unwrap(), "628123456789");

        assert!(normalize_indonesian_phone("+14155551234").is_err());
        assert!(normalize_indonesian_phone("08123").is_err());
        assert!(normalize_indonesian_phone("0812abc").is_err());
    }

    #[test]
    fn checkout_request_allows_phone_while_blocking_price_tampering() {
        let parsed = parse_checkout_request(json!({
            "plan_code": "lite",
            "billing_cycle": "monthly",
            "channel_code": "DANA",
            "customer_phone": "0812-3456-7890"
        }))
        .unwrap();
        assert_eq!(parsed.customer_phone.as_deref(), Some("6281234567890"));

        assert!(parse_checkout_request(json!({
            "plan_code": "lite",
            "billing_cycle": "monthly",
            "channel_code": "BRI",
            "amount": 100
        }))
        .is_err());
    }
}
