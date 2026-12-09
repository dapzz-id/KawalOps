use std::env;

use super::ConfigError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BeliBayarFeeMode {
    PassThrough,
    GrossUp,
}

impl BeliBayarFeeMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PassThrough => "pass_through",
            Self::GrossUp => "gross_up",
        }
    }

    pub fn from_database(raw: &str) -> Option<Self> {
        match raw.trim() {
            "pass_through" => Some(Self::PassThrough),
            "gross_up" => Some(Self::GrossUp),
            _ => None,
        }
    }
}

/// BeliBayar Direct API v1 Web Checkout payment gateway configuration.
///
/// Supports sandbox (`/direct/v1/sandbox`, `byr_test_...`) and live (`/direct/v1`, `byr_live_...`)
/// paths plus configurable create-payment endpoint & webhook signature header for live staging.
#[derive(Debug, Clone)]
pub struct BeliBayarConfig {
    pub base_url: String,
    pub api_key: String,
    pub secret_key: String,
    pub sandbox: bool,
    pub channels_path: String,
    pub create_payment_path: String,
    pub webhook_secret: String,
    pub webhook_signature_header: String,
    pub fee_mode: BeliBayarFeeMode,
    pub timeout_seconds: u64,
    pub checkout_expire_minutes: i64,
}

impl BeliBayarConfig {
    pub fn from_env() -> Result<Self, ConfigError> {
        let fee_mode_raw =
            env::var("BELIBAYAR_FEE_MODE").unwrap_or_else(|_| "gross_up".to_string());
        let fee_mode = BeliBayarFeeMode::from_database(&fee_mode_raw).ok_or_else(|| {
            ConfigError::InvalidValue {
                key: "BELIBAYAR_FEE_MODE",
                reason: format!("expected `pass_through` or `gross_up`, got `{fee_mode_raw}`"),
            }
        })?;

        let api_key = env::var("BELIBAYAR_API_KEY")
            .unwrap_or_else(|_| "unconfigured_belibayar_key".to_string());
        let secret_key = env::var("BELIBAYAR_SECRET_KEY")
            .unwrap_or_else(|_| "unconfigured_belibayar_secret".to_string());

        let sandbox = match env::var("BELIBAYAR_SANDBOX") {
            Ok(raw) => match raw.trim().to_ascii_lowercase().as_str() {
                "true" | "1" | "yes" => true,
                "false" | "0" | "no" => false,
                _ => {
                    return Err(ConfigError::InvalidValue {
                        key: "BELIBAYAR_SANDBOX",
                        reason: format!("expected boolean, got `{raw}`"),
                    })
                }
            },
            Err(_) => api_key.starts_with("byr_test_"),
        };

        let channels_path = normalize_subpath(
            "BELIBAYAR_CHANNELS_PATH",
            &env::var("BELIBAYAR_CHANNELS_PATH").unwrap_or_else(|_| "/channels".to_string()),
        )?;
        let create_payment_path = normalize_subpath(
            "BELIBAYAR_CREATE_PAYMENT_PATH",
            &env::var("BELIBAYAR_CREATE_PAYMENT_PATH")
                .unwrap_or_else(|_| "/payment/charge".to_string()),
        )?;

        let webhook_signature_header = env::var("BELIBAYAR_WEBHOOK_SIGNATURE_HEADER")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "X-Belibayar-Signature".to_string());

        let timeout_seconds = env::var("BELIBAYAR_TIMEOUT_SECONDS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(15)
            .clamp(1, 60);

        let checkout_expire_minutes = env::var("BELIBAYAR_CHECKOUT_EXPIRE_MINUTES")
            .ok()
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(60)
            .clamp(5, 1440);

        Ok(Self {
            base_url: env::var("BELIBAYAR_BASE_URL")
                .unwrap_or_else(|_| "https://api.belibayar.id".to_string())
                .trim_end_matches('/')
                .to_string(),
            api_key,
            secret_key,
            sandbox,
            channels_path,
            create_payment_path,
            webhook_secret: env::var("BELIBAYAR_WEBHOOK_SECRET")
                .unwrap_or_else(|_| "unconfigured_belibayar_webhook_secret".to_string()),
            webhook_signature_header,
            fee_mode,
            timeout_seconds,
            checkout_expire_minutes,
        })
    }

    pub fn api_prefix(&self) -> &'static str {
        if self.sandbox {
            "/direct/v1/sandbox"
        } else {
            "/direct/v1"
        }
    }

    pub fn channels_full_path(&self) -> String {
        format!("{}{}", self.api_prefix(), self.channels_path)
    }

    pub fn create_payment_full_path(&self) -> String {
        format!("{}{}", self.api_prefix(), self.create_payment_path)
    }

    pub fn is_live_api_configured(&self) -> bool {
        !self.api_key.trim().is_empty()
            && !self.api_key.starts_with("unconfigured_")
            && !self.secret_key.trim().is_empty()
            && !self.secret_key.starts_with("unconfigured_")
    }
}

fn normalize_subpath(key: &'static str, raw: &str) -> Result<String, ConfigError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.starts_with('/') || trimmed.contains("..") {
        return Err(ConfigError::InvalidValue {
            key,
            reason: format!("expected subpath starting with `/`, got `{raw}`"),
        });
    }
    Ok(trimmed.to_string())
}
