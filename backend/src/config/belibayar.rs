use std::env;

use super::ConfigError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BeliBayarFeeMode {
    PassThrough,
    GrossUp,
}

/// BeliBayar Web Checkout payment gateway configuration skeleton (implemented in Change 04).
#[derive(Debug, Clone)]
pub struct BeliBayarConfig {
    pub base_url: String,
    pub api_key: String,
    pub webhook_secret: String,
    pub fee_mode: BeliBayarFeeMode,
}

impl BeliBayarConfig {
    pub fn from_env() -> Result<Self, ConfigError> {
        let fee_mode_raw =
            env::var("BELIBAYAR_FEE_MODE").unwrap_or_else(|_| "gross_up".to_string());
        let fee_mode = match fee_mode_raw.as_str() {
            "pass_through" => BeliBayarFeeMode::PassThrough,
            "gross_up" => BeliBayarFeeMode::GrossUp,
            other => {
                return Err(ConfigError::InvalidValue {
                    key: "BELIBAYAR_FEE_MODE",
                    reason: format!("expected `pass_through` or `gross_up`, got `{other}`"),
                })
            }
        };

        Ok(Self {
            base_url: env::var("BELIBAYAR_BASE_URL")
                .unwrap_or_else(|_| "https://app.belibayar.id".to_string()),
            api_key: env::var("BELIBAYAR_API_KEY")
                .unwrap_or_else(|_| "unconfigured_belibayar_key".to_string()),
            webhook_secret: env::var("BELIBAYAR_WEBHOOK_SECRET")
                .unwrap_or_else(|_| "unconfigured_belibayar_secret".to_string()),
            fee_mode,
        })
    }
}
