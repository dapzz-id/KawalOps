use std::env;

use super::ConfigError;

/// External Managed LLM API configuration skeleton (Zero Data Retention enforced; implemented in Change 05).
#[derive(Debug, Clone)]
pub struct AiConfig {
    pub provider: String,
    pub api_base_url: String,
    pub api_key: String,
    pub model_name: String,
    pub zero_data_retention: bool,
    pub timeout_seconds: u64,
}

impl AiConfig {
    pub fn from_env() -> Result<Self, ConfigError> {
        let zero_data_retention = env::var("AI_ZERO_DATA_RETENTION")
            .unwrap_or_else(|_| "true".to_string())
            .parse::<bool>()
            .map_err(|_| ConfigError::InvalidValue {
                key: "AI_ZERO_DATA_RETENTION",
                reason: "must be `true` or `false`".to_string(),
            })?;

        if !zero_data_retention {
            return Err(ConfigError::InvalidValue {
                key: "AI_ZERO_DATA_RETENTION",
                reason: "Zero Data Retention MUST remain `true` for UU PDP & security compliance"
                    .to_string(),
            });
        }

        let timeout_seconds = env::var("AI_TIMEOUT_SECONDS")
            .unwrap_or_else(|_| "20".to_string())
            .parse::<u64>()
            .map_err(|_| ConfigError::InvalidValue {
                key: "AI_TIMEOUT_SECONDS",
                reason: "must be a positive duration in seconds".to_string(),
            })?;

        Ok(Self {
            provider: env::var("AI_PROVIDER").unwrap_or_else(|_| "gemini".to_string()),
            api_base_url: env::var("AI_API_BASE_URL")
                .unwrap_or_else(|_| "https://generativelanguage.googleapis.com".to_string()),
            api_key: env::var("AI_API_KEY").unwrap_or_else(|_| "unconfigured_ai_key".to_string()),
            model_name: env::var("AI_MODEL_NAME")
                .unwrap_or_else(|_| "gemini-2.5-flash".to_string()),
            zero_data_retention,
            timeout_seconds,
        })
    }
}
