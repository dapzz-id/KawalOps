use std::env;

use super::ConfigError;

/// External Managed LLM API configuration (Google Gemini Flash API, Zero Data Retention enforced).
/// Adds 0 MB local model RAM footprint on the 4 GB VPS while enforcing strict DLP redaction
/// and HTTP concurrency/timeout bounds.
#[derive(Debug, Clone)]
pub struct AiConfig {
    pub provider: String,
    pub api_base_url: String,
    pub api_key: String,
    pub model_name: String,
    pub zero_data_retention: bool,
    pub timeout_seconds: u64,
    pub max_output_tokens: u32,
    pub cache_ttl_hours: i64,
    pub max_concurrency: usize,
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

        let timeout_raw = env::var("AI_TIMEOUT_SECS")
            .or_else(|_| env::var("AI_TIMEOUT_SECONDS"))
            .unwrap_or_else(|_| "20".to_string());
        let timeout_seconds = timeout_raw
            .parse::<u64>()
            .ok()
            .filter(|&v| v > 0 && v <= 120)
            .ok_or_else(|| ConfigError::InvalidValue {
                key: "AI_TIMEOUT_SECS",
                reason: "must be an integer between 1 and 120 seconds".to_string(),
            })?;

        let model_name = env::var("AI_MODEL")
            .or_else(|_| env::var("AI_MODEL_NAME"))
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "gemini-2.5-flash".to_string());

        let max_output_tokens = env::var("AI_MAX_OUTPUT_TOKENS")
            .unwrap_or_else(|_| "1024".to_string())
            .parse::<u32>()
            .ok()
            .filter(|&v| (128..=8192).contains(&v))
            .ok_or_else(|| ConfigError::InvalidValue {
                key: "AI_MAX_OUTPUT_TOKENS",
                reason: "must be between 128 and 8192 tokens".to_string(),
            })?;

        let cache_ttl_hours = env::var("AI_CACHE_TTL_HOURS")
            .unwrap_or_else(|_| "168".to_string())
            .parse::<i64>()
            .ok()
            .filter(|&v| (1..=720).contains(&v))
            .ok_or_else(|| ConfigError::InvalidValue {
                key: "AI_CACHE_TTL_HOURS",
                reason: "must be between 1 and 720 hours".to_string(),
            })?;

        let max_concurrency = env::var("AI_MAX_CONCURRENCY")
            .unwrap_or_else(|_| "4".to_string())
            .parse::<usize>()
            .ok()
            .filter(|&v| (1..=32).contains(&v))
            .ok_or_else(|| ConfigError::InvalidValue {
                key: "AI_MAX_CONCURRENCY",
                reason: "must be between 1 and 32".to_string(),
            })?;

        Ok(Self {
            provider: env::var("AI_PROVIDER")
                .ok()
                .map(|v| v.trim().to_ascii_lowercase())
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| "gemini".to_string()),
            api_base_url: env::var("AI_API_BASE_URL")
                .unwrap_or_else(|_| "https://generativelanguage.googleapis.com".to_string())
                .trim_end_matches('/')
                .to_string(),
            api_key: env::var("AI_API_KEY").unwrap_or_else(|_| "unconfigured_ai_key".to_string()),
            model_name,
            zero_data_retention,
            timeout_seconds,
            max_output_tokens,
            cache_ttl_hours,
            max_concurrency,
        })
    }

    pub fn is_live_api_configured(&self) -> bool {
        !self.api_key.trim().is_empty() && !self.api_key.starts_with("unconfigured_")
    }
}
