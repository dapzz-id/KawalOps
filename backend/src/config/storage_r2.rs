use std::env;

use super::ConfigError;

/// Cloudflare R2 S3-compatible private bucket & short-lived Direct Presigned URL configuration.
#[derive(Debug, Clone)]
pub struct StorageR2Config {
    pub account_id: String,
    pub endpoint_url: String,
    pub bucket_name: String,
    pub access_key_id: String,
    pub secret_access_key: String,
    pub region: String,
    /// Locked between 300 and 900 seconds (5-15 minutes).
    pub presign_ttl_seconds: u64,
    pub max_upload_bytes: u64,
}

impl StorageR2Config {
    pub const MIN_PRESIGN_TTL_SECONDS: u64 = 300;
    pub const MAX_PRESIGN_TTL_SECONDS: u64 = 900;

    pub fn from_env() -> Result<Self, ConfigError> {
        let account_id =
            env::var("R2_ACCOUNT_ID").unwrap_or_else(|_| "unconfigured_account".to_string());
        let endpoint_url = env::var("R2_ENDPOINT_URL")
            .unwrap_or_else(|_| format!("https://{account_id}.r2.cloudflarestorage.com"));
        let bucket_name =
            env::var("R2_BUCKET_NAME").unwrap_or_else(|_| "kawalops-private".to_string());
        let access_key_id =
            env::var("R2_ACCESS_KEY_ID").unwrap_or_else(|_| "unconfigured_key".to_string());
        let secret_access_key =
            env::var("R2_SECRET_ACCESS_KEY").unwrap_or_else(|_| "unconfigured_secret".to_string());
        let region = env::var("R2_REGION").unwrap_or_else(|_| "auto".to_string());

        let presign_ttl_seconds = env::var("R2_PRESIGN_TTL_SECONDS")
            .unwrap_or_else(|_| "600".to_string())
            .parse::<u64>()
            .map_err(|_| ConfigError::InvalidValue {
                key: "R2_PRESIGN_TTL_SECONDS",
                reason: "must be an integer number of seconds".to_string(),
            })?;

        let max_upload_bytes = env::var("R2_MAX_UPLOAD_BYTES")
            .unwrap_or_else(|_| "104857600".to_string())
            .parse::<u64>()
            .map_err(|_| ConfigError::InvalidValue {
                key: "R2_MAX_UPLOAD_BYTES",
                reason: "must be a positive byte limit".to_string(),
            })?;

        let cfg = Self {
            account_id,
            endpoint_url,
            bucket_name,
            access_key_id,
            secret_access_key,
            region,
            presign_ttl_seconds,
            max_upload_bytes,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if !(Self::MIN_PRESIGN_TTL_SECONDS..=Self::MAX_PRESIGN_TTL_SECONDS)
            .contains(&self.presign_ttl_seconds)
        {
            return Err(ConfigError::InvalidValue {
                key: "R2_PRESIGN_TTL_SECONDS",
                reason: "must be between 300 and 900 seconds (5-15 minutes)".to_string(),
            });
        }

        if self.max_upload_bytes == 0 {
            return Err(ConfigError::InvalidValue {
                key: "R2_MAX_UPLOAD_BYTES",
                reason: "must be greater than 0 bytes".to_string(),
            });
        }

        if self.bucket_name.trim().is_empty() {
            return Err(ConfigError::InvalidValue {
                key: "R2_BUCKET_NAME",
                reason: "bucket name must not be empty".to_string(),
            });
        }

        Ok(())
    }
}
