use std::env;

use base64::{engine::general_purpose::STANDARD, Engine};

use super::ConfigError;

pub fn control_plane_key(name: &'static str) -> Result<[u8; 32], ConfigError> {
    let encoded = env::var(name).map_err(|_| ConfigError::MissingVar(name))?;
    STANDARD
        .decode(encoded)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| ConfigError::InvalidValue {
            key: name,
            reason: "must contain 32 random bytes encoded as standard base64".to_string(),
        })
}

/// Core application & 4 GB VPS bootstrap guardrails configuration.
#[derive(Debug, Clone)]
pub struct AppConfig {
    pub name: String,
    pub env: String,
    pub host: String,
    pub port: u16,
    pub log_level: String,
    /// Hard locked to 1 on the 4 GB Bootstrap VPS to prevent OOM.
    pub scanner_max_concurrency: u8,
    /// Raw time-series metrics retention window on 40 GB NVMe (7..=14 days in Bootstrap).
    pub metrics_raw_retention_days: u16,
}

impl AppConfig {
    pub fn from_env() -> Result<Self, ConfigError> {
        let port = env::var("APP_PORT")
            .unwrap_or_else(|_| "8080".to_string())
            .parse::<u16>()
            .map_err(|_| ConfigError::InvalidValue {
                key: "APP_PORT",
                reason: "must be a valid TCP port (1..=65535)".to_string(),
            })?;

        let scanner_max_concurrency = env::var("SCANNER_MAX_CONCURRENCY")
            .unwrap_or_else(|_| "1".to_string())
            .parse::<u8>()
            .map_err(|_| ConfigError::InvalidValue {
                key: "SCANNER_MAX_CONCURRENCY",
                reason: "must be an integer".to_string(),
            })?;

        let metrics_raw_retention_days = env::var("METRICS_RAW_RETENTION_DAYS")
            .unwrap_or_else(|_| "14".to_string())
            .parse::<u16>()
            .map_err(|_| ConfigError::InvalidValue {
                key: "METRICS_RAW_RETENTION_DAYS",
                reason: "must be a positive day count".to_string(),
            })?;

        let cfg = Self {
            name: env::var("APP_NAME").unwrap_or_else(|_| "KawalOps".to_string()),
            env: env::var("APP_ENV").unwrap_or_else(|_| "development".to_string()),
            host: env::var("APP_HOST").unwrap_or_else(|_| "127.0.0.1".to_string()),
            port,
            log_level: env::var("APP_LOG_LEVEL").unwrap_or_else(|_| "info".to_string()),
            scanner_max_concurrency,
            metrics_raw_retention_days,
        };

        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.scanner_max_concurrency != 1 {
            return Err(ConfigError::InvalidValue {
                key: "SCANNER_MAX_CONCURRENCY",
                reason: "locked to 1 on Bootstrap 4 GB VPS to guarantee OOM safety".to_string(),
            });
        }

        if !(7..=365).contains(&self.metrics_raw_retention_days) {
            return Err(ConfigError::InvalidValue {
                key: "METRICS_RAW_RETENTION_DAYS",
                reason: "must be between 7 and 365 days (7-14 days recommended on 40 GB NVMe)"
                    .to_string(),
            });
        }

        Ok(())
    }
}
