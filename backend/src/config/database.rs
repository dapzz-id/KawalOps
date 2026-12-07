use std::env;

use super::ConfigError;

/// PostgreSQL 16 connection pool configuration bounded for the 4 GB VPS RAM budget.
#[derive(Debug, Clone)]
pub struct DatabaseConfig {
    pub url: String,
    pub migration_url: Option<String>,
    pub max_connections: u32,
    pub min_connections: u32,
    pub acquire_timeout_seconds: u64,
}

impl DatabaseConfig {
    pub fn from_env() -> Result<Self, ConfigError> {
        let url = env::var("DATABASE_URL").map_err(|_| ConfigError::MissingVar("DATABASE_URL"))?;
        let migration_url = env::var("DATABASE_MIGRATION_URL").ok().filter(|s| !s.is_empty());

        let max_connections = env::var("DB_MAX_CONNECTIONS")
            .unwrap_or_else(|_| "20".to_string())
            .parse::<u32>()
            .map_err(|_| ConfigError::InvalidValue {
                key: "DB_MAX_CONNECTIONS",
                reason: "must be a positive integer".to_string(),
            })?;

        let min_connections = env::var("DB_MIN_CONNECTIONS")
            .unwrap_or_else(|_| "2".to_string())
            .parse::<u32>()
            .map_err(|_| ConfigError::InvalidValue {
                key: "DB_MIN_CONNECTIONS",
                reason: "must be a non-negative integer".to_string(),
            })?;

        let acquire_timeout_seconds = env::var("DB_ACQUIRE_TIMEOUT_SECONDS")
            .unwrap_or_else(|_| "5".to_string())
            .parse::<u64>()
            .map_err(|_| ConfigError::InvalidValue {
                key: "DB_ACQUIRE_TIMEOUT_SECONDS",
                reason: "must be a positive duration in seconds".to_string(),
            })?;

        if max_connections == 0 || max_connections > 50 {
            return Err(ConfigError::InvalidValue {
                key: "DB_MAX_CONNECTIONS",
                reason: "must be in 1..=50 so PostgreSQL 16 stays within ~800 MB-1 GB RAM budget"
                    .to_string(),
            });
        }

        if min_connections > max_connections {
            return Err(ConfigError::InvalidValue {
                key: "DB_MIN_CONNECTIONS",
                reason: "cannot exceed DB_MAX_CONNECTIONS".to_string(),
            });
        }

        Ok(Self {
            url,
            migration_url,
            max_connections,
            min_connections,
            acquire_timeout_seconds,
        })
    }
}
