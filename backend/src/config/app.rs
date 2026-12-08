use std::env;

use base64::{engine::general_purpose::STANDARD, Engine};

use super::ConfigError;

pub const DEFAULT_FRONTEND_URL: &str = "https://kawalops.neuracakrawira.asia";
pub const DEFAULT_API_BASE_URL: &str = "https://api.kwo.neuracakrawira.asia";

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
    pub frontend_url: String,
    pub api_base_url: String,
    pub cors_allowed_origins: Vec<String>,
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

        let frontend_url = resolve_url_env(
            "APP_FRONTEND_URL",
            &["APP_PUBLIC_ORIGIN"],
            env::var("APP_DOMAIN")
                .ok()
                .map(|d| d.trim().to_string())
                .filter(|d| !d.is_empty())
                .map(|d| format!("https://{d}")),
            DEFAULT_FRONTEND_URL,
        );

        let api_base_url = resolve_url_env(
            "APP_API_BASE_URL",
            &["APP_PUBLIC_ORIGIN"],
            None,
            DEFAULT_API_BASE_URL,
        );

        let cors_allowed_origins = parse_cors_origins(&frontend_url);

        let cfg = Self {
            name: env::var("APP_NAME").unwrap_or_else(|_| "KawalOps".to_string()),
            env: env::var("APP_ENV").unwrap_or_else(|_| "development".to_string()),
            host: env::var("APP_HOST").unwrap_or_else(|_| "127.0.0.1".to_string()),
            port,
            log_level: env::var("APP_LOG_LEVEL").unwrap_or_else(|_| "info".to_string()),
            frontend_url,
            api_base_url,
            cors_allowed_origins,
            scanner_max_concurrency,
            metrics_raw_retention_days,
        };

        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        validate_http_origin("APP_FRONTEND_URL", &self.frontend_url)?;
        validate_http_origin("APP_API_BASE_URL", &self.api_base_url)?;

        if self.cors_allowed_origins.is_empty() {
            return Err(ConfigError::InvalidValue {
                key: "CORS_ALLOWED_ORIGINS",
                reason: "must contain at least one explicit origin".to_string(),
            });
        }
        for origin in &self.cors_allowed_origins {
            validate_http_origin("CORS_ALLOWED_ORIGINS", origin)?;
        }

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

fn normalize_origin(raw: &str) -> String {
    raw.trim().trim_end_matches('/').to_string()
}

fn resolve_url_env(
    primary_key: &'static str,
    fallback_keys: &[&'static str],
    domain_fallback: Option<String>,
    default_value: &'static str,
) -> String {
    if let Ok(raw) = env::var(primary_key) {
        let trimmed = normalize_origin(&raw);
        if !trimmed.is_empty() {
            return trimmed;
        }
    }
    for key in fallback_keys {
        if let Ok(raw) = env::var(key) {
            let trimmed = normalize_origin(&raw);
            if !trimmed.is_empty() {
                return trimmed;
            }
        }
    }
    if let Some(domain_url) = domain_fallback {
        let trimmed = normalize_origin(&domain_url);
        if !trimmed.is_empty() {
            return trimmed;
        }
    }
    default_value.to_string()
}

fn parse_cors_origins(default_frontend: &str) -> Vec<String> {
    if let Ok(raw) = env::var("CORS_ALLOWED_ORIGINS") {
        let mut parsed = Vec::new();
        for item in raw.split(',') {
            let norm = normalize_origin(item);
            if !norm.is_empty() && !parsed.contains(&norm) {
                parsed.push(norm);
            }
        }
        if !parsed.is_empty() {
            return parsed;
        }
    }
    vec![normalize_origin(default_frontend)]
}

fn validate_http_origin(key: &'static str, origin: &str) -> Result<(), ConfigError> {
    if origin == "*" {
        return Err(ConfigError::InvalidValue {
            key,
            reason: "wildcard `*` origin is forbidden; configure explicit HTTPS origins".to_string(),
        });
    }
    let parsed = url::Url::parse(origin).map_err(|_| ConfigError::InvalidValue {
        key,
        reason: format!("invalid URL origin `{origin}`"),
    })?;
    if !matches!(parsed.scheme(), "https" | "http") || parsed.host_str().is_none() {
        return Err(ConfigError::InvalidValue {
            key,
            reason: format!("origin `{origin}` must use http:// or https:// with a valid host"),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_production_domain_defaults_and_rejects_wildcard_cors() {
        let err = AppConfig {
            name: "KawalOps".to_string(),
            env: "production".to_string(),
            host: "127.0.0.1".to_string(),
            port: 8080,
            log_level: "info".to_string(),
            frontend_url: DEFAULT_FRONTEND_URL.to_string(),
            api_base_url: DEFAULT_API_BASE_URL.to_string(),
            cors_allowed_origins: vec!["*".to_string()],
            scanner_max_concurrency: 1,
            metrics_raw_retention_days: 14,
        }
        .validate()
        .unwrap_err();
        assert!(matches!(
            err,
            ConfigError::InvalidValue {
                key: "CORS_ALLOWED_ORIGINS",
                ..
            }
        ));
    }
}
