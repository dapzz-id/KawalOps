pub mod ai;
pub mod app;
pub mod belibayar;
pub mod database;
pub mod storage_r2;

use thiserror::Error;

use self::{
    ai::AiConfig, app::AppConfig, belibayar::BeliBayarConfig, database::DatabaseConfig,
    storage_r2::StorageR2Config,
};

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("Missing required environment variable `{0}`")]
    MissingVar(&'static str),

    #[error("Invalid value for `{key}`: {reason}")]
    InvalidValue { key: &'static str, reason: String },
}

#[derive(Debug, Clone)]
pub struct Config {
    pub app: AppConfig,
    pub database: DatabaseConfig,
    pub storage_r2: StorageR2Config,
    pub belibayar: BeliBayarConfig,
    pub ai: AiConfig,
}

impl Config {
    pub fn from_env() -> Result<Self, ConfigError> {
        Ok(Self {
            app: AppConfig::from_env()?,
            database: DatabaseConfig::from_env()?,
            storage_r2: StorageR2Config::from_env()?,
            belibayar: BeliBayarConfig::from_env()?,
            ai: AiConfig::from_env()?,
        })
    }
}
