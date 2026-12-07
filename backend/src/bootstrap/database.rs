use std::time::Duration;

use sqlx::{postgres::PgPoolOptions, PgPool};
use tracing::info;

use crate::config::database::DatabaseConfig;

/// Creates a bounded, lazy PostgreSQL 16 connection pool respecting the 4 GB VPS RAM budget.
///
/// Runtime application queries MUST connect as a non-superuser (`kawalops_app`) so PostgreSQL
/// Row-Level Security (`FORCE ROW LEVEL SECURITY`) is enforced on every tenant table.
pub fn connect_lazy_pool(cfg: &DatabaseConfig) -> Result<PgPool, sqlx::Error> {
    PgPoolOptions::new()
        .max_connections(cfg.max_connections)
        .min_connections(cfg.min_connections)
        .acquire_timeout(Duration::from_secs(cfg.acquire_timeout_seconds))
        .connect_lazy(&cfg.url)
}

/// Runs embedded SQL migrations from `backend/database/migrations` when `DATABASE_MIGRATION_URL`
/// is explicitly provided and reachable.
pub async fn run_migrations_if_configured(cfg: &DatabaseConfig) -> Result<(), sqlx::Error> {
    let Some(migration_url) = cfg.migration_url.as_deref() else {
        return Ok(());
    };

    let migration_pool = PgPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(Duration::from_secs(cfg.acquire_timeout_seconds))
        .connect(migration_url)
        .await?;

    info!("Running SQLx database migrations from ./database/migrations");
    sqlx::migrate!("./database/migrations")
        .run(&migration_pool)
        .await?;

    migration_pool.close().await;
    Ok(())
}
