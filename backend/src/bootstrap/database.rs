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
        .after_connect(|connection, _| {
            Box::pin(async move {
                let valid_role: bool = sqlx::query_scalar(
                    "SELECT rolname = 'kawalops_app' AND NOT rolsuper AND NOT rolbypassrls
                     FROM pg_roles WHERE rolname = current_user",
                )
                .fetch_one(connection)
                .await?;
                if !valid_role {
                    return Err(sqlx::Error::Protocol(
                        "DATABASE_URL must use the non-superuser, NOBYPASSRLS kawalops_app role"
                            .to_string(),
                    ));
                }
                Ok(())
            })
        })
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
