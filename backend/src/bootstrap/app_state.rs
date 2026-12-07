use std::sync::Arc;
use std::time::Duration;

use sqlx::PgPool;
use tokio::task::JoinHandle;
use tracing::warn;

use crate::app::{
    jobs::{metrics_partition_job::MetricsPartitionJob, worker::JobQueueWorker},
    services::r2_presign_service::{R2PresignError, R2PresignService},
};
use crate::config::Config;

/// Shared application state injected into Axum routers, controllers, and background workers.
#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub db_pool: Option<PgPool>,
    pub r2_presign: Arc<R2PresignService>,
}

impl AppState {
    pub fn new(config: Config, db_pool: Option<PgPool>) -> Result<Self, R2PresignError> {
        let r2_presign = R2PresignService::new(config.storage_r2.clone())?;
        Ok(Self {
            config: Arc::new(config),
            db_pool,
            r2_presign: Arc::new(r2_presign),
        })
    }

    /// Spawns the lightweight background loop for PostgreSQL `FOR UPDATE SKIP LOCKED` jobs
    /// and daily `server_metrics` partition maintenance.
    pub fn spawn_background_workers(&self, poll_interval: Duration) -> JoinHandle<()> {
        let maybe_pool = self.db_pool.clone();
        let retention_days = self.config.app.metrics_raw_retention_days;

        tokio::spawn(async move {
            let Some(pool) = maybe_pool else {
                warn!("Database pool is not configured; background job runner remains idle");
                return;
            };

            let worker = JobQueueWorker::new(pool.clone(), "bootstrap-worker-1");
            let partition_job = MetricsPartitionJob::new(pool, retention_days);

            let mut job_ticker = tokio::time::interval(poll_interval);
            let mut partition_ticker = tokio::time::interval(Duration::from_secs(3600));

            loop {
                tokio::select! {
                    _ = job_ticker.tick() => {
                        worker.tick_once().await;
                    }
                    _ = partition_ticker.tick() => {
                        if let Err(err) = partition_job.maintain_partitions().await {
                            warn!(error = %err, "Periodic server_metrics partition maintenance skipped or failed");
                        }
                    }
                }
            }
        })
    }
}
