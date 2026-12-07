use chrono::{Duration as ChronoDuration, Utc};
use sqlx::PgPool;
use tracing::info;

/// Periodic maintenance job managing time-range partitions for `server_metrics`
/// and dropping raw metric partitions older than `retention_days` (7-14 days in Bootstrap)
/// without triggering heavy row-by-row `DELETE` I/O on the 40 GB NVMe disk.
#[derive(Clone)]
pub struct MetricsPartitionJob {
    pool: PgPool,
    retention_days: u16,
}

impl MetricsPartitionJob {
    pub fn new(pool: PgPool, retention_days: u16) -> Self {
        Self {
            pool,
            retention_days,
        }
    }

    pub async fn maintain_partitions(&self) -> Result<i32, sqlx::Error> {
        let today = Utc::now().date_naive();
        let tomorrow = today + ChronoDuration::days(1);

        for target_day in [today, tomorrow] {
            sqlx::query("SELECT ensure_server_metrics_daily_partition($1)")
                .bind(target_day)
                .execute(&self.pool)
                .await?;
        }

        let dropped_count: i32 =
            sqlx::query_scalar("SELECT drop_expired_server_metrics_partitions($1)")
                .bind(i32::from(self.retention_days))
                .fetch_one(&self.pool)
                .await?;

        if dropped_count > 0 {
            info!(
                dropped_partitions = dropped_count,
                retention_days = self.retention_days,
                "Dropped expired server_metrics partitions to preserve 40 GB NVMe capacity"
            );
        }

        Ok(dropped_count)
    }
}
