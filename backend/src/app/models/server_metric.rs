use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use uuid::Uuid;

/// Time-series telemetry sample stored in partitioned PostgreSQL table `server_metrics`.
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct ServerMetricRecord {
    pub tenant_id: Uuid,
    pub server_id: Uuid,
    pub recorded_at: DateTime<Utc>,
    pub cpu_usage_pct: f32,
    pub ram_usage_pct: f32,
    pub disk_usage_pct: f32,
    pub disk_read_bps: i64,
    pub disk_write_bps: i64,
    pub load_avg_1m: f32,
    pub services_healthy: bool,
    pub created_at: DateTime<Utc>,
}

/// Helper computing deterministic daily partition table names (`server_metrics_yYYYYmMMdDD`).
pub fn daily_partition_table_name(date: NaiveDate) -> String {
    date.format("server_metrics_y%Ym%md%d").to_string()
}
