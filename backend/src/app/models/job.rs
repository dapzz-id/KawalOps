use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use uuid::Uuid;

/// Queue channel classification.
/// `Scanner` jobs are strictly bounded to `concurrency = 1` on the 4 GB Bootstrap VPS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum JobQueueKind {
    Default,
    Notifications,
    Scanner,
}

impl JobQueueKind {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Notifications => "notifications",
            Self::Scanner => "scanner",
        }
    }
}

/// Persistent row model for the PostgreSQL `jobs` transactional queue (`FOR UPDATE SKIP LOCKED`).
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct JobRecord {
    pub id: Uuid,
    pub queue_name: String,
    pub job_type: String,
    pub tenant_id: Option<Uuid>,
    pub payload: serde_json::Value,
    pub status: String,
    pub priority: i32,
    pub attempts: i32,
    pub max_attempts: i32,
    pub available_at: DateTime<Utc>,
    pub locked_at: Option<DateTime<Utc>>,
    pub locked_by: Option<String>,
    pub last_error: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}
