use sqlx::PgPool;
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::app::http::middleware::tenant_rls::begin_tenant_rls_transaction;
use crate::app::models::job::{JobQueueKind, JobRecord};

/// SQL claim query utilizing `FOR UPDATE SKIP LOCKED` for lock-free concurrent job polling
/// while strictly enforcing `concurrency = 1` on the `scanner` queue to protect the 4 GB VPS.
pub const CLAIM_NEXT_JOB_SQL: &str = r#"
WITH next_job AS (
    SELECT j.id
    FROM jobs j
    WHERE j.status = 'pending'
      AND j.available_at <= NOW()
      AND j.attempts < j.max_attempts
      AND (
          j.queue_name <> 'scanner'
          OR NOT EXISTS (
              SELECT 1
              FROM jobs active_scan
              WHERE active_scan.queue_name = 'scanner'
                AND active_scan.status = 'running'
          )
      )
    ORDER BY j.priority DESC, j.available_at ASC, j.created_at ASC
    LIMIT 1
    FOR UPDATE SKIP LOCKED
)
UPDATE jobs target
SET status = 'running',
    attempts = target.attempts + 1,
    locked_at = NOW(),
    locked_by = $1,
    updated_at = NOW()
FROM next_job
WHERE target.id = next_job.id
RETURNING
    target.id,
    target.queue_name,
    target.job_type,
    target.tenant_id,
    target.payload,
    target.status,
    target.priority,
    target.attempts,
    target.max_attempts,
    target.available_at,
    target.locked_at,
    target.locked_by,
    target.last_error,
    target.created_at,
    target.updated_at
"#;

/// Transactional PostgreSQL 16 background worker powered by `FOR UPDATE SKIP LOCKED`.
#[derive(Clone)]
pub struct JobQueueWorker {
    pool: PgPool,
    worker_id: String,
}

impl JobQueueWorker {
    pub fn new(pool: PgPool, worker_id: impl Into<String>) -> Self {
        Self {
            pool,
            worker_id: worker_id.into(),
        }
    }

    pub async fn enqueue_with_priority_in_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        queue: JobQueueKind,
        job_type: &str,
        tenant_id: Option<Uuid>,
        payload: serde_json::Value,
        priority: i32,
        max_attempts: i32,
    ) -> Result<Uuid, sqlx::Error> {
        let id = Uuid::new_v4();
        sqlx::query(
            r#"
            INSERT INTO jobs (id, queue_name, job_type, tenant_id, payload, status, priority, attempts, max_attempts)
            VALUES ($1, $2, $3, $4, $5, 'pending', $6, 0, $7)
            "#,
        )
        .bind(id)
        .bind(queue.as_str())
        .bind(job_type)
        .bind(tenant_id)
        .bind(payload)
        .bind(priority)
        .bind(max_attempts.max(1))
        .execute(&mut **tx)
        .await?;
        Ok(id)
    }

    /// Enqueues a new background job inside PostgreSQL without requiring Redis or RabbitMQ.
    pub async fn enqueue(
        pool: &PgPool,
        queue: JobQueueKind,
        job_type: &str,
        tenant_id: Option<Uuid>,
        payload: serde_json::Value,
        max_attempts: i32,
    ) -> Result<Uuid, sqlx::Error> {
        let mut tx = match tenant_id {
            Some(tenant_id) => begin_tenant_rls_transaction(pool, tenant_id).await?,
            None => pool.begin().await?,
        };
        let id = Self::enqueue_with_priority_in_tx(
            &mut tx,
            queue,
            job_type,
            tenant_id,
            payload,
            10,
            max_attempts,
        )
        .await?;
        tx.commit().await?;

        Ok(id)
    }

    /// Claims at most one ready job atomically using `FOR UPDATE SKIP LOCKED`.
    pub async fn claim_next(&self) -> Result<Option<JobRecord>, sqlx::Error> {
        sqlx::query_as::<_, JobRecord>(CLAIM_NEXT_JOB_SQL)
            .bind(&self.worker_id)
            .fetch_optional(&self.pool)
            .await
    }

    /// Marks a claimed job as completed.
    pub async fn mark_completed(&self, job_id: Uuid) -> Result<(), sqlx::Error> {
        sqlx::query(
            r#"
            UPDATE jobs
            SET status = 'completed',
                locked_at = NULL,
                locked_by = NULL,
                updated_at = NOW()
            WHERE id = $1
            "#,
        )
        .bind(job_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Schedules retry with exponential backoff (`2^attempts * 5s`) or transitions to `failed`
    /// once `attempts >= max_attempts`.
    pub async fn mark_failed_or_retry(
        &self,
        job: &JobRecord,
        error_message: &str,
    ) -> Result<(), sqlx::Error> {
        if job.attempts >= job.max_attempts {
            sqlx::query(
                r#"
                UPDATE jobs
                SET status = 'failed',
                    last_error = $2,
                    locked_at = NULL,
                    locked_by = NULL,
                    updated_at = NOW()
                WHERE id = $1
                "#,
            )
            .bind(job.id)
            .bind(error_message)
            .execute(&self.pool)
            .await?;
        } else {
            let backoff_seconds = Self::compute_backoff_seconds(job.attempts);
            sqlx::query(
                r#"
                UPDATE jobs
                SET status = 'pending',
                    available_at = NOW() + ($2 * INTERVAL '1 second'),
                    last_error = $3,
                    locked_at = NULL,
                    locked_by = NULL,
                    updated_at = NOW()
                WHERE id = $1
                "#,
            )
            .bind(job.id)
            .bind(backoff_seconds)
            .bind(error_message)
            .execute(&self.pool)
            .await?;
        }
        Ok(())
    }

    /// Deterministic bounded exponential backoff (`5s * 2^attempt`, capped at 15 minutes).
    pub fn compute_backoff_seconds(attempts: i32) -> i64 {
        let shift = attempts.clamp(0, 8) as u32;
        (5_i64.saturating_mul(1_i64 << shift)).min(900)
    }

    /// Performs one poll iteration for foundation tasks (`system.noop` health verification;
    /// domain job handlers register in Changes 02-06).
    pub async fn tick_once(&self) {
        match self.claim_next().await {
            Ok(Some(job)) => {
                info!(
                    job_id = %job.id,
                    queue = %job.queue_name,
                    job_type = %job.job_type,
                    attempt = job.attempts,
                    "Claimed PostgreSQL queue job via SKIP LOCKED"
                );

                let result = self.dispatch_foundation_job(&job).await;
                match result {
                    Ok(()) => {
                        if let Err(err) = self.mark_completed(job.id).await {
                            warn!(job_id = %job.id, error = %err, "Failed marking job completed");
                        }
                    }
                    Err(err_msg) => {
                        if let Err(err) = self.mark_failed_or_retry(&job, &err_msg).await {
                            warn!(job_id = %job.id, error = %err, "Failed scheduling job retry");
                        }
                    }
                }
            }
            Ok(None) => {
                debug!(worker_id = %self.worker_id, "No pending jobs in queue");
            }
            Err(err) => {
                warn!(worker_id = %self.worker_id, error = %err, "Queue poll skipped (DB unavailable)");
            }
        }
    }

    async fn dispatch_foundation_job(&self, job: &JobRecord) -> Result<(), String> {
        match job.job_type.as_str() {
            "system.noop" => Ok(()),
            unknown => Err(format!(
                "Unregistered foundation job_type `{unknown}` (domain handlers attach in Changes 02-06)"
            )),
        }
    }
}
