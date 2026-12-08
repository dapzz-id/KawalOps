use std::sync::Arc;

use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

use crate::app::{
    http::middleware::tenant_rls::begin_tenant_rls_transaction,
    jobs::worker::JobQueueWorker,
    services::{
        fcm_service::{FcmClient, FcmDeliveryError, FcmPushMessage},
        mfa_service::MfaService,
        notification_service::{NotificationSender, NotificationService},
    },
};

pub struct NotificationWorker<S = NotificationService> {
    pool: PgPool,
    mfa: MfaService,
    sender: S,
    fcm: Option<Arc<dyn FcmClient>>,
    cursor: Option<Uuid>,
}

#[derive(sqlx::FromRow)]
struct Job {
    id: Uuid,
    job_type: String,
    payload: Value,
    attempts: i32,
    max_attempts: i32,
}

#[derive(sqlx::FromRow)]
struct Destination {
    channel_type: String,
    email_address: Option<String>,
    slack_webhook_encrypted: Option<Vec<u8>>,
}

#[derive(sqlx::FromRow)]
struct MobileDeviceTarget {
    id: Uuid,
    device_token: String,
    platform: String,
}

impl<S: NotificationSender> NotificationWorker<S> {
    pub fn new(pool: PgPool, mfa: MfaService, sender: S) -> Self {
        Self {
            pool,
            mfa,
            sender,
            fcm: None,
            cursor: None,
        }
    }

    pub fn with_fcm_client(mut self, fcm: Arc<dyn FcmClient>) -> Self {
        self.fcm = Some(fcm);
        self
    }

    pub async fn tick(&mut self) -> Result<(), sqlx::Error> {
        // Identity locators are global metadata. Each tenant's work stays inside its RLS transaction.
        let tenant: Option<Uuid> = sqlx::query_scalar(
            "SELECT DISTINCT t.tenant_id FROM users u CROSS JOIN LATERAL unnest(u.tenant_locators) AS t(tenant_id)
             WHERE $1::uuid IS NULL OR t.tenant_id > $1 ORDER BY t.tenant_id LIMIT 1",
        ).bind(self.cursor).fetch_optional(&self.pool).await?;
        self.cursor = tenant;
        let Some(tenant) = tenant else {
            return Ok(());
        };
        self.process_email_slack_job(tenant).await?;
        self.process_fcm_push_job(tenant).await?;
        Ok(())
    }

    async fn process_email_slack_job(&self, tenant: Uuid) -> Result<(), sqlx::Error> {
        let mut tx = begin_tenant_rls_transaction(&self.pool, tenant).await?;
        sqlx::query(
            "WITH expired AS (
                SELECT id, status AS old_status FROM findings WHERE status = 'accepted_risk' AND expires_at <= now()
                ORDER BY expires_at LIMIT 100 FOR UPDATE SKIP LOCKED
             ), changed AS (
                UPDATE findings f SET status = 'open', reason = NULL, expires_at = NULL, updated_at = now()
                FROM expired e WHERE f.id = e.id RETURNING f.id, e.old_status
             ) INSERT INTO audit_logs (tenant_id, action, target_id, details)
             SELECT $1, 'finding.status_changed', id, jsonb_build_object('actor_id', NULL, 'old_status', old_status, 'new_status', 'open', 'reason', 'accepted_risk_expired') FROM changed",
        ).bind(tenant).execute(&mut *tx).await?;
        sqlx::query(
            "UPDATE jobs SET status = CASE WHEN attempts >= max_attempts THEN 'failed' ELSE 'pending' END,
                    locked_at = NULL, locked_by = NULL, available_at = now(), updated_at = now(), last_error = 'Delivery lease expired'
             WHERE queue_name = 'notification' AND status = 'running' AND locked_at < now() - interval '2 minutes'",
        ).execute(&mut *tx).await?;
        let job = sqlx::query_as::<_, Job>(
            "WITH next_job AS (
                SELECT id FROM jobs WHERE queue_name = 'notification' AND status = 'pending'
                AND available_at <= now() AND attempts < max_attempts
                ORDER BY available_at, created_at, id LIMIT 1 FOR UPDATE SKIP LOCKED
             ) UPDATE jobs j SET status = 'running', attempts = attempts + 1, locked_at = now(), updated_at = now()
             FROM next_job WHERE j.id = next_job.id RETURNING j.id, j.job_type, j.payload, j.attempts, j.max_attempts",
        ).fetch_optional(&mut *tx).await?;
        let Some(job) = job else {
            tx.commit().await?;
            return Ok(());
        };
        let channel = uuid_field(&job.payload, "channel_id");
        let finding = uuid_field(&job.payload, "finding_id");
        let destination = sqlx::query_as::<_, Destination>("SELECT channel_type, email_address, slack_webhook_encrypted FROM notification_channels WHERE id = $1 AND enabled")
            .bind(channel).fetch_optional(&mut *tx).await?;
        let title: Option<String> = match job.job_type.as_str() {
            "notification.test" => Some("KawalOps: Notification channel test".to_owned()),
            "finding.critical" => {
                sqlx::query_scalar::<_, String>("SELECT title FROM findings WHERE id = $1")
                    .bind(finding)
                    .fetch_optional(&mut *tx)
                    .await?
                    .map(|title| format!("KawalOps: Critical finding in Production — {title}"))
            }
            "asset.server_offline" => {
                sqlx::query_scalar::<_, String>("SELECT name FROM assets WHERE id = $1")
                    .bind(uuid_field(&job.payload, "asset_id"))
                    .fetch_optional(&mut *tx)
                    .await?
                    .map(|name| format!("KawalOps: Server offline — {name}"))
            }
            _ => None,
        };
        tx.commit().await?;
        let result = match (destination, title, channel) {
            (Some(destination), Some(title), Some(channel)) => {
                self.deliver(tenant, channel, destination, &title).await
            }
            _ => Ok(()),
        };
        let status = match result {
            Ok(()) => "completed",
            Err(_) if job.attempts >= job.max_attempts => "failed",
            Err(_) => "pending",
        };
        let backoff = JobQueueWorker::compute_backoff_seconds(job.attempts);
        let mut tx = begin_tenant_rls_transaction(&self.pool, tenant).await?;
        sqlx::query(
            "UPDATE jobs SET status = $3, last_error = $4, locked_at = NULL, locked_by = NULL,
             available_at = CASE WHEN $3 = 'pending' THEN now() + make_interval(secs => $5::float8) ELSE available_at END,
             updated_at = now() WHERE id = $1 AND status = 'running' AND attempts = $2",
        ).bind(job.id).bind(job.attempts).bind(status).bind(result.err()).bind(backoff as f64)
            .execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(())
    }

    async fn process_fcm_push_job(&self, tenant: Uuid) -> Result<(), sqlx::Error> {
        let Some(ref fcm) = self.fcm else {
            return Ok(());
        };

        let mut tx = begin_tenant_rls_transaction(&self.pool, tenant).await?;
        sqlx::query(
            "UPDATE jobs SET status = CASE WHEN attempts >= max_attempts THEN 'failed' ELSE 'pending' END,
                    locked_at = NULL, locked_by = NULL, available_at = now(), updated_at = now(), last_error = 'FCM lease expired'
             WHERE queue_name = 'fcm' AND status = 'running' AND locked_at < now() - interval '2 minutes'",
        )
        .execute(&mut *tx)
        .await?;

        let job = sqlx::query_as::<_, Job>(
            "WITH next_job AS (
                SELECT id FROM jobs WHERE queue_name = 'fcm' AND status = 'pending'
                AND available_at <= now() AND attempts < max_attempts
                ORDER BY available_at, created_at, id LIMIT 1 FOR UPDATE SKIP LOCKED
             ) UPDATE jobs j SET status = 'running', attempts = attempts + 1, locked_at = now(), updated_at = now()
             FROM next_job WHERE j.id = next_job.id RETURNING j.id, j.job_type, j.payload, j.attempts, j.max_attempts",
        )
        .fetch_optional(&mut *tx)
        .await?;

        let Some(job) = job else {
            tx.commit().await?;
            return Ok(());
        };

        let devices = sqlx::query_as::<_, MobileDeviceTarget>(
            "SELECT id, device_token, platform
             FROM mobile_devices
             WHERE revoked_at IS NULL
             ORDER BY last_seen_at DESC
             LIMIT 100",
        )
        .fetch_all(&mut *tx)
        .await?;

        let asset_id = uuid_field(&job.payload, "asset_id");
        let finding_id = uuid_field(&job.payload, "finding_id");
        let severity = job
            .payload
            .get("severity")
            .and_then(Value::as_str)
            .unwrap_or("high")
            .to_string();

        let asset_name = if let Some(aid) = asset_id {
            sqlx::query_scalar::<_, String>("SELECT name FROM assets WHERE id = $1")
                .bind(aid)
                .fetch_optional(&mut *tx)
                .await?
                .unwrap_or_else(|| "Server".to_string())
        } else {
            "Workspace".to_string()
        };

        let (title, body) = match job.job_type.as_str() {
            "finding.critical" => {
                let finding_title = if let Some(fid) = finding_id {
                    sqlx::query_scalar::<_, String>("SELECT title FROM findings WHERE id = $1")
                        .bind(fid)
                        .fetch_optional(&mut *tx)
                        .await?
                        .unwrap_or_else(|| "Critical finding detected".to_string())
                } else {
                    "Critical finding detected".to_string()
                };
                (
                    format!("[{}] Critical finding on {}", severity.to_ascii_uppercase(), asset_name),
                    finding_title,
                )
            }
            "asset.server_offline" => (
                format!("[{}] Server offline: {}", severity.to_ascii_uppercase(), asset_name),
                "Agent missed 3 consecutive heartbeat intervals.".to_string(),
            ),
            "server.resource_spike" => {
                let details = job.payload.get("details").cloned().unwrap_or(Value::Null);
                let cpu = details.get("cpu_usage_pct").and_then(Value::as_f64).unwrap_or(0.0);
                let ram = details.get("ram_usage_pct").and_then(Value::as_f64).unwrap_or(0.0);
                let disk = details.get("disk_usage_pct").and_then(Value::as_f64).unwrap_or(0.0);
                (
                    format!("[{}] Resource spike on {}", severity.to_ascii_uppercase(), asset_name),
                    format!("CPU {cpu:.1}%, RAM {ram:.1}%, Disk {disk:.1}% exceeded threshold."),
                )
            }
            _ => (
                format!("[{}] KawalOps Security Alert", severity.to_ascii_uppercase()),
                format!("Security notification on {asset_name}."),
            ),
        };
        tx.commit().await?;

        let collapse_key = format!(
            "{}:{}:{}",
            severity,
            job.job_type,
            asset_id.map(|a| a.to_string()).unwrap_or_else(|| "global".into())
        );

        let mut revoked_ids = Vec::new();
        let mut transient_err: Option<String> = None;

        for device in devices {
            let msg = FcmPushMessage {
                device_token: device.device_token,
                platform: device.platform,
                title: title.clone(),
                body: body.clone(),
                severity: severity.clone(),
                job_type: job.job_type.clone(),
                collapse_key: collapse_key.clone(),
                asset_id,
                finding_id,
            };
            match fcm.send_push(&msg).await {
                Ok(()) => {}
                Err(FcmDeliveryError::UnregisteredToken) => {
                    revoked_ids.push(device.id);
                }
                Err(err) => {
                    transient_err = Some(err.to_string());
                }
            }
        }

        let final_status = if transient_err.is_none() {
            "completed"
        } else if job.attempts >= job.max_attempts {
            "failed"
        } else {
            "pending"
        };
        let backoff = JobQueueWorker::compute_backoff_seconds(job.attempts);

        let mut tx = begin_tenant_rls_transaction(&self.pool, tenant).await?;
        if !revoked_ids.is_empty() {
            sqlx::query(
                "UPDATE mobile_devices SET revoked_at = now(), updated_at = now()
                 WHERE id = ANY($1::uuid[]) AND revoked_at IS NULL",
            )
            .bind(&revoked_ids)
            .execute(&mut *tx)
            .await?;
        }
        sqlx::query(
            "UPDATE jobs SET status = $3, last_error = $4, locked_at = NULL, locked_by = NULL,
             available_at = CASE WHEN $3 = 'pending' THEN now() + make_interval(secs => $5::float8) ELSE available_at END,
             updated_at = now() WHERE id = $1 AND status = 'running' AND attempts = $2",
        )
        .bind(job.id)
        .bind(job.attempts)
        .bind(final_status)
        .bind(transient_err)
        .bind(backoff as f64)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;

        Ok(())
    }

    async fn deliver(
        &self,
        tenant: Uuid,
        channel: Uuid,
        destination: Destination,
        alert: &str,
    ) -> Result<(), &'static str> {
        match destination.channel_type.as_str() {
            "email" => {
                self.sender
                    .send_email(
                        destination
                            .email_address
                            .as_deref()
                            .ok_or("Missing email destination")?,
                        "KawalOps notification",
                        alert,
                    )
                    .await
            }
            "slack" => {
                let context = NotificationService::slack_context(tenant, channel);
                let encrypted = destination
                    .slack_webhook_encrypted
                    .ok_or("Missing Slack destination")?;
                let plaintext = self
                    .mfa
                    .decrypt(&encrypted, context.as_bytes())
                    .map_err(|_| "Could not decrypt Slack destination")?;
                let webhook =
                    std::str::from_utf8(&plaintext).map_err(|_| "Invalid Slack destination")?;
                let sanitized = alert
                    .replace('&', "&amp;")
                    .replace('<', "&lt;")
                    .replace('>', "&gt;");
                self.sender.send_slack(webhook, &sanitized).await
            }
            _ => Err("Invalid notification channel"),
        }
    }
}

fn uuid_field(payload: &Value, field: &str) -> Option<Uuid> {
    payload.get(field)?.as_str()?.parse().ok()
}
