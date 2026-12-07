use kawalops_backend::app::http::middleware::tenant_rls::{
    begin_tenant_rls_transaction, RLS_TENANT_SETTING_KEY,
};
use sqlx::{postgres::PgPoolOptions, Acquire, PgPool, Postgres, Transaction};
use uuid::Uuid;

async fn app_pool() -> PgPool {
    let url = std::env::var("KAWALOPS_TEST_DATABASE_URL")
        .expect("set KAWALOPS_TEST_DATABASE_URL for a migrated test database");
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .unwrap();
    let role_is_scoped: bool = sqlx::query_scalar(
        "SELECT rolname = 'kawalops_app' AND NOT rolsuper AND NOT rolbypassrls
         FROM pg_roles WHERE rolname = current_user",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(role_is_scoped, "use the non-superuser kawalops_app role");
    pool
}

async fn insert_tenant(tx: &mut Transaction<'_, Postgres>, tenant_id: Uuid) {
    sqlx::query(
        "INSERT INTO tenants (tenant_id, name, slug) VALUES ($1, 'Test tenant', $1::uuid::text)",
    )
    .bind(tenant_id)
    .execute(&mut **tx)
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires migrated PostgreSQL and KAWALOPS_TEST_DATABASE_URL"]
async fn asset_and_finding_rows_are_visible_only_in_their_tenant() {
    let pool = app_pool().await;
    let tenant_a = Uuid::new_v4();
    let tenant_b = Uuid::new_v4();
    let mut tx = begin_tenant_rls_transaction(&pool, tenant_b).await.unwrap();
    insert_tenant(&mut tx, tenant_b).await;
    let asset_id: Uuid = sqlx::query_scalar(
        "INSERT INTO assets (tenant_id, name, identifier, asset_type, environment, status)
         VALUES ($1, 'Test server', 'test-server', 'server', 'Production', 'pending_enrollment') RETURNING id",
    )
    .bind(tenant_b)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    let finding_id: Uuid = sqlx::query_scalar(
        "INSERT INTO findings (tenant_id, asset_id, title, base_cvss, source_severity, exposure, contextual_risk_score, severity, fingerprint)
         VALUES ($1, $2, 'Test finding', 9.5, 'critical', 'internal_only', 9.5, 'critical', 'test-finding') RETURNING id",
    )
    .bind(tenant_b)
    .bind(asset_id)
    .fetch_one(&mut *tx)
    .await
    .unwrap();

    // Change fixture context within one rollback-only transaction.
    sqlx::query("SELECT set_config($1, $2, true)")
        .bind(RLS_TENANT_SETTING_KEY)
        .bind(tenant_a.to_string())
        .execute(&mut *tx)
        .await
        .unwrap();
    insert_tenant(&mut tx, tenant_a).await;
    for (id, statements) in [
        (
            asset_id,
            [
                "SELECT id FROM assets WHERE id = $1",
                "UPDATE assets SET name = 'Changed' WHERE id = $1 RETURNING id",
                "DELETE FROM assets WHERE id = $1 RETURNING id",
            ],
        ),
        (
            finding_id,
            [
                "SELECT id FROM findings WHERE id = $1",
                "UPDATE findings SET status = 'resolved' WHERE id = $1 RETURNING id",
                "DELETE FROM findings WHERE id = $1 RETURNING id",
            ],
        ),
    ] {
        for statement in statements {
            assert!(sqlx::query_scalar::<_, Uuid>(statement)
                .bind(id)
                .fetch_optional(&mut *tx)
                .await
                .unwrap()
                .is_none());
        }
    }
    tx.rollback().await.unwrap();

    let tenant_context: Option<Uuid> = sqlx::query_scalar("SELECT app_current_tenant_id()")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(tenant_context, None);
}

#[tokio::test]
#[ignore = "requires migrated PostgreSQL and KAWALOPS_TEST_DATABASE_URL"]
async fn audit_logs_can_be_appended_and_read_but_cannot_be_mutated() {
    let pool = app_pool().await;
    let tenant_id = Uuid::new_v4();
    let mut tx = begin_tenant_rls_transaction(&pool, tenant_id)
        .await
        .unwrap();
    insert_tenant(&mut tx, tenant_id).await;
    let log_id: Uuid = sqlx::query_scalar(
        "INSERT INTO audit_logs (tenant_id, action) VALUES ($1, 'test.audit') RETURNING id",
    )
    .bind(tenant_id)
    .fetch_one(&mut *tx)
    .await
    .unwrap();

    for statement in [
        "UPDATE audit_logs SET action = 'changed'",
        "DELETE FROM audit_logs",
        "TRUNCATE audit_logs",
    ] {
        let mut savepoint = tx.begin().await.unwrap();
        let error = sqlx::query(statement)
            .execute(&mut *savepoint)
            .await
            .unwrap_err();
        assert_eq!(
            error.as_database_error().unwrap().code().as_deref(),
            Some("42501")
        );
        savepoint.rollback().await.unwrap();
    }

    let action: String = sqlx::query_scalar("SELECT action FROM audit_logs WHERE id = $1")
        .bind(log_id)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(action, "test.audit");
    tx.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires migrated PostgreSQL and KAWALOPS_TEST_DATABASE_URL"]
async fn critical_production_finding_queues_email_and_slack_with_retry() {
    use kawalops_backend::app::{
        jobs::notification_worker::NotificationWorker,
        models::finding::{record, NewFinding},
        services::{
            finding_risk::{Exposure, Severity},
            mfa_service::MfaService,
            notification_service::{NotificationSender, NotificationService},
        },
    };
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct Sender(Arc<Mutex<Vec<String>>>);

    #[axum::async_trait]
    impl NotificationSender for Sender {
        async fn send_email(
            &self,
            to: &str,
            _subject: &str,
            body: &str,
        ) -> Result<(), &'static str> {
            assert_eq!(to, "alerts@example.test");
            assert!(body.contains("Critical finding in Production"));
            let mut calls = self.0.lock().unwrap();
            let first = !calls.iter().any(|call| call == "email");
            calls.push("email".to_owned());
            if first {
                return Err("temporary unavailable");
            }
            Ok(())
        }
        async fn send_slack(&self, webhook: &str, text: &str) -> Result<(), &'static str> {
            assert!(NotificationService::valid_slack_webhook(webhook));
            assert!(text.contains("Critical finding in Production"));
            self.0.lock().unwrap().push("slack".to_owned());
            Ok(())
        }
    }

    let pool = app_pool().await;
    let tenant = Uuid::new_v4();
    let channel = Uuid::new_v4();
    let mfa = MfaService::new(&[21; 32]);
    let context = NotificationService::slack_context(tenant, channel);
    let encrypted = mfa
        .encrypt(
            b"https://hooks.slack.com/services/T001/B001/fixture",
            context.as_bytes(),
        )
        .unwrap();
    let mut tx = begin_tenant_rls_transaction(&pool, tenant).await.unwrap();
    insert_tenant(&mut tx, tenant).await;
    sqlx::query("INSERT INTO users (email, password_hash, tenant_locators) VALUES ($1, 'fixture', ARRAY[$2])")
        .bind(format!("alerts-{tenant}@example.test")).bind(tenant).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO notification_channels (tenant_id, channel_type, email_address) VALUES ($1, 'email', 'alerts@example.test')")
        .bind(tenant).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO notification_channels (tenant_id, id, channel_type, slack_webhook_encrypted) VALUES ($1, $2, 'slack', $3)")
        .bind(tenant).bind(channel).bind(encrypted).execute(&mut *tx).await.unwrap();
    let asset: Uuid = sqlx::query_scalar("INSERT INTO assets (tenant_id, name, identifier, asset_type, environment, status) VALUES ($1, 'Test', 'test', 'server', 'Production', 'active') RETURNING id")
        .bind(tenant).fetch_one(&mut *tx).await.unwrap();
    let finding = || NewFinding {
        title: "Critical test",
        fingerprint: "test",
        base_cvss: Some(7.0),
        source_severity: Severity::High,
        exposure: Exposure::PublicAndActiveConfirmed,
    };
    assert!(record(&mut tx, asset, finding()).await.unwrap().is_some());
    assert!(record(&mut tx, asset, finding()).await.unwrap().is_none());
    let jobs: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM jobs WHERE queue_name = 'notification' AND status = 'pending'",
    )
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(jobs, 2);
    tx.commit().await.unwrap();

    let sender = Sender::default();
    let mut worker = NotificationWorker::new(pool.clone(), mfa, sender.clone());
    for _ in 0..30 {
        worker.tick().await.unwrap();
        if sender.0.lock().unwrap().len() == 2 {
            break;
        }
    }
    let mut tx = begin_tenant_rls_transaction(&pool, tenant).await.unwrap();
    let pending: Option<(String, i32, bool)> = sqlx::query_as("SELECT status, attempts, available_at > now() FROM jobs WHERE queue_name = 'notification' AND status = 'pending'")
        .fetch_optional(&mut *tx).await.unwrap();
    assert_eq!(pending, Some(("pending".to_owned(), 1, true)));
    sqlx::query("UPDATE jobs SET available_at = now() WHERE queue_name = 'notification' AND status = 'pending'")
        .execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    for _ in 0..30 {
        worker.tick().await.unwrap();
        if sender.0.lock().unwrap().len() == 3 {
            break;
        }
    }
    let mut tx = begin_tenant_rls_transaction(&pool, tenant).await.unwrap();
    let complete: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM jobs WHERE queue_name = 'notification' AND status = 'completed'",
    )
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(complete, 2);
    let calls = sender.0.lock().unwrap();
    assert_eq!(calls.iter().filter(|call| *call == "email").count(), 2);
    assert_eq!(calls.iter().filter(|call| *call == "slack").count(), 1);
}
