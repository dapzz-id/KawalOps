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
async fn agent_credentials_are_tenant_scoped_and_revoked_by_asset_hook() {
    use kawalops_backend::app::{jobs::agent_heartbeat_job, services::agent_mtls_service};

    let pool = app_pool().await;
    let tenant_id = Uuid::new_v4();
    let mut tx = begin_tenant_rls_transaction(&pool, tenant_id)
        .await
        .unwrap();
    insert_tenant(&mut tx, tenant_id).await;
    let asset_id: Uuid = sqlx::query_scalar(
        "INSERT INTO assets (tenant_id, name, identifier, asset_type, environment, status)
         VALUES ($1, 'Agent fixture', 'test', 'server', 'QA', 'pending_enrollment') RETURNING id",
    )
    .bind(tenant_id)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    let token = agent_mtls_service::issue_enrollment_token(&mut tx, asset_id)
        .await
        .unwrap()
        .unwrap();
    let ttl: bool = sqlx::query_scalar(
        "SELECT expires_at = now() + interval '15 minutes'
         FROM agent_enrollment_tokens WHERE token_hash = digest($1::text, 'sha256')",
    )
    .bind(&token)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert!(ttl);
    assert_eq!(
        agent_mtls_service::consume_enrollment_token(&mut tx, &token)
            .await
            .unwrap(),
        Some(asset_id)
    );
    assert_eq!(
        agent_mtls_service::consume_enrollment_token(&mut tx, &token)
            .await
            .unwrap(),
        None
    );
    let agent_id: Uuid = sqlx::query_scalar(
        "INSERT INTO server_agents (tenant_id, asset_id) VALUES ($1, $2) RETURNING id",
    )
    .bind(tenant_id)
    .bind(asset_id)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO agent_certificates (tenant_id, agent_id, fingerprint, expires_at)
         VALUES ($1, $2, $3, now() + interval '1 day')",
    )
    .bind(tenant_id)
    .bind(agent_id)
    .bind([42_u8; 32].as_slice())
    .execute(&mut *tx)
    .await
    .unwrap();

    assert!(
        agent_mtls_service::accept_certificate(&mut tx, agent_id, &[42; 32])
            .await
            .unwrap()
    );
    sqlx::query("UPDATE assets SET status = 'active' WHERE id = $1")
        .bind(asset_id)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO notification_channels (tenant_id, channel_type, email_address)
         VALUES ($1, 'email', 'heartbeat@example.test')",
    )
    .bind(tenant_id)
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE server_agents SET heartbeat_interval_seconds = 30,
         last_heartbeat_at = now() - interval '89 seconds' WHERE id = $1",
    )
    .bind(agent_id)
    .execute(&mut *tx)
    .await
    .unwrap();
    assert_eq!(agent_heartbeat_job::mark_offline(&mut tx).await.unwrap(), 0);
    sqlx::query(
        "UPDATE server_agents SET last_heartbeat_at = now() - interval '90 seconds' WHERE id = $1",
    )
    .bind(agent_id)
    .execute(&mut *tx)
    .await
    .unwrap();
    assert_eq!(agent_heartbeat_job::mark_offline(&mut tx).await.unwrap(), 1);
    assert_eq!(agent_heartbeat_job::mark_offline(&mut tx).await.unwrap(), 0);
    let alerts: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM jobs WHERE job_type = 'asset.server_offline' AND payload->>'asset_id' = $1",
    ).bind(asset_id.to_string()).fetch_one(&mut *tx).await.unwrap();
    assert_eq!(alerts, 1);
    sqlx::query(
        "INSERT INTO agent_enrollment_tokens (tenant_id, asset_id, token_hash, expires_at)
         VALUES ($1, $2, digest('test token', 'sha256'), now() + interval '1 hour')",
    )
    .bind(tenant_id)
    .bind(asset_id)
    .execute(&mut *tx)
    .await
    .unwrap();

    for scope in [Uuid::new_v4(), tenant_id] {
        sqlx::query("SELECT set_config($1, $2, true)")
            .bind(RLS_TENANT_SETTING_KEY)
            .bind(scope.to_string())
            .execute(&mut *tx)
            .await
            .unwrap();
        kawalops_backend::app::services::asset_credential_revoker::revoke(&mut tx, asset_id)
            .await
            .unwrap();
        for statement in [
            "SELECT revoked_at IS NOT NULL FROM server_agents WHERE id = $1",
            "SELECT revoked_at IS NOT NULL FROM agent_certificates WHERE agent_id = $1",
        ] {
            let result: Option<bool> = sqlx::query_scalar(statement)
                .bind(agent_id)
                .fetch_optional(&mut *tx)
                .await
                .unwrap();
            assert_eq!(result, (scope == tenant_id).then_some(true));
        }
        let token_revoked: Option<bool> = sqlx::query_scalar(
            "SELECT revoked_at IS NOT NULL FROM agent_enrollment_tokens
             WHERE asset_id = $1 AND consumed_at IS NULL",
        )
        .bind(asset_id)
        .fetch_optional(&mut *tx)
        .await
        .unwrap();
        assert_eq!(token_revoked, (scope == tenant_id).then_some(true));
        assert!(
            !agent_mtls_service::accept_certificate(&mut tx, agent_id, &[42; 32])
                .await
                .unwrap()
        );
    }
    tx.rollback().await.unwrap();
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

#[tokio::test]
#[ignore = "requires migrated PostgreSQL and KAWALOPS_TEST_DATABASE_URL"]
async fn streaming_cve_sync_and_matcher_deduplicate_adjust_context_and_autoresolve() {
    use kawalops_backend::app::{
        jobs::cve_sync_job,
        services::cve_matcher_service::CveMatcherService,
    };
    use serde_json::json;

    let pool = app_pool().await;
    let tenant_a = Uuid::new_v4();
    let tenant_b = Uuid::new_v4();

    let mut tx_a = begin_tenant_rls_transaction(&pool, tenant_a).await.unwrap();
    insert_tenant(&mut tx_a, tenant_a).await;
    let user_a = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users (id, email, password_hash, tenant_locators) VALUES ($1, $2, 'fixture', ARRAY[$3])",
    )
    .bind(user_a)
    .bind(format!("cve-{tenant_a}@example.test"))
    .bind(tenant_a)
    .execute(&mut *tx_a)
    .await
    .unwrap();
    let asset_a: Uuid = sqlx::query_scalar(
        "INSERT INTO assets (tenant_id, name, identifier, asset_type, environment, status)
         VALUES ($1, 'Prod Web 01', 'prod-web-01', 'server', 'Production', 'active') RETURNING id",
    )
    .bind(tenant_a)
    .fetch_one(&mut *tx_a)
    .await
    .unwrap();
    let agent_a: Uuid = sqlx::query_scalar(
        "INSERT INTO server_agents (tenant_id, asset_id) VALUES ($1, $2) RETURNING id",
    )
    .bind(tenant_a)
    .bind(asset_a)
    .fetch_one(&mut *tx_a)
    .await
    .unwrap();

    let initial_packages = json!([
        {
            "key": {"ecosystem": "deb", "name": "openssh-server", "architecture": "amd64"},
            "version": "1:9.6p1-3ubuntu13.3",
            "active": true
        },
        {
            "key": {"ecosystem": "runtime", "name": "openssl", "architecture": "x86_64"},
            "version": "3.0.13",
            "active": false
        }
    ]);
    sqlx::query(
        "INSERT INTO sbom_snapshots (tenant_id, agent_id, inventory_hash, packages)
         VALUES ($1, $2, decode(repeat('11', 32), 'hex'), $3)",
    )
    .bind(tenant_a)
    .bind(agent_a)
    .bind(&initial_packages)
    .execute(&mut *tx_a)
    .await
    .unwrap();
    tx_a.commit().await.unwrap();

    // Separate tenant B to confirm RLS isolation of SBOM & findings
    let mut tx_b = begin_tenant_rls_transaction(&pool, tenant_b).await.unwrap();
    insert_tenant(&mut tx_b, tenant_b).await;
    tx_b.commit().await.unwrap();

    // 1. Stream OSV JSON array feed (USN-6859-1 aliased to CVE-2024-6387)
    let osv_feed = br#"[
        {
            "id": "USN-6859-1",
            "aliases": ["CVE-2024-6387"],
            "summary": "OpenSSH regreSSHion RCE",
            "database_specific": {"cvss_score": 8.1, "severity": "HIGH"},
            "affected": [{
                "package": {"ecosystem": "Ubuntu:24.04", "name": "openssh-server"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:9.6p1-3ubuntu13.4"}]}]
            }]
        }
    ]"#;
    let osv_summary = cve_sync_job::sync_advisory_stream(
        &pool,
        "osv",
        tokio::io::BufReader::new(&osv_feed[..]),
    )
    .await
    .unwrap();
    assert_eq!(osv_summary.rows_upserted, 1);
    assert!(osv_summary.queued_agents >= 1);

    // 2. Stream NVD 2.0 feed containing duplicate CVE-2024-6387 + CVE-2024-5535 on openssl
    let nvd_feed = br#"{"format":"NVD_CVE","vulnerabilities":[
        {"cve":{
            "id":"CVE-2024-6387",
            "descriptions":[{"lang":"en","value":"OpenSSH unauthenticated RCE"}],
            "metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":8.1,"baseSeverity":"HIGH"}}]},
            "configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:openbsd:openssh-server:*:*:*:*:*:*:*:*","versionStartIncluding":"1:8.5p1","versionEndExcluding":"1:9.6p1-3ubuntu13.4"}]}]}]
        }},
        {"cve":{
            "id":"CVE-2024-5535",
            "descriptions":[{"lang":"en","value":"OpenSSL SSL_select_next_proto overread"}],
            "metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":7.5,"baseSeverity":"HIGH"}}]},
            "configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionStartIncluding":"3.0.0","versionEndExcluding":"3.0.15"}]}]}]
        }}
    ]}"#;
    let nvd_summary = cve_sync_job::sync_advisory_stream(
        &pool,
        "nvd",
        tokio::io::BufReader::new(&nvd_feed[..]),
    )
    .await
    .unwrap();
    assert_eq!(nvd_summary.rows_upserted, 2);

    // 3. Process queued `cve.match_agent` job for tenant A via RLS worker
    let processed = cve_sync_job::tick_one_tenant_cve_jobs(&pool, tenant_a)
        .await
        .unwrap();
    assert_eq!(processed, 1);

    let mut tx_a = begin_tenant_rls_transaction(&pool, tenant_a).await.unwrap();
    let rows: Vec<(String, String, String, f64, chrono::DateTime<chrono::Utc>)> = sqlx::query_as(
        "SELECT fingerprint, status, exposure, contextual_risk_score::float8, last_seen_at
         FROM findings WHERE asset_id = $1 ORDER BY fingerprint",
    )
    .bind(asset_a)
    .fetch_all(&mut *tx_a)
    .await
    .unwrap();
    assert_eq!(rows.len(), 2, "CVE-2024-6387 must be deduplicated across OSV/NVD");
    assert_eq!(rows[0].0, "cve:CVE-2024-5535:runtime:openssl");
    assert_eq!(rows[0].2, "inactive_package_confirmed");
    assert!((rows[0].3 - 7.0).abs() < 1e-6); // 7.5 + 1.0 (Production) - 1.5 (Inactive) = 7.0
    assert_eq!(rows[1].0, "cve:CVE-2024-6387:deb:openssh-server");
    assert_eq!(rows[1].2, "internal_only");
    assert!((rows[1].3 - 9.1).abs() < 1e-6); // 8.1 + 1.0 (Production) = 9.1 (Critical)
    let first_seen = rows[1].4;

    // 4. Re-running matcher updates `last_seen_at` without creating duplicates
    tokio::time::sleep(std::time::Duration::from_millis(15)).await;
    let rerun = CveMatcherService::match_agent(&mut tx_a, agent_a)
        .await
        .unwrap();
    assert_eq!(rerun.created_count, 0);
    assert_eq!(rerun.updated_count, 2);
    let (total_findings, seen_after): (i64, chrono::DateTime<chrono::Utc>) = sqlx::query_as(
        "SELECT count(*), max(last_seen_at) FROM findings WHERE asset_id = $1 AND fingerprint = 'cve:CVE-2024-6387:deb:openssh-server'",
    )
    .bind(asset_a)
    .fetch_one(&mut *tx_a)
    .await
    .unwrap();
    assert_eq!(total_findings, 1);
    assert!(seen_after > first_seen);

    // 5. Flip openssl active=true & patch openssh-server -> score raises for openssl & openssh auto-resolves
    let updated_packages = json!([
        {
            "key": {"ecosystem": "deb", "name": "openssh-server", "architecture": "amd64"},
            "version": "1:9.6p1-3ubuntu13.4",
            "active": true
        },
        {
            "key": {"ecosystem": "runtime", "name": "openssl", "architecture": "x86_64"},
            "version": "3.0.13",
            "active": true
        }
    ]);
    sqlx::query(
        "UPDATE sbom_snapshots SET inventory_hash = decode(repeat('22', 32), 'hex'), packages = $2, updated_at = now()
         WHERE agent_id = $1",
    )
    .bind(agent_a)
    .bind(&updated_packages)
    .execute(&mut *tx_a)
    .await
    .unwrap();

    let patched_summary = CveMatcherService::match_agent(&mut tx_a, agent_a)
        .await
        .unwrap();
    assert_eq!(patched_summary.auto_resolved_count, 1);
    assert_eq!(patched_summary.asset_posture_score, 92); // 100 - 8 (1 High) = 92

    let openssh_status: String = sqlx::query_scalar(
        "SELECT status FROM findings WHERE asset_id = $1 AND fingerprint = 'cve:CVE-2024-6387:deb:openssh-server'",
    )
    .bind(asset_a)
    .fetch_one(&mut *tx_a)
    .await
    .unwrap();
    assert_eq!(openssh_status, "resolved");

    let (openssl_exposure, openssl_score): (String, f64) = sqlx::query_as(
        "SELECT exposure, contextual_risk_score::float8 FROM findings WHERE asset_id = $1 AND fingerprint = 'cve:CVE-2024-5535:runtime:openssl'",
    )
    .bind(asset_a)
    .fetch_one(&mut *tx_a)
    .await
    .unwrap();
    assert_eq!(openssl_exposure, "internal_only");
    assert!((openssl_score - 8.5).abs() < 1e-6); // 7.5 + 1.0 (Production) + 0.0 (InternalOnly) = 8.5

    let auto_resolve_audit: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_logs WHERE action = 'finding.status_changed' AND details->>'reason' = 'package_patched_or_removed'",
    )
    .fetch_one(&mut *tx_a)
    .await
    .unwrap();
    assert_eq!(auto_resolve_audit, 1);
    tx_a.commit().await.unwrap();

    // 6. Confirm Tenant B sees 0 rows from Tenant A under RLS
    let mut tx_b = begin_tenant_rls_transaction(&pool, tenant_b).await.unwrap();
    let leaked_findings: i64 = sqlx::query_scalar("SELECT count(*) FROM findings WHERE asset_id = $1")
        .bind(asset_a)
        .fetch_one(&mut *tx_b)
        .await
        .unwrap();
    assert_eq!(leaked_findings, 0);
    let leaked_sbom: i64 = sqlx::query_scalar("SELECT count(*) FROM sbom_snapshots WHERE agent_id = $1")
        .bind(agent_a)
        .fetch_one(&mut *tx_b)
        .await
        .unwrap();
    assert_eq!(leaked_sbom, 0);
    tx_b.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires migrated PostgreSQL and KAWALOPS_TEST_DATABASE_URL"]
async fn billing_tables_enforce_tenant_rls_and_agent_enrollment_quota() {
    use axum::http::StatusCode;
    use kawalops_backend::app::services::subscription_quota_guard::SubscriptionQuotaGuard;

    let pool = app_pool().await;
    let tenant_a = Uuid::new_v4();
    let tenant_b = Uuid::new_v4();
    let user_a = Uuid::new_v4();
    let invoice_a = Uuid::new_v4();

    let mut tx_a = begin_tenant_rls_transaction(&pool, tenant_a).await.unwrap();
    insert_tenant(&mut tx_a, tenant_a).await;
    sqlx::query(
        "INSERT INTO tenant_subscriptions (tenant_id, plan_code, status, billing_cycle, current_period_start, current_period_end)
         VALUES ($1, 'lite', 'active', 'monthly', now(), now() + interval '1 month')",
    )
    .bind(tenant_a)
    .execute(&mut *tx_a)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO billing_invoices (
            tenant_id, id, reference, plan_code, billing_cycle, channel_code,
            fee_mode, fee_percent_ppm, fee_flat_idr, subtotal_amount_idr,
            admin_fee_amount_idr, total_payable_amount_idr, status, created_by_user_id, expires_at
         ) VALUES (
            $1, $2, $3, 'lite', 'monthly', 'QRIS',
            'gross_up', 70000, 0, 150000,
            1058, 151058, 'pending', $4, now() + interval '1 hour'
         )",
    )
    .bind(tenant_a)
    .bind(invoice_a)
    .bind(format!("KWL-RLS-{}", invoice_a.simple()))
    .bind(user_a)
    .execute(&mut *tx_a)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO webhook_events (provider, idempotency_key, tenant_id, invoice_id, event_status, processing_status, received_amount_idr)
         VALUES ('belibayar', $1, $2, $3, 'PENDING', 'ignored_non_paid', 151058)",
    )
    .bind(format!("evt-rls-{}", invoice_a.simple()))
    .bind(tenant_a)
    .bind(invoice_a)
    .execute(&mut *tx_a)
    .await
    .unwrap();
    SubscriptionQuotaGuard::enforce_and_consume_ai_query(&mut tx_a, tenant_a)
        .await
        .unwrap();

    // Enroll 2 active agents on Lite (`max_server_agents = 2`), verify 3rd is blocked with 402 Payment Required
    for idx in 1..=2 {
        let asset_id: Uuid = sqlx::query_scalar(
            "INSERT INTO assets (tenant_id, name, identifier, asset_type, environment, status)
             VALUES ($1, $2, $2, 'server', 'Production', 'active') RETURNING id",
        )
        .bind(tenant_a)
        .bind(format!("lite-srv-{idx}"))
        .fetch_one(&mut *tx_a)
        .await
        .unwrap();
        SubscriptionQuotaGuard::enforce_active_agent_enrollment_quota(&mut tx_a, tenant_a)
            .await
            .unwrap();
        sqlx::query("INSERT INTO server_agents (tenant_id, asset_id) VALUES ($1, $2)")
            .bind(tenant_a)
            .bind(asset_id)
            .execute(&mut *tx_a)
            .await
            .unwrap();
    }
    let blocked = SubscriptionQuotaGuard::enforce_active_agent_enrollment_quota(&mut tx_a, tenant_a)
        .await
        .unwrap_err();
    assert_eq!(blocked.0, StatusCode::PAYMENT_REQUIRED);
    tx_a.commit().await.unwrap();

    // Tenant B must observe 0 rows across all tenant-scoped billing tables under FORCE ROW LEVEL SECURITY
    let mut tx_b = begin_tenant_rls_transaction(&pool, tenant_b).await.unwrap();
    insert_tenant(&mut tx_b, tenant_b).await;
    let inv_cnt: i64 = sqlx::query_scalar("SELECT count(*) FROM billing_invoices WHERE id = $1")
        .bind(invoice_a)
        .fetch_one(&mut *tx_b)
        .await
        .unwrap();
    let sub_cnt: i64 =
        sqlx::query_scalar("SELECT count(*) FROM tenant_subscriptions WHERE tenant_id = $1")
            .bind(tenant_a)
            .fetch_one(&mut *tx_b)
            .await
            .unwrap();
    let wh_cnt: i64 =
        sqlx::query_scalar("SELECT count(*) FROM webhook_events WHERE invoice_id = $1")
            .bind(invoice_a)
            .fetch_one(&mut *tx_b)
            .await
            .unwrap();
    let usage_cnt: i64 =
        sqlx::query_scalar("SELECT count(*) FROM tenant_usage_counters WHERE tenant_id = $1")
            .bind(tenant_a)
            .fetch_one(&mut *tx_b)
            .await
            .unwrap();
    assert_eq!((inv_cnt, sub_cnt, wh_cnt, usage_cnt), (0, 0, 0, 0));

    // Also confirm `tenant_ai_usage_logs` strictly isolates Copilot usage & guidance under RLS
    tx_b.rollback().await.unwrap();
    let mut tx_a2 = begin_tenant_rls_transaction(&pool, tenant_a).await.unwrap();
    let asset_a_id: Uuid = sqlx::query_scalar("SELECT id FROM assets LIMIT 1")
        .fetch_one(&mut *tx_a2)
        .await
        .unwrap();
    let finding_a_id: Uuid = sqlx::query_scalar(
        "INSERT INTO findings (tenant_id, asset_id, title, source_severity, exposure, contextual_risk_score, severity, fingerprint)
         VALUES ($1, $2, 'RLS AI test', 'high', 'internal_only', 7.5, 'high', 'cis:ssh-permit-root-login') RETURNING id",
    )
    .bind(tenant_a)
    .bind(asset_a_id)
    .fetch_one(&mut *tx_a2)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO tenant_ai_usage_logs (
            tenant_id, finding_id, requested_by_user_id, locale, cache_key,
            cache_hit, quota_charged, period_month, provider, model_name, guidance
         ) VALUES (
            $1, $2, $3, 'id', 'rls-cache-key',
            false, true, date_trunc('month', now())::date, 'gemini', 'gemini-2.5-flash', '{\"summary\":\"test\"}'::jsonb
         )",
    )
    .bind(tenant_a)
    .bind(finding_a_id)
    .bind(user_a)
    .execute(&mut *tx_a2)
    .await
    .unwrap();
    tx_a2.commit().await.unwrap();

    let mut tx_b2 = begin_tenant_rls_transaction(&pool, tenant_b).await.unwrap();
    let leaked_ai_logs: i64 =
        sqlx::query_scalar("SELECT count(*) FROM tenant_ai_usage_logs WHERE finding_id = $1")
            .bind(finding_a_id)
            .fetch_one(&mut *tx_b2)
            .await
            .unwrap();
    assert_eq!(leaked_ai_logs, 0);
    tx_b2.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires migrated PostgreSQL and KAWALOPS_TEST_DATABASE_URL"]
async fn mobile_devices_fcm_triggers_severity_grouping_and_auto_revoke() {
    use kawalops_backend::app::{
        jobs::notification_worker::NotificationWorker,
        models::finding::{record, NewFinding},
        services::{
            fcm_service::MockFcmClient,
            finding_risk::{Exposure, Severity},
            mfa_service::MfaService,
            notification_service::NotificationSender,
        },
    };
    use std::sync::Arc;

    #[derive(Clone, Default)]
    struct NoopSender;

    #[axum::async_trait]
    impl NotificationSender for NoopSender {
        async fn send_email(&self, _: &str, _: &str, _: &str) -> Result<(), &'static str> {
            Ok(())
        }
        async fn send_slack(&self, _: &str, _: &str) -> Result<(), &'static str> {
            Ok(())
        }
    }

    let pool = app_pool().await;
    let tenant = Uuid::new_v4();
    let other_tenant = Uuid::new_v4();
    let user_id = Uuid::new_v4();
    let live_token = format!("fcm-live-{tenant}");
    let stale_token = format!("fcm-stale-{tenant}");

    let mut tx = begin_tenant_rls_transaction(&pool, tenant).await.unwrap();
    insert_tenant(&mut tx, tenant).await;
    sqlx::query("INSERT INTO users (id, email, password_hash, tenant_locators) VALUES ($1, $2, 'fixture', ARRAY[$3])")
        .bind(user_id)
        .bind(format!("fcm-{tenant}@example.test"))
        .bind(tenant)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO tenant_memberships (tenant_id, user_id, role, status) VALUES ($1, $2, 'owner', 'active')")
        .bind(tenant)
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO mobile_devices (tenant_id, user_id, device_token, platform, device_name)
         VALUES ($1, $2, $3, 'android', 'Pixel 9'), ($1, $2, $4, 'android', 'Old Phone')",
    )
    .bind(tenant)
    .bind(user_id)
    .bind(&live_token)
    .bind(&stale_token)
    .execute(&mut *tx)
    .await
    .unwrap();

    let asset_id: Uuid = sqlx::query_scalar(
        "INSERT INTO assets (tenant_id, name, identifier, asset_type, environment, status)
         VALUES ($1, 'Prod App 01', '10.10.0.1', 'server', 'Production', 'active') RETURNING id",
    )
    .bind(tenant)
    .fetch_one(&mut *tx)
    .await
    .unwrap();

    // 1. CPU/RAM resource spike >= 95% enqueues critical `server.resource_spike` FCM job
    sqlx::query(
        "INSERT INTO server_metrics (tenant_id, server_id, recorded_at, cpu_usage_pct, ram_usage_pct, disk_usage_pct, services_healthy)
         VALUES ($1, $2, now(), 97.4, 82.0, 50.0, true)",
    )
    .bind(tenant)
    .bind(asset_id)
    .execute(&mut *tx)
    .await
    .unwrap();

    // 2. Server transition active -> offline enqueues `asset.server_offline` FCM job
    sqlx::query("UPDATE assets SET status = 'offline' WHERE id = $1")
        .bind(asset_id)
        .execute(&mut *tx)
        .await
        .unwrap();

    // 3. New critical finding on Production enqueues `finding.critical` FCM job
    record(
        &mut tx,
        asset_id,
        NewFinding {
            title: "CVE-2025-1111 OpenSSL Critical",
            fingerprint: "cve:CVE-2025-1111:deb:openssl",
            base_cvss: Some(9.8),
            source_severity: Severity::Critical,
            exposure: Exposure::PublicAndActiveConfirmed,
        },
    )
    .await
    .unwrap();

    let fcm_jobs: i64 =
        sqlx::query_scalar("SELECT count(*) FROM jobs WHERE queue_name = 'fcm' AND status = 'pending'")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(fcm_jobs, 3);
    tx.commit().await.unwrap();

    // Verify RLS isolation on `mobile_devices`
    let mut tx_other = begin_tenant_rls_transaction(&pool, other_tenant).await.unwrap();
    insert_tenant(&mut tx_other, other_tenant).await;
    let leaked_devices: i64 = sqlx::query_scalar("SELECT count(*) FROM mobile_devices")
        .fetch_one(&mut *tx_other)
        .await
        .unwrap();
    assert_eq!(leaked_devices, 0);
    tx_other.rollback().await.unwrap();

    // Drain all FCM jobs through NotificationWorker with MockFcmClient (`stale_token` simulates UNREGISTERED)
    let mock_fcm = Arc::new(MockFcmClient::with_invalid_token(&stale_token));
    let mut worker = NotificationWorker::new(pool.clone(), MfaService::new(&[22; 32]), NoopSender)
        .with_fcm_client(mock_fcm.clone());

    for _ in 0..100 {
        worker.tick().await.unwrap();
        let sent_len = mock_fcm.sent.lock().unwrap().len();
        if sent_len >= 3 {
            break;
        }
    }

    let sent_msgs = mock_fcm.sent.lock().unwrap().clone();
    assert_eq!(sent_msgs.len(), 3);
    assert!(sent_msgs.iter().all(|m| m.device_token == live_token));
    assert!(sent_msgs.iter().any(|m| m.job_type == "server.resource_spike" && m.severity == "critical"));
    assert!(sent_msgs.iter().any(|m| m.job_type == "asset.server_offline" && m.severity == "critical"));
    assert!(sent_msgs.iter().any(|m| m.job_type == "finding.critical" && m.severity == "critical"));

    // Verify `stale_token` was automatically revoked on UNREGISTERED response
    let mut tx_chk = begin_tenant_rls_transaction(&pool, tenant).await.unwrap();
    let (live_revoked, stale_revoked): (bool, bool) = sqlx::query_as(
        "SELECT
            (SELECT revoked_at IS NOT NULL FROM mobile_devices WHERE device_token = $1),
            (SELECT revoked_at IS NOT NULL FROM mobile_devices WHERE device_token = $2)",
    )
    .bind(&live_token)
    .bind(&stale_token)
    .fetch_one(&mut *tx_chk)
    .await
    .unwrap();
    assert!(!live_revoked);
    assert!(stale_revoked);
    tx_chk.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires migrated PostgreSQL and KAWALOPS_TEST_DATABASE_URL"]
async fn external_scanner_rls_priority_concurrency_and_correlation_engine() {
    use kawalops_backend::app::{
        jobs::worker::JobQueueWorker,
        models::job::JobQueueKind,
        services::{
            correlation_engine_service::CorrelationEngineService,
            external_scanner_service::ExternalFindingCandidate,
            finding_risk::Severity,
        },
    };
    use serde_json::json;

    let pool = app_pool().await;
    let tenant_a = Uuid::new_v4();
    let tenant_b = Uuid::new_v4();

    let mut tx_b = begin_tenant_rls_transaction(&pool, tenant_b).await.unwrap();
    insert_tenant(&mut tx_b, tenant_b).await;
    tx_b.commit().await.unwrap();

    let mut tx = begin_tenant_rls_transaction(&pool, tenant_a).await.unwrap();
    insert_tenant(&mut tx, tenant_a).await;

    let server_asset_id: Uuid = sqlx::query_scalar(
        "INSERT INTO assets (tenant_id, name, identifier, asset_type, environment, status)
         VALUES ($1, 'Prod Edge Node', 'edge.example.id', 'server', 'Production', 'active')
         RETURNING id",
    )
    .bind(tenant_a)
    .fetch_one(&mut *tx)
    .await
    .unwrap();

    let agent_id: Uuid = sqlx::query_scalar(
        "INSERT INTO server_agents (tenant_id, asset_id) VALUES ($1, $2) RETURNING id",
    )
    .bind(tenant_a)
    .bind(server_asset_id)
    .fetch_one(&mut *tx)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO sbom_snapshots (tenant_id, agent_id, inventory_hash, packages)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(tenant_a)
    .bind(agent_id)
    .bind([7_u8; 32].as_slice())
    .bind(json!([
        { "key": { "ecosystem": "deb", "name": "nginx" }, "version": "1.24.0", "active": true },
        { "key": { "ecosystem": "deb", "name": "redis-server" }, "version": "7.0.0", "active": false }
    ]))
    .execute(&mut *tx)
    .await
    .unwrap();

    let domain_asset_id: Uuid = sqlx::query_scalar(
        "INSERT INTO assets (tenant_id, name, identifier, asset_type, environment, verification_status)
         VALUES ($1, 'Edge Domain', 'https://edge.example.id', 'domain', 'Production', 'verified')
         RETURNING id",
    )
    .bind(tenant_a)
    .fetch_one(&mut *tx)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO asset_verifications
            (tenant_id, asset_id, method, challenge_token, dns_record_name, http_probe_path, status, expires_at, verified_at)
         VALUES ($1, $2, 'dns_txt', 'tok-a', '_kawalops-verify.edge.example.id', 'https://edge.example.id/.well-known/kawalops-verify.txt', 'verified', now() + interval '1 day', now())",
    )
    .bind(tenant_a)
    .bind(domain_asset_id)
    .execute(&mut *tx)
    .await
    .unwrap();

    let schema_id: Uuid = sqlx::query_scalar(
        "INSERT INTO api_scan_schemas
            (tenant_id, asset_id, schema_type, object_key, file_size_bytes, sha256_digest)
         VALUES ($1, $2, 'openapi', $3, 128, $4)
         RETURNING id",
    )
    .bind(tenant_a)
    .bind(domain_asset_id)
    .bind(format!("{tenant_a}/schemas/openapi.json"))
    .bind("a".repeat(64))
    .fetch_one(&mut *tx)
    .await
    .unwrap();

    let run_id: Uuid = sqlx::query_scalar(
        "INSERT INTO external_scan_runs
            (tenant_id, asset_id, schema_id, trigger_mode, scan_scope, stage, status, tier_priority)
         VALUES ($1, $2, $3, 'on_demand', 'full', 'queued', 'pending', 80)
         RETURNING id",
    )
    .bind(tenant_a)
    .bind(domain_asset_id)
    .bind(schema_id)
    .fetch_one(&mut *tx)
    .await
    .unwrap();

    // Verify CorrelationEngineService boosts matched active SBOM service (`nginx`) to `public_and_active_confirmed`
    // (`5.0 + 1.0 Prod + 1.5 = 7.5 High`) vs unmatched (`5.0 + 1.0 Prod + 0.5 = 6.5 Medium`)
    let candidates = vec![
        ExternalFindingCandidate {
            title: "Missing HSTS on nginx edge".to_string(),
            fingerprint: "ext:http:missing-hsts:edge.example.id".to_string(),
            base_cvss: Some(5.0),
            source_severity: Severity::Medium,
            description: "HSTS missing".to_string(),
            matched_service: Some("nginx".to_string()),
            matched_port: Some(443),
            evidence_summary: "Server: nginx/1.24.0".to_string(),
        },
        ExternalFindingCandidate {
            title: "Missing SPF TXT".to_string(),
            fingerprint: "ext:dns:missing-spf:edge.example.id".to_string(),
            base_cvss: Some(5.0),
            source_severity: Severity::Medium,
            description: "SPF missing".to_string(),
            matched_service: None,
            matched_port: None,
            evidence_summary: "No v=spf1".to_string(),
        },
    ];

    let summary_first = CorrelationEngineService::correlate_and_persist(
        &mut tx,
        domain_asset_id,
        "https://edge.example.id",
        None,
        &candidates,
    )
    .await
    .unwrap();
    assert_eq!(summary_first.created_count, 2);
    assert_eq!(summary_first.correlated_findings, 1);

    let (nginx_exp, nginx_score, dns_exp, dns_score): (String, f64, String, f64) = sqlx::query_as(
        "SELECT
            (SELECT exposure FROM findings WHERE asset_id = $1 AND fingerprint = 'ext:http:missing-hsts:edge.example.id'),
            (SELECT contextual_risk_score::float8 FROM findings WHERE asset_id = $1 AND fingerprint = 'ext:http:missing-hsts:edge.example.id'),
            (SELECT exposure FROM findings WHERE asset_id = $1 AND fingerprint = 'ext:dns:missing-spf:edge.example.id'),
            (SELECT contextual_risk_score::float8 FROM findings WHERE asset_id = $1 AND fingerprint = 'ext:dns:missing-spf:edge.example.id')",
    )
    .bind(domain_asset_id)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(nginx_exp, "public_and_active_confirmed");
    assert!((nginx_score - 7.5).abs() < 1e-6);
    assert_eq!(dns_exp, "public_exposed");
    assert!((dns_score - 6.5).abs() < 1e-6);

    // Repeat scan deduplicates without creating duplicate finding tickets
    let summary_repeat = CorrelationEngineService::correlate_and_persist(
        &mut tx,
        domain_asset_id,
        "https://edge.example.id",
        None,
        &candidates,
    )
    .await
    .unwrap();
    assert_eq!(summary_repeat.created_count, 0);
    assert_eq!(summary_repeat.updated_count, 2);

    // Priority queue: Trial (priority 5) enqueued first, Pro (priority 80) second -> Pro peeked first
    let trial_job_id = JobQueueWorker::enqueue_with_priority_in_tx(
        &mut tx,
        JobQueueKind::Scanner,
        "external_scan",
        Some(tenant_a),
        json!({ "scan_run_id": Uuid::new_v4(), "asset_id": domain_asset_id }),
        5,
        1,
    )
    .await
    .unwrap();
    let pro_job_id = JobQueueWorker::enqueue_with_priority_in_tx(
        &mut tx,
        JobQueueKind::Scanner,
        "external_scan",
        Some(tenant_a),
        json!({ "scan_run_id": run_id, "asset_id": domain_asset_id }),
        80,
        1,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    // RLS check from tenant B sees zero rows on all Change 07 tables
    let mut tx_b_chk = begin_tenant_rls_transaction(&pool, tenant_b).await.unwrap();
    let (v_cnt, s_cnt, r_cnt): (i64, i64, i64) = sqlx::query_as(
        "SELECT
            (SELECT count(*) FROM asset_verifications),
            (SELECT count(*) FROM api_scan_schemas),
            (SELECT count(*) FROM external_scan_runs)",
    )
    .fetch_one(&mut *tx_b_chk)
    .await
    .unwrap();
    assert_eq!((v_cnt, s_cnt, r_cnt), (0, 0, 0));
    tx_b_chk.rollback().await.unwrap();

    let (peeked_job, _): (Uuid, Uuid) =
        sqlx::query_as("SELECT job_id, tenant_id FROM peek_next_scanner_job()")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(peeked_job, pro_job_id, "Pro tier job (80) must preempt Trial job (5)");

    // Enforce `concurrency = 1`: locking Pro job prevents concurrent execution of Trial job
    let mut tx_claim = begin_tenant_rls_transaction(&pool, tenant_a).await.unwrap();
    sqlx::query(
        "UPDATE jobs SET status = 'running', locked_at = now() - interval '20 minutes', locked_by = 'w1' WHERE id = $1",
    )
    .bind(pro_job_id)
    .execute(&mut *tx_claim)
    .await
    .unwrap();
    tx_claim.commit().await.unwrap();

    let mut tx_race = begin_tenant_rls_transaction(&pool, tenant_a).await.unwrap();
    let concurrent_err = sqlx::query("UPDATE jobs SET status = 'running' WHERE id = $1")
        .bind(trial_job_id)
        .execute(&mut *tx_race)
        .await
        .expect_err("idx_jobs_single_active_scanner must block second active scanner job");
    assert_eq!(
        concurrent_err.as_database_error().unwrap().code().as_deref(),
        Some("23505")
    );
    tx_race.rollback().await.unwrap();

    // Stale reaper cleans up timed-out Pro lock, freeing `peek_next_scanner_job()` for Trial job
    let reaped: Vec<(Uuid, Option<Uuid>, Option<Uuid>)> =
        sqlx::query_as("SELECT job_id, tenant_id, scan_run_id FROM reap_stale_scanner_jobs(660)")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(reaped.len(), 1);
    assert_eq!(reaped[0].0, pro_job_id);
    assert_eq!(reaped[0].2, Some(run_id));

    let (next_after_reap, _): (Uuid, Uuid) =
        sqlx::query_as("SELECT job_id, tenant_id FROM peek_next_scanner_job()")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(next_after_reap, trial_job_id);

    // Leave global scanner queue clean for subsequent test binaries
    let mut tx_done = begin_tenant_rls_transaction(&pool, tenant_a).await.unwrap();
    sqlx::query("UPDATE jobs SET status = 'completed' WHERE id = $1")
        .bind(trial_job_id)
        .execute(&mut *tx_done)
        .await
        .unwrap();
    tx_done.commit().await.unwrap();
}

#[tokio::test]
#[ignore = "requires migrated PostgreSQL and KAWALOPS_TEST_DATABASE_URL"]
async fn mobile_static_scans_enforce_tenant_rls_quota_and_reaper() {
    use kawalops_backend::app::{
        http::resources::control_plane::ApiError,
        jobs::worker::JobQueueWorker,
        models::job::JobQueueKind,
        services::subscription_quota_guard::SubscriptionQuotaGuard,
    };
    use serde_json::json;

    let pool = app_pool().await;
    let tenant_a = Uuid::new_v4();
    let tenant_b = Uuid::new_v4();

    let mut tx_b = begin_tenant_rls_transaction(&pool, tenant_b).await.unwrap();
    insert_tenant(&mut tx_b, tenant_b).await;
    tx_b.commit().await.unwrap();

    let mut tx = begin_tenant_rls_transaction(&pool, tenant_a).await.unwrap();
    insert_tenant(&mut tx, tenant_a).await;

    // Seed active `lite` subscription (`max_mobile_scans_per_month = 1`)
    sqlx::query(
        "INSERT INTO tenant_subscriptions
            (tenant_id, plan_code, status, billing_cycle, current_period_start, current_period_end)
         VALUES ($1, 'lite', 'active', 'monthly', now() - interval '1 day', now() + interval '29 days')",
    )
    .bind(tenant_a)
    .execute(&mut *tx)
    .await
    .unwrap();

    let mobile_asset_id: Uuid = sqlx::query_scalar(
        "INSERT INTO assets (tenant_id, name, identifier, asset_type, environment, verification_status)
         VALUES ($1, 'Mobile App DB', 'id.kawalops.dbtest', 'mobile_app', 'Production', 'pending_verification')
         RETURNING id",
    )
    .bind(tenant_a)
    .fetch_one(&mut *tx)
    .await
    .unwrap();

    // 1. Quota check + atomic consumption on `lite` (max 1/mo)
    let prio1 = SubscriptionQuotaGuard::enforce_and_consume_mobile_scan_quota(&mut tx, tenant_a)
        .await
        .unwrap();
    assert_eq!(prio1, 20);
    let err2 = SubscriptionQuotaGuard::check_mobile_scan_presign_quota(&mut tx, tenant_a)
        .await
        .expect_err("2nd mobile scan on Lite must fail");
    assert!(matches!(err2, ApiError(_, "quota_exceeded", _)));

    // 2. Insert mobile_static_scans + stale `mobile_static_scan` job
    let scan_id = Uuid::new_v4();
    let obj_key = format!("{tenant_a}/mobile-scans/{scan_id}/fixture.apk");
    sqlx::query(
        "INSERT INTO mobile_static_scans
            (tenant_id, id, asset_id, platform, file_name, object_key, file_size_bytes, status)
         VALUES ($1, $2, $3, 'android', 'fixture.apk', $4, 4096, 'analyzing')",
    )
    .bind(tenant_a)
    .bind(scan_id)
    .bind(mobile_asset_id)
    .bind(&obj_key)
    .execute(&mut *tx)
    .await
    .unwrap();

    let job_id = JobQueueWorker::enqueue_with_priority_in_tx(
        &mut tx,
        JobQueueKind::Scanner,
        "mobile_static_scan",
        Some(tenant_a),
        json!({ "mobile_scan_id": scan_id, "asset_id": mobile_asset_id }),
        prio1,
        1,
    )
    .await
    .unwrap();
    sqlx::query(
        "UPDATE jobs SET status = 'running', locked_at = now() - interval '20 minutes', locked_by = 'w1' WHERE id = $1",
    )
    .bind(job_id)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();

    // 3. RLS check from tenant B sees 0 mobile_static_scans
    let mut tx_b_chk = begin_tenant_rls_transaction(&pool, tenant_b).await.unwrap();
    let cnt_b: i64 = sqlx::query_scalar("SELECT count(*) FROM mobile_static_scans")
        .fetch_one(&mut *tx_b_chk)
        .await
        .unwrap();
    assert_eq!(cnt_b, 0);
    tx_b_chk.rollback().await.unwrap();

    // 4. Stale reaper cleans both jobs & mobile_static_scans
    let reaped: Vec<(Uuid, Option<Uuid>, Option<Uuid>)> =
        sqlx::query_as("SELECT job_id, tenant_id, scan_run_id FROM reap_stale_scanner_jobs(660)")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(reaped.len(), 1);
    assert_eq!(reaped[0].0, job_id);
    assert_eq!(reaped[0].2, Some(scan_id));

    let mut tx_chk = begin_tenant_rls_transaction(&pool, tenant_a).await.unwrap();
    let (status, purge_pending): (String, bool) = sqlx::query_as(
        "SELECT status, purge_pending FROM mobile_static_scans WHERE id = $1",
    )
    .bind(scan_id)
    .fetch_one(&mut *tx_chk)
    .await
    .unwrap();
    assert_eq!(status, "failed");
    assert!(purge_pending);
    tx_chk.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires migrated PostgreSQL and KAWALOPS_TEST_DATABASE_URL"]
async fn remediation_jobs_enforce_tenant_rls_and_quota_by_plan() {
    use chrono::Utc;
    use kawalops_backend::app::{
        http::middleware::rbac_guard,
        http::resources::control_plane::ApiError,
        services::subscription_quota_guard::SubscriptionQuotaGuard,
    };
    use serde_json::json;

    // Verify RBAC permissions match specification (`owner`, `admin`, `devops` execute; `security_analyst` & `read_only_auditor` cannot)
    assert!(rbac_guard::allows("owner", "remediation.execute"));
    assert!(rbac_guard::allows("admin", "remediation.execute"));
    assert!(rbac_guard::allows("devops", "remediation.execute"));
    assert!(!rbac_guard::allows("security_analyst", "remediation.execute"));
    assert!(!rbac_guard::allows("read_only_auditor", "remediation.execute"));
    assert!(rbac_guard::allows("security_analyst", "remediation.read"));
    assert!(rbac_guard::allows("read_only_auditor", "remediation.read"));

    let pool = app_pool().await;
    let tenant_a = Uuid::new_v4();
    let tenant_b = Uuid::new_v4();

    let mut tx_b = begin_tenant_rls_transaction(&pool, tenant_b).await.unwrap();
    insert_tenant(&mut tx_b, tenant_b).await;
    tx_b.commit().await.unwrap();

    let mut tx = begin_tenant_rls_transaction(&pool, tenant_a).await.unwrap();
    insert_tenant(&mut tx, tenant_a).await;

    // 1. Seed `lite` (`max_remediations_per_month = 0`) -> MUST be denied by SubscriptionQuotaGuard
    sqlx::query(
        "INSERT INTO tenant_subscriptions
            (tenant_id, plan_code, status, billing_cycle, current_period_start, current_period_end)
         VALUES ($1, 'lite', 'active', 'monthly', now() - interval '1 day', now() + interval '29 days')",
    )
    .bind(tenant_a)
    .execute(&mut *tx)
    .await
    .unwrap();

    let lite_err = SubscriptionQuotaGuard::enforce_and_consume_remediation_quota(&mut tx, tenant_a)
        .await
        .expect_err("Lite tier must be denied remediation");
    assert!(matches!(lite_err, ApiError(_, "quota_exceeded", _)));

    // 2. Switch to `standar` (`max_remediations_per_month = 10`) -> 1..=10 succeed, 11th denied
    sqlx::query("UPDATE tenant_subscriptions SET plan_code = 'standar' WHERE tenant_id = $1")
        .bind(tenant_a)
        .execute(&mut *tx)
        .await
        .unwrap();

    for _ in 0..10 {
        SubscriptionQuotaGuard::enforce_and_consume_remediation_quota(&mut tx, tenant_a)
            .await
            .expect("Standar tier allows up to 10 remediations/month");
    }
    let standar_err = SubscriptionQuotaGuard::enforce_and_consume_remediation_quota(&mut tx, tenant_a)
        .await
        .expect_err("11th remediation on Standar must exceed monthly cap");
    assert!(matches!(standar_err, ApiError(_, "quota_exceeded", _)));

    // 3. Insert `remediation_jobs` row under tenant_a and assert tenant_b isolation
    let asset_id: Uuid = sqlx::query_scalar(
        "INSERT INTO assets (tenant_id, name, identifier, asset_type, environment, status)
         VALUES ($1, 'RemSrv', '10.1.2.3', 'server', 'Production', 'active')
         RETURNING id",
    )
    .bind(tenant_a)
    .fetch_one(&mut *tx)
    .await
    .unwrap();

    let agent_id: Uuid = sqlx::query_scalar(
        "INSERT INTO server_agents (tenant_id, asset_id, remediation_mode)
         VALUES ($1, $2, 'remediate_allowlisted')
         RETURNING id",
    )
    .bind(tenant_a)
    .bind(asset_id)
    .fetch_one(&mut *tx)
    .await
    .unwrap();

    let rem_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO remediation_jobs
            (tenant_id, id, asset_id, agent_id, playbook_id, params_json, nonce, signature_ed25519, expires_at, approved_by_user_id, status)
         VALUES ($1, $2, $3, $4, 'service.restart', $5, 'rls-nonce-1', $6, $7, $8, 'pending')",
    )
    .bind(tenant_a)
    .bind(rem_id)
    .bind(asset_id)
    .bind(agent_id)
    .bind(json!({ "service_name": "nginx" }))
    .bind("a".repeat(128))
    .bind(Utc::now() + chrono::Duration::minutes(15))
    .bind(Uuid::new_v4())
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let mut tx_b_chk = begin_tenant_rls_transaction(&pool, tenant_b).await.unwrap();
    let cnt_b: i64 = sqlx::query_scalar("SELECT count(*) FROM remediation_jobs")
        .fetch_one(&mut *tx_b_chk)
        .await
        .unwrap();
    assert_eq!(cnt_b, 0);
    tx_b_chk.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "requires migrated PostgreSQL and KAWALOPS_TEST_DATABASE_URL"]
async fn compliance_reports_enforce_tenant_rls_and_plan_retention_matrix() {
    use kawalops_backend::app::services::subscription_quota_guard::SubscriptionQuotaGuard;

    let pool = app_pool().await;
    let tenant_a = Uuid::new_v4();
    let tenant_b = Uuid::new_v4();

    let mut tx_b = begin_tenant_rls_transaction(&pool, tenant_b).await.unwrap();
    insert_tenant(&mut tx_b, tenant_b).await;
    tx_b.commit().await.unwrap();

    let mut tx = begin_tenant_rls_transaction(&pool, tenant_a).await.unwrap();
    insert_tenant(&mut tx, tenant_a).await;

    // 1. Trial tenant MUST be rejected with 403 trial_report_locked
    let trial_err = SubscriptionQuotaGuard::check_compliance_report_access(
        &mut tx,
        tenant_a,
        "technical_summary",
    )
    .await
    .expect_err("Trial must lock compliance PDF export");
    assert_eq!(trial_err.0, axum::http::StatusCode::FORBIDDEN);
    assert_eq!(trial_err.1, "trial_report_locked");

    // 2. Plan tier retention & framework gating matrix: Lite (30d) -> Standar (60d) -> Plus (90d) -> Pro (180d) -> Ultra (365d)
    sqlx::query(
        "INSERT INTO tenant_subscriptions
            (tenant_id, plan_code, status, billing_cycle, current_period_start, current_period_end)
         VALUES ($1, 'lite', 'active', 'monthly', now(), now() + interval '30 days')",
    )
    .bind(tenant_a)
    .execute(&mut *tx)
    .await
    .unwrap();

    let lite = SubscriptionQuotaGuard::check_compliance_report_access(
        &mut tx,
        tenant_a,
        "technical_summary",
    )
    .await
    .unwrap();
    assert_eq!(lite.retention_days, 30);

    let lite_denied =
        SubscriptionQuotaGuard::check_compliance_report_access(&mut tx, tenant_a, "uu_pdp")
            .await
            .expect_err("Lite tier cannot generate uu_pdp");
    assert_eq!(lite_denied.0, axum::http::StatusCode::PAYMENT_REQUIRED);
    assert_eq!(lite_denied.1, "plan_upgrade_required");

    sqlx::query("UPDATE tenant_subscriptions SET plan_code = 'standar' WHERE tenant_id = $1")
        .bind(tenant_a)
        .execute(&mut *tx)
        .await
        .unwrap();
    let standar = SubscriptionQuotaGuard::check_compliance_report_access(
        &mut tx,
        tenant_a,
        "executive_technical",
    )
    .await
    .unwrap();
    assert_eq!(standar.retention_days, 60);

    sqlx::query("UPDATE tenant_subscriptions SET plan_code = 'plus' WHERE tenant_id = $1")
        .bind(tenant_a)
        .execute(&mut *tx)
        .await
        .unwrap();
    let plus =
        SubscriptionQuotaGuard::check_compliance_report_access(&mut tx, tenant_a, "iso_27001")
            .await
            .unwrap();
    assert_eq!(plus.retention_days, 90);
    let plus_ojk =
        SubscriptionQuotaGuard::check_compliance_report_access(&mut tx, tenant_a, "ojk_bi")
            .await
            .expect_err("Plus cannot generate ojk_bi");
    assert_eq!(plus_ojk.0, axum::http::StatusCode::PAYMENT_REQUIRED);

    sqlx::query("UPDATE tenant_subscriptions SET plan_code = 'pro' WHERE tenant_id = $1")
        .bind(tenant_a)
        .execute(&mut *tx)
        .await
        .unwrap();
    let pro =
        SubscriptionQuotaGuard::check_compliance_report_access(&mut tx, tenant_a, "ojk_bi")
            .await
            .unwrap();
    assert_eq!(pro.retention_days, 180);

    sqlx::query("UPDATE tenant_subscriptions SET plan_code = 'ultra' WHERE tenant_id = $1")
        .bind(tenant_a)
        .execute(&mut *tx)
        .await
        .unwrap();
    let ultra =
        SubscriptionQuotaGuard::check_compliance_report_access(&mut tx, tenant_a, "ojk_bi")
            .await
            .unwrap();
    assert_eq!(ultra.retention_days, 365);

    // 3. Insert report under tenant_a and confirm strict FORCE RLS blocks tenant_b visibility
    let rep_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO compliance_reports
            (tenant_id, id, framework, title, status, plan_code_snapshot, created_by_user_id, retention_days, expires_at)
         VALUES ($1, $2, 'ojk_bi', 'RLS Audit', 'pending', 'ultra', $3, 365, now() + interval '365 days')",
    )
    .bind(tenant_a)
    .bind(rep_id)
    .bind(Uuid::new_v4())
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let mut tx_b_chk = begin_tenant_rls_transaction(&pool, tenant_b).await.unwrap();
    let cnt_b: i64 = sqlx::query_scalar("SELECT count(*) FROM compliance_reports")
        .fetch_one(&mut *tx_b_chk)
        .await
        .unwrap();
    assert_eq!(cnt_b, 0);
    tx_b_chk.rollback().await.unwrap();
}
