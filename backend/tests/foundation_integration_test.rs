use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use http_body_util::BodyExt;
use kawalops_backend::{
    app::{
        http::{
            controllers::health_controller::HealthStatusResource,
            requests::presign_request::{R2DownloadPresignRequest, R2UploadPresignRequest},
            resources::api_response::ApiResponse,
        },
        jobs::worker::{JobQueueWorker, CLAIM_NEXT_JOB_SQL},
        models::server_metric::daily_partition_table_name,
        services::r2_presign_service::{R2PresignError, R2PresignService},
    },
    bootstrap::{app_state::AppState, router::build_router},
    config::{
        ai::AiConfig,
        app::AppConfig,
        belibayar::{BeliBayarConfig, BeliBayarFeeMode},
        database::DatabaseConfig,
        storage_r2::StorageR2Config,
        Config,
    },
};
use tower::ServiceExt;
use uuid::Uuid;

fn sample_test_config() -> Config {
    Config {
        app: AppConfig {
            name: "KawalOps".to_string(),
            env: "test".to_string(),
            host: "127.0.0.1".to_string(),
            port: 8080,
            log_level: "info".to_string(),
            scanner_max_concurrency: 1,
            metrics_raw_retention_days: 14,
        },
        database: DatabaseConfig {
            url: "postgres://kawalops_app:test@127.0.0.1:5432/kawalops".to_string(),
            migration_url: None,
            max_connections: 10,
            min_connections: 1,
            acquire_timeout_seconds: 5,
        },
        storage_r2: StorageR2Config {
            account_id: "acct_test_123".to_string(),
            endpoint_url: "https://acct_test_123.r2.cloudflarestorage.com".to_string(),
            bucket_name: "kawalops-private".to_string(),
            access_key_id: "R2TESTACCESSKEY12345".to_string(),
            secret_access_key: "r2_test_secret_access_key_67890_abcdef".to_string(),
            region: "auto".to_string(),
            presign_ttl_seconds: 600,
            max_upload_bytes: 50 * 1024 * 1024, // 50 MiB
        },
        belibayar: BeliBayarConfig {
            base_url: "https://app.belibayar.id".to_string(),
            api_key: "test_key".to_string(),
            webhook_secret: "test_secret".to_string(),
            fee_mode: BeliBayarFeeMode::GrossUp,
        },
        ai: AiConfig {
            provider: "gemini".to_string(),
            api_base_url: "https://generativelanguage.googleapis.com".to_string(),
            api_key: "test_ai_key".to_string(),
            model_name: "gemini-2.5-flash".to_string(),
            zero_data_retention: true,
            timeout_seconds: 20,
        },
    }
}

#[tokio::test]
async fn health_endpoint_returns_uniform_api_response_envelope() {
    let config = sample_test_config();
    let state = AppState::new(config, None).expect("valid AppState");
    let app = build_router(state);

    let response = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/health")
                .method("GET")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("health response");

    assert_eq!(response.status(), StatusCode::OK);

    let body_bytes = response.into_body().collect().await.unwrap().to_bytes();
    let parsed: ApiResponse<HealthStatusResource> =
        serde_json::from_slice(&body_bytes).expect("valid ApiResponse JSON");

    assert!(parsed.success);
    assert!(parsed.error.is_none());
    let data = parsed.data.expect("health data payload");
    assert_eq!(data.service, "KawalOps");
    assert_eq!(data.environment, "test");
    assert_eq!(data.status, "healthy");
    assert_eq!(data.database, "unconfigured");
    assert_eq!(data.scanner_max_concurrency, 1);
}

#[test]
fn api_error_response_serializes_cleanly_without_data_field() {
    let err_resp = ApiResponse::error("QUOTA_EXCEEDED", "Batas kuota paket telah tercapai");
    let json_val = serde_json::to_value(&err_resp).expect("serialize error envelope");

    assert_eq!(json_val["success"], false);
    assert!(json_val.get("data").is_none());
    assert_eq!(json_val["error"]["code"], "QUOTA_EXCEEDED");
}

#[test]
fn app_config_enforces_4gb_vps_scanner_concurrency_lock() {
    let mut cfg = sample_test_config().app;
    assert!(cfg.validate().is_ok());

    cfg.scanner_max_concurrency = 2;
    assert!(
        cfg.validate().is_err(),
        "scanner concurrency > 1 MUST be rejected on Bootstrap 4 GB VPS"
    );
}

#[test]
fn r2_presign_enforces_tenant_prefix_ttl_size_and_content_type() {
    let r2_cfg = sample_test_config().storage_r2;
    let service = R2PresignService::new(r2_cfg).expect("init R2PresignService");
    let tenant_a = Uuid::new_v4();
    let tenant_b = Uuid::new_v4();

    // 1. Valid upload presign under tenant_a/ prefix
    let ok_upload = service
        .presign_upload(&R2UploadPresignRequest {
            tenant_id: tenant_a,
            category: "mobile-scans".to_string(),
            file_name: "release-v1.apk".to_string(),
            content_type: "application/vnd.android.package-archive".to_string(),
            content_length: 12 * 1024 * 1024,
            ttl_seconds: Some(600),
        })
        .expect("valid presigned upload URL");

    assert_eq!(ok_upload.method, "PUT");
    assert_eq!(ok_upload.expires_in_seconds, 600);
    assert_eq!(
        ok_upload.object_key,
        format!("{tenant_a}/mobile-scans/release-v1.apk")
    );
    assert!(ok_upload.url.contains("X-Amz-Algorithm=AWS4-HMAC-SHA256"));
    assert!(ok_upload.url.contains("X-Amz-Expires=600"));
    assert!(ok_upload.url.contains(&tenant_a.to_string()));

    // 2. Reject TTL shorter than 5 minutes (< 300s) or longer than 15 minutes (> 900s)
    let short_ttl = service.presign_upload(&R2UploadPresignRequest {
        tenant_id: tenant_a,
        category: "reports".to_string(),
        file_name: "audit.pdf".to_string(),
        content_type: "application/pdf".to_string(),
        content_length: 1024,
        ttl_seconds: Some(120),
    });
    assert_eq!(short_ttl.unwrap_err(), R2PresignError::TtlOutOfBounds(120));

    let long_ttl = service.presign_upload(&R2UploadPresignRequest {
        tenant_id: tenant_a,
        category: "reports".to_string(),
        file_name: "audit.pdf".to_string(),
        content_type: "application/pdf".to_string(),
        content_length: 1024,
        ttl_seconds: Some(1800),
    });
    assert_eq!(long_ttl.unwrap_err(), R2PresignError::TtlOutOfBounds(1800));

    // 3. Reject disallowed MIME type & oversized binary
    let bad_mime = service.presign_upload(&R2UploadPresignRequest {
        tenant_id: tenant_a,
        category: "scripts".to_string(),
        file_name: "shell.sh".to_string(),
        content_type: "text/x-shellscript".to_string(),
        content_length: 512,
        ttl_seconds: None,
    });
    assert!(matches!(
        bad_mime.unwrap_err(),
        R2PresignError::UnsupportedContentType(_)
    ));

    let oversized = service.presign_upload(&R2UploadPresignRequest {
        tenant_id: tenant_a,
        category: "mobile-scans".to_string(),
        file_name: "huge.apk".to_string(),
        content_type: "application/vnd.android.package-archive".to_string(),
        content_length: 200 * 1024 * 1024,
        ttl_seconds: None,
    });
    assert!(matches!(
        oversized.unwrap_err(),
        R2PresignError::ContentLengthOutOfBounds { .. }
    ));

    // 4. Reject path traversal & cross-tenant download attempts
    let traversal = service.presign_upload(&R2UploadPresignRequest {
        tenant_id: tenant_a,
        category: "../other".to_string(),
        file_name: "audit.pdf".to_string(),
        content_type: "application/pdf".to_string(),
        content_length: 1024,
        ttl_seconds: None,
    });
    assert!(matches!(
        traversal.unwrap_err(),
        R2PresignError::UnsafeObjectKey(_)
    ));

    let cross_tenant_download = service.presign_download(&R2DownloadPresignRequest {
        tenant_id: tenant_a,
        object_key: format!("{tenant_b}/reports/iso27001.pdf"),
        ttl_seconds: Some(300),
    });
    assert!(
        matches!(
            cross_tenant_download.unwrap_err(),
            R2PresignError::UnsafeObjectKey(_)
        ),
        "Tenant A MUST NOT presign download URLs belonging to Tenant B prefix"
    );

    let own_download = service
        .presign_download(&R2DownloadPresignRequest {
            tenant_id: tenant_a,
            object_key: format!("{tenant_a}/reports/iso27001.pdf"),
            ttl_seconds: Some(300),
        })
        .expect("valid tenant-scoped download URL");
    assert_eq!(own_download.method, "GET");
    assert!(own_download.url.contains("X-Amz-Expires=300"));
}

#[test]
fn migrations_and_queue_sql_enforce_rls_skip_locked_and_partitioning() {
    let migrator = sqlx::migrate!("./database/migrations");
    assert_eq!(migrator.migrations.len(), 3);

    let m1 = migrator.migrations[0].sql.as_ref();
    assert!(m1.contains("NOBYPASSRLS"));
    assert!(m1.contains("app.current_tenant_id"));
    assert!(m1.contains("FORCE ROW LEVEL SECURITY"));

    let m2 = migrator.migrations[1].sql.as_ref();
    assert!(m2.contains("idx_jobs_skip_locked_poll"));
    assert!(m2.contains("idx_jobs_single_active_scanner"));
    assert!(CLAIM_NEXT_JOB_SQL.contains("FOR UPDATE SKIP LOCKED"));
    assert!(CLAIM_NEXT_JOB_SQL.contains("active_scan.queue_name = 'scanner'"));

    let m3 = migrator.migrations[2].sql.as_ref();
    assert!(m3.contains("PARTITION BY RANGE (recorded_at)"));
    assert!(m3.contains("ensure_server_metrics_daily_partition"));
    assert!(m3.contains("drop_expired_server_metrics_partitions"));

    let sample_date = chrono::NaiveDate::from_ymd_opt(2026, 12, 7).unwrap();
    assert_eq!(
        daily_partition_table_name(sample_date),
        "server_metrics_y2026m12d07"
    );
    assert_eq!(JobQueueWorker::compute_backoff_seconds(1), 10);
    assert_eq!(JobQueueWorker::compute_backoff_seconds(3), 40);
}

#[test]
fn native_bare_metal_infra_configs_exist_and_enforce_guardrails() {
    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();

    let nginx_conf =
        std::fs::read_to_string(repo_root.join("infra/nginx/kawalops.conf")).expect("nginx conf");
    assert!(nginx_conf.contains("ssl_protocols TLSv1.3;"));
    assert!(nginx_conf.contains("frontend/dist"));
    assert!(nginx_conf.contains("127.0.0.1:8080"));
    assert!(nginx_conf.contains("location /api/"));
    assert!(nginx_conf.contains("location /webhooks/"));

    let systemd_unit = std::fs::read_to_string(
        repo_root.join("infra/systemd/kawalops-backend.service"),
    )
    .expect("systemd service");
    assert!(systemd_unit.contains("User=kawalops"));
    assert!(systemd_unit.contains("Restart=always"));
    assert!(systemd_unit.contains("MemoryMax=256M"));
    assert!(systemd_unit.contains("EnvironmentFile="));

    let pg_tuning = std::fs::read_to_string(
        repo_root.join("infra/postgres/99-kawalops-tuning.conf"),
    )
    .expect("postgres tuning");
    assert!(pg_tuning.contains("listen_addresses = '127.0.0.1'"));
    assert!(pg_tuning.contains("shared_buffers = 512MB"));
    assert!(pg_tuning.contains("row_security = on"));

    let env_example =
        std::fs::read_to_string(repo_root.join(".env.example")).expect(".env.example");
    assert!(env_example.contains("127.0.0.1:5432/kawalops"));
}
