use std::net::SocketAddr;
use std::time::Duration;

use kawalops_backend::app::jobs::scanner_worker::ScannerWorker;
use kawalops_backend::app::services::notification_service::NotificationService;
use kawalops_backend::app::services::remediation_catalog_service::RemediationSigner;
use kawalops_backend::bootstrap::{
    app_state::AppState,
    database::{connect_lazy_pool, run_migrations_if_configured},
    router::build_router,
};
use kawalops_backend::config::{app::control_plane_key, Config};
use tokio::net::TcpListener;
use tracing::info;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};
use uuid::Uuid;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let _ = dotenvy::dotenv();

    let args: Vec<String> = std::env::args().collect();
    let cli_job_id = args
        .windows(2)
        .find(|w| w[0] == "--run-scanner-job")
        .and_then(|w| Uuid::parse_str(&w[1]).ok());
    let cli_tenant_id = args
        .windows(2)
        .find(|w| w[0] == "--tenant-id")
        .and_then(|w| Uuid::parse_str(&w[1]).ok());

    let config = Config::from_env()?;
    let signing_key = control_plane_key("CONTROL_PLANE_JWT_KEY")?;
    let encryption_key = control_plane_key("CONTROL_PLANE_ENCRYPTION_KEY")?;
    if signing_key == encryption_key {
        return Err("Control-plane signing and encryption keys must be different".into());
    }

    tracing_subscriber::registry()
        .with(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new(config.app.log_level.clone())),
        )
        .with(tracing_subscriber::fmt::layer().compact())
        .init();

    if let (Some(job_id), Some(tenant_id)) = (cli_job_id, cli_tenant_id) {
        let db_pool = connect_lazy_pool(&config.database)?;
        let state = AppState::new(config, Some(db_pool.clone()))?
            .with_control_plane(&signing_key, &encryption_key);
        let deps = state.scanner_worker_deps(db_pool, format!("systemd-scanner-{job_id}"));
        ScannerWorker::execute_job_by_id(&deps, tenant_id, job_id).await?;
        return Ok(());
    }

    run_migrations_if_configured(&config.database).await?;

    let db_pool = connect_lazy_pool(&config.database)?;
    let mut state = AppState::new(config.clone(), Some(db_pool))?
        .with_control_plane(&signing_key, &encryption_key);
    state.notification = Some(std::sync::Arc::new(NotificationService::from_env()?));
    if let Some(fcm) = kawalops_backend::app::services::fcm_service::FcmHttpV1Client::from_env()? {
        state = state.with_fcm_client(std::sync::Arc::new(fcm));
    }
    if let Some(rem_signer) = RemediationSigner::from_env()? {
        state = state.with_remediation_signer(rem_signer);
    }
    if let Ok(proxy_token) = std::env::var("AGENT_PROXY_TOKEN") {
        use kawalops_backend::app::{
            http::controllers::agent_controller::AgentAuth,
            services::agent_mtls_service::CertificateAuthority,
        };
        let cert = std::fs::read_to_string(std::env::var("AGENT_CLIENT_CA_CERT_FILE")?)?;
        let key = std::fs::read_to_string(std::env::var("AGENT_CLIENT_CA_KEY_FILE")?)?;
        state.agent_auth = Some(std::sync::Arc::new(AgentAuth::new(
            CertificateAuthority::from_pem(&cert, &key)?,
            proxy_token,
        )?));
    }

    let worker_handle = state.spawn_background_workers(Duration::from_secs(5));

    let app = build_router(state);
    let addr: SocketAddr = format!("{}:{}", config.app.host, config.app.port).parse()?;

    info!(
        app_name = %config.app.name,
        environment = %config.app.env,
        listen_addr = %addr,
        scanner_max_concurrency = config.app.scanner_max_concurrency,
        "Starting KawalOps Backend Modular Monolith"
    );

    let listener = TcpListener::bind(addr).await?;
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    worker_handle.abort();
    Ok(())
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    info!("Shutdown signal received; stopping KawalOps Backend cleanly");
}
