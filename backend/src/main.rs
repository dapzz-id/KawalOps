use std::net::SocketAddr;
use std::time::Duration;

use kawalops_backend::bootstrap::{
    app_state::AppState,
    database::{connect_lazy_pool, run_migrations_if_configured},
    router::build_router,
};
use kawalops_backend::config::Config;
use tokio::net::TcpListener;
use tracing::info;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let _ = dotenvy::dotenv();

    let config = Config::from_env()?;

    tracing_subscriber::registry()
        .with(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new(config.app.log_level.clone())),
        )
        .with(tracing_subscriber::fmt::layer().compact())
        .init();

    run_migrations_if_configured(&config.database).await?;

    let db_pool = connect_lazy_pool(&config.database)?;
    let state = AppState::new(config.clone(), Some(db_pool))?;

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
