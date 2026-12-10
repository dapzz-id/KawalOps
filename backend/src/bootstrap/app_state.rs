use std::sync::Arc;
use std::time::Duration;

use sqlx::PgPool;
use tokio::task::JoinHandle;
use tracing::warn;

use crate::app::{
    http::middleware::rate_limiter::RateLimiter,
    jobs::{
        agent_heartbeat_job, belibayar_channel_sync_job, cve_sync_job,
        metrics_partition_job::MetricsPartitionJob,
        notification_worker::NotificationWorker,
        report_worker::{ReportWorker, ReportWorkerDeps},
        scanner_worker::{ScannerWorker, ScannerWorkerDeps},
        worker::JobQueueWorker,
    },
    services::{
        api_dast_service::{HttpR2SchemaFetcher, R2SchemaFetcher},
        auth_service::AuthService,
        browser_ssh_service::BrowserSsh,
        belibayar_client::{BeliBayarClient, BeliBayarHttpClient},
        copilot_service::{GeminiFlashClient, LlmClient},
        external_scanner_service::{NetworkTlsProbe, RustlsNetworkProbe},
        fcm_service::FcmClient,
        mfa_service::MfaService,
        notification_service::NotificationSender,
        r2_presign_service::{HttpR2ObjectClient, R2ObjectClient, R2PresignError, R2PresignService},
        remediation_catalog_service::RemediationSigner,
        ssrf_guard_service::{DnsResolver, HttpScannerFetcher, SsrfProtectedHttpFetcher, SystemDnsResolver},
    },
};
use crate::config::Config;

/// Shared application state injected into Axum routers, controllers, and background workers.
#[derive(Clone)]
pub struct AppState {
    pub(crate) browser_ssh: Arc<BrowserSsh>,
    pub agent_auth: Option<Arc<crate::app::http::controllers::agent_controller::AgentAuth>>,
    pub config: Arc<Config>,
    pub db_pool: Option<PgPool>,
    pub r2_presign: Arc<R2PresignService>,
    pub r2_object_client: Arc<dyn R2ObjectClient>,
    pub belibayar_client: Arc<dyn BeliBayarClient>,
    pub llm_client: Arc<dyn LlmClient>,
    pub fcm_client: Option<Arc<dyn FcmClient>>,
    pub dns_resolver: Arc<dyn DnsResolver>,
    pub(crate) domain_proof_slots: Arc<tokio::sync::Semaphore>,
    pub scanner_http_fetcher: Arc<dyn HttpScannerFetcher>,
    pub network_tls_probe: Arc<dyn NetworkTlsProbe>,
    pub r2_schema_fetcher: Arc<dyn R2SchemaFetcher>,
    pub auth: Option<AuthService>,
    pub mfa: Option<MfaService>,
    pub remediation_signer: Option<RemediationSigner>,
    pub auth_rate_limit: RateLimiter,
    pub notification: Option<Arc<dyn NotificationSender>>,
}

impl AppState {
    pub fn new(config: Config, db_pool: Option<PgPool>) -> Result<Self, R2PresignError> {
        let r2_presign = Arc::new(R2PresignService::new(config.storage_r2.clone())?);
        let r2_object_client: Arc<dyn R2ObjectClient> =
            Arc::new(HttpR2ObjectClient::new(r2_presign.clone()));
        let belibayar_client = BeliBayarHttpClient::new(config.belibayar.clone())
            .map_err(|err| R2PresignError::InvalidEndpoint(err.to_string()))?;
        let llm_client = GeminiFlashClient::new(config.ai.clone())
            .map_err(|err| R2PresignError::InvalidEndpoint(err.to_string()))?;
        Ok(Self {
            agent_auth: None,
            browser_ssh: Arc::new(BrowserSsh::from_env()),
            config: Arc::new(config),
            db_pool,
            r2_presign,
            r2_object_client,
            belibayar_client: Arc::new(belibayar_client),
            llm_client: Arc::new(llm_client),
            fcm_client: None,
            dns_resolver: Arc::new(SystemDnsResolver::from_env()),
            domain_proof_slots: Arc::new(tokio::sync::Semaphore::new(2)),
            scanner_http_fetcher: Arc::new(SsrfProtectedHttpFetcher),
            network_tls_probe: Arc::new(RustlsNetworkProbe),
            r2_schema_fetcher: Arc::new(HttpR2SchemaFetcher::default()),
            auth: None,
            mfa: None,
            remediation_signer: None,
            auth_rate_limit: RateLimiter::default(),
            notification: None,
        })
    }

    pub fn with_control_plane(mut self, signing_key: &[u8; 32], encryption_key: &[u8; 32]) -> Self {
        self.auth = Some(AuthService::new(signing_key));
        self.mfa = Some(MfaService::new(encryption_key));
        self
    }

    pub fn with_belibayar_client(mut self, client: Arc<dyn BeliBayarClient>) -> Self {
        self.belibayar_client = client;
        self
    }

    pub fn with_llm_client(mut self, client: Arc<dyn LlmClient>) -> Self {
        self.llm_client = client;
        self
    }

    pub fn with_fcm_client(mut self, client: Arc<dyn FcmClient>) -> Self {
        self.fcm_client = Some(client);
        self
    }

    pub fn with_dns_resolver(mut self, resolver: Arc<dyn DnsResolver>) -> Self {
        self.dns_resolver = resolver;
        self
    }

    pub fn with_scanner_http_fetcher(mut self, fetcher: Arc<dyn HttpScannerFetcher>) -> Self {
        self.scanner_http_fetcher = fetcher;
        self
    }

    pub fn with_network_tls_probe(mut self, probe: Arc<dyn NetworkTlsProbe>) -> Self {
        self.network_tls_probe = probe;
        self
    }

    pub fn with_r2_schema_fetcher(mut self, fetcher: Arc<dyn R2SchemaFetcher>) -> Self {
        self.r2_schema_fetcher = fetcher;
        self
    }

    pub fn with_r2_object_client(mut self, client: Arc<dyn R2ObjectClient>) -> Self {
        self.r2_object_client = client;
        self
    }

    pub fn with_remediation_signer(mut self, signer: RemediationSigner) -> Self {
        self.remediation_signer = Some(signer);
        self
    }

    pub fn scanner_worker_deps(&self, pool: PgPool, worker_id: impl Into<String>) -> ScannerWorkerDeps {
        let default_timeout_seconds = std::env::var("SCANNER_TIMEOUT_SECONDS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(600)
            .clamp(30, 1800);
        let use_systemd_run = std::env::var("SCANNER_USE_SYSTEMD_RUN")
            .ok()
            .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1");
        let systemd_run_script = std::env::var("SCANNER_SYSTEMD_RUN_SCRIPT")
            .unwrap_or_else(|_| "/opt/kawalops/infra/systemd/run-scanner-worker.sh".to_string());

        ScannerWorkerDeps {
            pool,
            worker_id: worker_id.into(),
            r2_presign: self.r2_presign.clone(),
            r2_object_client: self.r2_object_client.clone(),
            r2_schema_fetcher: self.r2_schema_fetcher.clone(),
            dns_resolver: self.dns_resolver.clone(),
            http_fetcher: self.scanner_http_fetcher.clone(),
            network_probe: self.network_tls_probe.clone(),
            mfa: self.mfa.clone(),
            default_timeout_seconds,
            use_systemd_run,
            systemd_run_script,
        }
    }

    pub fn report_worker_deps(&self, pool: PgPool, worker_id: impl Into<String>) -> ReportWorkerDeps {
        ReportWorkerDeps {
            pool,
            worker_id: worker_id.into(),
            r2_object_client: self.r2_object_client.clone(),
        }
    }

    /// Spawns the lightweight background loop for PostgreSQL `FOR UPDATE SKIP LOCKED` jobs,
    /// daily `server_metrics` partition maintenance, and periodic BeliBayar channel sync.
    pub fn spawn_background_workers(&self, poll_interval: Duration) -> JoinHandle<()> {
        let maybe_pool = self.db_pool.clone();
        let notification_config = self.mfa.clone().zip(self.notification.clone());
        let fcm_client = self.fcm_client.clone();
        let retention_days = self.config.app.metrics_raw_retention_days;
        let belibayar_client = self.belibayar_client.clone();
        let sync_belibayar_enabled = self.config.belibayar.is_live_api_configured();
        let state_snapshot = self.clone();

        tokio::spawn(async move {
            let Some(pool) = maybe_pool else {
                warn!("Database pool is not configured; background job runner remains idle");
                return;
            };

            let worker = JobQueueWorker::new(pool.clone(), "bootstrap-worker-1");
            let scanner_deps = state_snapshot.scanner_worker_deps(pool.clone(), "bootstrap-scanner-1");
            let report_deps = state_snapshot.report_worker_deps(pool.clone(), "bootstrap-report-1");
            let mut notification_worker = notification_config.map(|(mfa, sender)| {
                let mut nw = NotificationWorker::new(pool.clone(), mfa, sender);
                if let Some(fcm) = fcm_client.clone() {
                    nw = nw.with_fcm_client(fcm);
                }
                nw
            });
            let partition_job = MetricsPartitionJob::new(pool.clone(), retention_days);

            let mut job_ticker = tokio::time::interval(poll_interval);
            let mut partition_ticker = tokio::time::interval(Duration::from_secs(3600));
            let mut heartbeat_ticker = tokio::time::interval(Duration::from_secs(15));
            let cve_sync_interval = std::env::var("CVE_SYNC_INTERVAL_SECONDS")
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(21_600)
                .max(60);
            let mut cve_sync_ticker = tokio::time::interval(Duration::from_secs(cve_sync_interval));
            let channel_sync_interval = std::env::var("BELIBAYAR_CHANNEL_SYNC_INTERVAL_SECONDS")
                .ok()
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(3600)
                .max(60);
            let mut channel_sync_ticker =
                tokio::time::interval(Duration::from_secs(channel_sync_interval));

            loop {
                tokio::select! {
                    _ = heartbeat_ticker.tick() => {
                        if let Err(err) = agent_heartbeat_job::sweep(&pool).await {
                            warn!(error = %err, "Agent heartbeat sweep failed");
                        }
                    }
                    _ = job_ticker.tick() => {
                        worker.tick_once().await;
                        if let Err(err) = ScannerWorker::tick(&scanner_deps).await {
                            warn!(error = %err, "External scanner queue tick failed");
                        }
                        if let Err(err) = ReportWorker::tick(&report_deps).await {
                            warn!(error = %err, "Compliance PDF report queue tick failed");
                        }
                        if let Err(err) = cve_sync_job::tick_tenant_cve_jobs(&pool).await {
                            warn!(error = %err, "Tenant CVE matching queue failed");
                        }
                        if let Some(worker) = notification_worker.as_mut() {
                            if let Err(err) = worker.tick().await {
                                warn!(error = %err, "Control-plane notification processing failed");
                            }
                        }
                    }
                    _ = cve_sync_ticker.tick() => {
                        if let Err(err) = cve_sync_job::sync_configured_feeds(&pool).await {
                            warn!(error = %err, "Streaming CVE advisory sync failed");
                        }
                    }
                    _ = channel_sync_ticker.tick() => {
                        if sync_belibayar_enabled {
                            if let Err(err) = belibayar_channel_sync_job::sync_channels(&pool, belibayar_client.as_ref()).await {
                                warn!(error = %err, "Periodic BeliBayar channel sync failed");
                            }
                        }
                    }
                    _ = partition_ticker.tick() => {
                        if let Err(err) = partition_job.maintain_partitions().await {
                            warn!(error = %err, "Periodic server_metrics partition maintenance skipped or failed");
                        }
                    }
                }
            }
        })
    }
}
