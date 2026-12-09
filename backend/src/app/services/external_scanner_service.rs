use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use chrono::{DateTime, Utc};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use x509_parser::prelude::*;

use crate::app::services::{
    finding_risk::{Environment, Severity},
    ownership_verification_service::OwnershipVerificationService,
    secret_redaction_service::SecretRedactionService,
    ssrf_guard_service::{DnsResolver, HttpProbeRequest, HttpProbeResponse, HttpScannerFetcher, SsrfGuardService},
};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Selective non-destructive external port set (`concurrency = 1`, lightweight footprint).
pub const PROBED_SERVICE_PORTS: &[u16] = &[22, 80, 443, 3306, 5432, 6379, 8080, 8443, 9200];

pub fn clickjacking_fingerprint(host: &str) -> String {
    format!("ext:http:missing-xfo:{host}")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalFindingCandidate {
    pub title: String,
    pub fingerprint: String,
    pub base_cvss: Option<f64>,
    pub source_severity: Severity,
    pub description: String,
    pub matched_service: Option<String>,
    pub matched_port: Option<u16>,
    pub evidence_summary: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PortBannerResult {
    pub port: u16,
    pub service_hint: Option<String>,
    pub banner: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsInspectionResult {
    pub protocol_version: String,
    pub chain_trusted: bool,
    pub subject: Option<String>,
    pub not_after_unix: Option<i64>,
    pub expired: bool,
    pub days_remaining: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct ExternalScanOutcome {
    pub findings: Vec<ExternalFindingCandidate>,
    pub metrics: Value,
}

/// Trait abstracting TCP port + TLS certificate probing for both production `RustlsNetworkProbe`
/// and offline `MockNetworkTlsProbe` in unit/integration tests.
pub trait NetworkTlsProbe: Send + Sync {
    fn probe_open_ports<'a>(
        &'a self,
        pinned_addr: SocketAddr,
        ports: &'a [u16],
    ) -> BoxFuture<'a, Vec<PortBannerResult>>;

    #[allow(deprecated)] // ring provider locked in Cargo.toml for zero-C portability
    fn inspect_tls<'a>(
        &'a self,
        pinned_addr: SocketAddr,
        sni_host: &'a str,
    ) -> BoxFuture<'a, Result<TlsInspectionResult, String>>;
}

/// Lightweight pure-Rust TCP banner + `tokio-rustls` + `x509-parser` TLS probe.
#[derive(Debug, Clone, Default)]
pub struct RustlsNetworkProbe;

impl NetworkTlsProbe for RustlsNetworkProbe {
    fn probe_open_ports<'a>(
        &'a self,
        pinned_addr: SocketAddr,
        ports: &'a [u16],
    ) -> BoxFuture<'a, Vec<PortBannerResult>> {
        Box::pin(async move {
            let mut results = Vec::new();
            for &port in ports {
                if let Err(_) = SsrfGuardService::validate_ip(pinned_addr.ip()) {
                    return results;
                }
                let target = SocketAddr::new(pinned_addr.ip(), port);
                if let Ok(Ok(mut stream)) =
                    tokio::time::timeout(Duration::from_millis(600), TcpStream::connect(target))
                        .await
                {
                    let mut buf = [0u8; 256];
                    if matches!(port, 80 | 8080) {
                        let _ = stream.write_all(b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n").await;
                    }
                    let banner = match tokio::time::timeout(Duration::from_millis(400), stream.read(&mut buf)).await {
                        Ok(Ok(n)) if n > 0 => {
                            let raw = String::from_utf8_lossy(&buf[..n]).trim().to_string();
                            Some(SecretRedactionService::redact(&raw))
                        }
                        _ => None,
                    };
                    let service_hint = infer_service_from_port_or_banner(port, banner.as_deref());
                    results.push(PortBannerResult {
                        port,
                        service_hint,
                        banner,
                    });
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            results
        })
    }

    #[allow(deprecated)] // ring provider locked in Cargo.toml for zero-C portability
    fn inspect_tls<'a>(
        &'a self,
        pinned_addr: SocketAddr,
        sni_host: &'a str,
    ) -> BoxFuture<'a, Result<TlsInspectionResult, String>> {
        Box::pin(async move {
            SsrfGuardService::validate_ip(pinned_addr.ip()).map_err(|e| e.to_string())?;
            let server_name = ServerName::try_from(sni_host.to_string())
                .map_err(|e| format!("invalid SNI hostname: {e}"))?;

            // First try strict WebPKI root validation
            let mut root_store = rustls::RootCertStore::empty();
            root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let strict_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_root_certificates(root_store.clone())
            .with_no_client_auth();

            let stream = tokio::time::timeout(
                Duration::from_secs(4),
                TcpStream::connect(pinned_addr),
            )
            .await
            .map_err(|_| "TLS TCP connect timed out".to_string())?
            .map_err(|e| e.to_string())?;

            let strict_connector = TlsConnector::from(Arc::new(strict_cfg));
            if let Ok(Ok(tls_stream)) = tokio::time::timeout(
                Duration::from_secs(5),
                strict_connector.connect(server_name.clone(), stream),
            )
            .await
            {
                let (_io, conn) = tls_stream.get_ref();
                let protocol_version = conn
                    .protocol_version()
                    .map(|v| format!("{v:?}"))
                    .unwrap_or_else(|| "Unknown".to_string());
                let peer_certs = conn.peer_certificates().unwrap_or(&[]);
                return Ok(parse_leaf_certificate(protocol_version, true, peer_certs));
            }

            // Fall back to passive cert inspection only (zero HTTP payload transmitted) so we report
            // exact untrusted/expired metadata accurately.
            let captured: Arc<RwLock<Vec<Vec<u8>>>> = Arc::new(RwLock::new(Vec::new()));
            let verifier = Arc::new(InspectOnlyCertVerifier {
                captured_certs: captured.clone(),
            });
            let inspect_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();

            let stream2 = tokio::time::timeout(
                Duration::from_secs(4),
                TcpStream::connect(pinned_addr),
            )
            .await
            .map_err(|_| "TLS TCP inspect connect timed out".to_string())?
            .map_err(|e| e.to_string())?;

            let inspect_connector = TlsConnector::from(Arc::new(inspect_cfg));
            let tls_stream2 = tokio::time::timeout(
                Duration::from_secs(5),
                inspect_connector.connect(server_name, stream2),
            )
            .await
            .map_err(|_| "TLS handshake timed out".to_string())?
            .map_err(|e| e.to_string())?;

            let (_io2, conn2) = tls_stream2.get_ref();
            let protocol_version = conn2
                .protocol_version()
                .map(|v| format!("{v:?}"))
                .unwrap_or_else(|| "Unknown".to_string());
            let raw_certs: Vec<CertificateDer<'static>> = captured
                .read()
                .expect("lock")
                .iter()
                .map(|c| CertificateDer::from(c.clone()))
                .collect();

            Ok(parse_leaf_certificate(protocol_version, false, &raw_certs))
        })
    }
}

#[derive(Debug)]
struct InspectOnlyCertVerifier {
    captured_certs: Arc<RwLock<Vec<Vec<u8>>>>,
}

impl ServerCertVerifier for InspectOnlyCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let mut store = self.captured_certs.write().expect("lock");
        store.clear();
        store.push(end_entity.as_ref().to_vec());
        for cert in intermediates {
            store.push(cert.as_ref().to_vec());
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    #[allow(deprecated)] // ring provider locked in Cargo.toml for zero-C portability
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn parse_leaf_certificate(
    protocol_version: String,
    chain_trusted: bool,
    certs: &[CertificateDer<'_>],
) -> TlsInspectionResult {
    let mut subject = None;
    let mut not_after_unix = None;
    let mut expired = false;
    let mut days_remaining = None;

    if let Some(leaf) = certs.first() {
        if let Ok((_, parsed)) = X509Certificate::from_der(leaf.as_ref()) {
            subject = Some(SecretRedactionService::redact(&parsed.subject().to_string()));
            let ts = parsed.validity().not_after.timestamp();
            not_after_unix = Some(ts);
            let now_ts = Utc::now().timestamp();
            let diff_days = (ts - now_ts) / 86_400;
            expired = ts <= now_ts;
            days_remaining = Some(diff_days);
        }
    }

    TlsInspectionResult {
        protocol_version,
        chain_trusted,
        subject,
        not_after_unix,
        expired,
        days_remaining,
    }
}

/// Mock TCP/TLS probe used in offline unit and PG16 integration tests.
#[derive(Debug, Default, Clone)]
pub struct MockNetworkTlsProbe {
    ports_by_ip: Arc<RwLock<HashMap<String, Vec<PortBannerResult>>>>,
    tls_by_host: Arc<RwLock<HashMap<String, TlsInspectionResult>>>,
}

impl MockNetworkTlsProbe {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_open_ports(&self, host_or_ip: &str, ports: Vec<PortBannerResult>) {
        self.ports_by_ip
            .write()
            .expect("lock")
            .insert(host_or_ip.trim().to_ascii_lowercase(), ports);
    }

    pub fn set_tls(&self, sni_host: &str, tls: TlsInspectionResult) {
        self.tls_by_host
            .write()
            .expect("lock")
            .insert(sni_host.trim().to_ascii_lowercase(), tls);
    }
}

impl NetworkTlsProbe for MockNetworkTlsProbe {
    fn probe_open_ports<'a>(
        &'a self,
        pinned_addr: SocketAddr,
        _ports: &'a [u16],
    ) -> BoxFuture<'a, Vec<PortBannerResult>> {
        Box::pin(async move {
            let ip_key = pinned_addr.ip().to_string();
            self.ports_by_ip
                .read()
                .expect("lock")
                .get(&ip_key)
                .cloned()
                .unwrap_or_default()
        })
    }

    #[allow(deprecated)] // ring provider locked in Cargo.toml for zero-C portability
    fn inspect_tls<'a>(
        &'a self,
        _pinned_addr: SocketAddr,
        sni_host: &'a str,
    ) -> BoxFuture<'a, Result<TlsInspectionResult, String>> {
        Box::pin(async move {
            self.tls_by_host
                .read()
                .expect("lock")
                .get(&sni_host.trim().to_ascii_lowercase())
                .cloned()
                .ok_or_else(|| format!("no TLS service mocked for {sni_host}"))
        })
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ParsedHtmlSurface {
    pub links_count: usize,
    pub scripts_count: usize,
    pub forms_count: usize,
    pub mixed_content_forms: Vec<String>,
    pub sensitive_pattern_detected: bool,
}

/// Pure-Rust HTTP, TLS, DNS, and lightweight HTML external attack-surface scanner
/// (strictly zero headless Chromium/Playwright on the 4 GB VPS).
pub struct ExternalScannerService;

impl ExternalScannerService {
    pub async fn scan_target(
        identifier: &str,
        _environment: Environment,
        dns: &dyn DnsResolver,
        http: &dyn HttpScannerFetcher,
        net: &dyn NetworkTlsProbe,
    ) -> Result<ExternalScanOutcome, String> {
        let (scheme, host, port) = OwnershipVerificationService::parse_target_endpoint(identifier)
            .map_err(|e| e.2.to_string())?;
        let pinned_addr = SsrfGuardService::resolve_and_pin_host(dns, &host, port)
            .await
            .map_err(|e| e.to_string())?;

        let mut findings = Vec::new();
        let mut detected_services = HashSet::new();

        // 1. DNS SPF & DMARC checks
        if let Ok(root_txt) = dns.query_txt(&host).await {
            let spf = root_txt.iter().find(|r| r.to_ascii_lowercase().starts_with("v=spf1"));
            match spf {
                None => findings.push(ExternalFindingCandidate {
                    title: format!("Missing SPF TXT record on domain `{host}`"),
                    fingerprint: format!("ext:dns:missing-spf:{host}"),
                    base_cvss: Some(3.7),
                    source_severity: Severity::Low,
                    description: "Domain does not publish an SPF record to deter unauthorized email spoofing.".to_string(),
                    matched_service: None,
                    matched_port: None,
                    evidence_summary: format!("TXT lookup on `{host}` returned no `v=spf1` policy"),
                }),
                Some(rec) if rec.contains("+all") => findings.push(ExternalFindingCandidate {
                    title: format!("Permissive SPF `+all` policy on `{host}`"),
                    fingerprint: format!("ext:dns:weak-spf:{host}"),
                    base_cvss: Some(5.3),
                    source_severity: Severity::Medium,
                    description: "SPF policy ends with `+all`, permitting arbitrary relays to send mail as this domain.".to_string(),
                    matched_service: None,
                    matched_port: None,
                    evidence_summary: SecretRedactionService::redact(rec),
                }),
                _ => {}
            }
        }
        let dmarc_fqdn = format!("_dmarc.{host}");
        if let Ok(dmarc_txt) = dns.query_txt(&dmarc_fqdn).await {
            if !dmarc_txt.iter().any(|r| r.to_ascii_lowercase().starts_with("v=dmarc1")) {
                findings.push(ExternalFindingCandidate {
                    title: format!("Missing DMARC record on `_dmarc.{host}`"),
                    fingerprint: format!("ext:dns:missing-dmarc:{host}"),
                    base_cvss: Some(3.7),
                    source_severity: Severity::Low,
                    description: "No `v=DMARC1` record configured to enforce domain alignment.".to_string(),
                    matched_service: None,
                    matched_port: None,
                    evidence_summary: format!("TXT lookup on `_dmarc.{host}` returned no DMARC policy"),
                });
            }
        }

        // 2. Selective TCP Port & Service Banner probe
        let open_ports = net.probe_open_ports(pinned_addr, PROBED_SERVICE_PORTS).await;
        for port_res in &open_ports {
            if let Some(ref svc) = port_res.service_hint {
                detected_services.insert(svc.clone());
            }
            if let Some((sev, cvss, label)) = classify_exposed_service_port(port_res.port) {
                let svc_name = port_res
                    .service_hint
                    .clone()
                    .unwrap_or_else(|| label.to_ascii_lowercase());
                findings.push(ExternalFindingCandidate {
                    title: format!(
                        "Publicly exposed {label} port {}/tcp on `{host}`",
                        port_res.port
                    ),
                    fingerprint: format!("ext:port:{}:{}", host, port_res.port),
                    base_cvss: Some(cvss),
                    source_severity: sev,
                    description: format!(
                        "Internal administrative/database port {}/tcp ({label}) responds on external IP.",
                        port_res.port
                    ),
                    matched_service: Some(svc_name),
                    matched_port: Some(port_res.port),
                    evidence_summary: SecretRedactionService::redact(
                        port_res
                            .banner
                            .as_deref()
                            .unwrap_or("TCP handshake succeeded"),
                    ),
                });
            }
        }

        // 3. TLS Certificate & Protocol Version inspection
        let tls_port = if scheme == "https" {
            Some(port)
        } else if open_ports.iter().any(|p| p.port == 443) {
            Some(443)
        } else {
            None
        };
        let tls_summary = if let Some(tp) = tls_port {
            let tls_addr = SocketAddr::new(pinned_addr.ip(), tp);
            match net.inspect_tls(tls_addr, &host).await {
                Ok(tls) => {
                    if tls.expired {
                        findings.push(ExternalFindingCandidate {
                            title: format!("Expired TLS certificate on `{host}:{tp}`"),
                            fingerprint: format!("ext:tls:expired:{host}:{tp}"),
                            base_cvss: Some(7.5),
                            source_severity: Severity::High,
                            description: "Target TLS certificate has passed its NotAfter expiration timestamp.".to_string(),
                            matched_service: Some("openssl".to_string()),
                            matched_port: Some(tp),
                            evidence_summary: tls
                                .not_after_unix
                                .and_then(|ts| DateTime::<Utc>::from_timestamp(ts, 0))
                                .map(|dt| format!("Expired at {}", dt.to_rfc3339()))
                                .unwrap_or_else(|| "Certificate expired".to_string()),
                        });
                    } else if let Some(days) = tls.days_remaining.filter(|d| *d >= 0 && *d < 14) {
                        findings.push(ExternalFindingCandidate {
                            title: format!("TLS certificate expiring within {days} days on `{host}:{tp}`"),
                            fingerprint: format!("ext:tls:expiring-soon:{host}:{tp}"),
                            base_cvss: Some(4.3),
                            source_severity: Severity::Medium,
                            description: "Renew TLS certificate before expiry to prevent service outage.".to_string(),
                            matched_service: Some("openssl".to_string()),
                            matched_port: Some(tp),
                            evidence_summary: format!("Remaining validity: {days} days"),
                        });
                    }
                    if !tls.chain_trusted {
                        findings.push(ExternalFindingCandidate {
                            title: format!("Untrusted or self-signed TLS certificate on `{host}:{tp}`"),
                            fingerprint: format!("ext:tls:untrusted:{host}:{tp}"),
                            base_cvss: Some(5.3),
                            source_severity: Severity::Medium,
                            description: "Leaf TLS certificate failed WebPKI trust validation.".to_string(),
                            matched_service: Some("openssl".to_string()),
                            matched_port: Some(tp),
                            evidence_summary: format!("TLS {} with untrusted issuer", tls.protocol_version),
                        });
                    }
                    let proto_lower = tls.protocol_version.to_ascii_lowercase();
                    if proto_lower.contains("tlsv1_0")
                        || proto_lower.contains("tlsv1_1")
                        || proto_lower.contains("ssl")
                    {
                        findings.push(ExternalFindingCandidate {
                            title: format!("Deprecated TLS protocol `{}` accepted on `{host}:{tp}`", tls.protocol_version),
                            fingerprint: format!("ext:tls:legacy-protocol:{host}:{tp}"),
                            base_cvss: Some(5.3),
                            source_severity: Severity::Medium,
                            description: "Upgrade server TLS configuration to TLS 1.2 / TLS 1.3 only.".to_string(),
                            matched_service: Some("openssl".to_string()),
                            matched_port: Some(tp),
                            evidence_summary: format!("Negotiated {}", tls.protocol_version),
                        });
                    }
                    serde_json::to_value(tls).unwrap_or_else(|_| json!({}))
                }
                Err(err) => json!({ "error": SecretRedactionService::redact(&err) }),
            }
        } else {
            json!(null)
        };

        // 4. HTTP Security Headers, Cookies, CORS & Lightweight Pure-Rust HTML surface checks
        let base_url = format_base_url(&scheme, &host, port);
        let root_resp = http
            .execute(
                HttpProbeRequest {
                    method: "GET".to_string(),
                    url: format!("{base_url}/"),
                    headers: vec![("User-Agent".to_string(), "KawalOps-ExternalScanner/2.0".to_string())],
                    body: None,
                },
                dns,
            )
            .await
            .map_err(|e| e.to_string())?;

        let server_svc = extract_server_service(&root_resp.headers);
        if let Some(ref svc) = server_svc {
            detected_services.insert(svc.clone());
        }

        inspect_http_response_headers(&host, &scheme, port, &root_resp, server_svc.clone(), &mut findings);
        let html_surface = parse_html_surface(&root_resp.body);
        if !html_surface.mixed_content_forms.is_empty() && scheme == "https" {
            findings.push(ExternalFindingCandidate {
                title: format!("Insecure HTTP form action on HTTPS page at `{host}`"),
                fingerprint: format!("ext:html:mixed-content-form:{host}"),
                base_cvss: Some(5.3),
                source_severity: Severity::Medium,
                description: "HTML form posts over unencrypted `http://` action from an HTTPS origin.".to_string(),
                matched_service: server_svc.clone(),
                matched_port: Some(port),
                evidence_summary: html_surface.mixed_content_forms.join(", "),
            });
        }
        if html_surface.sensitive_pattern_detected {
            findings.push(ExternalFindingCandidate {
                title: format!("Potential credential or sensitive token exposed in HTML response at `{host}`"),
                fingerprint: format!("ext:http:html-secret-leak:{host}"),
                base_cvss: Some(7.5),
                source_severity: Severity::High,
                description: "Static HTML response contained secret/token patterns detected by redaction rules.".to_string(),
                matched_service: server_svc.clone(),
                matched_port: Some(port),
                evidence_summary: "Redacted sensitive pattern found in HTTP body".to_string(),
            });
        }

        // 5. Passive checks for exposed `.git/HEAD` and `.env`
        if let Ok(git_resp) = http
            .execute(
                HttpProbeRequest {
                    method: "GET".to_string(),
                    url: format!("{base_url}/.git/HEAD"),
                    headers: Vec::new(),
                    body: None,
                },
                dns,
            )
            .await
        {
            if git_resp.status_code == 200 && git_resp.body.trim_start().starts_with("ref: refs/") {
                findings.push(ExternalFindingCandidate {
                    title: format!("Exposed `.git/HEAD` repository metadata on `{host}`"),
                    fingerprint: format!("ext:http:exposed-git:{host}"),
                    base_cvss: Some(7.5),
                    source_severity: Severity::High,
                    description: "Publicly accessible `.git/` metadata allows source repository disclosure.".to_string(),
                    matched_service: server_svc.clone(),
                    matched_port: Some(port),
                    evidence_summary: "GET /.git/HEAD returned HTTP 200 with Git ref header".to_string(),
                });
            }
        }

        if let Ok(env_resp) = http
            .execute(
                HttpProbeRequest {
                    method: "GET".to_string(),
                    url: format!("{base_url}/.env"),
                    headers: Vec::new(),
                    body: None,
                },
                dns,
            )
            .await
        {
            let lower = env_resp.body.to_ascii_uppercase();
            if env_resp.status_code == 200
                && (lower.contains("APP_KEY=")
                    || lower.contains("DB_PASSWORD=")
                    || lower.contains("SECRET_KEY=")
                    || SecretRedactionService::contains_sensitive_pattern(&env_resp.body))
            {
                let snippet: String = env_resp.body.chars().take(120).collect();
                findings.push(ExternalFindingCandidate {
                    title: format!("Exposed `.env` configuration secrets on `{host}`"),
                    fingerprint: format!("ext:http:exposed-dotenv:{host}"),
                    base_cvss: Some(9.1),
                    source_severity: Severity::Critical,
                    description: "Environment secrets file is readable over public HTTP.".to_string(),
                    matched_service: server_svc.clone(),
                    matched_port: Some(port),
                    evidence_summary: SecretRedactionService::redact(&snippet),
                });
            }
        }

        Ok(ExternalScanOutcome {
            findings,
            metrics: json!({
                "parser_engine": "pure_rust_http_html_tls_dns",
                "headless_browser": false,
                "target_host": host,
                "open_ports": open_ports,
                "detected_services": detected_services.into_iter().collect::<Vec<_>>(),
                "tls": tls_summary,
                "http_status": root_resp.status_code,
                "clickjacking_policy": verified_framing_policy(&root_resp, &host, port),
                "html_surface": html_surface,
            }),
        })
    }
}

pub fn format_base_url(scheme: &str, host: &str, port: u16) -> String {
    match (scheme, port) {
        ("http", 80) | ("https", 443) => format!("{scheme}://{host}"),
        _ => format!("{scheme}://{host}:{port}"),
    }
}

fn infer_service_from_port_or_banner(port: u16, banner: Option<&str>) -> Option<String> {
    if let Some(b) = banner {
        let lower = b.to_ascii_lowercase();
        for svc in ["nginx", "apache", "caddy", "openssh", "postgres", "mysql", "redis", "elasticsearch", "express", "openssl"] {
            if lower.contains(svc) {
                return Some(svc.to_string());
            }
        }
    }
    match port {
        22 => Some("openssh".to_string()),
        80 | 443 => Some("http".to_string()),
        3306 => Some("mysql".to_string()),
        5432 => Some("postgresql".to_string()),
        6379 => Some("redis".to_string()),
        9200 => Some("elasticsearch".to_string()),
        _ => None,
    }
}

fn classify_exposed_service_port(port: u16) -> Option<(Severity, f64, &'static str)> {
    match port {
        6379 => Some((Severity::Critical, 9.1, "Redis")),
        9200 => Some((Severity::Critical, 9.0, "Elasticsearch")),
        3306 => Some((Severity::High, 7.5, "MySQL")),
        5432 => Some((Severity::High, 7.5, "PostgreSQL")),
        22 => Some((Severity::Low, 3.5, "SSH")),
        _ => None,
    }
}

fn extract_server_service(headers: &[(String, String)]) -> Option<String> {
    for (k, v) in headers {
        if k == "server" || k == "x-powered-by" {
            let token = v
                .split(['/', ' '])
                .next()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty());
            if let Some(name) = token {
                return Some(name);
            }
        }
    }
    None
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn verified_framing_policy(response: &HttpProbeResponse, host: &str, port: u16) -> &'static str {
    let trusted_destination = reqwest::Url::parse(&response.final_url).is_ok_and(|url| {
        url.scheme() == "https" && url.host_str() == Some(host) && url.port_or_known_default() == Some(port)
    });
    if !trusted_destination || !(200..300).contains(&response.status_code) {
        return "unverified";
    }
    let mut xfo = response.headers.iter().filter(|(name, _)| name.eq_ignore_ascii_case("x-frame-options"));
    let Some((_, protection)) = xfo.next() else { return "unverified" };
    if xfo.next().is_some() { return "unverified"; }
    let (policy, source) = match protection.trim() {
        p if p.eq_ignore_ascii_case("DENY") => ("DENY", "'none'"),
        p if p.eq_ignore_ascii_case("SAMEORIGIN") => ("SAMEORIGIN", "'self'"),
        _ => return "unverified",
    };
    let mut ancestors = response.headers.iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("content-security-policy"))
        .flat_map(|(_, value)| value.split([',', ';']))
        .filter_map(|directive| {
            let mut tokens = directive.split_ascii_whitespace();
            tokens.next().filter(|name| name.eq_ignore_ascii_case("frame-ancestors")).map(|_| tokens)
        });
    let Some(mut values) = ancestors.next() else { return "unverified" };
    if values.next().is_some_and(|token| token.eq_ignore_ascii_case(source))
        && values.next().is_none() && ancestors.next().is_none()
    {
        return policy;
    }
    "unverified"
}

fn inspect_http_response_headers(
    host: &str,
    scheme: &str,
    port: u16,
    resp: &HttpProbeResponse,
    matched_service: Option<String>,
    findings: &mut Vec<ExternalFindingCandidate>,
) {
    if scheme == "https" && header_value(&resp.headers, "strict-transport-security").is_none() {
        findings.push(ExternalFindingCandidate {
            title: format!("Missing Strict-Transport-Security (HSTS) header on `{host}`"),
            fingerprint: format!("ext:http:missing-hsts:{host}"),
            base_cvss: Some(4.8),
            source_severity: Severity::Medium,
            description: "HTTPS endpoint lacks `Strict-Transport-Security` header to prevent downgrade attacks.".to_string(),
            matched_service: matched_service.clone(),
            matched_port: Some(port),
            evidence_summary: format!("HTTP {} without Strict-Transport-Security", resp.status_code),
        });
    }

    let csp = header_value(&resp.headers, "content-security-policy");
    if csp.is_none() {
        findings.push(ExternalFindingCandidate {
            title: format!("Missing Content-Security-Policy header on `{host}`"),
            fingerprint: format!("ext:http:missing-csp:{host}"),
            base_cvss: Some(3.7),
            source_severity: Severity::Low,
            description: "Target response omits `Content-Security-Policy` XSS mitigation header.".to_string(),
            matched_service: matched_service.clone(),
            matched_port: Some(port),
            evidence_summary: "Content-Security-Policy header absent".to_string(),
        });
    }

    if header_value(&resp.headers, "x-content-type-options")
        .is_none_or(|v| !v.eq_ignore_ascii_case("nosniff"))
    {
        findings.push(ExternalFindingCandidate {
            title: format!("Missing `X-Content-Type-Options: nosniff` header on `{host}`"),
            fingerprint: format!("ext:http:missing-xcto:{host}"),
            base_cvss: Some(3.1),
            source_severity: Severity::Low,
            description: "MIME-sniffing protection header is absent or weak.".to_string(),
            matched_service: matched_service.clone(),
            matched_port: Some(port),
            evidence_summary: "X-Content-Type-Options != nosniff".to_string(),
        });
    }

    let has_frame_ancestors = csp.is_some_and(|c| c.to_ascii_lowercase().contains("frame-ancestors"));
    if !has_frame_ancestors && header_value(&resp.headers, "x-frame-options").is_none() {
        findings.push(ExternalFindingCandidate {
            title: format!("Missing clickjacking defense (`X-Frame-Options` / CSP `frame-ancestors`) on `{host}`"),
            fingerprint: clickjacking_fingerprint(host),
            base_cvss: Some(3.5),
            source_severity: Severity::Low,
            description: "Page can be embedded in cross-origin frames without clickjacking protection.".to_string(),
            matched_service: matched_service.clone(),
            matched_port: Some(port),
            evidence_summary: "Neither X-Frame-Options nor CSP frame-ancestors set".to_string(),
        });
    }

    for (_, cookie_val) in resp
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
    {
        let lower = cookie_val.to_ascii_lowercase();
        let missing_httponly = !lower.contains("httponly");
        let missing_secure = scheme == "https" && !lower.contains("secure");
        if missing_httponly || missing_secure {
            let cookie_name = cookie_val.split('=').next().unwrap_or("cookie").trim();
            findings.push(ExternalFindingCandidate {
                title: format!("Cookie `{cookie_name}` missing Secure/HttpOnly attributes on `{host}`"),
                fingerprint: format!("ext:http:insecure-cookie:{host}:{cookie_name}"),
                base_cvss: Some(5.4),
                source_severity: Severity::Medium,
                description: "Session or state cookie is exposed to client scripts or plaintext transport.".to_string(),
                matched_service: matched_service.clone(),
                matched_port: Some(port),
                evidence_summary: format!("Set-Cookie flags missing for `{cookie_name}`"),
            });
        }
    }

    let acao = header_value(&resp.headers, "access-control-allow-origin");
    let acac = header_value(&resp.headers, "access-control-allow-credentials");
    if acao == Some("*") && acac.is_some_and(|v| v.eq_ignore_ascii_case("true")) {
        findings.push(ExternalFindingCandidate {
            title: format!("Permissive CORS wildcard with credentials enabled on `{host}`"),
            fingerprint: format!("ext:http:permissive-cors:{host}"),
            base_cvss: Some(7.5),
            source_severity: Severity::High,
            description: "`Access-Control-Allow-Origin: *` combined with `Access-Control-Allow-Credentials: true` weakens cross-origin isolation.".to_string(),
            matched_service,
            matched_port: Some(port),
            evidence_summary: "ACAO=* with ACAC=true".to_string(),
        });
    }
}

/// Pure-Rust HTML surface extractor (`<a href>`, `<script src>`, `<form action>`) without browser DOM.
pub fn parse_html_surface(body: &str) -> ParsedHtmlSurface {
    let lower = body.to_ascii_lowercase();
    let mut surface = ParsedHtmlSurface {
        links_count: count_tag_occurrences(&lower, "<a "),
        scripts_count: count_tag_occurrences(&lower, "<script"),
        forms_count: count_tag_occurrences(&lower, "<form"),
        mixed_content_forms: Vec::new(),
        sensitive_pattern_detected: SecretRedactionService::contains_sensitive_pattern(body),
    };

    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find("<form") {
        let start = pos + rel;
        let end = lower[start..].find('>').map(|i| start + i + 1).unwrap_or(lower.len());
        let tag = &body[start..end];
        if let Some(action) = extract_attr_value(tag, "action") {
            if action.trim_start().to_ascii_lowercase().starts_with("http://") {
                surface
                    .mixed_content_forms
                    .push(SecretRedactionService::redact(action.trim()));
            }
        }
        pos = end;
        if surface.mixed_content_forms.len() >= 10 {
            break;
        }
    }

    surface
}

fn count_tag_occurrences(haystack_lower: &str, needle: &str) -> usize {
    haystack_lower.matches(needle).count()
}

fn extract_attr_value<'a>(tag: &'a str, attr: &str) -> Option<&'a str> {
    let lower = tag.to_ascii_lowercase();
    let pattern = format!("{attr}=");
    let idx = lower.find(&pattern)?;
    let rest = tag[idx + pattern.len()..].trim_start();
    if let Some(stripped) = rest.strip_prefix('"') {
        let end = stripped.find('"')?;
        Some(&stripped[..end])
    } else if let Some(stripped) = rest.strip_prefix('\'') {
        let end = stripped.find('\'')?;
        Some(&stripped[..end])
    } else {
        rest.split_whitespace().next()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::services::ssrf_guard_service::{MockDnsResolver, MockHttpScannerFetcher};
    use std::net::IpAddr;

    #[tokio::test]
    async fn scanner_detects_missing_headers_expired_tls_exposed_port_and_redacts_dotenv_secrets() {
        let dns = MockDnsResolver::new();
        dns.set_ips("shop.example.id", vec!["93.184.216.34".parse::<IpAddr>().unwrap()]);
        dns.set_txt("shop.example.id", vec![]);
        dns.set_txt("_dmarc.shop.example.id", vec![]);

        let net = MockNetworkTlsProbe::new();
        net.set_open_ports(
            "93.184.216.34",
            vec![
                PortBannerResult {
                    port: 443,
                    service_hint: Some("nginx".to_string()),
                    banner: Some("nginx/1.24.0".to_string()),
                },
                PortBannerResult {
                    port: 6379,
                    service_hint: Some("redis".to_string()),
                    banner: Some("+PONG".to_string()),
                },
            ],
        );
        net.set_tls(
            "shop.example.id",
            TlsInspectionResult {
                protocol_version: "TLSv1_2".to_string(),
                chain_trusted: true,
                subject: Some("CN=shop.example.id".to_string()),
                not_after_unix: Some(1_600_000_000),
                expired: true,
                days_remaining: Some(-100),
            },
        );

        let http = MockHttpScannerFetcher::new();
        http.set_url_response(
            "https://shop.example.id/",
            HttpProbeResponse {
                status_code: 200,
                final_url: "https://shop.example.id/".to_string(),
                headers: vec![
                    ("server".to_string(), "nginx/1.24.0".to_string()),
                    ("set-cookie".to_string(), "sid=xyz123; Path=/".to_string()),
                ],
                body: "<html><form action=\"http://insecure.example.id/pay\"></form></html>".to_string(),
            },
        );
        http.set_url_response(
            "https://shop.example.id/.env",
            HttpProbeResponse {
                status_code: 200,
                final_url: "https://shop.example.id/.env".to_string(),
                headers: vec![],
                body: "APP_KEY=base64:supersecretvalue123456\nDB_PASSWORD=myTopSecretPassword123".to_string(),
            },
        );

        let outcome = ExternalScannerService::scan_target(
            "https://shop.example.id",
            Environment::Production,
            &dns,
            &http,
            &net,
        )
        .await
        .expect("scan must succeed");

        assert!(outcome.findings.iter().any(|f| f.fingerprint.contains("ext:port:shop.example.id:6379")));
        assert!(outcome.findings.iter().any(|f| f.fingerprint.contains("ext:tls:expired")));
        assert!(outcome.findings.iter().any(|f| f.fingerprint.contains("ext:http:missing-hsts")));
        assert!(outcome.findings.iter().any(|f| f.fingerprint.contains("ext:html:mixed-content-form")));
        let dotenv = outcome
            .findings
            .iter()
            .find(|f| f.fingerprint.contains("ext:http:exposed-dotenv"))
            .expect("dotenv finding must exist");
        assert!(!dotenv.evidence_summary.contains("myTopSecretPassword123"));
        assert_eq!(outcome.metrics["headless_browser"], json!(false));
    }
}
    #[test]
    fn public_confirmation_requires_matching_https_response_and_both_headers() {
        let mut response = HttpProbeResponse {
            final_url: "https://example.test/".into(), status_code: 200, body: String::new(),
            headers: vec![
                ("x-frame-options".into(), "DENY".into()),
                ("content-security-policy".into(), "default-src 'self'".into()),
                ("content-security-policy".into(), "frame-ancestors 'none'".into()),
            ],
        };
        assert_eq!(verified_framing_policy(&response, "example.test", 443), "DENY");
        assert_eq!(verified_framing_policy(&response, "other.example.test", 443), "unverified");
        response.headers.pop();
        assert_eq!(verified_framing_policy(&response, "example.test", 443), "unverified");
    }
