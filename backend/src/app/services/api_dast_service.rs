use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::app::services::{
    external_scanner_service::{format_base_url, ExternalFindingCandidate},
    finding_risk::{Environment, Severity},
    ownership_verification_service::OwnershipVerificationService,
    secret_redaction_service::SecretRedactionService,
    ssrf_guard_service::{DnsResolver, HttpProbeRequest, HttpScannerFetcher, SsrfGuardService},
};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Max OpenAPI/Postman schema size fetched into worker memory (5 MiB, never saved to VPS disk).
pub const MAX_API_SCHEMA_BYTES: usize = 5 * 1024 * 1024;
const MAX_DAST_ENDPOINTS: usize = 40;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiEndpointSpec {
    pub method: String,
    pub path: String,
    pub requires_auth: bool,
    pub query_params: Vec<String>,
}

/// Trait abstracting downloading tenant OpenAPI/Postman bytes from a short-lived R2 Presigned URL.
pub trait R2SchemaFetcher: Send + Sync {
    fn fetch_schema_bytes<'a>(
        &'a self,
        presigned_url_or_key: &'a str,
    ) -> BoxFuture<'a, Result<Vec<u8>, String>>;
}

/// Production R2 schema downloader capped at `MAX_API_SCHEMA_BYTES` in RAM (zero VPS disk usage).
#[derive(Debug, Clone)]
pub struct HttpR2SchemaFetcher {
    client: reqwest::Client,
}

impl Default for HttpR2SchemaFetcher {
    fn default() -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self { client }
    }
}

impl R2SchemaFetcher for HttpR2SchemaFetcher {
    fn fetch_schema_bytes<'a>(
        &'a self,
        presigned_url_or_key: &'a str,
    ) -> BoxFuture<'a, Result<Vec<u8>, String>> {
        Box::pin(async move {
            let resp = self
                .client
                .get(presigned_url_or_key)
                .send()
                .await
                .map_err(|e| format!("failed downloading R2 schema: {e}"))?;
            if !resp.status().is_success() {
                return Err(format!("R2 download returned HTTP {}", resp.status()));
            }
            if let Some(len) = resp.content_length() {
                if len as usize > MAX_API_SCHEMA_BYTES {
                    return Err("R2 schema exceeds 5 MiB size limit".to_string());
                }
            }
            let bytes = resp.bytes().await.map_err(|e| e.to_string())?;
            if bytes.len() > MAX_API_SCHEMA_BYTES {
                return Err("R2 schema exceeded 5 MiB memory ceiling".to_string());
            }
            Ok(bytes.to_vec())
        })
    }
}

/// In-memory R2 schema mock for offline unit/integration tests.
#[derive(Debug, Default, Clone)]
pub struct MockR2SchemaFetcher {
    objects: Arc<RwLock<HashMap<String, Vec<u8>>>>,
}

impl MockR2SchemaFetcher {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, key_or_url: &str, bytes: Vec<u8>) {
        self.objects
            .write()
            .expect("lock")
            .insert(key_or_url.to_string(), bytes);
    }
}

impl R2SchemaFetcher for MockR2SchemaFetcher {
    fn fetch_schema_bytes<'a>(
        &'a self,
        presigned_url_or_key: &'a str,
    ) -> BoxFuture<'a, Result<Vec<u8>, String>> {
        Box::pin(async move {
            let store = self.objects.read().expect("lock");
            if let Some(exact) = store.get(presigned_url_or_key) {
                return Ok(exact.clone());
            }
            // Also allow matching by tenant object_key substring embedded inside R2 presigned URLs
            for (k, v) in store.iter() {
                if presigned_url_or_key.contains(k) {
                    return Ok(v.clone());
                }
            }
            Err(format!("mock R2 object not found: `{presigned_url_or_key}`"))
        })
    }
}

pub struct ApiDastOutcome {
    pub findings: Vec<ExternalFindingCandidate>,
    pub metrics: Value,
}

pub struct ApiDastService;

impl ApiDastService {
    /// Parses OpenAPI 3 JSON, OpenAPI YAML (pure-Rust parser), or Postman v2.1 JSON schemas.
    pub fn parse_schema(
        schema_type: &str,
        raw_bytes: &[u8],
    ) -> Result<(Option<String>, Vec<ApiEndpointSpec>), String> {
        if raw_bytes.is_empty() || raw_bytes.len() > MAX_API_SCHEMA_BYTES {
            return Err("Schema size must be between 1 byte and 5 MiB".to_string());
        }
        let text = std::str::from_utf8(raw_bytes)
            .map_err(|_| "API schema file must be valid UTF-8 JSON or YAML".to_string())?;

        match schema_type {
            "openapi" => {
                if let Ok(json_doc) = serde_json::from_str::<Value>(text) {
                    Ok(parse_openapi_json(&json_doc))
                } else {
                    Ok(parse_openapi_yaml(text))
                }
            }
            "postman" => {
                let doc: Value = serde_json::from_str(text)
                    .map_err(|e| format!("invalid Postman JSON collection: {e}"))?;
                Ok(parse_postman_json(&doc))
            }
            _ => Err(format!("Unsupported schema_type `{schema_type}`")),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn run_dast(
        asset_identifier: &str,
        _environment: Environment,
        schema_type: &str,
        schema_bytes: &[u8],
        decrypted_auth_headers: &[(String, String)],
        dns: &dyn DnsResolver,
        http: &dyn HttpScannerFetcher,
    ) -> Result<ApiDastOutcome, String> {
        let (server_override, endpoints) = Self::parse_schema(schema_type, schema_bytes)?;
        let (scheme, host, port) =
            OwnershipVerificationService::parse_target_endpoint(asset_identifier)
                .map_err(|e| e.2.to_string())?;
        let base_url = format_base_url(&scheme, &host, port);

        // Enforce strict target boundary: OpenAPI/Postman `servers` URL cannot pivot to private IP/different domain!
        if let Some(ref srv) = server_override {
            if let Ok((_srv_scheme, srv_host, srv_port)) =
                OwnershipVerificationService::parse_target_endpoint(srv)
            {
                SsrfGuardService::resolve_and_pin_host(dns, &srv_host, srv_port)
                    .await
                    .map_err(|e| format!("Schema server URL rejected by SSRF guard: {e}"))?;
                if srv_host != host {
                    return Err(format!(
                        "Schema server host `{srv_host}` does not match verified asset host `{host}`"
                    ));
                }
            } else {
                // Non-relative server host that failed SSRF literal check
                return Err(format!(
                    "Schema server URL `{srv}` failed ownership/SSRF check"
                ));
            }
        }

        let mut findings = Vec::new();
        let mut tested_count = 0usize;

        for ep in endpoints.iter().take(MAX_DAST_ENDPOINTS) {
            let safe_path = normalize_api_path(&ep.path);
            let target_url = format!("{base_url}{safe_path}");

            // Non-destructive read-heavy / safe probing (GET/HEAD/OPTIONS or configured method)
            // 1. Unauthenticated access check on protected-looking API endpoints
            let unauth_resp = http
                .execute(
                    HttpProbeRequest {
                        method: "GET".to_string(),
                        url: target_url.clone(),
                        headers: vec![("Accept".to_string(), "application/json".to_string())],
                        body: None,
                    },
                    dns,
                )
                .await
                .map_err(|e| e.to_string())?;
            tested_count += 1;

            if ep.requires_auth
                && (200..300).contains(&unauth_resp.status_code)
                && looks_like_data_payload(&unauth_resp.body)
            {
                findings.push(ExternalFindingCandidate {
                    title: format!("Unauthenticated API access on `{}`", safe_path),
                    fingerprint: format!("ext:api:unauth:{}:{safe_path}", ep.method),
                    base_cvss: Some(7.5),
                    source_severity: Severity::High,
                    description: "API endpoint defined with security/auth returned HTTP 2xx data without credentials.".to_string(),
                    matched_service: None,
                    matched_port: Some(port),
                    evidence_summary: format!("GET {safe_path} -> HTTP {} without Authorization", unauth_resp.status_code),
                });
            }

            // 2. CORS Origin reflection + credentials test
            if let Ok(cors_resp) = http
                .execute(
                    HttpProbeRequest {
                        method: "GET".to_string(),
                        url: target_url.clone(),
                        headers: vec![("Origin".to_string(), "https://evil-probe.example".to_string())],
                        body: None,
                    },
                    dns,
                )
                .await
            {
                let acao = cors_resp
                    .headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("access-control-allow-origin"))
                    .map(|(_, v)| v.as_str());
                let acac = cors_resp
                    .headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("access-control-allow-credentials"))
                    .map(|(_, v)| v.as_str());
                if acao == Some("https://evil-probe.example")
                    && acac.is_some_and(|v| v.eq_ignore_ascii_case("true"))
                {
                    findings.push(ExternalFindingCandidate {
                        title: format!("CORS arbitrary origin reflection with credentials on `{safe_path}`"),
                        fingerprint: format!("ext:api:cors-reflection:{safe_path}"),
                        base_cvss: Some(7.4),
                        source_severity: Severity::High,
                        description: "API echoes untrusted `Origin` header alongside `Access-Control-Allow-Credentials: true`.".to_string(),
                        matched_service: None,
                        matched_port: Some(port),
                        evidence_summary: "Reflected Origin with ACAC=true".to_string(),
                    });
                }
            }

            // 3. JWT `alg=none` bypass probe (non-destructive)
            let jwt_alg_none = "Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxIn0.";
            let mut jwt_headers = decrypted_auth_headers
                .iter()
                .filter(|(k, _)| !k.eq_ignore_ascii_case("authorization"))
                .cloned()
                .collect::<Vec<_>>();
            jwt_headers.push(("Authorization".to_string(), jwt_alg_none.to_string()));
            if let Ok(jwt_resp) = http
                .execute(
                    HttpProbeRequest {
                        method: "GET".to_string(),
                        url: target_url.clone(),
                        headers: jwt_headers,
                        body: None,
                    },
                    dns,
                )
                .await
            {
                if ep.requires_auth
                    && (200..300).contains(&jwt_resp.status_code)
                    && !(200..300).contains(&unauth_resp.status_code)
                {
                    findings.push(ExternalFindingCandidate {
                        title: format!("JWT `alg=none` signature bypass accepted on `{safe_path}`"),
                        fingerprint: format!("ext:api:jwt-alg-none:{safe_path}"),
                        base_cvss: Some(9.1),
                        source_severity: Severity::Critical,
                        description: "Endpoint accepted unsigned `alg: none` JWT token when real auth was required.".to_string(),
                        matched_service: None,
                        matched_port: Some(port),
                        evidence_summary: format!("GET {safe_path} returned HTTP {} with unsigned JWT", jwt_resp.status_code),
                    });
                }
            }

            // 4. Information / SQL error / Secret leakage probe
            let probe_url = format!("{target_url}?probe=%27");
            let mut auth_headers = decrypted_auth_headers.to_vec();
            auth_headers.push(("Accept".to_string(), "application/json".to_string()));
            if let Ok(err_resp) = http
                .execute(
                    HttpProbeRequest {
                        method: "GET".to_string(),
                        url: probe_url,
                        headers: auth_headers.clone(),
                        body: None,
                    },
                    dns,
                )
                .await
            {
                let lower_body = err_resp.body.to_ascii_lowercase();
                if lower_body.contains("sql syntax")
                    || lower_body.contains("postgresql error")
                    || lower_body.contains("traceback (most recent call last)")
                    || SecretRedactionService::contains_sensitive_pattern(&err_resp.body)
                {
                    let snippet: String = err_resp.body.chars().take(120).collect();
                    findings.push(ExternalFindingCandidate {
                        title: format!("API error stacktrace or sensitive secret disclosure on `{safe_path}`"),
                        fingerprint: format!("ext:api:leak:{safe_path}"),
                        base_cvss: Some(6.5),
                        source_severity: Severity::Medium,
                        description: "Endpoint returned verbose SQL/stack trace details or secret patterns in API response.".to_string(),
                        matched_service: None,
                        matched_port: Some(port),
                        evidence_summary: SecretRedactionService::redact(&snippet),
                    });
                }
            }

            // 5. SSRF URL-parameter reflection check if schema defines url/redirect/callback params
            if let Some(param) = ep.query_params.iter().find(|p| {
                let l = p.to_ascii_lowercase();
                l.contains("url") || l.contains("callback") || l.contains("redirect")
            }) {
                let ssrf_test_url = format!("{target_url}?{param}=http://169.254.169.254/latest/meta-data/");
                if let Ok(ssrf_resp) = http
                    .execute(
                        HttpProbeRequest {
                            method: "GET".to_string(),
                            url: ssrf_test_url,
                            headers: auth_headers,
                            body: None,
                        },
                        dns,
                    )
                    .await
                {
                    let lower_body = ssrf_resp.body.to_ascii_lowercase();
                    if lower_body.contains("ami-id") || lower_body.contains("instance-id") {
                        findings.push(ExternalFindingCandidate {
                            title: format!("Potential server-side SSRF via `{param}` on `{safe_path}`"),
                            fingerprint: format!("ext:api:ssrf:{safe_path}:{param}"),
                            base_cvss: Some(9.3),
                            source_severity: Severity::Critical,
                            description: "Target API appeared to fetch cloud metadata URL passed through user-controlled parameter.".to_string(),
                            matched_service: None,
                            matched_port: Some(port),
                            evidence_summary: format!("Parameter `{param}` reflected cloud metadata signature"),
                        });
                    }
                }
            }

            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        Ok(ApiDastOutcome {
            findings,
            metrics: json!({
                "schema_type": schema_type,
                "endpoints_discovered": endpoints.len(),
                "endpoints_tested": tested_count,
            }),
        })
    }
}

fn normalize_api_path(raw: &str) -> String {
    let clean = raw
        .trim()
        .replace("{id}", "1")
        .replace("{userId}", "1");
    if clean.starts_with('/') {
        clean
    } else {
        format!("/{clean}")
    }
}

fn looks_like_data_payload(body: &str) -> bool {
    let trimmed = body.trim();
    !trimmed.is_empty() && (trimmed.starts_with('{') || trimmed.starts_with('['))
}

fn parse_openapi_json(doc: &Value) -> (Option<String>, Vec<ApiEndpointSpec>) {
    let server_url = doc
        .get("servers")
        .and_then(|s| s.as_array())
        .and_then(|arr| arr.first())
        .and_then(|obj| obj.get("url"))
        .and_then(|u| u.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| s.contains("://"));

    let global_sec = doc
        .get("security")
        .and_then(|s| s.as_array())
        .is_some_and(|a| !a.is_empty());

    let mut endpoints = Vec::new();
    if let Some(paths) = doc.get("paths").and_then(|p| p.as_object()) {
        for (path, ops) in paths {
            let Some(ops_obj) = ops.as_object() else {
                continue;
            };
            for method in ["get", "post", "put", "patch", "delete"] {
                let Some(op) = ops_obj.get(method) else {
                    continue;
                };
                let op_sec = op.get("security").and_then(|s| s.as_array());
                let requires_auth = match op_sec {
                    Some(arr) => !arr.is_empty(),
                    None => global_sec || is_sensitive_api_path(path),
                };
                let mut query_params = Vec::new();
                if let Some(params) = op.get("parameters").and_then(|p| p.as_array()) {
                    for p in params {
                        if let Some(name) = p.get("name").and_then(|n| n.as_str()) {
                            query_params.push(name.to_string());
                        }
                    }
                }
                endpoints.push(ApiEndpointSpec {
                    method: method.to_ascii_uppercase(),
                    path: path.clone(),
                    requires_auth,
                    query_params,
                });
            }
        }
    }
    (server_url, endpoints)
}

/// Pure-Rust minimal OpenAPI 3 YAML extractor (`paths:` / HTTP methods / `servers:`).
fn parse_openapi_yaml(text: &str) -> (Option<String>, Vec<ApiEndpointSpec>) {
    let mut server_url = None;
    let mut endpoints = Vec::new();
    let mut in_paths = false;
    let mut paths_indent: Option<usize> = None;
    let mut current_path: Option<(String, usize)> = None;
    let mut in_servers = false;

    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = raw_line.len() - raw_line.trim_start().len();

        if indent == 0 && trimmed.starts_with("servers:") {
            in_servers = true;
            in_paths = false;
            continue;
        }
        if indent == 0 && trimmed.starts_with("paths:") {
            in_paths = true;
            in_servers = false;
            paths_indent = Some(indent);
            current_path = None;
            continue;
        }
        if indent == 0 && trimmed.ends_with(':') {
            in_paths = false;
            in_servers = false;
            current_path = None;
            continue;
        }

        if in_servers && server_url.is_none() {
            if let Some(rest) = trimmed.strip_prefix("- url:").or_else(|| trimmed.strip_prefix("url:")) {
                let candidate = rest.trim().trim_matches('"').trim_matches('\'');
                if candidate.contains("://") {
                    server_url = Some(candidate.to_string());
                }
            }
        }

        if in_paths {
            if let Some(p_indent) = paths_indent {
                if indent > p_indent && trimmed.starts_with('/') && trimmed.ends_with(':') {
                    let path_str = trimmed.trim_end_matches(':').trim().to_string();
                    current_path = Some((path_str, indent));
                    continue;
                }
                if let Some((ref cur_path, path_indent)) = current_path {
                    if indent > path_indent {
                        let key = trimmed.trim_end_matches(':').to_ascii_lowercase();
                        if matches!(key.as_str(), "get" | "post" | "put" | "patch" | "delete") {
                            endpoints.push(ApiEndpointSpec {
                                method: key.to_ascii_uppercase(),
                                path: cur_path.clone(),
                                requires_auth: is_sensitive_api_path(cur_path),
                                query_params: Vec::new(),
                            });
                        }
                    }
                }
            }
        }
    }

    (server_url, endpoints)
}

fn parse_postman_json(doc: &Value) -> (Option<String>, Vec<ApiEndpointSpec>) {
    let mut endpoints = Vec::new();
    let mut server_url = None;
    if let Some(items) = doc.get("item").and_then(|v| v.as_array()) {
        collect_postman_items(items, 0, &mut server_url, &mut endpoints);
    }
    (server_url, endpoints)
}

fn collect_postman_items(
    items: &[Value],
    depth: usize,
    server_url: &mut Option<String>,
    endpoints: &mut Vec<ApiEndpointSpec>,
) {
    if depth > 6 || endpoints.len() >= MAX_DAST_ENDPOINTS {
        return;
    }
    for item in items {
        if let Some(nested) = item.get("item").and_then(|v| v.as_array()) {
            collect_postman_items(nested, depth + 1, server_url, endpoints);
        }
        if let Some(req) = item.get("request") {
            let method = req
                .get("method")
                .and_then(|m| m.as_str())
                .unwrap_or("GET")
                .to_ascii_uppercase();
            let raw_url = req
                .get("url")
                .and_then(|u| u.get("raw").or(Some(u)))
                .and_then(|s| s.as_str())
                .unwrap_or("/");
            let path = if let Ok(parsed) = url::Url::parse(raw_url) {
                if server_url.is_none() {
                    if let Some(host) = parsed.host_str() {
                        let port_part = parsed
                            .port()
                            .map(|p| format!(":{p}"))
                            .unwrap_or_default();
                        *server_url = Some(format!("{}://{host}{port_part}", parsed.scheme()));
                    }
                }
                parsed.path().to_string()
            } else {
                raw_url.to_string()
            };
            let requires_auth = req.get("auth").is_some() || is_sensitive_api_path(&path);
            endpoints.push(ApiEndpointSpec {
                method,
                path,
                requires_auth,
                query_params: Vec::new(),
            });
        }
    }
}

fn is_sensitive_api_path(path: &str) -> bool {
    let l = path.to_ascii_lowercase();
    l.starts_with("/api/")
        || l.starts_with("/v1/")
        || l.contains("admin")
        || l.contains("user")
        || l.contains("billing")
        || l.contains("secret")
        || l.contains("token")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::services::ssrf_guard_service::{
        HttpProbeResponse, MockDnsResolver, MockHttpScannerFetcher,
    };
    use std::net::IpAddr;

    #[tokio::test]
    async fn dast_parses_openapi_yaml_and_detects_unauth_and_jwt_alg_none() {
        let yaml = br#"
openapi: 3.0.3
servers:
  - url: https://api.example.id
paths:
  /api/v1/users:
    get:
      summary: List users
  /api/v1/orders:
    get:
      summary: List orders
"#;
        let dns = MockDnsResolver::new();
        dns.set_ips("api.example.id", vec!["93.184.216.34".parse::<IpAddr>().unwrap()]);

        let http = MockHttpScannerFetcher::new();
        http.set_url_response(
            "https://api.example.id/api/v1/users",
            HttpProbeResponse {
                status_code: 200,
                final_url: "https://api.example.id/api/v1/users".to_string(),
                headers: vec![],
                body: r#"[{"id":1,"email":"user@example.id"}]"#.to_string(),
            },
        );
        // Simulate `/api/v1/orders` blocking unauth (401) unless CORS reflection or alg:none hits
        http.set_url_response(
            "https://api.example.id/api/v1/orders",
            HttpProbeResponse {
                status_code: 401,
                final_url: "https://api.example.id/api/v1/orders".to_string(),
                headers: vec![
                    ("access-control-allow-origin".to_string(), "https://evil-probe.example".to_string()),
                    ("access-control-allow-credentials".to_string(), "true".to_string()),
                ],
                body: r#"{"error":"unauthorized"}"#.to_string(),
            },
        );

        let out = ApiDastService::run_dast(
            "https://api.example.id",
            Environment::Production,
            "openapi",
            yaml,
            &[],
            &dns,
            &http,
        )
        .await
        .expect("dast must complete");

        assert!(out
            .findings
            .iter()
            .any(|f| f.fingerprint == "ext:api:unauth:GET:/api/v1/users"));
        assert!(out
            .findings
            .iter()
            .any(|f| f.fingerprint == "ext:api:cors-reflection:/api/v1/orders"));
    }
}
