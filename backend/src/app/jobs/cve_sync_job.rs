use std::collections::HashSet;

use serde_json::{json, Value};
use sqlx::PgPool;
use tokio::io::{AsyncBufRead, AsyncBufReadExt};
use tracing::{info, warn};
use uuid::Uuid;

use crate::app::{
    http::middleware::tenant_rls::begin_tenant_rls_transaction,
    jobs::worker::JobQueueWorker,
    services::cve_matcher_service::CveMatcherService,
};

const MAX_STREAM_ITEM_BYTES: usize = 2 * 1024 * 1024;
const UPSERT_BATCH_SIZE: usize = 100;

#[derive(Debug, Clone, PartialEq)]
pub struct NormalizedAdvisory {
    pub source: String,
    pub advisory_id: String,
    pub ecosystem: String,
    pub package_name: String,
    pub advisory: Value,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncFeedSummary {
    pub items_parsed: usize,
    pub rows_upserted: usize,
    pub queued_agents: usize,
}

/// Incremental JSON item extractor consuming OSV / NVD feeds with bounded memory (< 4 MB RSS):
/// - Supports top-level JSON arrays (`[ {...}, {...} ]`)
/// - Supports NVD 2.0 containers (`{ ..., "vulnerabilities": [ {...}, ... ] }`)
/// - Supports NDJSON (`{...}\n{...}`)
pub async fn sync_advisory_stream<R: AsyncBufRead + Unpin>(
    pool: &PgPool,
    source_hint: &str,
    reader: R,
) -> Result<SyncFeedSummary, Box<dyn std::error::Error + Send + Sync>> {
    let mut scanner = StreamingJsonItemScanner::new(reader);
    let mut summary = SyncFeedSummary::default();
    let mut batch: Vec<NormalizedAdvisory> = Vec::with_capacity(UPSERT_BATCH_SIZE);
    let mut affected_packages: HashSet<String> = HashSet::new();

    while let Some(raw_item) = scanner.next_item().await? {
        summary.items_parsed += 1;
        let Ok(value) = serde_json::from_slice::<Value>(&raw_item) else {
            continue;
        };
        for normalized in normalize_advisory_item(source_hint, &value) {
            affected_packages.insert(normalized.package_name.to_ascii_lowercase());
            batch.push(normalized);
            if batch.len() >= UPSERT_BATCH_SIZE {
                summary.rows_upserted += upsert_advisory_batch(pool, &batch).await?;
                batch.clear();
            }
        }
    }

    if !batch.is_empty() {
        summary.rows_upserted += upsert_advisory_batch(pool, &batch).await?;
    }

    if !affected_packages.is_empty() {
        let pkg_list: Vec<String> = affected_packages.into_iter().collect();
        summary.queued_agents = enqueue_matching_agents_across_tenants(pool, &pkg_list).await?;
    }

    Ok(summary)
}

/// Fetches configured `CVE_FEED_URLS` (comma-separated HTTP/HTTPS URLs) using chunked
/// streaming into `sync_advisory_stream` so large feeds never load wholly into VPS RAM.
pub async fn sync_configured_feeds(
    pool: &PgPool,
) -> Result<usize, Box<dyn std::error::Error + Send + Sync>> {
    let raw_urls = std::env::var("CVE_FEED_URLS").unwrap_or_default();
    let urls: Vec<String> = raw_urls
        .split(',')
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .map(ToOwned::to_owned)
        .collect();

    if urls.is_empty() {
        return Ok(0);
    }

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(60))
        .build()?;

    let mut total_upserted = 0usize;
    for url in urls {
        let source_hint = if url.contains("nvd.nist.gov") {
            "nvd"
        } else {
            "osv"
        };

        let response = client.get(&url).send().await?.error_for_status()?;
        let (writer, reader) = tokio::io::duplex(64 * 1024);

        let stream_task = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            let mut resp = response;
            let mut writer = writer;
            while let Some(chunk) = resp.chunk().await? {
                writer.write_all(&chunk).await?;
            }
            writer.shutdown().await?;
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
        });

        let summary =
            sync_advisory_stream(pool, source_hint, tokio::io::BufReader::new(reader)).await?;
        stream_task.await??;
        total_upserted += summary.rows_upserted;

        info!(
            feed_url = %url,
            items_parsed = summary.items_parsed,
            rows_upserted = summary.rows_upserted,
            queued_agents = summary.queued_agents,
            "Completed streaming CVE advisory sync"
        );
    }

    Ok(total_upserted)
}

/// Processes pending `cve.match_agent` jobs per tenant using RLS transactions and
/// `FOR UPDATE SKIP LOCKED`.
pub async fn tick_tenant_cve_jobs(pool: &PgPool) -> Result<usize, sqlx::Error> {
    let mut processed = 0usize;
    let mut cursor: Option<Uuid> = None;

    loop {
        let tenants: Vec<Uuid> = sqlx::query_scalar(
            "SELECT DISTINCT t.tenant_id FROM users u
             CROSS JOIN LATERAL unnest(u.tenant_locators) AS t(tenant_id)
             WHERE $1::uuid IS NULL OR t.tenant_id > $1
             ORDER BY t.tenant_id LIMIT 100",
        )
        .bind(cursor)
        .fetch_all(pool)
        .await?;

        if tenants.is_empty() {
            break;
        }

        for tenant in tenants {
            cursor = Some(tenant);
            processed += tick_one_tenant_cve_jobs(pool, tenant).await?;
        }
    }

    Ok(processed)
}

pub async fn tick_one_tenant_cve_jobs(pool: &PgPool, tenant_id: Uuid) -> Result<usize, sqlx::Error> {
    let mut processed = 0usize;

    loop {
        let mut tx = begin_tenant_rls_transaction(pool, tenant_id).await?;
        let job: Option<(Uuid, Value, i32, i32)> = sqlx::query_as(
            "WITH next_job AS (
                SELECT id FROM jobs
                WHERE queue_name = 'default'
                  AND job_type = 'cve.match_agent'
                  AND status = 'pending'
                  AND available_at <= now()
                  AND attempts < max_attempts
                ORDER BY available_at, created_at, id
                LIMIT 1
                FOR UPDATE SKIP LOCKED
             )
             UPDATE jobs j
             SET status = 'running', attempts = attempts + 1, locked_at = now(),
                 locked_by = 'cve-matcher-worker', updated_at = now()
             FROM next_job
             WHERE j.id = next_job.id
             RETURNING j.id, j.payload, j.attempts, j.max_attempts",
        )
        .fetch_optional(&mut *tx)
        .await?;

        let Some((job_id, payload, attempts, max_attempts)) = job else {
            tx.commit().await?;
            break;
        };

        let maybe_agent_id = payload
            .get("agent_id")
            .and_then(|v| v.as_str())
            .and_then(|s| s.parse::<Uuid>().ok());

        let match_res = match maybe_agent_id {
            Some(agent_id) => CveMatcherService::match_agent(&mut tx, agent_id)
                .await
                .map(|_| ())
                .map_err(|e| e.to_string()),
            None => Err("missing agent_id in cve.match_agent payload".to_owned()),
        };

        match match_res {
            Ok(()) => {
                sqlx::query(
                    "UPDATE jobs
                     SET status = 'completed', locked_at = NULL, locked_by = NULL, updated_at = now()
                     WHERE id = $1",
                )
                .bind(job_id)
                .execute(&mut *tx)
                .await?;
                processed += 1;
            }
            Err(err_msg) => {
                let next_status = if attempts >= max_attempts {
                    "failed"
                } else {
                    "pending"
                };
                let backoff = JobQueueWorker::compute_backoff_seconds(attempts) as f64;
                sqlx::query(
                    "UPDATE jobs
                     SET status = $2,
                         last_error = $3,
                         locked_at = NULL,
                         locked_by = NULL,
                         available_at = CASE WHEN $2 = 'pending' THEN now() + make_interval(secs => $4) ELSE available_at END,
                         updated_at = now()
                     WHERE id = $1",
                )
                .bind(job_id)
                .bind(next_status)
                .bind(err_msg)
                .bind(backoff)
                .execute(&mut *tx)
                .await?;
                warn!(job_id = %job_id, "CVE match job failed; scheduled retry or failed");
            }
        }

        tx.commit().await?;
    }

    Ok(processed)
}

async fn upsert_advisory_batch(
    pool: &PgPool,
    rows: &[NormalizedAdvisory],
) -> Result<usize, sqlx::Error> {
    if rows.is_empty() {
        return Ok(0);
    }

    let sources: Vec<&str> = rows.iter().map(|r| r.source.as_str()).collect();
    let advisory_ids: Vec<&str> = rows.iter().map(|r| r.advisory_id.as_str()).collect();
    let ecosystems: Vec<&str> = rows.iter().map(|r| r.ecosystem.as_str()).collect();
    let packages: Vec<&str> = rows.iter().map(|r| r.package_name.as_str()).collect();
    let payloads: Vec<&Value> = rows.iter().map(|r| &r.advisory).collect();

    let result = sqlx::query(
        "INSERT INTO cve_advisories (source, advisory_id, ecosystem, package_name, advisory, updated_at)
         SELECT * FROM unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::jsonb[]) AS t(s, aid, eco, pkg, adv),
                LATERAL (SELECT now() AS updated_at) ts
         ON CONFLICT (source, advisory_id, ecosystem, package_name)
         DO UPDATE SET advisory = excluded.advisory, updated_at = excluded.updated_at",
    )
    .bind(&sources)
    .bind(&advisory_ids)
    .bind(&ecosystems)
    .bind(&packages)
    .bind(&payloads)
    .execute(pool)
    .await?;

    Ok(result.rows_affected() as usize)
}

async fn enqueue_matching_agents_across_tenants(
    pool: &PgPool,
    package_names_lower: &[String],
) -> Result<usize, sqlx::Error> {
    let mut queued = 0usize;
    let mut cursor: Option<Uuid> = None;

    loop {
        let tenants: Vec<Uuid> = sqlx::query_scalar(
            "SELECT DISTINCT t.tenant_id FROM users u
             CROSS JOIN LATERAL unnest(u.tenant_locators) AS t(tenant_id)
             WHERE $1::uuid IS NULL OR t.tenant_id > $1
             ORDER BY t.tenant_id LIMIT 100",
        )
        .bind(cursor)
        .fetch_all(pool)
        .await?;

        if tenants.is_empty() {
            break;
        }

        for tenant in tenants {
            cursor = Some(tenant);
            let mut tx = begin_tenant_rls_transaction(pool, tenant).await?;
            let agents: Vec<(Uuid, Uuid)> = sqlx::query_as(
                "SELECT sa.id, sa.asset_id
                 FROM sbom_snapshots ss
                 JOIN server_agents sa ON (sa.tenant_id, sa.id) = (ss.tenant_id, ss.agent_id)
                 WHERE sa.revoked_at IS NULL
                   AND EXISTS (
                       SELECT 1 FROM jsonb_array_elements(ss.packages) AS p
                       WHERE lower(p->'key'->>'name') = ANY($1::text[])
                   )",
            )
            .bind(package_names_lower)
            .fetch_all(&mut *tx)
            .await?;

            for (agent_id, asset_id) in agents {
                let res = sqlx::query(
                    "INSERT INTO jobs (queue_name, job_type, tenant_id, payload, status)
                     VALUES ('default', 'cve.match_agent', $1, $2, 'pending')
                     ON CONFLICT (tenant_id, (payload->>'agent_id'))
                     WHERE queue_name = 'default' AND job_type = 'cve.match_agent' AND status = 'pending'
                     DO NOTHING",
                )
                .bind(tenant)
                .bind(json!({"agent_id": agent_id, "asset_id": asset_id}))
                .execute(&mut *tx)
                .await?;
                queued += res.rows_affected() as usize;
            }
            tx.commit().await?;
        }
    }

    Ok(queued)
}

pub fn normalize_advisory_item(source_hint: &str, item: &Value) -> Vec<NormalizedAdvisory> {
    if item.get("cve").is_some() {
        return normalize_nvd_item(item);
    }
    if item.get("affected").is_some() && item.get("id").is_some() {
        return normalize_osv_item(source_hint, item);
    }
    if item
        .get("id")
        .and_then(|v| v.as_str())
        .is_some_and(|id| id.starts_with("CVE-"))
        && item.get("configurations").is_some()
    {
        return normalize_nvd_cve_inner(item);
    }
    Vec::new()
}

fn normalize_osv_item(source_hint: &str, item: &Value) -> Vec<NormalizedAdvisory> {
    let Some(advisory_id) = item.get("id").and_then(|v| v.as_str()).map(str::trim) else {
        return Vec::new();
    };
    if advisory_id.is_empty() {
        return Vec::new();
    }

    let aliases: Vec<String> = item
        .get("aliases")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::trim).map(ToOwned::to_owned))
                .collect()
        })
        .unwrap_or_default();

    let cve_id = if advisory_id.to_ascii_uppercase().starts_with("CVE-") {
        Some(advisory_id.to_ascii_uppercase())
    } else {
        aliases
            .iter()
            .find(|a| a.to_ascii_uppercase().starts_with("CVE-"))
            .map(|a| a.to_ascii_uppercase())
    };

    let summary = item
        .get("summary")
        .or_else(|| item.get("details"))
        .and_then(|v| v.as_str())
        .map(|s| s.chars().take(240).collect::<String>());

    let (base_cvss, severity) = extract_osv_severity(item);

    let Some(affected) = item.get("affected").and_then(|v| v.as_array()) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for entry in affected {
        let Some(pkg) = entry.get("package") else {
            continue;
        };
        let Some(raw_eco) = pkg.get("ecosystem").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(pkg_name) = pkg
            .get("name")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };

        let ecosystem = map_osv_ecosystem(raw_eco);
        let mut ranges = Vec::new();
        if let Some(raw_ranges) = entry.get("ranges").and_then(|v| v.as_array()) {
            for r in raw_ranges {
                let Some(events) = r.get("events").and_then(|v| v.as_array()) else {
                    continue;
                };
                let mut introduced: Option<String> = None;
                for ev in events {
                    if let Some(v) = ev.get("introduced").and_then(|x| x.as_str()) {
                        introduced = Some(v.to_string());
                    } else if let Some(v) = ev.get("fixed").and_then(|x| x.as_str()) {
                        ranges.push(json!({
                            "introduced": introduced.take(),
                            "fixed": v,
                        }));
                    } else if let Some(v) = ev.get("last_affected").and_then(|x| x.as_str()) {
                        ranges.push(json!({
                            "introduced": introduced.take(),
                            "last_affected": v,
                        }));
                    }
                }
            }
        }

        let affected_versions: Vec<String> = entry
            .get("versions")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                    .collect()
            })
            .unwrap_or_default();

        if ranges.is_empty() && affected_versions.is_empty() {
            continue;
        }

        out.push(NormalizedAdvisory {
            source: source_hint.to_string(),
            advisory_id: advisory_id.to_string(),
            ecosystem,
            package_name: pkg_name.to_string(),
            advisory: json!({
                "cve_id": cve_id,
                "aliases": aliases,
                "summary": summary,
                "base_cvss": base_cvss,
                "severity": severity,
                "ranges": ranges,
                "affected_versions": affected_versions,
            }),
        });
    }

    out
}

fn normalize_nvd_item(item: &Value) -> Vec<NormalizedAdvisory> {
    let Some(cve) = item.get("cve") else {
        return Vec::new();
    };
    normalize_nvd_cve_inner(cve)
}

fn normalize_nvd_cve_inner(cve: &Value) -> Vec<NormalizedAdvisory> {
    let Some(cve_id) = cve.get("id").and_then(|v| v.as_str()).map(str::trim) else {
        return Vec::new();
    };
    if cve_id.is_empty() {
        return Vec::new();
    }

    let summary = cve
        .get("descriptions")
        .and_then(|v| v.as_array())
        .and_then(|arr| {
            arr.iter()
                .find(|d| d.get("lang").and_then(|l| l.as_str()) == Some("en"))
                .or_else(|| arr.first())
        })
        .and_then(|d| d.get("value").and_then(|v| v.as_str()))
        .map(|s| s.chars().take(240).collect::<String>());

    let (base_cvss, severity) = extract_nvd_severity(cve);

    let mut by_product: std::collections::BTreeMap<String, Vec<Value>> =
        std::collections::BTreeMap::new();
    let mut exact_by_product: std::collections::BTreeMap<String, Vec<String>> =
        std::collections::BTreeMap::new();

    if let Some(configs) = cve.get("configurations").and_then(|v| v.as_array()) {
        for cfg in configs {
            let Some(nodes) = cfg.get("nodes").and_then(|v| v.as_array()) else {
                continue;
            };
            for node in nodes {
                let Some(matches) = node.get("cpeMatch").and_then(|v| v.as_array()) else {
                    continue;
                };
                for m in matches {
                    if m.get("vulnerable").and_then(|v| v.as_bool()) != Some(true) {
                        continue;
                    }
                    let Some(criteria) = m.get("criteria").and_then(|v| v.as_str()) else {
                        continue;
                    };
                    let parts: Vec<&str> = criteria.split(':').collect();
                    if parts.len() < 6 || parts[0] != "cpe" || parts[2] != "a" {
                        continue;
                    }
                    let product = parts[4].trim();
                    if product.is_empty() || product == "*" || product == "-" {
                        continue;
                    }

                    let v_start_inc = m.get("versionStartIncluding").and_then(|v| v.as_str());
                    let v_end_exc = m.get("versionEndExcluding").and_then(|v| v.as_str());
                    let v_end_inc = m.get("versionEndIncluding").and_then(|v| v.as_str());

                    if v_end_exc.is_some() || v_end_inc.is_some() {
                        by_product
                            .entry(product.to_string())
                            .or_default()
                            .push(json!({
                                "introduced": v_start_inc,
                                "less_than": v_end_exc,
                                "less_than_or_equal": v_end_inc,
                            }));
                    } else if let Some(exact) = parts.get(5).copied() {
                        if exact != "*" && exact != "-" && !exact.is_empty() {
                            exact_by_product
                                .entry(product.to_string())
                                .or_default()
                                .push(exact.to_string());
                        }
                    }
                }
            }
        }
    }

    let mut all_products: HashSet<String> = by_product.keys().cloned().collect();
    all_products.extend(exact_by_product.keys().cloned());

    all_products
        .into_iter()
        .map(|product| {
            let ranges = by_product.remove(&product).unwrap_or_default();
            let affected_versions = exact_by_product.remove(&product).unwrap_or_default();
            NormalizedAdvisory {
                source: "nvd".to_string(),
                advisory_id: cve_id.to_string(),
                ecosystem: "cpe".to_string(),
                package_name: product,
                advisory: json!({
                    "cve_id": cve_id,
                    "aliases": [cve_id],
                    "summary": summary,
                    "base_cvss": base_cvss,
                    "severity": severity,
                    "ranges": ranges,
                    "affected_versions": affected_versions,
                }),
            }
        })
        .collect()
}

fn map_osv_ecosystem(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    let prefix = lower.split(':').next().unwrap_or(&lower);
    match prefix {
        "debian" | "ubuntu" | "deb" => "deb".to_string(),
        "redhat" | "red hat" | "rhel" | "rocky linux" | "almalinux" | "amazon linux" | "rpm" => {
            "rpm".to_string()
        }
        "pypi" => "pypi".to_string(),
        "npm" => "npm".to_string(),
        other => other.to_string(),
    }
}

fn extract_osv_severity(item: &Value) -> (Option<f64>, Option<String>) {
    let mut base_cvss: Option<f64> = item
        .get("database_specific")
        .and_then(|d| d.get("cvss_score"))
        .and_then(|v| v.as_f64());

    if base_cvss.is_none() {
        if let Some(arr) = item.get("severity").and_then(|v| v.as_array()) {
            for s in arr {
                if let Some(score) = s.get("score").and_then(|v| v.as_f64()) {
                    base_cvss = Some(score);
                    break;
                }
            }
        }
    }

    let severity = item
        .get("database_specific")
        .and_then(|d| d.get("severity"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_ascii_lowercase());

    (base_cvss, severity)
}

fn extract_nvd_severity(cve: &Value) -> (Option<f64>, Option<String>) {
    let metrics = cve.get("metrics");
    for key in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"] {
        if let Some(first) = metrics
            .and_then(|m| m.get(key))
            .and_then(|v| v.as_array())
            .and_then(|arr| arr.first())
        {
            let score = first
                .get("cvssData")
                .and_then(|c| c.get("baseScore"))
                .and_then(|v| v.as_f64());
            let sev = first
                .get("cvssData")
                .and_then(|c| c.get("baseSeverity"))
                .or_else(|| first.get("baseSeverity"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_ascii_lowercase());
            if score.is_some() || sev.is_some() {
                return (score, sev);
            }
        }
    }
    (None, None)
}

#[derive(Clone, Copy)]
enum ReturnMode {
    TopArray,
    NvdArray,
    Ndjson,
}

enum StreamState {
    DetectRoot,
    TopArraySeekingItem,
    NvdRootSeekingKey,
    NvdSeekColon,
    NvdSeekArrayOpen,
    NvdArraySeekingItem,
    NdjsonSeekingNext,
    CapturingObject {
        depth: usize,
        in_string: bool,
        escape: bool,
        return_to: ReturnMode,
    },
    SkipValue {
        depth: usize,
        in_string: bool,
        escape: bool,
    },
    Finished,
}

struct StreamingJsonItemScanner<R> {
    reader: R,
    machine: ScannerMachine,
}

struct ScannerMachine {
    state: StreamState,
    item_buf: Vec<u8>,
    key_buf: Vec<u8>,
    key_escape: bool,
    in_key_string: bool,
    skip_first_colon: bool,
}

impl<R: AsyncBufRead + Unpin> StreamingJsonItemScanner<R> {
    fn new(reader: R) -> Self {
        Self {
            reader,
            machine: ScannerMachine {
                state: StreamState::DetectRoot,
                item_buf: Vec::with_capacity(4096),
                key_buf: Vec::with_capacity(64),
                key_escape: false,
                in_key_string: false,
                skip_first_colon: false,
            },
        }
    }

    async fn next_item(&mut self) -> Result<Option<Vec<u8>>, std::io::Error> {
        loop {
            if matches!(self.machine.state, StreamState::Finished) {
                return Ok(None);
            }
            let chunk = self.reader.fill_buf().await?;
            if chunk.is_empty() {
                self.machine.state = StreamState::Finished;
                return Ok(None);
            }

            let mut consumed = 0usize;
            let mut emitted: Option<Vec<u8>> = None;

            for &byte in chunk {
                consumed += 1;
                if let Some(done) = self.machine.feed_byte(byte)? {
                    emitted = Some(done);
                    break;
                }
                if matches!(self.machine.state, StreamState::Finished) {
                    break;
                }
            }

            self.reader.consume(consumed);
            if let Some(item) = emitted {
                return Ok(Some(item));
            }
        }
    }
}

impl ScannerMachine {
    fn feed_byte(&mut self, b: u8) -> Result<Option<Vec<u8>>, std::io::Error> {
        let current = std::mem::replace(&mut self.state, StreamState::Finished);
        match current {
            StreamState::DetectRoot => {
                if b.is_ascii_whitespace() {
                    self.state = StreamState::DetectRoot;
                } else if b == b'[' {
                    self.state = StreamState::TopArraySeekingItem;
                } else if b == b'{' {
                    self.state = StreamState::NvdRootSeekingKey;
                    self.item_buf.clear();
                    self.item_buf.push(b);
                } else {
                    self.state = StreamState::Finished;
                }
                Ok(None)
            }
            StreamState::TopArraySeekingItem => {
                if b.is_ascii_whitespace() || b == b',' {
                    self.state = StreamState::TopArraySeekingItem;
                } else if b == b']' {
                    self.state = StreamState::Finished;
                } else if b == b'{' {
                    self.item_buf.clear();
                    self.item_buf.push(b);
                    self.state = StreamState::CapturingObject {
                        depth: 1,
                        in_string: false,
                        escape: false,
                        return_to: ReturnMode::TopArray,
                    };
                } else {
                    self.state = StreamState::Finished;
                }
                Ok(None)
            }
            StreamState::NvdRootSeekingKey => {
                if self.item_buf.len() >= MAX_STREAM_ITEM_BYTES {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "CVE feed object exceeds bounded memory limit",
                    ));
                }
                self.item_buf.push(b);

                if self.in_key_string {
                    if self.key_escape {
                        self.key_escape = false;
                        if self.key_buf.len() < 128 {
                            self.key_buf.push(b);
                        }
                    } else if b == b'\\' {
                        self.key_escape = true;
                    } else if b == b'"' {
                        self.in_key_string = false;
                        if self.key_buf == b"vulnerabilities" {
                            self.item_buf.clear();
                            self.skip_first_colon = false;
                            self.state = StreamState::NvdSeekColon;
                        } else {
                            self.skip_first_colon = true;
                            self.state = StreamState::NvdSeekColon;
                        }
                    } else if self.key_buf.len() < 128 {
                        self.key_buf.push(b);
                    }
                    if !matches!(self.state, StreamState::NvdSeekColon) {
                        self.state = StreamState::NvdRootSeekingKey;
                    }
                } else if b.is_ascii_whitespace() || b == b',' {
                    self.state = StreamState::NvdRootSeekingKey;
                } else if b == b'"' {
                    self.in_key_string = true;
                    self.key_buf.clear();
                    self.state = StreamState::NvdRootSeekingKey;
                } else if b == b'}' {
                    let out = std::mem::take(&mut self.item_buf);
                    self.state = StreamState::NdjsonSeekingNext;
                    return Ok(Some(out));
                } else {
                    self.state = StreamState::CapturingObject {
                        depth: 1,
                        in_string: false,
                        escape: false,
                        return_to: ReturnMode::Ndjson,
                    };
                }
                Ok(None)
            }
            StreamState::NvdSeekColon => {
                if self.skip_first_colon {
                    if self.item_buf.len() < MAX_STREAM_ITEM_BYTES {
                        self.item_buf.push(b);
                    }
                    if b.is_ascii_whitespace() {
                        self.state = StreamState::NvdSeekColon;
                    } else if b == b':' {
                        self.skip_first_colon = false;
                        self.state = StreamState::SkipValue {
                            depth: 0,
                            in_string: false,
                            escape: false,
                        };
                    } else {
                        self.skip_first_colon = false;
                        self.state = StreamState::Finished;
                    }
                } else if b.is_ascii_whitespace() {
                    self.state = StreamState::NvdSeekColon;
                } else if b == b':' {
                    self.state = StreamState::NvdSeekArrayOpen;
                } else {
                    self.state = StreamState::Finished;
                }
                Ok(None)
            }
            StreamState::SkipValue {
                mut depth,
                mut in_string,
                mut escape,
            } => {
                if self.item_buf.len() >= MAX_STREAM_ITEM_BYTES {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "CVE feed header item exceeds bounded memory limit",
                    ));
                }
                self.item_buf.push(b);
                if in_string {
                    if escape {
                        escape = false;
                    } else if b == b'\\' {
                        escape = true;
                    } else if b == b'"' {
                        in_string = false;
                    }
                    self.state = StreamState::SkipValue {
                        depth,
                        in_string,
                        escape,
                    };
                    return Ok(None);
                }
                match b {
                    b'"' => {
                        self.state = StreamState::SkipValue {
                            depth,
                            in_string: true,
                            escape: false,
                        };
                    }
                    b'{' | b'[' => {
                        depth += 1;
                        self.state = StreamState::SkipValue {
                            depth,
                            in_string: false,
                            escape: false,
                        };
                    }
                    b'}' | b']' if depth > 0 => {
                        depth -= 1;
                        self.state = StreamState::SkipValue {
                            depth,
                            in_string: false,
                            escape: false,
                        };
                    }
                    b',' if depth == 0 => {
                        self.state = StreamState::NvdRootSeekingKey;
                    }
                    b'}' if depth == 0 => {
                        let out = std::mem::take(&mut self.item_buf);
                        self.state = StreamState::NdjsonSeekingNext;
                        return Ok(Some(out));
                    }
                    _ => {
                        self.state = StreamState::SkipValue {
                            depth,
                            in_string: false,
                            escape: false,
                        };
                    }
                }
                Ok(None)
            }
            StreamState::NvdSeekArrayOpen => {
                if b.is_ascii_whitespace() {
                    self.state = StreamState::NvdSeekArrayOpen;
                } else if b == b'[' {
                    self.state = StreamState::NvdArraySeekingItem;
                } else {
                    self.state = StreamState::Finished;
                }
                Ok(None)
            }
            StreamState::NvdArraySeekingItem => {
                if b.is_ascii_whitespace() || b == b',' {
                    self.state = StreamState::NvdArraySeekingItem;
                } else if b == b']' {
                    self.state = StreamState::Finished;
                } else if b == b'{' {
                    self.item_buf.clear();
                    self.item_buf.push(b);
                    self.state = StreamState::CapturingObject {
                        depth: 1,
                        in_string: false,
                        escape: false,
                        return_to: ReturnMode::NvdArray,
                    };
                } else {
                    self.state = StreamState::Finished;
                }
                Ok(None)
            }
            StreamState::CapturingObject {
                mut depth,
                mut in_string,
                mut escape,
                return_to,
            } => {
                if self.item_buf.len() >= MAX_STREAM_ITEM_BYTES {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "CVE advisory JSON item exceeds bounded memory limit",
                    ));
                }
                self.item_buf.push(b);

                if in_string {
                    if escape {
                        escape = false;
                    } else if b == b'\\' {
                        escape = true;
                    } else if b == b'"' {
                        in_string = false;
                    }
                } else {
                    match b {
                        b'"' => in_string = true,
                        b'{' => depth += 1,
                        b'}' => {
                            depth -= 1;
                            if depth == 0 {
                                let out = std::mem::take(&mut self.item_buf);
                                self.state = match return_to {
                                    ReturnMode::TopArray => StreamState::TopArraySeekingItem,
                                    ReturnMode::NvdArray => StreamState::NvdArraySeekingItem,
                                    ReturnMode::Ndjson => StreamState::NdjsonSeekingNext,
                                };
                                return Ok(Some(out));
                            }
                        }
                        _ => {}
                    }
                }

                self.state = StreamState::CapturingObject {
                    depth,
                    in_string,
                    escape,
                    return_to,
                };
                Ok(None)
            }
            StreamState::NdjsonSeekingNext => {
                if b.is_ascii_whitespace() {
                    self.state = StreamState::NdjsonSeekingNext;
                } else if b == b'{' {
                    self.item_buf.clear();
                    self.item_buf.push(b);
                    self.state = StreamState::CapturingObject {
                        depth: 1,
                        in_string: false,
                        escape: false,
                        return_to: ReturnMode::Ndjson,
                    };
                } else {
                    self.state = StreamState::Finished;
                }
                Ok(None)
            }
            StreamState::Finished => {
                self.state = StreamState::Finished;
                Ok(None)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn streams_osv_array_nvd_wrapper_and_ndjson_items() {
        // 1. OSV Array
        let osv_bytes = br#"[
            {"id":"USN-6859-1","aliases":["CVE-2024-6387"],"summary":"OpenSSH RCE","database_specific":{"cvss_score":8.1,"severity":"HIGH"},"affected":[{"package":{"ecosystem":"Ubuntu:24.04","name":"openssh-server"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:9.6p1-3ubuntu13.4"}]}]}]},
            {"id":"CVE-2024-3094","summary":"XZ Utils backdoor","database_specific":{"cvss_score":10.0,"severity":"CRITICAL"},"affected":[{"package":{"ecosystem":"Debian:12","name":"xz-utils"},"versions":["5.6.0-0.2"]}]}
        ]"#;
        let mut scanner = StreamingJsonItemScanner::new(tokio::io::BufReader::new(&osv_bytes[..]));
        let mut osv_items = Vec::new();
        while let Some(raw) = scanner.next_item().await.unwrap() {
            let val: Value = serde_json::from_slice(&raw).unwrap();
            osv_items.extend(normalize_advisory_item("osv", &val));
        }
        assert_eq!(osv_items.len(), 2);
        assert_eq!(osv_items[0].ecosystem, "deb");
        assert_eq!(osv_items[0].package_name, "openssh-server");
        assert_eq!(osv_items[0].advisory["cve_id"], "CVE-2024-6387");
        assert_eq!(osv_items[1].package_name, "xz-utils");

        // 2. NVD 2.0 wrapper with preceding header fields
        let nvd_bytes = br#"{"resultsPerPage":1,"format":"NVD_CVE","vulnerabilities":[
            {"cve":{"id":"CVE-2024-5535","descriptions":[{"lang":"en","value":"OpenSSL SSL_select_next_proto buffer overread"}],"metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":7.5,"baseSeverity":"HIGH"}}]},"configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*","versionStartIncluding":"3.0.0","versionEndExcluding":"3.0.15"}]}]}]}}
        ],"totalResults":1}"#;
        let mut nvd_scanner =
            StreamingJsonItemScanner::new(tokio::io::BufReader::new(&nvd_bytes[..]));
        let mut nvd_items = Vec::new();
        while let Some(raw) = nvd_scanner.next_item().await.unwrap() {
            let val: Value = serde_json::from_slice(&raw).unwrap();
            nvd_items.extend(normalize_advisory_item("nvd", &val));
        }
        assert_eq!(nvd_items.len(), 1);
        assert_eq!(nvd_items[0].ecosystem, "cpe");
        assert_eq!(nvd_items[0].package_name, "openssl");
        assert_eq!(nvd_items[0].advisory["base_cvss"], 7.5);

        // 3. NDJSON
        let ndjson_bytes = br#"{"id":"CVE-2024-0001","affected":[{"package":{"ecosystem":"PyPI","name":"requests"},"ranges":[{"events":[{"introduced":"2.0.0"},{"fixed":"2.32.0"}]}]}]}
{"id":"CVE-2024-0002","affected":[{"package":{"ecosystem":"npm","name":"express"},"versions":["4.18.0"]}]}"#;
        let mut nd_scanner =
            StreamingJsonItemScanner::new(tokio::io::BufReader::new(&ndjson_bytes[..]));
        let mut nd_items = Vec::new();
        while let Some(raw) = nd_scanner.next_item().await.unwrap() {
            let val: Value = serde_json::from_slice(&raw).unwrap();
            nd_items.extend(normalize_advisory_item("osv", &val));
        }
        assert_eq!(nd_items.len(), 2);
        assert_eq!(nd_items[0].ecosystem, "pypi");
        assert_eq!(nd_items[1].ecosystem, "npm");
    }
}
