use chrono::{Duration as ChronoDuration, Utc};
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{Postgres, Transaction};
use subtle::ConstantTimeEq;
use url::Url;
use uuid::Uuid;

use crate::app::http::{
    controllers::auth_controller::audit,
    resources::control_plane::ApiError,
};
use crate::app::services::ssrf_guard_service::{
    DnsResolver, HttpProbeRequest, HttpScannerFetcher, SsrfGuardService,
};

pub const VERIFY_WELL_KNOWN_PATH: &str = "/.well-known/kawalops-verify.txt";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationMethod {
    DnsTxt,
    HttpFile,
    AgentHost,
}

impl VerificationMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DnsTxt => "dns_txt",
            Self::HttpFile => "http_file",
            Self::AgentHost => "agent_host",
        }
    }

    pub fn from_str_opt(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "dns_txt" => Some(Self::DnsTxt),
            "http_file" => Some(Self::HttpFile),
            "agent_host" => Some(Self::AgentHost),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct AssetVerificationRecord {
    pub tenant_id: Uuid,
    pub id: Uuid,
    pub asset_id: Uuid,
    pub method: String,
    pub challenge_token: String,
    pub dns_record_name: String,
    pub http_probe_path: String,
    pub status: String,
    pub last_error: Option<String>,
    pub expires_at: chrono::DateTime<Utc>,
    pub verified_at: Option<chrono::DateTime<Utc>>,
    pub created_at: chrono::DateTime<Utc>,
}

#[derive(Debug, sqlx::FromRow)]
struct AssetTargetRow {
    asset_type: String,
    identifier: String,
    verification_status: Option<String>,
}

pub struct OwnershipVerificationService;

impl OwnershipVerificationService {
    /// Parses a domain/api_endpoint identifier into `(scheme_hint, hostname, port)` safely.
    pub fn parse_target_endpoint(identifier: &str) -> Result<(String, String, u16), ApiError> {
        let trimmed = identifier.trim();
        if trimmed.is_empty() {
            return Err(ApiError::invalid("Asset identifier is empty"));
        }

        let url = if trimmed.contains("://") {
            Url::parse(trimmed).map_err(|_| ApiError::invalid("Invalid external asset URL"))?
        } else {
            Url::parse(&format!("https://{trimmed}"))
                .map_err(|_| ApiError::invalid("Invalid external domain identifier"))?
        };

        let scheme = match url.scheme() {
            "http" => "http".to_string(),
            "https" => "https".to_string(),
            _ => return Err(ApiError::invalid("External asset scheme must be http or https")),
        };
        let host = url
            .host_str()
            .ok_or_else(|| ApiError::invalid("Asset hostname is missing"))?
            .to_ascii_lowercase();
        SsrfGuardService::check_literal_hostname_or_ip(&host)
            .map_err(|e| ApiError::invalid(e.to_string()))?;

        let port = url.port_or_known_default().unwrap_or(443);
        Ok((scheme, host, port))
    }

    pub async fn issue_challenge(
        tx: &mut Transaction<'_, Postgres>,
        tenant_id: Uuid,
        asset_id: Uuid,
        method: VerificationMethod,
    ) -> Result<AssetVerificationRecord, ApiError> {
        let asset: AssetTargetRow = sqlx::query_as(
            "SELECT asset_type, identifier, verification_status
             FROM assets WHERE id = $1 FOR UPDATE",
        )
        .bind(asset_id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(ApiError::NOT_FOUND)?;

        if !matches!(asset.asset_type.as_str(), "domain" | "api_endpoint") {
            return Err(ApiError::invalid(
                "Ownership verification applies only to domain and api_endpoint assets",
            ));
        }

        let (scheme, host, port) = Self::parse_target_endpoint(&asset.identifier)?;
        let token_bytes: [u8; 16] = rand::thread_rng().gen();
        let token = format!("kawalops-verify={}", hex_encode(&token_bytes));
        let dns_record_name = format!("_kawalops-verify.{host}");
        let port_suffix = match (scheme.as_str(), port) {
            ("https", 443) | ("http", 80) => String::new(),
            _ => format!(":{port}"),
        };
        let http_probe_path = format!("{scheme}://{host}{port_suffix}{VERIFY_WELL_KNOWN_PATH}");
        let id = Uuid::new_v4();
        let expires_at = Utc::now() + ChronoDuration::days(7);

        let rec = sqlx::query_as::<_, AssetVerificationRecord>(
            "INSERT INTO asset_verifications (
                tenant_id, id, asset_id, method, challenge_token,
                dns_record_name, http_probe_path, status, expires_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, 'pending', $8)
             RETURNING tenant_id, id, asset_id, method, challenge_token,
                       dns_record_name, http_probe_path, status, last_error,
                       expires_at, verified_at, created_at",
        )
        .bind(tenant_id)
        .bind(id)
        .bind(asset_id)
        .bind(method.as_str())
        .bind(&token)
        .bind(&dns_record_name)
        .bind(&http_probe_path)
        .bind(expires_at)
        .fetch_one(&mut **tx)
        .await?;

        Ok(rec)
    }

    pub async fn confirm_verification(
        tx: &mut Transaction<'_, Postgres>,
        tenant_id: Uuid,
        actor_user_id: Uuid,
        asset_id: Uuid,
        verification_id: Option<Uuid>,
        dns: &dyn DnsResolver,
        http: &dyn HttpScannerFetcher,
    ) -> Result<AssetVerificationRecord, ApiError> {
        let asset: AssetTargetRow = sqlx::query_as(
            "SELECT asset_type, identifier, verification_status
             FROM assets WHERE id = $1 FOR UPDATE",
        )
        .bind(asset_id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(ApiError::NOT_FOUND)?;

        if !matches!(asset.asset_type.as_str(), "domain" | "api_endpoint") {
            return Err(ApiError::invalid(
                "Ownership verification applies only to domain and api_endpoint assets",
            ));
        }

        let challenge: AssetVerificationRecord = if let Some(vid) = verification_id {
            sqlx::query_as(
                "SELECT tenant_id, id, asset_id, method, challenge_token,
                        dns_record_name, http_probe_path, status, last_error,
                        expires_at, verified_at, created_at
                 FROM asset_verifications WHERE asset_id = $1 AND id = $2 FOR UPDATE",
            )
            .bind(asset_id)
            .bind(vid)
            .fetch_optional(&mut **tx)
            .await?
            .ok_or(ApiError::NOT_FOUND)?
        } else {
            sqlx::query_as(
                "SELECT tenant_id, id, asset_id, method, challenge_token,
                        dns_record_name, http_probe_path, status, last_error,
                        expires_at, verified_at, created_at
                 FROM asset_verifications
                 WHERE asset_id = $1
                 ORDER BY created_at DESC LIMIT 1 FOR UPDATE",
            )
            .bind(asset_id)
            .fetch_optional(&mut **tx)
            .await?
            .ok_or_else(|| {
                ApiError::invalid("Issue a verification challenge before confirming ownership")
            })?
        };

        if challenge.expires_at < Utc::now() {
            let expired = sqlx::query_as::<_, AssetVerificationRecord>(
                "UPDATE asset_verifications
                 SET status = 'expired',
                     last_error = 'Verification challenge expired; issue a new challenge',
                     updated_at = now()
                 WHERE id = $1
                 RETURNING tenant_id, id, asset_id, method, challenge_token,
                           dns_record_name, http_probe_path, status, last_error,
                           expires_at, verified_at, created_at",
            )
            .bind(challenge.id)
            .fetch_one(&mut **tx)
            .await?;
            return Ok(expired);
        }

        let (_, host, _) = Self::parse_target_endpoint(&asset.identifier)?;

        let check_res: Result<(), String> = match challenge.method.as_str() {
            "dns_txt" => match dns.query_txt(&challenge.dns_record_name).await {
                Ok(records) => {
                    let expected = challenge.challenge_token.as_bytes();
                    let matched = records.iter().any(|r| {
                        let candidate = r.trim().as_bytes();
                        candidate.len() == expected.len() && candidate.ct_eq(expected).into()
                    });
                    if matched {
                        Ok(())
                    } else {
                        Err(format!(
                            "Challenge token not found in DNS TXT `{}`",
                            challenge.dns_record_name
                        ))
                    }
                }
                Err(e) => Err(format!("DNS TXT lookup failed: {e}")),
            },
            "http_file" => {
                // SSRF check runs cleanly inside HttpScannerFetcher + validate_url_and_pin
                match http
                    .execute(
                        HttpProbeRequest {
                            method: "GET".to_string(),
                            url: challenge.http_probe_path.clone(),
                            headers: vec![(
                                "User-Agent".to_string(),
                                "KawalOps-Verifier/2.0".to_string(),
                            )],
                            body: None,
                        },
                        dns,
                    )
                    .await
                {
                    Ok(resp) if !(200..300).contains(&resp.status_code) => Err(format!(
                        "HTTP probe `{}` returned status {}",
                        challenge.http_probe_path, resp.status_code
                    )),
                    Ok(resp) => {
                        let expected = challenge.challenge_token.as_bytes();
                        let matched = resp.body.lines().any(|line| {
                            let candidate = line.trim().as_bytes();
                            candidate.len() == expected.len() && candidate.ct_eq(expected).into()
                        });
                        if matched {
                            Ok(())
                        } else {
                            Err("HTTP verification file content did not match challenge token"
                                .to_string())
                        }
                    }
                    Err(e) => Err(format!("HTTP verification probe blocked/failed: {e}")),
                }
            }
            "agent_host" => {
                // Check if tenant has an active server agent matching host identifier or resolved public IP
                let server_identifiers: Vec<String> = sqlx::query_scalar(
                    "SELECT a.identifier
                     FROM assets a
                     JOIN server_agents sa ON (sa.tenant_id, sa.asset_id) = (a.tenant_id, a.id)
                     WHERE a.asset_type = 'server'
                       AND a.status = 'active'
                       AND sa.revoked_at IS NULL",
                )
                .fetch_all(&mut **tx)
                .await?;

                let target_ips = dns.resolve_ips(&host).await.unwrap_or_default();
                let matched = server_identifiers.iter().any(|sid| {
                    let clean_sid = sid.trim().to_ascii_lowercase();
                    clean_sid == host
                        || target_ips.iter().any(|ip| ip.to_string() == clean_sid)
                });
                if matched {
                    Ok(())
                } else {
                    Err(format!(
                        "No active KawalOps Server Agent matched host `{host}` in this tenant"
                    ))
                }
            }
            other => Err(format!("Unsupported verification method `{other}`")),
        };

        match check_res {
            Ok(()) => {
                let updated = sqlx::query_as::<_, AssetVerificationRecord>(
                    "UPDATE asset_verifications
                     SET status = 'verified', verified_by_user_id = $2,
                         last_error = NULL, verified_at = now(), updated_at = now()
                     WHERE id = $1
                     RETURNING tenant_id, id, asset_id, method, challenge_token,
                               dns_record_name, http_probe_path, status, last_error,
                               expires_at, verified_at, created_at",
                )
                .bind(challenge.id)
                .bind(actor_user_id)
                .fetch_one(&mut **tx)
                .await?;

                sqlx::query(
                    "UPDATE assets SET verification_status = 'verified', domain_agent_proof_id = NULL, updated_at = now() WHERE id = $1",
                )
                .bind(asset_id)
                .execute(&mut **tx)
                .await?;

                audit(
                    tx,
                    tenant_id,
                    actor_user_id,
                    "asset.ownership_verified",
                    Some(asset_id),
                    json!({
                        "verification_id": updated.id,
                        "method": updated.method,
                        "previous_status": asset.verification_status,
                    }),
                )
                .await?;

                Ok(updated)
            }
            Err(reason) => {
                let failed = sqlx::query_as::<_, AssetVerificationRecord>(
                    "UPDATE asset_verifications
                     SET status = 'failed', last_error = $2, updated_at = now()
                     WHERE id = $1
                     RETURNING tenant_id, id, asset_id, method, challenge_token,
                               dns_record_name, http_probe_path, status, last_error,
                               expires_at, verified_at, created_at",
                )
                .bind(challenge.id)
                .bind(&reason)
                .fetch_one(&mut **tx)
                .await?;

                audit(
                    tx,
                    tenant_id,
                    actor_user_id,
                    "asset.ownership_verification_failed",
                    Some(asset_id),
                    json!({
                        "verification_id": challenge.id,
                        "method": challenge.method,
                        "reason": reason,
                    }),
                )
                .await?;

                Ok(failed)
            }
        }
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}
