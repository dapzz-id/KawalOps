use std::{collections::BTreeSet, time::Duration};

use axum::extract::{Path, State};
use chrono::Utc;
use rand::{rngs::OsRng, RngCore};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::{Postgres, Transaction};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::{
    app::{
        http::{
            controllers::{asset_controller::ensure_writable, auth_controller::audit},
            middleware::{auth_jwt::AuthJwt, tenant_rls::begin_tenant_rls_transaction},
            resources::control_plane::{success, ApiError, ApiResult},
        },
        services::{
            ownership_verification_service::OwnershipVerificationService,
            remediation_catalog_service::{encode_hex, RemediationSigner},
            ssrf_guard_service::{DnsResolver, HttpScannerFetcher},
        },
    },
    bootstrap::app_state::AppState,
};

const KIND: &str = "domain.publish_ownership_proof";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Batch {
    hostnames: Vec<String>,
}

#[derive(sqlx::FromRow)]
pub(super) struct Challenge {
    id: Uuid,
    asset_id: Uuid,
    dns_host: String,
    config_token: String,
    operator_id: Uuid,
}

pub async fn schedule(
    State(state): State<AppState>,
    mut session: AuthJwt,
    Path(server): Path<Uuid>,
    axum::Json(input): axum::Json<Batch>,
) -> ApiResult<Value> {
    session.require("asset.write")?;
    session.require("asset.verify")?;
    ensure_writable(&mut session).await?;
    let tenant = session.claims.active_tenant_id;
    let operator = session.claims.sub;
    if !state
        .auth_rate_limit
        .allow(format!("domain-ownership:{operator}"))
    {
        return Err(ApiError::RATE_LIMITED);
    }
    let names: BTreeSet<_> = input
        .hostnames
        .iter()
        .map(|name| name.trim_end_matches('.').to_ascii_lowercase())
        .collect();
    if names.is_empty()
        || input.hostnames.len() > 32
        || names
            .iter()
            .any(|n| !n.contains('.') || !super::server_ssh_controller::valid_hostname(n))
    {
        return Err(ApiError::invalid("Pilih 1 sampai 32 hostname eksplisit."));
    }
    let signer = state
        .remediation_signer
        .as_ref()
        .ok_or(ApiError::UNAVAILABLE)?;
    let (agent, inventory): (Uuid, Value) = sqlx::query_as(
        "SELECT s.id,s.domain_inventory FROM server_agents s
         JOIN assets a ON (a.tenant_id,a.id) = (s.tenant_id,s.asset_id)
         WHERE a.id = $1 AND a.asset_type = 'server' AND a.status = 'active' AND a.archived_at IS NULL
           AND s.revoked_at IS NULL AND NOT s.retirement_only AND s.domain_proof_ready
           AND s.domain_inventory_at > now() - interval '10 minutes'
           AND s.last_heartbeat_at > now() - interval '3 minutes'
           AND s.remediation_key_fingerprint = $2 FOR UPDATE OF s",
    ).bind(server).bind(signer.public_key_fingerprint()).fetch_optional(&mut *session.tx).await?
        .ok_or_else(|| ApiError::conflict("Agent aktif dan izin publikasi bukti domain lokal diperlukan."))?;
    let mut results = Vec::new();
    for hostname in names {
        let mut candidates = inventory
            .as_array()
            .into_iter()
            .flatten()
            .filter(|item| {
                item["hostname"] == hostname && item["port"] == 443 && item["tls"] == true
            })
            .filter_map(|item| item["fingerprint"].as_str());
        let (Some(fingerprint), None) = (candidates.next(), candidates.next()) else {
            results.push(json!({"hostname": hostname, "status": "ambiguous_or_no_https"}));
            continue;
        };
        let matches: Vec<(Uuid, String)> = sqlx::query_as(
            "SELECT id,identifier FROM assets WHERE asset_type = 'domain' AND status IS DISTINCT FROM 'revoked'
             AND lower(rtrim(identifier,'.')) IN ($1,'https://' || $1,'https://' || $1 || '/') LIMIT 2",
        ).bind(&hostname).fetch_all(&mut *session.tx).await?;
        let [(asset, identifier)] = matches.as_slice() else {
            results.push(json!({"hostname": hostname, "status": "import_required"}));
            continue;
        };
        if OwnershipVerificationService::parse_target_endpoint(identifier).ok()
            != Some(("https".into(), hostname.clone(), 443))
        {
            results.push(json!({"hostname": hostname, "status": "ambiguous_or_no_https"}));
            continue;
        }
        if let Some(existing) = sqlx::query_scalar::<_, String>(
            "SELECT CASE WHEN app_current_server_domain_proof($1,p.id) THEN 'verified' ELSE 'pending' END
             FROM server_domain_proofs p
             WHERE asset_id=$1 AND agent_id=$2 AND inventory_fingerprint=$3
               AND (app_current_server_domain_proof($1,p.id) OR (verified_at IS NULL AND upload_deadline > now()))
             ORDER BY verified_at DESC NULLS LAST LIMIT 1",
        ).bind(asset).bind(agent).bind(fingerprint).fetch_optional(&mut *session.tx).await? {
            results.push(json!({"hostname":hostname,"status":existing}));
            continue;
        }
        let live: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM server_domain_proofs WHERE agent_id=$1 AND valid_until > now() AND (verified_at IS NOT NULL OR upload_deadline>now())",
        ).bind(agent).fetch_one(&mut *session.tx).await?;
        if live >= 128 {
            results.push(json!({"hostname":hostname,"status":"limit"}));
            continue;
        }
        create_proof(
            &mut session.tx,
            signer,
            tenant,
            agent,
            *asset,
            operator,
            &hostname,
            fingerprint,
        )
        .await?;
        results.push(json!({"hostname":hostname,"status":"pending"}));
    }
    audit(
        &mut session.tx,
        tenant,
        operator,
        "asset.domain_proofs_requested",
        Some(server),
        json!({"count":results.len()}),
    )
    .await?;
    session.tx.commit().await?;
    success(json!({"results":results}))
}

#[allow(clippy::too_many_arguments)]
async fn create_proof(
    tx: &mut Transaction<'_, Postgres>,
    signer: &RemediationSigner,
    tenant: Uuid,
    agent: Uuid,
    asset: Uuid,
    operator: Uuid,
    hostname: &str,
    fingerprint: &str,
) -> Result<(), ApiError> {
    let id = Uuid::new_v4();
    let mut token = [0; 32];
    let mut salt = [0; 16];
    OsRng.fill_bytes(&mut token);
    OsRng.fill_bytes(&mut salt);
    let token = encode_hex(&token);
    let nonce = encode_hex(&salt);
    let now = Utc::now().timestamp();
    let deadline = now + 300;
    let valid_until = now + 86_400;
    let params = params(hostname, fingerprint, &token, valid_until);
    let signature = signer.sign_job(id, tenant, agent, KIND, &params, &nonce, deadline);
    sqlx::query(
        "INSERT INTO server_domain_proofs
         (tenant_id,id,asset_id,agent_id,operator_id,dns_host,inventory_fingerprint,config_token,upload_deadline,valid_until,nonce,signature)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,to_timestamp($9),to_timestamp($10),$11,$12)",
    ).bind(tenant).bind(id).bind(asset).bind(agent).bind(operator).bind(hostname).bind(fingerprint)
        .bind(&token).bind(deadline as f64).bind(valid_until as f64).bind(nonce).bind(signature)
        .execute(&mut **tx).await?;
    Ok(())
}

fn params(hostname: &str, fingerprint: &str, token: &str, valid_until: i64) -> String {
    json!({"fingerprint":fingerprint,"hostname":hostname,"token":token,"valid_until":valid_until})
        .to_string()
}

pub(super) async fn heartbeat(
    tx: &mut Transaction<'_, Postgres>,
    tenant: Uuid,
    agent: Uuid,
    signer: Option<&RemediationSigner>,
    published: &[Uuid],
) -> Result<(Vec<Value>, Vec<Challenge>), ApiError> {
    let ready = signer.is_some();
    if published.len() > 32 {
        return Err(ApiError::invalid("Invalid published domain proofs"));
    }
    sqlx::query("UPDATE server_agents SET domain_proof_ready=$2 WHERE id=$1 AND domain_proof_ready IS DISTINCT FROM $2")
        .bind(agent).bind(ready).execute(&mut **tx).await?;
    let Some(signer) = signer else {
        return Ok((Vec::new(), Vec::new()));
    };
    sqlx::query(
        "UPDATE server_domain_proofs SET published_at=now()
        WHERE agent_id=$1 AND id=ANY($2) AND published_at IS NULL AND upload_deadline > now()",
    )
    .bind(agent)
    .bind(published)
    .execute(&mut **tx)
    .await?;
    let expiring: Vec<(Uuid, Uuid, String, String)> = sqlx::query_as(
        "SELECT p.asset_id,p.operator_id,p.dns_host,p.inventory_fingerprint
         FROM server_domain_proofs p JOIN assets d ON (d.tenant_id,d.id)=(p.tenant_id,p.asset_id)
         WHERE p.agent_id=$1 AND d.domain_agent_proof_id=p.id AND d.archived_at IS NULL
           AND d.verification_status='verified' AND d.status IS DISTINCT FROM 'revoked'
           AND p.valid_until BETWEEN now()+interval '5 minutes' AND now()+interval '2 hours'
           AND app_current_server_domain_proof(p.asset_id,p.id)
           AND NOT EXISTS (SELECT 1 FROM server_domain_proofs q
               WHERE q.agent_id=p.agent_id AND q.asset_id=p.asset_id AND q.id<>p.id
                 AND q.upload_deadline>now()-interval '30 minutes')
         ORDER BY p.valid_until LIMIT 4",
    )
    .bind(agent)
    .fetch_all(&mut **tx)
    .await?;
    for (asset, operator, hostname, fingerprint) in expiring {
        create_proof(
            tx,
            signer,
            tenant,
            agent,
            asset,
            operator,
            &hostname,
            &fingerprint,
        )
        .await?;
    }
    let work = sqlx::query_scalar(
        "SELECT jsonb_build_object('id',p.id,'tenant_id',p.tenant_id,'agent_id',p.agent_id,'hostname',p.dns_host,
         'fingerprint',p.inventory_fingerprint,'token',p.config_token,'valid_until',floor(extract(epoch FROM p.valid_until))::bigint,
         'expires_at',floor(extract(epoch FROM p.upload_deadline))::bigint,'nonce',p.nonce,'signature',p.signature)
         FROM server_domain_proofs p JOIN server_agents s ON (s.tenant_id,s.id)=(p.tenant_id,p.agent_id)
         WHERE p.agent_id=$1 AND p.published_at IS NULL AND p.upload_deadline > now()
           AND s.domain_inventory @> jsonb_build_array(jsonb_build_object('hostname',p.dns_host,'port',443,'tls',true,'fingerprint',p.inventory_fingerprint))
         ORDER BY p.upload_deadline,p.id LIMIT 12",
    ).bind(agent).fetch_all(&mut **tx).await?;
    let checks = sqlx::query_as(
        "UPDATE server_domain_proofs p SET checked_at=now()
         WHERE p.id IN (
            SELECT id FROM server_domain_proofs WHERE agent_id=$1 AND published_at IS NOT NULL
              AND verified_at IS NULL AND upload_deadline > now()
              AND (checked_at IS NULL OR checked_at < now()-interval '20 seconds')
            ORDER BY checked_at NULLS FIRST,id LIMIT 4 FOR UPDATE SKIP LOCKED
         ) RETURNING id,asset_id,dns_host,config_token,operator_id",
    )
    .bind(agent)
    .fetch_all(&mut **tx)
    .await?;
    Ok((work, checks))
}

pub(super) fn confirm_public(state: &AppState, tenant: Uuid, checks: Vec<Challenge>) {
    if checks.is_empty() {
        return;
    }
    let slots = state.domain_proof_slots.clone();
    let Ok(permit) = slots.try_acquire_owned() else {
        return;
    };
    let state = state.clone();
    tokio::spawn(async move {
        let _permit = permit;
        for proof in checks {
            if !probe(
                state.scanner_http_fetcher.as_ref(),
                state.dns_resolver.as_ref(),
                &proof,
            )
            .await
            {
                continue;
            }
            if record_verified(&state, tenant, &proof).await.is_err() {
                tracing::warn!(proof_id = %proof.id, "Failed to record agent domain proof");
            }
        }
    });
}

async fn record_verified(
    state: &AppState,
    tenant: Uuid,
    proof: &Challenge,
) -> Result<(), ApiError> {
    let pool = state.db_pool.as_ref().ok_or(ApiError::UNAVAILABLE)?;
    let mut tx = begin_tenant_rls_transaction(pool, tenant).await?;
    apply_verified(&mut tx, tenant, proof).await?;
    tx.commit().await?;
    Ok(())
}

async fn apply_verified(
    tx: &mut Transaction<'_, Postgres>,
    tenant: Uuid,
    proof: &Challenge,
) -> Result<(), ApiError> {
    if sqlx::query("UPDATE server_domain_proofs SET verified_at=now() WHERE id=$1 AND upload_deadline>now() AND verified_at IS NULL")
        .bind(proof.id).execute(&mut **tx).await?.rows_affected() != 1 { return Ok(()); }
    let changed = sqlx::query(
        "UPDATE assets SET domain_agent_proof_id=$2, verification_status='verified', updated_at=now()
         WHERE id=$1 AND asset_type='domain' AND status IS DISTINCT FROM 'revoked'
           AND (verification_status IS DISTINCT FROM 'verified' OR domain_agent_proof_id IS NOT NULL)
           AND lower(rtrim(identifier,'.')) IN ($3,'https://' || $3,'https://' || $3 || '/')
           AND app_current_server_domain_proof($1,$2)",
    ).bind(proof.asset_id).bind(proof.id).bind(&proof.dns_host).execute(&mut **tx).await?.rows_affected();
    if changed == 1 {
        audit(
            tx,
            tenant,
            proof.operator_id,
            "asset.ownership_verified",
            Some(proof.asset_id),
            json!({"method":"agent_https","verification_id":proof.id}),
        )
        .await?;
    }
    Ok(())
}

async fn probe(fetcher: &dyn HttpScannerFetcher, dns: &dyn DnsResolver, proof: &Challenge) -> bool {
    let url = format!(
        "https://{}/.well-known/kawalops-agent-proof/{}",
        proof.dns_host,
        proof.id.simple()
    );
    let result = tokio::time::timeout(
        Duration::from_secs(4),
        fetcher.verify_agent_proof(&url, dns),
    )
    .await;
    matches!(result, Ok(Ok((200, body))) if bool::from(body.as_slice().ct_eq(proof.config_token.as_bytes())))
}

pub(crate) async fn eligible_for_scan(
    tx: &mut Transaction<'_, Postgres>,
    asset: Uuid,
    identifier: &str,
    fetcher: &dyn HttpScannerFetcher,
    dns: &dyn DnsResolver,
) -> Result<bool, sqlx::Error> {
    let (kind, status, marker): (String, Option<String>, Option<Uuid>) = sqlx::query_as(
        "SELECT asset_type, verification_status, domain_agent_proof_id FROM assets WHERE id=$1",
    )
    .bind(asset)
    .fetch_one(&mut **tx)
    .await?;
    if status.as_deref() == Some("verified") && marker.is_none() {
        return Ok(true);
    }
    let Ok((scheme, hostname, port)) =
        OwnershipVerificationService::parse_target_endpoint(identifier)
    else {
        return Ok(false);
    };
    if scheme != "https" || port != 443 || (kind != "api_endpoint" && marker.is_none()) {
        return Ok(false);
    }
    let proof: Option<Challenge> = sqlx::query_as(
        "SELECT p.id,p.asset_id,p.dns_host,p.config_token,p.operator_id
         FROM server_domain_proofs p
         JOIN assets d ON (d.tenant_id,d.id)=(p.tenant_id,p.asset_id)
         WHERE d.domain_agent_proof_id=p.id AND d.asset_type='domain' AND d.archived_at IS NULL
           AND d.status IS DISTINCT FROM 'revoked' AND d.verification_status='verified'
           AND p.dns_host=$3 AND lower(rtrim(d.identifier,'.')) IN ($3,'https://' || $3,'https://' || $3 || '/')
           AND (($1::uuid IS NOT NULL AND p.id=$1 AND p.asset_id=$2) OR ($1 IS NULL AND $4='api_endpoint'))
           AND app_current_server_domain_proof(p.asset_id,p.id)
         ORDER BY p.verified_at DESC LIMIT 1",
    ).bind(marker).bind(asset).bind(hostname).bind(kind).fetch_optional(&mut **tx).await?;
    let Some(proof) = proof else {
        return Ok(false);
    };
    if !probe(fetcher, dns, &proof).await {
        return Ok(false);
    }
    sqlx::query_scalar("SELECT app_current_server_domain_proof($1,$2)")
        .bind(proof.asset_id)
        .bind(proof.id)
        .fetch_one(&mut **tx)
        .await
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::services::ssrf_guard_service::{
        HttpProbeResponse, MockDnsResolver, MockHttpScannerFetcher,
    };
    use sqlx::PgPool;

    #[tokio::test]
    #[ignore = "requires migrated PostgreSQL and KAWALOPS_TEST_DATABASE_URL"]
    async fn signed_agent_proof_is_bound_to_origin_tenant_and_live_inventory() {
        let url = std::env::var("KAWALOPS_TEST_DATABASE_URL").unwrap();
        let pool = PgPool::connect(&url).await.unwrap();
        let tenant = Uuid::new_v4();
        let mut tx = begin_tenant_rls_transaction(&pool, tenant).await.unwrap();
        sqlx::query(
            "INSERT INTO tenants (tenant_id,name,slug) VALUES ($1,'Proof test',$1::uuid::text)",
        )
        .bind(tenant)
        .execute(&mut *tx)
        .await
        .unwrap();
        let operator: Uuid = sqlx::query_scalar(
            "INSERT INTO users (email,password_hash,tenant_locators) VALUES ($1,'fixture',ARRAY[$2]) RETURNING id",
        ).bind(format!("domain-{tenant}@example.test")).bind(tenant).fetch_one(&mut *tx).await.unwrap();
        let assets: Vec<(String, Uuid)> = sqlx::query_as(
            "INSERT INTO assets (tenant_id,name,identifier,asset_type,environment,status,verification_status)
             VALUES ($1,'Host','demo.example.test','server','QA','active',NULL),
                    ($1,'Domain','demo.example.test','domain','QA',NULL,'pending_verification'),
                    ($1,'API','https://demo.example.test/v1','api_endpoint','QA',NULL,'pending_verification')
             RETURNING asset_type,id",
        ).bind(tenant).fetch_all(&mut *tx).await.unwrap();
        let asset = |kind| assets.iter().find(|(item, _)| item == kind).unwrap().1;
        let inventory = json!([{"hostname":"demo.example.test","port":443,"tls":true,"fingerprint":"e".repeat(64)}]);
        let agent: Uuid = sqlx::query_scalar(
            "INSERT INTO server_agents (tenant_id,asset_id,last_heartbeat_at,domain_inventory,domain_inventory_at)
             VALUES ($1,$2,now(),$3,now()) RETURNING id",
        ).bind(tenant).bind(asset("server")).bind(&inventory).fetch_one(&mut *tx).await.unwrap();
        let signer = RemediationSigner::from_seed_hex(&"8a".repeat(32)).unwrap();
        create_proof(
            &mut tx,
            &signer,
            tenant,
            agent,
            asset("domain"),
            operator,
            "demo.example.test",
            &"e".repeat(64),
        )
        .await
        .unwrap();
        let (tasks, checks) = heartbeat(&mut tx, tenant, agent, Some(&signer), &[])
            .await
            .unwrap();
        assert_eq!(tasks.len(), 1);
        assert!(checks.is_empty());
        let id: Uuid = serde_json::from_value(tasks[0]["id"].clone()).unwrap();
        let (tasks, checks) = heartbeat(&mut tx, tenant, agent, Some(&signer), &[id])
            .await
            .unwrap();
        assert!(tasks.is_empty());
        assert_eq!(checks.len(), 1);
        let proof = &checks[0];
        let path = format!(
            "https://demo.example.test/.well-known/kawalops-agent-proof/{}",
            id.simple()
        );
        let fetcher = MockHttpScannerFetcher::new();
        let dns = MockDnsResolver::new();
        let response = |body| HttpProbeResponse {
            status_code: 200,
            final_url: path.clone(),
            headers: vec![],
            body,
        };
        dns.set_ips("demo.example.test", vec!["93.184.216.34".parse().unwrap()]);
        fetcher.set_response("GET", &path, response("wrong".into()));
        assert!(!probe(&fetcher, &dns, proof).await);
        fetcher.set_response("GET", &path, response(proof.config_token.clone()));
        assert!(probe(&fetcher, &dns, proof).await);
        apply_verified(&mut tx, tenant, proof).await.unwrap();
        assert!(eligible_for_scan(
            &mut tx,
            asset("domain"),
            "demo.example.test",
            &fetcher,
            &dns
        )
        .await
        .unwrap());
        assert!(eligible_for_scan(
            &mut tx,
            asset("api_endpoint"),
            "https://demo.example.test/v1",
            &fetcher,
            &dns
        )
        .await
        .unwrap());
        assert!(!eligible_for_scan(
            &mut tx,
            asset("api_endpoint"),
            "https://demo.example.test:444/v1",
            &fetcher,
            &dns
        )
        .await
        .unwrap());
        dns.set_ips("demo.example.test", vec!["127.0.0.1".parse().unwrap()]);
        assert!(!eligible_for_scan(
            &mut tx,
            asset("domain"),
            "demo.example.test",
            &fetcher,
            &dns
        )
        .await
        .unwrap());
        dns.set_ips("demo.example.test", vec!["93.184.216.34".parse().unwrap()]);
        sqlx::query("UPDATE server_agents SET domain_inventory='[]' WHERE id=$1")
            .bind(agent)
            .execute(&mut *tx)
            .await
            .unwrap();
        assert!(!eligible_for_scan(
            &mut tx,
            asset("domain"),
            "demo.example.test",
            &fetcher,
            &dns
        )
        .await
        .unwrap());
        sqlx::query("UPDATE server_agents SET domain_inventory=$2 WHERE id=$1")
            .bind(agent)
            .bind(inventory)
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query("UPDATE assets SET archived_at=now() WHERE id=$1")
            .bind(asset("server"))
            .execute(&mut *tx)
            .await
            .unwrap();
        assert!(!eligible_for_scan(
            &mut tx,
            asset("domain"),
            "demo.example.test",
            &fetcher,
            &dns
        )
        .await
        .unwrap());
        tx.commit().await.unwrap();
        let mut outside = begin_tenant_rls_transaction(&pool, Uuid::new_v4())
            .await
            .unwrap();
        let count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM server_domain_proofs WHERE id=$1")
                .bind(id)
                .fetch_one(&mut *outside)
                .await
                .unwrap();
        assert_eq!(count, 0);
    }
}
