use axum::extract::Path;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::app::http::{
    middleware::auth_jwt::AuthJwt,
    resources::control_plane::{success, ApiError, ApiResult},
};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VirtualHost {
    hostname: String,
    server: WebServer,
    port: u16,
    tls: bool,
    fingerprint: String,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum WebServer {
    Nginx,
    Apache,
}

fn valid_domain(host: &str) -> bool {
    super::server_ssh_controller::valid_hostname(host)
        && host.contains('.')
        && host.parse::<std::net::IpAddr>().is_err()
}

pub(super) async fn record(
    tx: &mut Transaction<'_, Postgres>,
    agent: Uuid,
    inventory: Option<&[VirtualHost]>,
    digest: Option<&str>,
) -> Result<Option<String>, ApiError> {
    if digest.is_some_and(|digest| digest.len() != 64 ||
        !digest.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))) {
        return Err(ApiError::invalid("Invalid domain inventory digest"));
    }
    let Some(inventory) = inventory else {
        if let Some(digest) = digest {
            return Ok(sqlx::query_scalar(
                "UPDATE server_agents SET domain_inventory_at=now()
                 WHERE id=$1 AND domain_inventory_digest=$2 AND domain_inventory_at IS NOT NULL
                 RETURNING domain_inventory_digest",
            ).bind(agent).bind(digest).fetch_optional(&mut **tx).await?);
        }
        return Ok(None);
    };
    if inventory.len() > 128
        || inventory.iter().any(|entry| {
            entry.port == 0
                || !valid_domain(&entry.hostname)
                || !entry.hostname.bytes().all(|b| !b.is_ascii_uppercase())
                || entry.fingerprint.len() != 64
                || !entry.fingerprint.bytes().all(|b| b.is_ascii_hexdigit())
        })
    {
        return Err(ApiError::invalid("Invalid domain inventory"));
    }
    let mut candidates = std::collections::BTreeSet::new();
    if inventory.iter().any(|entry| {
        !candidates.insert((
            &entry.hostname,
            entry.server,
            entry.port,
            entry.tls,
            &entry.fingerprint,
        ))
    }) {
        return Err(ApiError::invalid("Duplicate domain inventory entry"));
    }
    sqlx::query(
        "UPDATE server_agents SET domain_inventory = $2, domain_inventory_digest=$3, domain_inventory_at = now() WHERE id = $1",
    )
    .bind(agent)
    .bind(json!(inventory))
    .bind(digest)
    .execute(&mut **tx)
    .await?;
    Ok(digest.map(str::to_owned))
}

pub async fn list(mut session: AuthJwt, Path(id): Path<Uuid>) -> ApiResult<Value> {
    session.require("asset.read")?;
    let data = sqlx::query_scalar(
        "SELECT jsonb_build_object(
            'hosts', COALESCE(s.domain_inventory, '[]'::jsonb),
            'observed_at', s.domain_inventory_at,
            'proof_ready', COALESCE(s.domain_proof_ready AND NOT s.retirement_only
               AND s.last_heartbeat_at > now() - interval '3 minutes', false),
            'proofs', COALESCE((
                SELECT jsonb_object_agg(latest.dns_host, latest.status)
                FROM (
                    SELECT DISTINCT ON (p.dns_host) p.dns_host,
                        CASE WHEN app_current_server_domain_proof(p.asset_id,p.id) THEN 'verified'
                             WHEN p.verified_at IS NULL AND p.upload_deadline > now() THEN 'pending'
                             WHEN p.verified_at IS NULL THEN 'https_unconfirmed'
                             ELSE 'expired' END AS status
                    FROM server_domain_proofs p WHERE p.agent_id=s.id
                    ORDER BY p.dns_host, p.upload_deadline DESC LIMIT 128
                ) latest
            ), '{}'::jsonb),
            'state', CASE
                WHEN s.id IS NULL OR s.revoked_at IS NOT NULL OR a.status = 'revoked' THEN 'disconnected'
                WHEN s.domain_inventory_at IS NULL THEN 'unavailable'
                WHEN a.status <> 'active' OR s.domain_inventory_at < now() - interval '10 minutes' THEN 'stale'
                ELSE 'reported'
            END)
         FROM assets a
         LEFT JOIN server_agents s ON (s.tenant_id, s.asset_id) = (a.tenant_id, a.id)
         WHERE a.id = $1 AND a.asset_type = 'server'",
    )
    .bind(id)
    .fetch_optional(&mut *session.tx)
    .await?
    .ok_or(ApiError::NOT_FOUND)?;
    success(data)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportDomains {
    hostnames: Vec<String>,
}

pub async fn import(
    mut session: AuthJwt,
    Path(id): Path<Uuid>,
    axum::Json(input): axum::Json<ImportDomains>,
) -> ApiResult<Value> {
    use crate::app::{
        http::controllers::auth_controller::audit,
        services::subscription_quota_guard::SubscriptionQuotaGuard,
    };
    session.require("asset.write")?;
    if input.hostnames.is_empty() || input.hostnames.len() > 32 {
        return Err(ApiError::invalid("Pilih 1 sampai 32 domain."));
    }
    let hostnames: std::collections::BTreeSet<_> = input
        .hostnames
        .iter()
        .map(|name| name.trim_end_matches('.').to_ascii_lowercase())
        .collect();
    if hostnames.iter().any(|host| !valid_domain(host)) {
        return Err(ApiError::invalid("Nama domain tidak valid."));
    }
    let tenant = session.claims.active_tenant_id;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 2))")
        .bind(tenant.to_string())
        .execute(&mut *session.tx)
        .await?;
    let (environment, available): (String, Vec<String>) = sqlx::query_as(
        "SELECT a.environment, ARRAY(SELECT DISTINCT entry->>'hostname' FROM jsonb_array_elements(s.domain_inventory) entry)
         FROM assets a JOIN server_agents s ON (s.tenant_id, s.asset_id) = (a.tenant_id, a.id)
         WHERE a.id = $1 AND a.asset_type = 'server' AND a.status = 'active' AND s.revoked_at IS NULL
           AND s.domain_inventory_at >= now() - interval '10 minutes'
         FOR SHARE OF a, s",
    ).bind(id).fetch_optional(&mut *session.tx).await?
        .ok_or_else(|| ApiError::conflict("Inventaris agent aktif belum tersedia."))?;
    if hostnames.iter().any(|host| !available.contains(host)) {
        return Err(ApiError::conflict(
            "Domain tidak ditemukan pada laporan terbaru agent.",
        ));
    }
    let mut created = 0;
    for host in &hostnames {
        let existing: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM assets WHERE asset_type = 'domain' AND status IS DISTINCT FROM 'revoked' AND lower(rtrim(identifier, '.')) IN ($1, 'https://' || $1, 'https://' || $1 || '/'))",
        ).bind(host).fetch_one(&mut *session.tx).await?;
        if existing {
            continue;
        }
        SubscriptionQuotaGuard::enforce_asset_creation_quota(&mut session.tx, tenant, "domain")
            .await?;
        let domain: Uuid = sqlx::query_scalar(
            "INSERT INTO assets (tenant_id, name, identifier, asset_type, environment, verification_status)
             VALUES ($1, $2, $2, 'domain', $3, 'pending_verification') RETURNING id",
        ).bind(tenant).bind(host).bind(&environment).fetch_one(&mut *session.tx).await?;
        audit(
            &mut session.tx,
            tenant,
            session.claims.sub,
            "asset.domain_imported",
            Some(domain),
            json!({"server_id": id}),
        )
        .await?;
        created += 1;
    }
    session.tx.commit().await?;
    success(json!({"created": created, "existing": hostnames.len() - created}))
}
