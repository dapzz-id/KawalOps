use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::app::http::middleware::tenant_rls::begin_tenant_rls_transaction;

pub async fn mark_offline(tx: &mut Transaction<'_, Postgres>) -> Result<u64, sqlx::Error> {
    // Heartbeat authentication and asset deletion take the same asset lock.
    let stale: Vec<Uuid> = sqlx::query_scalar(
        "SELECT agent.asset_id
            FROM server_agents agent
            JOIN assets asset ON (asset.tenant_id, asset.id) = (agent.tenant_id, agent.asset_id)
            WHERE asset.status = 'active' AND agent.revoked_at IS NULL
              AND agent.last_heartbeat_at <= now() - agent.heartbeat_interval_seconds * interval '3 seconds'
            ORDER BY agent.last_heartbeat_at, agent.id
            FOR UPDATE OF asset SKIP LOCKED LIMIT 100",
    )
    .fetch_all(&mut **tx)
    .await?;
    if stale.is_empty() {
        return Ok(0);
    }
    let result = sqlx::query(
        "UPDATE assets asset SET status = 'offline', updated_at = now()
         FROM server_agents agent
         WHERE (agent.tenant_id, agent.asset_id) = (asset.tenant_id, asset.id)
           AND asset.id = ANY($1::uuid[]) AND asset.status = 'active' AND agent.revoked_at IS NULL
           AND agent.last_heartbeat_at <= now() - agent.heartbeat_interval_seconds * interval '3 seconds'",
    )
    .bind(&stale)
    .execute(&mut **tx)
    .await?;
    // Change 02's asset transition trigger enqueues notifications in this transaction.
    Ok(result.rows_affected())
}

pub async fn sweep(pool: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT expire_agent_retirements()").execute(pool).await?;
    let mut cursor: Option<Uuid> = None;
    loop {
        let tenants: Vec<Uuid> = sqlx::query_scalar(
            "SELECT DISTINCT t.tenant_id FROM users u
             CROSS JOIN LATERAL unnest(u.tenant_locators) AS t(tenant_id)
             WHERE $1::uuid IS NULL OR t.tenant_id > $1 ORDER BY t.tenant_id LIMIT 100",
        )
        .bind(cursor)
        .fetch_all(pool)
        .await?;
        if tenants.is_empty() {
            return Ok(());
        }
        for tenant in tenants {
            let mut tx = begin_tenant_rls_transaction(pool, tenant).await?;
            mark_offline(&mut tx).await?;
            sqlx::query(
                "DELETE FROM server_domain_proofs p WHERE (p.tenant_id,p.id) IN (
                    SELECT tenant_id,id FROM server_domain_proofs WHERE valid_until <= now()
                    ORDER BY valid_until LIMIT 100 FOR UPDATE SKIP LOCKED
                )",
            ).execute(&mut *tx).await?;
            tx.commit().await?;
            cursor = Some(tenant);
        }
    }
}
