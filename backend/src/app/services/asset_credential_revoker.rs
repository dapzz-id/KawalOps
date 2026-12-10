use sqlx::{Postgres, Transaction};
use uuid::Uuid;

/// Transaction boundary for credential revocation during permanent asset deletion.
pub async fn revoke(tx: &mut Transaction<'_, Postgres>, asset_id: Uuid) -> Result<(), sqlx::Error> {
    revoke_agent_credentials(tx, asset_id).await?;
    sqlx::query("DELETE FROM asset_credentials WHERE asset_id = $1")
        .bind(asset_id)
        .execute(&mut **tx)
        .await?;
    sqlx::query("DELETE FROM jobs WHERE status = 'pending' AND payload->>'asset_id' = $1")
        .bind(asset_id.to_string())
        .execute(&mut **tx)
        .await?;
    Ok(())
}

pub async fn revoke_agent_credentials(
    tx: &mut Transaction<'_, Postgres>,
    asset_id: Uuid,
) -> Result<(), sqlx::Error> {
    revoke_managed_ssh(tx, asset_id).await?;
    sqlx::query(
        "UPDATE agent_enrollment_tokens SET revoked_at = now()
         WHERE asset_id = $1 AND revoked_at IS NULL AND consumed_at IS NULL",
    )
    .bind(asset_id)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "WITH revoked_agents AS (
            UPDATE server_agents SET revoked_at = coalesce(revoked_at, now())
            WHERE asset_id = $1 RETURNING tenant_id, id
         )
         UPDATE agent_certificates AS cert SET revoked_at = now()
         FROM revoked_agents AS agent
         WHERE cert.tenant_id = agent.tenant_id AND cert.agent_id = agent.id
           AND cert.revoked_at IS NULL",
    )
    .bind(asset_id)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Close the user-facing SSH grant while keeping the agent mTLS retirement channel intact.
pub async fn revoke_managed_ssh(
    tx: &mut Transaction<'_, Postgres>,
    asset_id: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM managed_ssh_connections WHERE asset_id = $1")
        .bind(asset_id)
        .execute(&mut **tx)
        .await?;
    sqlx::query("UPDATE managed_ssh_devices SET revoked_at = now() WHERE asset_id = $1 AND revoked_at IS NULL")
        .bind(asset_id)
        .execute(&mut **tx)
        .await?;
    sqlx::query("DELETE FROM managed_ssh_enrollment_challenges WHERE asset_id = $1")
        .bind(asset_id)
        .execute(&mut **tx)
        .await?;
    Ok(())
}
