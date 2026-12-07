use sqlx::{Postgres, Transaction};
use uuid::Uuid;

/// Transaction boundary for credential revocation during permanent asset deletion.
pub async fn revoke(tx: &mut Transaction<'_, Postgres>, asset_id: Uuid) -> Result<(), sqlx::Error> {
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
