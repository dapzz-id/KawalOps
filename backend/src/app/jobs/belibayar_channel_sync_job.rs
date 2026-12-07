use sqlx::PgPool;
use tracing::info;

use crate::app::services::belibayar_client::BeliBayarClient;

/// Synchronizes active Indonesian payment channels from BeliBayar Direct API (`GET /direct/v1[/sandbox]/channels`)
/// while strictly preserving server-configured tariff rates (`fee_percent_ppm`, `fee_flat_idr`, `fee_mode`).
pub async fn sync_channels(
    pool: &PgPool,
    client: &dyn BeliBayarClient,
) -> Result<usize, Box<dyn std::error::Error + Send + Sync>> {
    let remote_channels = client.list_channels().await?;
    let mut tx = pool.begin().await?;

    let mut active_codes = Vec::with_capacity(remote_channels.len());
    for channel in &remote_channels {
        let code = channel.code.trim();
        let name = channel.name.trim();
        let method = channel.method.trim();
        if code.is_empty() || name.is_empty() || method.is_empty() {
            continue;
        }
        active_codes.push(code.to_string());

        sqlx::query(
            "INSERT INTO payment_channels (
                code, name, method, logo_url, is_active, synced_from_belibayar, last_synced_at, updated_at
             ) VALUES ($1, $2, $3, $4, true, true, now(), now())
             ON CONFLICT (code) DO UPDATE SET
                 name = EXCLUDED.name,
                 method = EXCLUDED.method,
                 logo_url = COALESCE(EXCLUDED.logo_url, payment_channels.logo_url),
                 is_active = true,
                 synced_from_belibayar = true,
                 last_synced_at = now(),
                 updated_at = now()",
        )
        .bind(code)
        .bind(name)
        .bind(method)
        .bind(channel.logo_url.as_deref())
        .execute(&mut *tx)
        .await?;
    }

    if !active_codes.is_empty() {
        sqlx::query(
            "UPDATE payment_channels
             SET is_active = false, updated_at = now()
             WHERE synced_from_belibayar = true AND NOT (code = ANY($1::text[]))",
        )
        .bind(&active_codes)
        .execute(&mut *tx)
        .await?;
    }

    tx.commit().await?;
    info!(count = active_codes.len(), "Synchronized BeliBayar payment channels");
    Ok(active_codes.len())
}
