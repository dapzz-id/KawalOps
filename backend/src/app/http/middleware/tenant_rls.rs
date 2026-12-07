use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

/// Scoped PostgreSQL Row-Level Security (RLS) session variable name required across all
/// multi-tenant policies in `backend/database/migrations/`.
pub const RLS_TENANT_SETTING_KEY: &str = "app.current_tenant_id";

/// Opens a PostgreSQL transaction and binds `app.current_tenant_id` with `is_local = true`
/// (`SET LOCAL` semantics via `set_config(..., true)`), guaranteeing zero cross-tenant
/// residue when the connection returns to the SQLx pool.
///
/// Full HTTP extractor/middleware wiring (`TenantRlsContext`) builds directly on this helper
/// in OpenSpec Change `02-control-plane-auth-rbac`.
pub async fn begin_tenant_rls_transaction(
    pool: &PgPool,
    tenant_id: Uuid,
) -> Result<Transaction<'static, Postgres>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let tenant_str = tenant_id.to_string();

    sqlx::query("SELECT set_config($1, $2, true)")
        .bind(RLS_TENANT_SETTING_KEY)
        .bind(tenant_str)
        .execute(&mut *tx)
        .await?;

    Ok(tx)
}
