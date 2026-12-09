use std::borrow::Cow;

use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    Json,
};
use chrono::{DateTime, Duration, Utc};
use serde::{de::Deserializer, Deserialize};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::{
    app::{
        http::{
            controllers::auth_controller::audit,
            middleware::{auth_jwt::AuthJwt, tenant_rls::begin_tenant_rls_transaction},
            requests::billing_request::parse_checkout_request,
            resources::control_plane::{success, ApiError, ApiResult},
        },
        models::billing::{BillingInvoice, PaymentChannel, SubscriptionPlan},
        services::{
            belibayar_client::{
                normalize_belibayar_method, BeliBayarClientError, CreateBeliBayarCheckoutRequest,
            },
            belibayar_fee_service::BeliBayarFeeService,
            subscription_quota_guard::{SubscriptionQuotaGuard, TenantProfileSummary},
        },
    },
    bootstrap::app_state::AppState,
    config::belibayar::BeliBayarFeeMode,
};

/// Enforces the Google Play Billing compliance guardrail: checkout initiation and external
/// BeliBayar payment URLs are strictly restricted to Web Dashboard sessions.
fn enforce_web_checkout_only(headers: &HeaderMap) -> Result<(), ApiError> {
    for header_name in ["x-kawalops-client", "x-client-platform", "x-app-platform"] {
        if let Some(raw) = headers.get(header_name).and_then(|v| v.to_str().ok()) {
            let normalized = raw.trim().to_ascii_lowercase();
            if !normalized.is_empty() && !matches!(normalized.as_str(), "web" | "web_dashboard") {
                return Err(ApiError(
                    StatusCode::FORBIDDEN,
                    "web_checkout_only",
                    Cow::Borrowed("Subscription checkout is restricted strictly to the Web Dashboard"),
                ));
            }
        }
    }

    if let Some(ua) = headers.get("user-agent").and_then(|v| v.to_str().ok()) {
        let lower = ua.to_ascii_lowercase();
        if lower.contains("dart/")
            || lower.contains("flutter")
            || lower.contains("kawalops-mobile")
            || lower.contains("kawalops-android")
            || lower.contains("okhttp")
        {
            return Err(ApiError(
                StatusCode::FORBIDDEN,
                "web_checkout_only",
                Cow::Borrowed("Subscription checkout is forbidden from Mobile Companion clients"),
            ));
        }
    }

    Ok(())
}

pub async fn plans(mut session: AuthJwt) -> ApiResult<Vec<SubscriptionPlan>> {
    session.require("organization.read")?;
    let rows = sqlx::query_as::<_, SubscriptionPlan>(
        "SELECT
            code,
            name,
            monthly_price_idr,
            annual_price_idr,
            max_server_agents,
            max_domains,
            max_mobile_scans_per_month,
            max_ai_queries_per_month,
            max_users,
            max_remediations_per_month,
            metrics_retention_days,
            features
         FROM subscription_plans
         ORDER BY monthly_price_idr ASC",
    )
    .fetch_all(&mut *session.tx)
    .await?;
    success(rows)
}

pub async fn channels(mut session: AuthJwt) -> ApiResult<Vec<PaymentChannel>> {
    session.require("organization.read")?;
    let rows = sqlx::query_as::<_, PaymentChannel>(
        "SELECT
            code,
            name,
            method,
            logo_url,
            fee_percent_ppm,
            fee_flat_idr,
            fee_mode,
            is_active,
            synced_from_belibayar,
            last_synced_at
         FROM payment_channels
         WHERE is_active = true
         ORDER BY method ASC, code ASC",
    )
    .fetch_all(&mut *session.tx)
    .await?;
    success(rows)
}

pub async fn checkout_preview(
    State(state): State<AppState>,
    headers: HeaderMap,
    mut session: AuthJwt,
    Json(raw_body): Json<Value>,
) -> ApiResult<Value> {
    session.require("billing.manage")?;
    enforce_web_checkout_only(&headers)?;
    let input = parse_checkout_request(raw_body)?;

    let plan = load_plan(&mut session.tx, &input.plan_code).await?;
    let channel = load_active_channel(&mut session.tx, &input.channel_code).await?;

    let subtotal_idr = plan.price_for_cycle(input.billing_cycle);
    let fee_mode = BeliBayarFeeMode::from_database(&channel.fee_mode)
        .unwrap_or(state.config.belibayar.fee_mode);
    let quote = BeliBayarFeeService::calculate_quote(
        subtotal_idr,
        fee_mode,
        channel.fee_percent_ppm,
        channel.fee_flat_idr,
    )
    .map_err(|_| ApiError::UNAVAILABLE)?;

    success(json!({
        "plan_code": plan.code,
        "plan_name": plan.name,
        "billing_cycle": input.billing_cycle.as_str(),
        "channel_code": channel.code,
        "channel_name": channel.name,
        "channel_method": channel.method,
        "fee_mode": quote.fee_mode,
        "fee_percent_ppm": quote.fee_percent_ppm,
        "fee_flat_idr": quote.fee_flat_idr,
        "subtotal_amount": quote.subtotal_amount,
        "admin_fee_amount": quote.admin_fee_amount,
        "total_payable_amount": quote.total_payable_amount,
        "currency": "IDR",
    }))
}

pub async fn create_checkout_session(
    State(state): State<AppState>,
    headers: HeaderMap,
    mut session: AuthJwt,
    Json(raw_body): Json<Value>,
) -> ApiResult<Value> {
    session.require("billing.manage")?;
    enforce_web_checkout_only(&headers)?;
    let input = parse_checkout_request(raw_body)?;

    let tenant_id = session.claims.active_tenant_id;
    let actor_user_id = session.claims.sub;
    let plan = load_plan(&mut session.tx, &input.plan_code).await?;
    let channel = load_active_channel(&mut session.tx, &input.channel_code).await?;
    let normalized_method = normalize_belibayar_method(&channel.method);
    if normalized_method == "ewallet" && input.customer_phone.is_none() {
        return Err(ApiError::invalid(
            "Indonesian mobile phone number (customer_phone) is required for e-Wallet payments",
        ));
    }
    let (customer_email, tenant_name): (String, String) = sqlx::query_as(
        "SELECT u.email, t.name
         FROM users u
         JOIN tenants t ON t.tenant_id = $2
         WHERE u.id = $1",
    )
    .bind(actor_user_id)
    .bind(tenant_id)
    .fetch_one(&mut *session.tx)
    .await?;
    session.tx.commit().await?;

    let subtotal_idr = plan.price_for_cycle(input.billing_cycle);
    let fee_mode = BeliBayarFeeMode::from_database(&channel.fee_mode)
        .unwrap_or(state.config.belibayar.fee_mode);
    let quote = BeliBayarFeeService::calculate_quote(
        subtotal_idr,
        fee_mode,
        channel.fee_percent_ppm,
        channel.fee_flat_idr,
    )
    .map_err(|_| ApiError::UNAVAILABLE)?;

    let invoice_id = Uuid::new_v4();
    let reference = format!("KWL-{}", invoice_id.simple());
    let expires_in_seconds = state.config.belibayar.checkout_expire_minutes * 60;
    let expires_at = Utc::now() + Duration::seconds(expires_in_seconds);

    let api_origin = state.config.app.api_base_url.trim_end_matches('/');
    let frontend_origin = state.config.app.frontend_url.trim_end_matches('/');

    let gateway_response = state
        .belibayar_client
        .create_checkout(CreateBeliBayarCheckoutRequest {
            reference: reference.clone(),
            channel_code: channel.code.clone(),
            channel_method: channel.method.clone(),
            amount: quote.total_payable_amount,
            customer_name: tenant_name,
            customer_email,
            customer_phone: input.customer_phone.clone(),
            description: format!(
                "KawalOps {} ({})",
                plan.name,
                input.billing_cycle.as_str()
            ),
            expires_in_seconds,
            callback_url: Some(format!("{api_origin}/webhooks/belibayar")),
            redirect_url: Some(format!("{frontend_origin}/billing?invoice={invoice_id}")),
        })
        .await
        .map_err(|err| {
            tracing::warn!(error = %err, reference = %reference, channel = %channel.code, "BeliBayar checkout creation failed");
            let user_msg = match &err {
                BeliBayarClientError::GatewayRejected(detail) if detail.contains("CHANNEL_DISABLED") => {
                    Cow::Borrowed("Selected payment channel is not enabled on the BeliBayar merchant account")
                }
                BeliBayarClientError::GatewayRejected(detail) if detail.contains("AMOUNT_BELOW_MINIMUM") => {
                    Cow::Borrowed("Transaction total is below the minimum amount required for this payment channel")
                }
                _ => Cow::Borrowed("Unable to create BeliBayar checkout session"),
            };
            ApiError(StatusCode::BAD_GATEWAY, "payment_gateway_error", user_msg)
        })?;

    let authoritative_expires_at = gateway_response
        .payment_instructions
        .get("expired_at")
        .and_then(Value::as_i64)
        .and_then(|ts| DateTime::from_timestamp(ts, 0))
        .filter(|dt| *dt > Utc::now())
        .unwrap_or(expires_at);

    let pool = state.db_pool.as_ref().ok_or(ApiError::UNAVAILABLE)?;
    let mut tx = begin_tenant_rls_transaction(pool, tenant_id).await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 44))")
        .bind(tenant_id.to_string())
        .execute(&mut *tx)
        .await?;

    let invoice = sqlx::query_as::<_, BillingInvoice>(
        "INSERT INTO billing_invoices (
            tenant_id, id, reference, belibayar_transaction_id, plan_code, billing_cycle,
            channel_code, fee_mode, fee_percent_ppm, fee_flat_idr, subtotal_amount_idr,
            admin_fee_amount_idr, total_payable_amount_idr, checkout_url, payment_instructions,
            status, created_by_user_id, expires_at
         ) VALUES (
            $1, $2, $3, $4, $5, $6,
            $7, $8, $9, $10, $11,
            $12, $13, $14, $15,
            'pending', $16, $17
         )
         RETURNING
            tenant_id, id, reference, belibayar_transaction_id, plan_code, billing_cycle,
            channel_code, fee_mode, fee_percent_ppm, fee_flat_idr, subtotal_amount_idr,
            admin_fee_amount_idr, total_payable_amount_idr, paid_amount_idr, checkout_url,
            payment_instructions, status, created_by_user_id, expires_at, paid_at, created_at, updated_at",
    )
    .bind(tenant_id)
    .bind(invoice_id)
    .bind(&reference)
    .bind(gateway_response.transaction_id.as_deref())
    .bind(&plan.code)
    .bind(input.billing_cycle.as_str())
    .bind(&channel.code)
    .bind(&quote.fee_mode)
    .bind(quote.fee_percent_ppm)
    .bind(quote.fee_flat_idr)
    .bind(quote.subtotal_amount)
    .bind(quote.admin_fee_amount)
    .bind(quote.total_payable_amount)
    .bind(gateway_response.checkout_url.as_deref())
    .bind(&gateway_response.payment_instructions)
    .bind(actor_user_id)
    .bind(authoritative_expires_at)
    .fetch_one(&mut *tx)
    .await?;

    audit(
        &mut tx,
        tenant_id,
        actor_user_id,
        "billing.checkout_created",
        Some(invoice_id),
        json!({
            "reference": reference,
            "plan_code": plan.code,
            "billing_cycle": input.billing_cycle.as_str(),
            "channel_code": channel.code,
            "subtotal_amount_idr": quote.subtotal_amount,
            "admin_fee_amount_idr": quote.admin_fee_amount,
            "total_payable_amount_idr": quote.total_payable_amount,
        }),
    )
    .await?;

    tx.commit().await?;

    success(json!({
        "invoice": invoice,
        "subtotal_amount": quote.subtotal_amount,
        "admin_fee_amount": quote.admin_fee_amount,
        "total_payable_amount": quote.total_payable_amount,
        "checkout_url": gateway_response.checkout_url,
        "payment_instructions": gateway_response.payment_instructions,
        "currency": "IDR",
    }))
}

pub async fn invoices(headers: HeaderMap, mut session: AuthJwt) -> ApiResult<Vec<BillingInvoice>> {
    session.require("billing.manage")?;
    enforce_web_checkout_only(&headers)?;
    let rows = sqlx::query_as::<_, BillingInvoice>(
        "SELECT
            tenant_id, id, reference, belibayar_transaction_id, plan_code, billing_cycle,
            channel_code, fee_mode, fee_percent_ppm, fee_flat_idr, subtotal_amount_idr,
            admin_fee_amount_idr, total_payable_amount_idr, paid_amount_idr, checkout_url,
            payment_instructions, status, created_by_user_id, expires_at, paid_at, created_at, updated_at
         FROM billing_invoices
         ORDER BY created_at DESC, id DESC
         LIMIT 50",
    )
    .fetch_all(&mut *session.tx)
    .await?;
    success(rows)
}

/// Shared clean profile & technical quota usage endpoint for both Web Dashboard and
/// Mobile Companion Android. Deliberately omits all checkout URLs / purchase CTAs.
pub async fn tenant_profile(mut session: AuthJwt) -> ApiResult<TenantProfileSummary> {
    session.require("organization.read")?;
    let summary = SubscriptionQuotaGuard::get_tenant_profile_summary(
        &mut session.tx,
        session.claims.active_tenant_id,
    )
    .await?;
    success(summary)
}

fn deserialize_optional_timestamp<'de, D>(deserializer: D) -> Result<Option<DateTime<Utc>>, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<Value>::deserialize(deserializer)?;
    match opt {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(num)) => {
            let ts = num
                .as_i64()
                .ok_or_else(|| serde::de::Error::custom("paid_at unix timestamp must be integer"))?;
            let dt = DateTime::from_timestamp(ts, 0)
                .ok_or_else(|| serde::de::Error::custom("paid_at unix timestamp out of range"))?;
            Ok(Some(dt))
        }
        Some(Value::String(raw)) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            if let Ok(ts) = trimmed.parse::<i64>() {
                let dt = DateTime::from_timestamp(ts, 0)
                    .ok_or_else(|| serde::de::Error::custom("paid_at unix timestamp out of range"))?;
                return Ok(Some(dt));
            }
            DateTime::parse_from_rfc3339(trimmed)
                .map(|dt| Some(dt.with_timezone(&Utc)))
                .map_err(|_| serde::de::Error::custom("invalid paid_at timestamp format"))
        }
        Some(_) => Err(serde::de::Error::custom("paid_at must be unix seconds or RFC3339 string")),
    }
}

#[derive(Debug, Deserialize)]
struct BeliBayarWebhookPayload {
    #[serde(default)]
    event_id: Option<String>,
    #[serde(default, alias = "merchant_ref", alias = "order_id", alias = "invoice_ref")]
    reference: Option<String>,
    #[serde(default, alias = "id", alias = "trx_id")]
    transaction_id: Option<String>,
    status: String,
    #[serde(alias = "total_amount", alias = "paid_amount", alias = "gross_amount")]
    amount: i64,
    #[serde(default, deserialize_with = "deserialize_optional_timestamp")]
    paid_at: Option<DateTime<Utc>>,
}

#[derive(Debug, sqlx::FromRow)]
struct LockedInvoiceRow {
    id: Uuid,
    reference: String,
    plan_code: String,
    billing_cycle: String,
    subtotal_amount_idr: i64,
    admin_fee_amount_idr: i64,
    total_payable_amount_idr: i64,
    status: String,
}

#[derive(Debug, sqlx::FromRow)]
struct LockedSubscriptionRow {
    plan_code: Option<String>,
    status: String,
    current_period_start: Option<DateTime<Utc>>,
    current_period_end: Option<DateTime<Utc>>,
}

pub async fn belibayar_webhook(State(state): State<AppState>, body: Bytes) -> ApiResult<Value> {
    let raw_json: Value =
        serde_json::from_slice(&body).map_err(|_| ApiError::invalid("Invalid webhook JSON"))?;
    // Per BeliBayar Direct API v1 webhook spec: payment webhooks omit `event`, whereas withdrawal
    // webhooks include `event` (e.g. `withdrawal.success` / `withdrawal.failed`). Acknowledge 200
    // so non-payment events do not enter BeliBayar retry/DLQ queues.
    if let Some(event_name) = raw_json
        .get("event")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        tracing::info!(event = %event_name, "Ignored non-payment BeliBayar webhook event");
        return success(json!({
            "status": "ignored_event",
            "event": event_name,
        }));
    }

    let input: BeliBayarWebhookPayload = serde_json::from_value(raw_json.clone())
        .map_err(|_| ApiError::invalid("Missing required webhook fields"))?;

    let reference = input
        .reference
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let transaction_id = input
        .transaction_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if reference.is_none() && transaction_id.is_none() {
        return Err(ApiError::invalid(
            "Webhook must identify invoice via reference or transaction_id",
        ));
    }

    let pool = state.db_pool.as_ref().ok_or(ApiError::UNAVAILABLE)?;
    let tenant_id: Option<Uuid> =
        sqlx::query_scalar("SELECT resolve_billing_invoice_tenant($1, $2)")
            .bind(reference)
            .bind(transaction_id)
            .fetch_one(pool)
            .await?;

    let Some(tenant_id) = tenant_id else {
        tracing::warn!(
            reference = ?reference,
            transaction_id = ?transaction_id,
            "Received verified BeliBayar webhook for unknown billing invoice"
        );
        return Err(ApiError::NOT_FOUND);
    };

    let mut tx = begin_tenant_rls_transaction(pool, tenant_id).await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 45))")
        .bind(tenant_id.to_string())
        .execute(&mut *tx)
        .await?;

    let invoice = sqlx::query_as::<_, LockedInvoiceRow>(
        "SELECT
            id, reference, plan_code, billing_cycle,
            subtotal_amount_idr, admin_fee_amount_idr, total_payable_amount_idr, status
         FROM billing_invoices
         WHERE ($1::text IS NOT NULL AND reference = $1)
            OR ($2::text IS NOT NULL AND belibayar_transaction_id = $2)
         FOR UPDATE",
    )
    .bind(reference)
    .bind(transaction_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(ApiError::NOT_FOUND)?;

    let status_upper = input.status.trim().to_ascii_uppercase();
    let idempotency_key = input
        .event_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|eid| format!("event:{eid}"))
        .unwrap_or_else(|| format!("ref:{}:{}:{}", invoice.reference, status_upper, input.amount));

    let existing_status: Option<String> = sqlx::query_scalar(
        "SELECT processing_status
         FROM webhook_events
         WHERE provider = 'belibayar' AND idempotency_key = $1",
    )
    .bind(&idempotency_key)
    .fetch_optional(&mut *tx)
    .await?;

    let is_paid_event = matches!(
        status_upper.as_str(),
        "PAID" | "SETTLED" | "SUCCESS" | "COMPLETED"
    );

    if existing_status.as_deref() == Some("processed")
        || (is_paid_event && invoice.status == "paid")
    {
        sqlx::query(
            "INSERT INTO webhook_events (
                provider, idempotency_key, tenant_id, invoice_id, event_status,
                processing_status, received_amount_idr, payload
             ) VALUES ('belibayar', $1, $2, $3, $4, 'ignored_duplicate', $5, $6)
             ON CONFLICT (provider, idempotency_key) DO NOTHING",
        )
        .bind(&idempotency_key)
        .bind(tenant_id)
        .bind(invoice.id)
        .bind(&status_upper)
        .bind(input.amount)
        .bind(&raw_json)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        return success(json!({
            "status": "already_processed",
            "idempotent": true,
            "invoice_id": invoice.id,
            "reference": invoice.reference,
        }));
    }

    if !is_paid_event {
        let next_invoice_status = match status_upper.as_str() {
            "EXPIRED" => Some("expired"),
            "FAILED" => Some("failed"),
            "CANCELED" | "CANCELLED" => Some("canceled"),
            _ => None,
        };
        if let Some(next_status) = next_invoice_status {
            if invoice.status == "pending" {
                sqlx::query(
                    "UPDATE billing_invoices SET status = $2, updated_at = now() WHERE id = $1",
                )
                .bind(invoice.id)
                .bind(next_status)
                .execute(&mut *tx)
                .await?;
            }
        }
        sqlx::query(
            "INSERT INTO webhook_events (
                provider, idempotency_key, tenant_id, invoice_id, event_status,
                processing_status, received_amount_idr, payload
             ) VALUES ('belibayar', $1, $2, $3, $4, 'ignored_non_paid', $5, $6)
             ON CONFLICT (provider, idempotency_key) DO NOTHING",
        )
        .bind(&idempotency_key)
        .bind(tenant_id)
        .bind(invoice.id)
        .bind(&status_upper)
        .bind(input.amount)
        .bind(&raw_json)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        return success(json!({
            "status": "acknowledged",
            "idempotent": false,
            "invoice_id": invoice.id,
            "invoice_status": next_invoice_status.unwrap_or(&invoice.status),
        }));
    }

    // Strict server-authoritative amount verification (`amount == total_payable_amount_idr`)
    if input.amount != invoice.total_payable_amount_idr {
        tracing::warn!(
            tenant_id = %tenant_id,
            invoice_id = %invoice.id,
            reference = %invoice.reference,
            expected = invoice.total_payable_amount_idr,
            received = input.amount,
            "Rejected BeliBayar PAID webhook due to amount mismatch"
        );
        sqlx::query(
            "INSERT INTO webhook_events (
                provider, idempotency_key, tenant_id, invoice_id, event_status,
                processing_status, received_amount_idr, payload
             ) VALUES ('belibayar', $1, $2, $3, $4, 'rejected_amount_mismatch', $5, $6)
             ON CONFLICT (provider, idempotency_key) DO NOTHING",
        )
        .bind(&idempotency_key)
        .bind(tenant_id)
        .bind(invoice.id)
        .bind(&status_upper)
        .bind(input.amount)
        .bind(&raw_json)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO audit_logs (tenant_id, actor_user_id, action, target_id, details)
             VALUES ($1, NULL, 'billing.webhook_amount_mismatch', $2, $3)",
        )
        .bind(tenant_id)
        .bind(invoice.id)
        .bind(json!({
            "reference": invoice.reference,
            "expected_amount_idr": invoice.total_payable_amount_idr,
            "received_amount_idr": input.amount,
            "idempotency_key": idempotency_key,
        }))
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        return Err(ApiError::invalid(
            "Webhook payment amount does not match invoice total",
        ));
    }

    let inserted = sqlx::query(
        "INSERT INTO webhook_events (
            provider, idempotency_key, tenant_id, invoice_id, event_status,
            processing_status, received_amount_idr, payload
         ) VALUES ('belibayar', $1, $2, $3, $4, 'processed', $5, $6)
         ON CONFLICT DO NOTHING",
    )
    .bind(&idempotency_key)
    .bind(tenant_id)
    .bind(invoice.id)
    .bind(&status_upper)
    .bind(input.amount)
    .bind(&raw_json)
    .execute(&mut *tx)
    .await?
    .rows_affected();

    if inserted == 0 {
        tx.commit().await?;
        return success(json!({
            "status": "already_processed",
            "idempotent": true,
            "invoice_id": invoice.id,
            "reference": invoice.reference,
        }));
    }

    sqlx::query(
        "UPDATE billing_invoices
         SET status = 'paid',
             paid_amount_idr = $2,
             paid_at = COALESCE($3, now()),
             belibayar_transaction_id = COALESCE($4, belibayar_transaction_id),
             updated_at = now()
         WHERE id = $1",
    )
    .bind(invoice.id)
    .bind(input.amount)
    .bind(input.paid_at)
    .bind(transaction_id)
    .execute(&mut *tx)
    .await?;

    let existing_sub = sqlx::query_as::<_, LockedSubscriptionRow>(
        "SELECT plan_code, status, current_period_start, current_period_end
         FROM tenant_subscriptions
         WHERE tenant_id = $1
         FOR UPDATE",
    )
    .bind(tenant_id)
    .fetch_optional(&mut *tx)
    .await?;

    let now = Utc::now();
    let period_interval_months = match invoice.billing_cycle.as_str() {
        "annual" => 12,
        _ => 1,
    };

    let (period_start, base_end) = match existing_sub {
        Some(sub)
            if sub.status == "active"
                && sub.plan_code.as_deref() == Some(invoice.plan_code.as_str())
                && sub.current_period_end.is_some_and(|end| end > now) =>
        {
            (
                sub.current_period_start.unwrap_or(now),
                sub.current_period_end.unwrap_or(now),
            )
        }
        _ => (now, now),
    };

    sqlx::query(
        "INSERT INTO tenant_subscriptions (
            tenant_id, plan_code, status, billing_cycle,
            current_period_start, current_period_end, last_invoice_id, updated_at
         ) VALUES (
            $1, $2, 'active', $3,
            $4, $5 + make_interval(months => $6), $7, now()
         )
         ON CONFLICT (tenant_id) DO UPDATE SET
            plan_code = EXCLUDED.plan_code,
            status = 'active',
            billing_cycle = EXCLUDED.billing_cycle,
            current_period_start = EXCLUDED.current_period_start,
            current_period_end = EXCLUDED.current_period_end,
            last_invoice_id = EXCLUDED.last_invoice_id,
            updated_at = now()",
    )
    .bind(tenant_id)
    .bind(&invoice.plan_code)
    .bind(&invoice.billing_cycle)
    .bind(period_start)
    .bind(base_end)
    .bind(period_interval_months)
    .bind(invoice.id)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "INSERT INTO audit_logs (tenant_id, actor_user_id, action, target_id, details)
         VALUES ($1, NULL, 'billing.subscription_activated', $2, $3)",
    )
    .bind(tenant_id)
    .bind(invoice.id)
    .bind(json!({
        "reference": invoice.reference,
        "plan_code": invoice.plan_code,
        "billing_cycle": invoice.billing_cycle,
        "subtotal_amount_idr": invoice.subtotal_amount_idr,
        "admin_fee_amount_idr": invoice.admin_fee_amount_idr,
        "total_payable_amount_idr": invoice.total_payable_amount_idr,
        "idempotency_key": idempotency_key,
    }))
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;

    success(json!({
        "status": "activated",
        "idempotent": false,
        "invoice_id": invoice.id,
        "reference": invoice.reference,
        "plan_code": invoice.plan_code,
        "billing_cycle": invoice.billing_cycle,
    }))
}

async fn load_plan(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    plan_code: &str,
) -> Result<SubscriptionPlan, ApiError> {
    sqlx::query_as::<_, SubscriptionPlan>(
        "SELECT
            code, name, monthly_price_idr, annual_price_idr,
            max_server_agents, max_domains, max_mobile_scans_per_month,
            max_ai_queries_per_month, max_users, max_remediations_per_month,
            metrics_retention_days, features
         FROM subscription_plans
         WHERE code = $1",
    )
    .bind(plan_code)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(ApiError::NOT_FOUND)
}

async fn load_active_channel(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    channel_code: &str,
) -> Result<PaymentChannel, ApiError> {
    sqlx::query_as::<_, PaymentChannel>(
        "SELECT
            code, name, method, logo_url, fee_percent_ppm, fee_flat_idr,
            fee_mode, is_active, synced_from_belibayar, last_synced_at
         FROM payment_channels
         WHERE UPPER(code) = UPPER($1) AND is_active = true",
    )
    .bind(channel_code.trim())
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(|| ApiError::invalid("Payment channel is unavailable or inactive"))
}

#[cfg(test)]
mod tests {
    use super::BeliBayarWebhookPayload;

    #[test]
    fn deserializes_belibayar_webhook_with_unix_or_rfc3339_paid_at() {
        let unix_payload: BeliBayarWebhookPayload = serde_json::from_str(
            r#"{
                "reference": "KWL-123",
                "transaction_id": "VAA1B2C3D4",
                "payment_method": "virtual_account",
                "payment_channel": "BRI",
                "amount": 150000,
                "status": "paid",
                "paid_at": 1783279088
            }"#,
        )
        .unwrap();
        assert_eq!(unix_payload.reference.as_deref(), Some("KWL-123"));
        assert_eq!(unix_payload.paid_at.unwrap().timestamp(), 1_783_279_088);

        let rfc_payload: BeliBayarWebhookPayload = serde_json::from_str(
            r#"{
                "reference": "KWL-456",
                "status": "PAID",
                "amount": 150000,
                "paid_at": "2026-12-09T03:00:00Z"
            }"#,
        )
        .unwrap();
        assert_eq!(
            rfc_payload.paid_at.unwrap().to_rfc3339(),
            "2026-12-09T03:00:00+00:00"
        );
    }
}
