use std::borrow::Cow;

use axum::http::StatusCode;
use chrono::{DateTime, NaiveDate, Utc};
use serde::Serialize;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::app::http::resources::control_plane::ApiError;

#[derive(Debug, Clone, Serialize)]
pub struct QuotaUsageMetric {
    pub used: i64,
    pub limit: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TenantSubscriptionView {
    pub status: String,
    pub plan_code: Option<String>,
    pub plan_name: String,
    pub billing_cycle: Option<String>,
    pub trial_ends_at: Option<DateTime<Utc>>,
    pub current_period_start: Option<DateTime<Utc>>,
    pub current_period_end: Option<DateTime<Utc>>,
    pub is_writable: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct TenantQuotasView {
    pub server_agents: QuotaUsageMetric,
    pub domains: QuotaUsageMetric,
    pub users: QuotaUsageMetric,
    pub ai_queries_monthly: QuotaUsageMetric,
    pub mobile_scans_monthly: QuotaUsageMetric,
    pub remediations_monthly: QuotaUsageMetric,
    pub metrics_retention_days: i32,
}

/// Mobile-safe & dashboard-safe tenant subscription and technical quota profile.
/// Deliberately NEVER contains checkout URLs, BeliBayar payment links, or purchase CTAs.
#[derive(Debug, Clone, Serialize)]
pub struct TenantProfileSummary {
    pub tenant_id: Uuid,
    pub tenant_name: String,
    pub tenant_slug: String,
    pub subscription: TenantSubscriptionView,
    pub quotas: TenantQuotasView,
}

#[derive(Debug, Clone)]
pub struct PlanQuotas {
    pub max_server_agents: i64,
    pub max_domains: i64,
    pub max_api_endpoints: Option<i64>,
    pub max_mobile_apps: Option<i64>,
    pub max_users: Option<i64>,
    pub max_ai_queries_per_month: i64,
    pub ai_quota_is_lifetime_trial: bool,
    pub max_mobile_scans_per_month: i64,
    pub max_remediations_per_month: Option<i64>,
    pub metrics_retention_days: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportPlanEntitlement {
    pub plan_code: String,
    pub plan_name: String,
    pub retention_days: i32,
    pub allowed_frameworks: Vec<&'static str>,
}

#[derive(Debug, Clone)]
pub struct TenantEntitlement {
    pub tenant_id: Uuid,
    pub tenant_name: String,
    pub tenant_slug: String,
    pub effective_status: String,
    pub plan_code: Option<String>,
    pub plan_name: String,
    pub billing_cycle: Option<String>,
    pub trial_ends_at: Option<DateTime<Utc>>,
    pub current_period_start: Option<DateTime<Utc>>,
    pub current_period_end: Option<DateTime<Utc>>,
    pub is_writable: bool,
    pub quotas: PlanQuotas,
}

impl TenantEntitlement {
    pub fn allows_execution(&self) -> bool {
        self.effective_status == "active" && self.is_writable
            && matches!(self.plan_code.as_deref(), Some("standar" | "plus" | "pro" | "ultra"))
            && self.quotas.max_remediations_per_month != Some(0)
    }
}

#[derive(Debug, sqlx::FromRow)]
struct EntitlementRow {
    tenant_name: String,
    tenant_slug: String,
    legacy_plan_tier: Option<String>,
    legacy_trial_ends_at: DateTime<Utc>,
    sub_plan_code: Option<String>,
    sub_status: Option<String>,
    sub_billing_cycle: Option<String>,
    sub_trial_ends_at: Option<DateTime<Utc>>,
    sub_period_start: Option<DateTime<Utc>>,
    sub_period_end: Option<DateTime<Utc>>,
    sub_is_active_now: Option<bool>,
    legacy_trial_active: bool,
}

#[derive(Debug, sqlx::FromRow)]
struct PlanLimitsRow {
    name: String,
    max_server_agents: i32,
    max_domains: i32,
    max_mobile_scans_per_month: i32,
    max_ai_queries_per_month: i32,
    max_users: Option<i32>,
    max_remediations_per_month: Option<i32>,
    metrics_retention_days: i32,
}

pub struct SubscriptionQuotaGuard;

impl SubscriptionQuotaGuard {
    pub async fn resolve_entitlement(
        tx: &mut Transaction<'_, Postgres>,
        tenant_id: Uuid,
    ) -> Result<TenantEntitlement, ApiError> {
        let row = sqlx::query_as::<_, EntitlementRow>(
            "SELECT
                t.name AS tenant_name,
                t.slug AS tenant_slug,
                t.plan_tier AS legacy_plan_tier,
                t.trial_ends_at AS legacy_trial_ends_at,
                s.plan_code AS sub_plan_code,
                s.status AS sub_status,
                s.billing_cycle AS sub_billing_cycle,
                s.trial_ends_at AS sub_trial_ends_at,
                s.current_period_start AS sub_period_start,
                s.current_period_end AS sub_period_end,
                CASE
                    WHEN s.status = 'active' AND s.current_period_end > now() THEN true
                    ELSE false
                END AS sub_is_active_now,
                (t.trial_ends_at > now()) AS legacy_trial_active
             FROM tenants t
             LEFT JOIN tenant_subscriptions s ON s.tenant_id = t.tenant_id
             WHERE t.tenant_id = $1",
        )
        .bind(tenant_id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(ApiError::UNAUTHORIZED)?;

        let effective_trial_ends = row.sub_trial_ends_at.or(Some(row.legacy_trial_ends_at));

        // 1. Active paid plan (`tenant_subscriptions.status = 'active'` and unexpired, or legacy `tenants.plan_tier`)
        let active_plan_code = if row.sub_is_active_now == Some(true) {
            row.sub_plan_code.clone()
        } else if row.sub_status.is_none() {
            row.legacy_plan_tier.clone()
        } else {
            None
        };

        if let Some(plan_code) = active_plan_code {
            let limits = sqlx::query_as::<_, PlanLimitsRow>(
                "SELECT
                    name,
                    max_server_agents,
                    max_domains,
                    max_mobile_scans_per_month,
                    max_ai_queries_per_month,
                    max_users,
                    max_remediations_per_month,
                    metrics_retention_days
                 FROM subscription_plans
                 WHERE code = $1",
            )
            .bind(&plan_code)
            .fetch_optional(&mut **tx)
            .await?
            .ok_or(ApiError::UNAVAILABLE)?;

            return Ok(TenantEntitlement {
                tenant_id,
                tenant_name: row.tenant_name,
                tenant_slug: row.tenant_slug,
                effective_status: "active".to_string(),
                plan_code: Some(plan_code),
                plan_name: limits.name,
                billing_cycle: row.sub_billing_cycle,
                trial_ends_at: effective_trial_ends,
                current_period_start: row.sub_period_start,
                current_period_end: row.sub_period_end,
                is_writable: true,
                quotas: PlanQuotas {
                    max_server_agents: i64::from(limits.max_server_agents),
                    max_domains: i64::from(limits.max_domains),
                    max_api_endpoints: None,
                    max_mobile_apps: None,
                    max_users: limits.max_users.map(i64::from),
                    max_ai_queries_per_month: i64::from(limits.max_ai_queries_per_month),
                    ai_quota_is_lifetime_trial: false,
                    max_mobile_scans_per_month: i64::from(limits.max_mobile_scans_per_month),
                    max_remediations_per_month: limits.max_remediations_per_month.map(i64::from),
                    metrics_retention_days: limits.metrics_retention_days,
                },
            });
        }

        // 2. Trial active vs Trial/Subscription expired (read-only mode)
        let in_trial = match row.sub_status.as_deref() {
            Some("trial") => row.legacy_trial_active && effective_trial_ends.is_some_and(|t| t > Utc::now()),
            None => row.legacy_trial_active,
            _ => false,
        };

        if in_trial {
            return Ok(TenantEntitlement {
                tenant_id,
                tenant_name: row.tenant_name,
                tenant_slug: row.tenant_slug,
                effective_status: "trial".to_string(),
                plan_code: None,
                plan_name: "14-Day Free Trial".to_string(),
                billing_cycle: None,
                trial_ends_at: effective_trial_ends,
                current_period_start: None,
                current_period_end: None,
                is_writable: true,
                quotas: PlanQuotas {
                    max_server_agents: 1,
                    max_domains: 1,
                    max_api_endpoints: Some(1),
                    max_mobile_apps: Some(0),
                    max_users: Some(1),
                    max_ai_queries_per_month: 5,
                    ai_quota_is_lifetime_trial: true,
                    max_mobile_scans_per_month: 0,
                    max_remediations_per_month: Some(0),
                    metrics_retention_days: 7,
                },
            });
        }

        let expired_status = row
            .sub_status
            .filter(|s| matches!(s.as_str(), "past_due" | "canceled" | "trial_expired"))
            .unwrap_or_else(|| "trial_expired".to_string());

        Ok(TenantEntitlement {
            tenant_id,
            tenant_name: row.tenant_name,
            tenant_slug: row.tenant_slug,
            effective_status: expired_status,
            plan_code: row.sub_plan_code.or(row.legacy_plan_tier),
            plan_name: "Read-Only (Subscription Required)".to_string(),
            billing_cycle: row.sub_billing_cycle,
            trial_ends_at: effective_trial_ends,
            current_period_start: row.sub_period_start,
            current_period_end: row.sub_period_end,
            is_writable: false,
            quotas: PlanQuotas {
                max_server_agents: 0,
                max_domains: 0,
                max_api_endpoints: Some(0),
                max_mobile_apps: Some(0),
                max_users: Some(1),
                max_ai_queries_per_month: 0,
                ai_quota_is_lifetime_trial: true,
                max_mobile_scans_per_month: 0,
                max_remediations_per_month: Some(0),
                metrics_retention_days: 7,
            },
        })
    }

    pub async fn ensure_writable(
        tx: &mut Transaction<'_, Postgres>,
        tenant_id: Uuid,
    ) -> Result<TenantEntitlement, ApiError> {
        let entitlement = Self::resolve_entitlement(tx, tenant_id).await?;
        if !entitlement.is_writable {
            return Err(ApiError(
                StatusCode::FORBIDDEN,
                "trial_expired",
                Cow::Borrowed("Trial expired. The tenant is read-only."),
            ));
        }
        Ok(entitlement)
    }

    pub async fn enforce_asset_creation_quota(
        tx: &mut Transaction<'_, Postgres>,
        tenant_id: Uuid,
        asset_type: &str,
    ) -> Result<(), ApiError> {
        let entitlement = Self::ensure_writable(tx, tenant_id).await?;
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM assets WHERE asset_type = $1 AND archived_at IS NULL AND status IS DISTINCT FROM 'revoked'",
        )
        .bind(asset_type)
        .fetch_one(&mut **tx)
        .await?;

        let limit = match asset_type {
            "server" => Some(entitlement.quotas.max_server_agents),
            "domain" => Some(entitlement.quotas.max_domains),
            "api_endpoint" => entitlement.quotas.max_api_endpoints,
            "mobile_app" => entitlement.quotas.max_mobile_apps,
            _ => None,
        };

        if let Some(max_allowed) = limit {
            if count >= max_allowed {
                return Err(ApiError::payment_required(
                    "quota_exceeded",
                    format!(
                        "Active plan '{}' allows at most {max_allowed} {asset_type} asset(s) (current usage: {count})",
                        entitlement.plan_name
                    ),
                ));
            }
        }
        Ok(())
    }

    pub async fn enforce_active_agent_enrollment_quota(
        tx: &mut Transaction<'_, Postgres>,
        tenant_id: Uuid,
    ) -> Result<(), ApiError> {
        let entitlement = Self::ensure_writable(tx, tenant_id).await?;
        let count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM server_agents WHERE revoked_at IS NULL")
                .fetch_one(&mut **tx)
                .await?;
        let max_allowed = entitlement.quotas.max_server_agents;
        if count >= max_allowed {
            return Err(ApiError::payment_required(
                "quota_exceeded",
                format!(
                    "Active plan '{}' allows at most {max_allowed} active server agent(s) (current active: {count})",
                    entitlement.plan_name
                ),
            ));
        }
        Ok(())
    }

    pub async fn enforce_member_invite_quota(
        tx: &mut Transaction<'_, Postgres>,
        tenant_id: Uuid,
    ) -> Result<(), ApiError> {
        let entitlement = Self::ensure_writable(tx, tenant_id).await?;
        let Some(max_users) = entitlement.quotas.max_users else {
            return Ok(());
        };
        let count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM tenant_memberships WHERE status <> 'revoked'")
                .fetch_one(&mut **tx)
                .await?;
        if count >= max_users {
            return Err(ApiError::payment_required(
                "quota_exceeded",
                format!(
                    "Active plan '{}' allows at most {max_users} team user(s) (current members: {count})",
                    entitlement.plan_name
                ),
            ));
        }
        Ok(())
    }

    pub fn tier_priority_for_plan(effective_status: &str, plan_code: Option<&str>) -> i32 {
        if effective_status == "trial" {
            return 5;
        }
        match plan_code {
            Some("ultra") => 100,
            Some("pro") => 80,
            Some("plus") => 60,
            Some("standar") => 40,
            Some("lite") => 20,
            _ => 10,
        }
    }

    /// Checks and reserves 1 external scan slot inside the tenant transaction,
    /// enforcing the lifetime max of 2 external scans on Trial (lowest priority = 5)
    /// and returning package-tier scanner queue priority.
    pub async fn enforce_and_consume_external_scan_quota(
        tx: &mut Transaction<'_, Postgres>,
        tenant_id: Uuid,
    ) -> Result<i32, ApiError> {
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::text, 42))")
            .bind(tenant_id.to_string())
            .execute(&mut **tx)
            .await?;

        let entitlement = Self::ensure_writable(tx, tenant_id).await?;
        let period_month = current_utc_month_start();

        if entitlement.effective_status == "trial" {
            let total_used: i64 = sqlx::query_scalar(
                "SELECT COALESCE(SUM(external_scans_used), 0)::bigint FROM tenant_usage_counters",
            )
            .fetch_one(&mut **tx)
            .await?;

            if total_used >= 2 {
                return Err(ApiError::payment_required(
                    "quota_exceeded",
                    "14-Day Free Trial allows at most 2 external scans total (used: 2). Upgrade plan to run continuous domain/API scans.",
                ));
            }
        }

        sqlx::query(
            "INSERT INTO tenant_usage_counters (tenant_id, period_month, external_scans_used, updated_at)
             VALUES ($1, $2, 1, now())
             ON CONFLICT (tenant_id, period_month) DO UPDATE SET
                 external_scans_used = tenant_usage_counters.external_scans_used + 1,
                 updated_at = now()",
        )
        .bind(tenant_id)
        .bind(period_month)
        .execute(&mut **tx)
        .await?;

        Ok(Self::tier_priority_for_plan(
            &entitlement.effective_status,
            entitlement.plan_code.as_deref(),
        ))
    }

    /// Verifies mobile scan access BEFORE issuing a R2 Presigned Upload URL:
    /// strictly locks out `Trial` tenants and checks monthly quota (`max_mobile_scans_per_month`).
    pub async fn check_mobile_scan_presign_quota(
        tx: &mut Transaction<'_, Postgres>,
        tenant_id: Uuid,
    ) -> Result<i32, ApiError> {
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::text, 43))")
            .bind(tenant_id.to_string())
            .execute(&mut **tx)
            .await?;

        let entitlement = Self::ensure_writable(tx, tenant_id).await?;
        if entitlement.effective_status == "trial" || entitlement.quotas.max_mobile_scans_per_month <= 0
        {
            return Err(ApiError::payment_required(
                "quota_exceeded",
                "Mobile Static Analysis (.apk/.ipa) is disabled during 14-Day Free Trial. Upgrade to Lite or higher.",
            ));
        }

        let period_month = current_utc_month_start();
        let used: i64 = sqlx::query_scalar(
            "SELECT COALESCE(mobile_scans_used, 0)::bigint FROM tenant_usage_counters WHERE period_month = $1",
        )
        .bind(period_month)
        .fetch_optional(&mut **tx)
        .await?
        .unwrap_or(0);

        let limit = entitlement.quotas.max_mobile_scans_per_month;
        if used >= limit {
            return Err(ApiError::payment_required(
                "quota_exceeded",
                format!(
                    "Active plan '{}' allows at most {limit} mobile static scan(s) per month (used: {used})",
                    entitlement.plan_name
                ),
            ));
        }

        Ok(Self::tier_priority_for_plan(
            &entitlement.effective_status,
            entitlement.plan_code.as_deref(),
        ))
    }

    /// Atomically checks and consumes 1 monthly mobile static scan credit upon `submit`.
    pub async fn enforce_and_consume_mobile_scan_quota(
        tx: &mut Transaction<'_, Postgres>,
        tenant_id: Uuid,
    ) -> Result<i32, ApiError> {
        let priority = Self::check_mobile_scan_presign_quota(tx, tenant_id).await?;
        let period_month = current_utc_month_start();
        sqlx::query(
            "INSERT INTO tenant_usage_counters (tenant_id, period_month, mobile_scans_used, updated_at)
             VALUES ($1, $2, 1, now())
             ON CONFLICT (tenant_id, period_month) DO UPDATE SET
                 mobile_scans_used = tenant_usage_counters.mobile_scans_used + 1,
                 updated_at = now()",
        )
        .bind(tenant_id)
        .bind(period_month)
        .execute(&mut **tx)
        .await?;
        Ok(priority)
    }

    /// Validates remediation eligibility (`Standar+`, rejecting `Trial` & `Lite`) without consuming quota.
    pub async fn check_remediation_quota(
        tx: &mut Transaction<'_, Postgres>,
        tenant_id: Uuid,
    ) -> Result<(), ApiError> {
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::text, 44))")
            .bind(tenant_id.to_string())
            .execute(&mut **tx)
            .await?;

        let entitlement = Self::ensure_writable(tx, tenant_id).await?;
        if entitlement.effective_status == "trial"
            || entitlement.quotas.max_remediations_per_month == Some(0)
        {
            return Err(ApiError::payment_required(
                "quota_exceeded",
                format!(
                    "Active plan '{}' does not include Allowlisted Safe Remediation. Upgrade to Standar or higher.",
                    entitlement.plan_name
                ),
            ));
        }

        let period_month = current_utc_month_start();
        if let Some(limit) = entitlement.quotas.max_remediations_per_month {
            let used: i64 = sqlx::query_scalar(
                "SELECT COALESCE(remediations_used, 0)::bigint FROM tenant_usage_counters WHERE period_month = $1",
            )
            .bind(period_month)
            .fetch_optional(&mut **tx)
            .await?
            .unwrap_or(0);

            if used >= limit {
                return Err(ApiError::payment_required(
                    "quota_exceeded",
                    format!(
                        "Active plan '{}' allows at most {limit} safe remediation action(s) per month (used: {used})",
                        entitlement.plan_name
                    ),
                ));
            }
        }
        Ok(())
    }

    pub async fn consume_remediation_quota(
        tx: &mut Transaction<'_, Postgres>,
        tenant_id: Uuid,
    ) -> Result<(), ApiError> {
        let period_month = current_utc_month_start();
        sqlx::query(
            "INSERT INTO tenant_usage_counters (tenant_id, period_month, remediations_used, updated_at)
             VALUES ($1, $2, 1, now())
             ON CONFLICT (tenant_id, period_month) DO UPDATE SET
                 remediations_used = tenant_usage_counters.remediations_used + 1,
                 updated_at = now()",
        )
        .bind(tenant_id)
        .bind(period_month)
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    /// Checks and atomically reserves 1 allowlisted remediation slot for paid tiers (`Standar+`).
    /// Strictly rejects `Trial` and `Lite` (`max_remediations_per_month == Some(0)`).
    pub async fn enforce_and_consume_remediation_quota(
        tx: &mut Transaction<'_, Postgres>,
        tenant_id: Uuid,
    ) -> Result<(), ApiError> {
        Self::check_remediation_quota(tx, tenant_id).await?;
        Self::consume_remediation_quota(tx, tenant_id).await
    }

    /// Validates whether the active tenant plan allows generating a Compliance PDF report
    /// for `framework`, returning the plan's retention window (`30..=365` days).
    /// Strictly rejects `Trial` with `403 Forbidden` (`trial_report_locked`) and blocks
    /// framework upgrades beyond the paid tier with `402 Payment Required` (`plan_upgrade_required`).
    pub async fn check_compliance_report_access(
        tx: &mut Transaction<'_, Postgres>,
        tenant_id: Uuid,
        framework: &str,
    ) -> Result<ReportPlanEntitlement, ApiError> {
        let entitlement = Self::ensure_writable(tx, tenant_id).await?;
        if entitlement.effective_status == "trial" {
            return Err(ApiError(
                StatusCode::FORBIDDEN,
                "trial_report_locked",
                Cow::Borrowed(
                    "Compliance PDF report export is locked on the 14-day Free Trial. Subscribe to Lite or higher to generate reports.",
                ),
            ));
        }

        let plan_code = entitlement
            .plan_code
            .clone()
            .ok_or(ApiError::UNAVAILABLE)?;
        let (retention_days, allowed_frameworks) = Self::report_tier_policy(&plan_code)
            .ok_or_else(|| {
                ApiError(
                    StatusCode::FORBIDDEN,
                    "plan_feature_locked",
                    Cow::Borrowed("Active subscription does not enable compliance PDF reports."),
                )
            })?;

        if !allowed_frameworks.contains(&framework) {
            return Err(ApiError::payment_required(
                "plan_upgrade_required",
                format!(
                    "Active plan '{}' does not include the `{framework}` report template. Allowed frameworks: {}.",
                    entitlement.plan_name,
                    allowed_frameworks.join(", ")
                ),
            ));
        }

        Ok(ReportPlanEntitlement {
            plan_code,
            plan_name: entitlement.plan_name,
            retention_days,
            allowed_frameworks,
        })
    }

    pub fn report_tier_policy(plan_code: &str) -> Option<(i32, Vec<&'static str>)> {
        match plan_code {
            "lite" => Some((30, vec!["technical_summary"])),
            "standar" => Some((60, vec!["technical_summary", "executive_technical"])),
            "plus" => Some((
                90,
                vec![
                    "technical_summary",
                    "executive_technical",
                    "uu_pdp",
                    "iso_27001",
                ],
            )),
            "pro" => Some((
                180,
                vec![
                    "technical_summary",
                    "executive_technical",
                    "uu_pdp",
                    "iso_27001",
                    "ojk_bi",
                ],
            )),
            "ultra" => Some((
                365,
                vec![
                    "technical_summary",
                    "executive_technical",
                    "uu_pdp",
                    "iso_27001",
                    "ojk_bi",
                ],
            )),
            _ => None,
        }
    }

    /// Checks and atomically reserves 1 AI Copilot query slot for the tenant's active billing month
    /// (or lifetime trial cap of 5 queries). Ready for direct reuse by Change `05-ai-copilot-v1`.
    pub async fn enforce_and_consume_ai_query(
        tx: &mut Transaction<'_, Postgres>,
        tenant_id: Uuid,
    ) -> Result<QuotaUsageMetric, ApiError> {
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::text, 41))")
            .bind(tenant_id.to_string())
            .execute(&mut **tx)
            .await?;

        let entitlement = Self::ensure_writable(tx, tenant_id).await?;
        let period_month = current_utc_month_start();
        let used_before: i64 = if entitlement.quotas.ai_quota_is_lifetime_trial {
            sqlx::query_scalar(
                "SELECT COALESCE(SUM(ai_queries_used), 0)::bigint FROM tenant_usage_counters",
            )
            .fetch_one(&mut **tx)
            .await?
        } else {
            sqlx::query_scalar(
                "SELECT COALESCE(ai_queries_used, 0)::bigint FROM tenant_usage_counters WHERE period_month = $1",
            )
            .bind(period_month)
            .fetch_optional(&mut **tx)
            .await?
            .unwrap_or(0)
        };

        let limit = entitlement.quotas.max_ai_queries_per_month;
        if used_before >= limit {
            return Err(ApiError::payment_required(
                "quota_exceeded",
                format!(
                    "Active plan '{}' allows at most {limit} AI Copilot queries for this period (used: {used_before})",
                    entitlement.plan_name
                ),
            ));
        }

        sqlx::query(
            "INSERT INTO tenant_usage_counters (tenant_id, period_month, ai_queries_used, updated_at)
             VALUES ($1, $2, 1, now())
             ON CONFLICT (tenant_id, period_month) DO UPDATE SET
                 ai_queries_used = tenant_usage_counters.ai_queries_used + 1,
                 updated_at = now()",
        )
        .bind(tenant_id)
        .bind(period_month)
        .execute(&mut **tx)
        .await?;

        Ok(QuotaUsageMetric {
            used: used_before + 1,
            limit: Some(limit),
        })
    }

    pub async fn get_tenant_profile_summary(
        tx: &mut Transaction<'_, Postgres>,
        tenant_id: Uuid,
    ) -> Result<TenantProfileSummary, ApiError> {
        let entitlement = Self::resolve_entitlement(tx, tenant_id).await?;
        let period_month = current_utc_month_start();

        let server_agents_used: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM assets WHERE asset_type = 'server' AND archived_at IS NULL AND status IS DISTINCT FROM 'revoked'",
        )
        .fetch_one(&mut **tx)
        .await?;
        let domains_used: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM assets WHERE asset_type = 'domain' AND status IS DISTINCT FROM 'revoked'",
        )
        .fetch_one(&mut **tx)
        .await?;
        let users_used: i64 =
            sqlx::query_scalar("SELECT count(*) FROM tenant_memberships WHERE status <> 'revoked'")
                .fetch_one(&mut **tx)
                .await?;

        let (ai_queries_used, mobile_scans_used, remediations_used): (i64, i64, i64) =
            if entitlement.quotas.ai_quota_is_lifetime_trial {
                sqlx::query_as(
                    "SELECT
                        COALESCE(SUM(ai_queries_used), 0)::bigint,
                        COALESCE(SUM(mobile_scans_used), 0)::bigint,
                        COALESCE(SUM(remediations_used), 0)::bigint
                     FROM tenant_usage_counters",
                )
                .fetch_one(&mut **tx)
                .await?
            } else {
                sqlx::query_as(
                    "SELECT
                        COALESCE(ai_queries_used, 0)::bigint,
                        COALESCE(mobile_scans_used, 0)::bigint,
                        COALESCE(remediations_used, 0)::bigint
                     FROM tenant_usage_counters
                     WHERE period_month = $1",
                )
                .bind(period_month)
                .fetch_optional(&mut **tx)
                .await?
                .unwrap_or((0, 0, 0))
            };

        Ok(TenantProfileSummary {
            tenant_id: entitlement.tenant_id,
            tenant_name: entitlement.tenant_name,
            tenant_slug: entitlement.tenant_slug,
            subscription: TenantSubscriptionView {
                status: entitlement.effective_status,
                plan_code: entitlement.plan_code,
                plan_name: entitlement.plan_name,
                billing_cycle: entitlement.billing_cycle,
                trial_ends_at: entitlement.trial_ends_at,
                current_period_start: entitlement.current_period_start,
                current_period_end: entitlement.current_period_end,
                is_writable: entitlement.is_writable,
            },
            quotas: TenantQuotasView {
                server_agents: QuotaUsageMetric {
                    used: server_agents_used,
                    limit: Some(entitlement.quotas.max_server_agents),
                },
                domains: QuotaUsageMetric {
                    used: domains_used,
                    limit: Some(entitlement.quotas.max_domains),
                },
                users: QuotaUsageMetric {
                    used: users_used,
                    limit: entitlement.quotas.max_users,
                },
                ai_queries_monthly: QuotaUsageMetric {
                    used: ai_queries_used,
                    limit: Some(entitlement.quotas.max_ai_queries_per_month),
                },
                mobile_scans_monthly: QuotaUsageMetric {
                    used: mobile_scans_used,
                    limit: Some(entitlement.quotas.max_mobile_scans_per_month),
                },
                remediations_monthly: QuotaUsageMetric {
                    used: remediations_used,
                    limit: entitlement.quotas.max_remediations_per_month,
                },
                metrics_retention_days: entitlement.quotas.metrics_retention_days,
            },
        })
    }
}

fn current_utc_month_start() -> NaiveDate {
    let today = Utc::now().date_naive();
    NaiveDate::from_ymd_opt(today.year(), today.month(), 1).expect("first day of month is valid")
}

use chrono::Datelike;
