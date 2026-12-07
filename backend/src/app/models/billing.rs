use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BillingCycle {
    Monthly,
    Annual,
}

impl BillingCycle {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Monthly => "monthly",
            Self::Annual => "annual",
        }
    }

    pub fn from_input(raw: &str) -> Option<Self> {
        match raw.trim() {
            "monthly" => Some(Self::Monthly),
            "annual" => Some(Self::Annual),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct SubscriptionPlan {
    pub code: String,
    pub name: String,
    pub monthly_price_idr: i64,
    pub annual_price_idr: i64,
    pub max_server_agents: i32,
    pub max_domains: i32,
    pub max_mobile_scans_per_month: i32,
    pub max_ai_queries_per_month: i32,
    pub max_users: Option<i32>,
    pub max_remediations_per_month: Option<i32>,
    pub metrics_retention_days: i32,
    pub features: Value,
}

impl SubscriptionPlan {
    pub fn price_for_cycle(&self, cycle: BillingCycle) -> i64 {
        match cycle {
            BillingCycle::Monthly => self.monthly_price_idr,
            BillingCycle::Annual => self.annual_price_idr,
        }
    }
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct PaymentChannel {
    pub code: String,
    pub name: String,
    pub method: String,
    pub logo_url: Option<String>,
    pub fee_percent_ppm: i64,
    pub fee_flat_idr: i64,
    pub fee_mode: String,
    pub is_active: bool,
    pub synced_from_belibayar: bool,
    pub last_synced_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct TenantSubscription {
    pub tenant_id: Uuid,
    pub plan_code: Option<String>,
    pub status: String,
    pub billing_cycle: Option<String>,
    pub trial_ends_at: Option<DateTime<Utc>>,
    pub current_period_start: Option<DateTime<Utc>>,
    pub current_period_end: Option<DateTime<Utc>>,
    pub last_invoice_id: Option<Uuid>,
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct BillingInvoice {
    pub tenant_id: Uuid,
    pub id: Uuid,
    pub reference: String,
    pub belibayar_transaction_id: Option<String>,
    pub plan_code: String,
    pub billing_cycle: String,
    pub channel_code: String,
    pub fee_mode: String,
    pub fee_percent_ppm: i64,
    pub fee_flat_idr: i64,
    pub subtotal_amount_idr: i64,
    pub admin_fee_amount_idr: i64,
    pub total_payable_amount_idr: i64,
    pub paid_amount_idr: Option<i64>,
    pub checkout_url: Option<String>,
    pub payment_instructions: Value,
    pub status: String,
    pub created_by_user_id: Uuid,
    pub expires_at: DateTime<Utc>,
    pub paid_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}
