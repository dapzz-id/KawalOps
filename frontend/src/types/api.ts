export type UserRole =
  | 'owner'
  | 'admin'
  | 'security_analyst'
  | 'devops'
  | 'read_only_auditor';

export interface ApiErrorDetail {
  code: string;
  message: string;
}

export interface ApiEnvelope<T> {
  success: boolean;
  data?: T;
  error?: ApiErrorDetail;
  meta: {
    timestamp: string;
  };
}

export interface AuthMeResponse {
  user_id: string;
  email: string;
  active_tenant_id: string;
  tenant_name: string;
  tenant_slug: string;
  role: UserRole;
  mfa: boolean;
  permissions: string[];
  tenant_locators: string[];
}

export interface QuotaUsageMetric {
  used: number;
  limit: number | null;
}

export interface TenantProfileResponse {
  tenant_id: string;
  tenant_name: string;
  tenant_slug: string;
  subscription: {
    status: string;
    plan_code: string | null;
    plan_name: string;
    billing_cycle: 'monthly' | 'annual' | null;
    trial_ends_at: string | null;
    current_period_start: string | null;
    current_period_end: string | null;
    is_writable: boolean;
  };
  quotas: {
    server_agents: QuotaUsageMetric;
    domains: QuotaUsageMetric;
    users: QuotaUsageMetric;
    ai_queries_monthly: QuotaUsageMetric;
    mobile_scans_monthly: QuotaUsageMetric;
    remediations_monthly: QuotaUsageMetric;
    metrics_retention_days: number;
  };
}

export interface DashboardKpiResponse {
  security_posture_score: number;
  has_data: boolean;
  counted_assets: number;
  servers: {
    active: number;
    offline: number;
  };
  findings: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  };
}

export type AssetType = 'server' | 'domain' | 'api_endpoint' | 'mobile_app';
export type AssetEnvironment = 'Production' | 'Staging' | 'QA';

export interface AssetRecord {
  id: string;
  tenant_id: string;
  name: string;
  identifier: string;
  asset_type: AssetType;
  environment: AssetEnvironment;
  labels: string[];
  status: 'pending_enrollment' | 'active' | 'offline' | 'revoked' | null;
  verification_status: 'pending_verification' | 'verified' | null;
  created_at: string;
  updated_at: string;
}

export interface TelemetryPoint {
  recorded_at: string;
  cpu_usage_pct: number;
  ram_usage_pct: number;
  disk_usage_pct: number;
  disk_read_bps: number;
  disk_write_bps: number;
  load_avg_1m: number;
  services_healthy: boolean;
}

export interface AssetTelemetryResponse {
  asset_id: string;
  name: string;
  asset_type: AssetType;
  status: string | null;
  agent: {
    id: string;
    enrolled_at: string;
    last_heartbeat_at: string;
    heartbeat_interval_seconds: number;
    revoked_at: string | null;
  } | null;
  sbom_package_count: number;
  latest: TelemetryPoint | null;
  series: TelemetryPoint[];
}

export interface AgentEnrollmentResponse {
  tenant_id: string;
  token: string;
  expires_in_seconds: number;
  install: {
    mode: string;
    version: string;
    origin: string;
    installer_url: string;
    one_line_command: string;
  };
}

export type FindingStatus =
  | 'open'
  | 'in_progress'
  | 'resolved'
  | 'false_positive'
  | 'accepted_risk';

export type OptimisticFindingStatus = Exclude<FindingStatus, 'accepted_risk'>;

export type FindingSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export interface FindingRecord {
  id: string;
  tenant_id: string;
  asset_id: string;
  title: string;
  base_cvss: number | null;
  source_severity: FindingSeverity;
  exposure: string;
  contextual_risk_score: number;
  severity: FindingSeverity;
  fingerprint: string;
  status: FindingStatus;
  reason: string | null;
  expires_at: string | null;
  last_seen_at: string;
  created_at: string;
  updated_at: string;
}

export interface CopilotGuidance {
  summary: string;
  priority_reason: string;
  impact_analysis: string;
  remediation_steps: string[];
  config_or_patch_snippet: string | null;
  manual_verification_hint: string;
  reference_playbook_id: string | null;
}

export interface CopilotResult {
  finding_id: string;
  locale: 'id' | 'en';
  provider: string;
  model_name: string;
  cache_key: string;
  cache_hit: boolean;
  reused_from_finding: boolean;
  quota_charged: boolean;
  is_fallback: boolean;
  llm_output_rejected: boolean;
  guidance: CopilotGuidance;
  quota: QuotaUsageMetric | null;
}

export interface NotificationChannel {
  id: string;
  tenant_id: string;
  channel_type: 'email' | 'slack';
  email_address: string | null;
  enabled: boolean;
  created_at: string;
  updated_at: string;
}

export interface TeamMember {
  user_id: string;
  email: string;
  role: UserRole;
  status: 'active' | 'invited' | 'revoked';
}

export interface AuditLogEntry {
  id: string;
  tenant_id: string;
  actor_user_id: string | null;
  action: string;
  target_id: string | null;
  details: Record<string, unknown>;
  created_at: string;
}

export interface SubscriptionPlan {
  code: 'lite' | 'standar' | 'plus' | 'pro' | 'ultra';
  name: string;
  monthly_price_idr: number;
  annual_price_idr: number;
  max_server_agents: number;
  max_domains: number;
  max_mobile_scans_per_month: number;
  max_ai_queries_per_month: number;
  max_users: number | null;
  max_remediations_per_month: number | null;
  metrics_retention_days: number;
  features: Record<string, unknown>;
}

export interface PaymentChannel {
  code: string;
  name: string;
  method: string;
  logo_url: string | null;
  fee_percent_ppm: number;
  fee_flat_idr: number;
  fee_mode: 'pass_through' | 'gross_up';
  is_active: boolean;
}

export interface CheckoutPreview {
  plan_code: string;
  plan_name: string;
  billing_cycle: 'monthly' | 'annual';
  channel_code: string;
  channel_name: string;
  channel_method: string;
  fee_mode: 'pass_through' | 'gross_up';
  fee_percent_ppm: number;
  fee_flat_idr: number;
  subtotal_amount: number;
  admin_fee_amount: number;
  total_payable_amount: number;
  currency: string;
}

export interface BillingInvoice {
  id: string;
  reference: string;
  plan_code: string;
  billing_cycle: 'monthly' | 'annual';
  channel_code: string;
  subtotal_amount_idr: number;
  admin_fee_amount_idr: number;
  total_payable_amount_idr: number;
  checkout_url: string | null;
  status: 'pending' | 'paid' | 'expired' | 'failed' | 'canceled';
  expires_at: string;
  paid_at: string | null;
  created_at: string;
}
