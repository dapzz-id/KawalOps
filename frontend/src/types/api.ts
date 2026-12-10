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
  archived_at?: string | null;
  verification_status: 'pending_verification' | 'verified' | null;
  verified_via_agent?: boolean;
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
  archived_at?: string | null;
  agent: {
    id: string;
    enrolled_at: string;
    last_heartbeat_at: string;
    heartbeat_interval_seconds: number;
    revoked_at: string | null;
    remediation_mode?: 'readonly' | 'remediate_allowlisted';
    remediation_key_fingerprint?: string | null;
    remediation_plan_eligible?: boolean;
    remediation_local_ready?: boolean;
    remediation_execute_enabled?: boolean;
  } | null;
  sbom_package_count: number;
  latest: TelemetryPoint | null;
  series: TelemetryPoint[];
}

export interface AgentEnrollmentResponse {
  managed_ssh_device_id?: string;
  tenant_id: string;
  token: string | null;
  expires_in_seconds: number;
  install: {
    mode: string;
    version: string;
    origin: string;
    installer_url: string;
    remediation_key_fingerprint?: string;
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
  belibayar_transaction_id?: string | null;
  plan_code: string;
  billing_cycle: 'monthly' | 'annual';
  channel_code: string;
  subtotal_amount_idr: number;
  admin_fee_amount_idr: number;
  total_payable_amount_idr: number;
  checkout_url: string | null;
  payment_instructions?: Record<string, unknown>;
  status: 'pending' | 'paid' | 'expired' | 'failed' | 'canceled';
  expires_at: string;
  paid_at: string | null;
  created_at: string;
}

// =============================================================================
// Phase 2 Types: External Web/Network/API Scanner, Mobile Static R2, Safe Remediation, Compliance PDF
// =============================================================================

export type VerificationMethod = 'dns_txt' | 'http_file' | 'agent_host';

export interface AssetVerificationChallenge {
  id: string;
  tenant_id: string;
  asset_id: string;
  method: VerificationMethod;
  txt_record_name: string | null;
  expected_token: string;
  http_well_known_path: string | null;
  status: 'pending' | 'verified' | 'failed' | 'expired';
  expires_at: string;
  verified_at: string | null;
  last_error: string | null;
  created_at: string;
}

export interface PresignedUploadOutput {
  url: string;
  method: 'PUT' | 'GET';
  object_key: string;
  expires_in_seconds: number;
  required_headers: [string, string][];
}

export interface ApiScanSchemaRecord {
  id: string;
  tenant_id: string;
  asset_id: string;
  schema_type: 'openapi' | 'postman';
  object_key: string;
  file_size_bytes: number;
  sha256_digest: string;
  has_auth_headers: boolean;
  created_at: string;
}

export type ExternalScanStage =
  | 'queued'
  | 'verifying'
  | 'scanning'
  | 'correlating'
  | 'completed'
  | 'failed';

export interface ExternalScanRun {
  id: string;
  tenant_id: string;
  asset_id: string;
  schema_id: string | null;
  trigger_mode: string;
  scan_scope: 'network_tls_http' | 'api_dast' | 'full';
  stage: ExternalScanStage;
  status: 'pending' | 'running' | 'completed' | 'failed';
  tier_priority: number;
  timeout_seconds: number;
  findings_created: number;
  findings_updated: number;
  summary_counts: Record<string, number>;
  last_error: string | null;
  started_at: string | null;
  completed_at: string | null;
  created_at: string;
}

export type MobilePlatform = 'android' | 'ios';

export interface MobileStaticScanRecord {
  id: string;
  tenant_id: string;
  asset_id: string;
  platform: MobilePlatform;
  file_name: string;
  object_key: string;
  file_size_bytes: number;
  sha256_digest: string | null;
  status:
    | 'awaiting_upload'
    | 'queued'
    | 'downloading'
    | 'analyzing'
    | 'completed'
    | 'failed';
  package_identifier: string | null;
  version_name: string | null;
  findings_created: number;
  findings_updated: number;
  summary_counts: Record<string, number>;
  metrics: Record<string, unknown>;
  last_error: string | null;
  purged_at: string | null;
  purge_pending: boolean;
  started_at: string | null;
  completed_at: string | null;
  created_at: string;
}

export interface PresignMobileScanResponse {
  scan: MobileStaticScanRecord;
  upload: PresignedUploadOutput;
}

export type AllowlistedPlaybookId =
  | 'pkg.upgrade'
  | 'ssh.harden'
  | 'nginx.headers'
  | 'firewall.rule'
  | 'service.restart';

export interface RemediationJobRecord {
  id: string;
  tenant_id: string;
  asset_id: string;
  finding_id: string | null;
  agent_id: string;
  playbook_id: AllowlistedPlaybookId;
  params_json: Record<string, unknown>;
  nonce: string;
  expires_at: string;
  approved_by_user_id: string;
  status:
    | 'pending'
    | 'dispatched'
    | 'running'
    | 'completed'
    | 'failed'
    | 'rolled_back'
    | 'rejected'
    | 'expired';
  before_state: string | null;
  after_state: string | null;
  rollback_performed: boolean;
  error_message: string | null;
  dispatched_at: string | null;
  completed_at: string | null;
  created_at: string;
}

export type ComplianceFramework =
  | 'technical_summary'
  | 'executive_technical'
  | 'uu_pdp'
  | 'iso_27001'
  | 'ojk_bi';

export interface ComplianceControlMapping {
  standard: string;
  control_id: string;
  control_title: string;
  status: 'compliant' | 'attention' | 'gap';
  active_finding_count: number;
  critical_high_count: number;
  resolved_count: number;
  sample_evidence: string;
}

export interface ComplianceReportRecord {
  id: string;
  tenant_id: string;
  framework: ComplianceFramework;
  title: string;
  status: 'pending' | 'rendering' | 'ready' | 'failed';
  plan_code_snapshot: string;
  object_key: string | null;
  file_size_bytes: number | null;
  sha256_digest: string | null;
  disclaimer_version: string;
  summary_metrics: Record<string, unknown>;
  control_mappings: ComplianceControlMapping[];
  last_error: string | null;
  retention_days: number;
  expires_at: string;
  generated_at: string | null;
  created_at: string;
}

export interface ComplianceDownloadTicket {
  report_id: string;
  framework: ComplianceFramework;
  status: string;
  download_url: string;
  method: 'GET';
  object_key: string;
  expires_in_seconds: number;
  file_size_bytes: number | null;
  sha256_digest: string | null;
  report_expires_at: string;
}
