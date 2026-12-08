-- =============================================================================
-- Migration 000012: AI Security Copilot Semantic Cache & Tenant AI Usage Logs
-- =============================================================================

-- 1. Global Canonical Semantic Cache (Strict Zero-Tenant-Data Guarantee)
-- Stores validated structured JSON remediation guidance keyed purely by normalized,
-- DLP-redacted technical vulnerability/rule attributes (`cve`/`cis`, `os`, `component`, `locale`).
CREATE TABLE copilot_semantic_cache (
    cache_key text PRIMARY KEY CHECK (btrim(cache_key) <> ''),
    finding_kind text NOT NULL CHECK (finding_kind IN ('cve', 'cis', 'general')),
    advisory_or_rule_id text NOT NULL CHECK (btrim(advisory_or_rule_id) <> ''),
    os_distro_version text NOT NULL DEFAULT 'linux',
    component_name text NOT NULL DEFAULT '',
    version_range text NOT NULL DEFAULT '',
    locale text NOT NULL CHECK (locale IN ('id', 'en')),
    provider text NOT NULL CHECK (btrim(provider) <> ''),
    model_name text NOT NULL CHECK (btrim(model_name) <> ''),
    guidance jsonb NOT NULL CHECK (jsonb_typeof(guidance) = 'object'),
    hit_count bigint NOT NULL DEFAULT 0 CHECK (hit_count >= 0),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    CHECK (expires_at > created_at)
);

CREATE INDEX copilot_semantic_cache_lookup_idx
    ON copilot_semantic_cache (finding_kind, advisory_or_rule_id, locale, expires_at DESC);

ALTER TABLE copilot_semantic_cache ENABLE ROW LEVEL SECURITY;
ALTER TABLE copilot_semantic_cache FORCE ROW LEVEL SECURITY;
CREATE POLICY copilot_semantic_cache_app_policy ON copilot_semantic_cache
    TO kawalops_app USING (true) WITH CHECK (true);
GRANT SELECT, INSERT, UPDATE ON copilot_semantic_cache TO kawalops_app;

-- 2. Tenant-Scoped AI Copilot Usage Logs & Per-Finding Stored Guidance (RLS Enforced)
CREATE TABLE tenant_ai_usage_logs (
    tenant_id uuid NOT NULL REFERENCES tenants (tenant_id),
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    finding_id uuid NOT NULL,
    requested_by_user_id uuid NOT NULL,
    locale text NOT NULL CHECK (locale IN ('id', 'en')),
    cache_key text NOT NULL CHECK (btrim(cache_key) <> ''),
    cache_hit boolean NOT NULL DEFAULT false,
    quota_charged boolean NOT NULL DEFAULT true,
    is_fallback boolean NOT NULL DEFAULT false,
    period_month date NOT NULL,
    provider text NOT NULL CHECK (btrim(provider) <> ''),
    model_name text NOT NULL CHECK (btrim(model_name) <> ''),
    guidance jsonb NOT NULL CHECK (jsonb_typeof(guidance) = 'object'),
    redacted_context jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, finding_id, locale),
    FOREIGN KEY (tenant_id, finding_id) REFERENCES findings (tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX tenant_ai_usage_logs_period_idx
    ON tenant_ai_usage_logs (tenant_id, period_month, created_at DESC);

SELECT app_enable_tenant_rls('tenant_ai_usage_logs');
GRANT SELECT, INSERT, UPDATE ON tenant_ai_usage_logs TO kawalops_app;
