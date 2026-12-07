-- =============================================================================
-- Migration 000011: BeliBayar Dynamic Billing, 5-Tier Plans, & Subscriptions
-- =============================================================================

-- 1. Global Subscription Plan Catalog (5 official tiers: Lite .. Ultra)
CREATE TABLE subscription_plans (
    code text PRIMARY KEY CHECK (code IN ('lite', 'standar', 'plus', 'pro', 'ultra')),
    name text NOT NULL CHECK (btrim(name) <> ''),
    monthly_price_idr bigint NOT NULL CHECK (monthly_price_idr > 0),
    annual_price_idr bigint NOT NULL CHECK (annual_price_idr = (monthly_price_idr * 12 * 80) / 100),
    max_server_agents integer NOT NULL CHECK (max_server_agents >= 1),
    max_domains integer NOT NULL CHECK (max_domains >= 1),
    max_mobile_scans_per_month integer NOT NULL CHECK (max_mobile_scans_per_month >= 0),
    max_ai_queries_per_month integer NOT NULL CHECK (max_ai_queries_per_month >= 0),
    max_users integer NULL CHECK (max_users IS NULL OR max_users >= 1),
    max_remediations_per_month integer NULL CHECK (max_remediations_per_month IS NULL OR max_remediations_per_month >= 0),
    metrics_retention_days integer NOT NULL CHECK (metrics_retention_days >= 7),
    features jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE subscription_plans ENABLE ROW LEVEL SECURITY;
ALTER TABLE subscription_plans FORCE ROW LEVEL SECURITY;
CREATE POLICY subscription_plans_read_all ON subscription_plans
    FOR SELECT TO kawalops_app USING (true);
GRANT SELECT ON subscription_plans TO kawalops_app;

-- 2. BeliBayar Payment Channels Catalog & Server-Side Admin Fee Tariffs
-- Note: BeliBayar `/channels` does not return fee rates; `fee_percent_ppm` (scale 10_000_000,
-- e.g. 0.7% = 70_000), `fee_flat_idr` (F), and `fee_mode` live exclusively server-side.
CREATE TABLE payment_channels (
    code text PRIMARY KEY CHECK (btrim(code) <> '' AND code = btrim(code)),
    name text NOT NULL CHECK (btrim(name) <> ''),
    method text NOT NULL CHECK (btrim(method) <> ''),
    logo_url text NULL,
    fee_percent_ppm bigint NOT NULL DEFAULT 0 CHECK (fee_percent_ppm >= 0 AND fee_percent_ppm < 10000000),
    fee_flat_idr bigint NOT NULL DEFAULT 0 CHECK (fee_flat_idr >= 0),
    fee_mode text NOT NULL DEFAULT 'gross_up' CHECK (fee_mode IN ('pass_through', 'gross_up')),
    is_active boolean NOT NULL DEFAULT true,
    synced_from_belibayar boolean NOT NULL DEFAULT false,
    last_synced_at timestamptz NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE payment_channels ENABLE ROW LEVEL SECURITY;
ALTER TABLE payment_channels FORCE ROW LEVEL SECURITY;
CREATE POLICY payment_channels_app_policy ON payment_channels
    TO kawalops_app USING (true) WITH CHECK (true);
GRANT SELECT, INSERT, UPDATE ON payment_channels TO kawalops_app;

-- 3. Tenant Subscription State (Tenant-Scoped RLS)
CREATE TABLE tenant_subscriptions (
    tenant_id uuid PRIMARY KEY REFERENCES tenants (tenant_id),
    plan_code text NULL REFERENCES subscription_plans (code),
    status text NOT NULL CHECK (status IN ('trial', 'trial_expired', 'active', 'past_due', 'canceled')),
    billing_cycle text NULL CHECK (billing_cycle IN ('monthly', 'annual')),
    trial_ends_at timestamptz NULL,
    current_period_start timestamptz NULL,
    current_period_end timestamptz NULL,
    last_invoice_id uuid NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CHECK (
        status <> 'active'
        OR (plan_code IS NOT NULL AND billing_cycle IS NOT NULL AND current_period_end IS NOT NULL)
    )
);

SELECT app_enable_tenant_rls('tenant_subscriptions');
GRANT SELECT, INSERT, UPDATE ON tenant_subscriptions TO kawalops_app;

-- Keep legacy `tenants.plan_tier` column synchronized without granting broad UPDATE on `tenants`
-- to `kawalops_app`. Executed inside already RLS-enforced `tenant_subscriptions` writes.
CREATE OR REPLACE FUNCTION sync_tenant_plan_tier_from_subscription()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
    UPDATE tenants
    SET plan_tier = CASE
        WHEN NEW.status = 'active' THEN NEW.plan_code
        ELSE NULL
    END
    WHERE tenant_id = NEW.tenant_id;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_sync_tenant_plan_tier
AFTER INSERT OR UPDATE ON tenant_subscriptions
FOR EACH ROW EXECUTE FUNCTION sync_tenant_plan_tier_from_subscription();

-- 4. Billing Invoices (Tenant-Scoped RLS + BeliBayar 24h `reference` idempotency)
CREATE TABLE billing_invoices (
    tenant_id uuid NOT NULL REFERENCES tenants (tenant_id),
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    reference text NOT NULL UNIQUE CHECK (btrim(reference) <> ''),
    belibayar_transaction_id text NULL,
    plan_code text NOT NULL REFERENCES subscription_plans (code),
    billing_cycle text NOT NULL CHECK (billing_cycle IN ('monthly', 'annual')),
    channel_code text NOT NULL REFERENCES payment_channels (code),
    fee_mode text NOT NULL CHECK (fee_mode IN ('pass_through', 'gross_up')),
    fee_percent_ppm bigint NOT NULL CHECK (fee_percent_ppm >= 0 AND fee_percent_ppm < 10000000),
    fee_flat_idr bigint NOT NULL CHECK (fee_flat_idr >= 0),
    subtotal_amount_idr bigint NOT NULL CHECK (subtotal_amount_idr > 0),
    admin_fee_amount_idr bigint NOT NULL CHECK (admin_fee_amount_idr >= 0),
    total_payable_amount_idr bigint NOT NULL CHECK (
        total_payable_amount_idr = subtotal_amount_idr + admin_fee_amount_idr
    ),
    paid_amount_idr bigint NULL CHECK (paid_amount_idr IS NULL OR paid_amount_idr >= 0),
    checkout_url text NULL,
    payment_instructions jsonb NOT NULL DEFAULT '{}'::jsonb,
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'paid', 'expired', 'failed', 'canceled')),
    created_by_user_id uuid NOT NULL,
    expires_at timestamptz NOT NULL,
    paid_at timestamptz NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    CHECK (expires_at > created_at)
);

CREATE INDEX billing_invoices_tenant_created_idx
    ON billing_invoices (tenant_id, created_at DESC, id DESC);
CREATE INDEX billing_invoices_belibayar_tx_idx
    ON billing_invoices (belibayar_transaction_id)
    WHERE belibayar_transaction_id IS NOT NULL;

SELECT app_enable_tenant_rls('billing_invoices');
GRANT SELECT, INSERT, UPDATE ON billing_invoices TO kawalops_app;

-- Minimal SECURITY DEFINER helper returning ONLY tenant_id UUID for an incoming webhook reference/tx_id
-- so `/webhooks/belibayar` can open an RLS transaction without exposing cross-tenant billing rows.
CREATE OR REPLACE FUNCTION resolve_billing_invoice_tenant(p_reference text, p_tx_id text)
RETURNS uuid
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
    SELECT tenant_id
    FROM billing_invoices
    WHERE (p_reference IS NOT NULL AND reference = p_reference)
       OR (p_tx_id IS NOT NULL AND belibayar_transaction_id = p_tx_id)
    LIMIT 1;
$$;

REVOKE ALL ON FUNCTION resolve_billing_invoice_tenant(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION resolve_billing_invoice_tenant(text, text) TO kawalops_app;

-- 5. Idempotent Webhook Events Log (Tenant-Scoped RLS + Nullable System Anomaly Scope)
CREATE TABLE webhook_events (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    provider text NOT NULL DEFAULT 'belibayar' CHECK (btrim(provider) <> ''),
    idempotency_key text NOT NULL CHECK (btrim(idempotency_key) <> ''),
    tenant_id uuid NULL REFERENCES tenants (tenant_id),
    invoice_id uuid NULL,
    event_status text NOT NULL CHECK (btrim(event_status) <> ''),
    processing_status text NOT NULL CHECK (
        processing_status IN (
            'processed',
            'ignored_duplicate',
            'ignored_non_paid',
            'rejected_amount_mismatch',
            'rejected_unknown_invoice'
        )
    ),
    received_amount_idr bigint NULL,
    payload jsonb NOT NULL DEFAULT '{}'::jsonb,
    received_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (provider, idempotency_key),
    FOREIGN KEY (tenant_id, invoice_id) REFERENCES billing_invoices (tenant_id, id)
);

CREATE UNIQUE INDEX idx_webhook_events_processed_invoice_once
    ON webhook_events (provider, tenant_id, invoice_id)
    WHERE processing_status = 'processed' AND invoice_id IS NOT NULL;

ALTER TABLE webhook_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE webhook_events FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_policy ON webhook_events FOR ALL
    USING (tenant_id = app_current_tenant_id() OR (tenant_id IS NULL AND app_current_tenant_id() IS NULL))
    WITH CHECK (tenant_id = app_current_tenant_id() OR (tenant_id IS NULL AND app_current_tenant_id() IS NULL));
GRANT SELECT, INSERT, UPDATE ON webhook_events TO kawalops_app;

-- 6. Monthly Quota Usage Counters (AI Copilot Queries, Mobile Scans, Remediations)
CREATE TABLE tenant_usage_counters (
    tenant_id uuid NOT NULL REFERENCES tenants (tenant_id),
    period_month date NOT NULL,
    ai_queries_used integer NOT NULL DEFAULT 0 CHECK (ai_queries_used >= 0),
    mobile_scans_used integer NOT NULL DEFAULT 0 CHECK (mobile_scans_used >= 0),
    remediations_used integer NOT NULL DEFAULT 0 CHECK (remediations_used >= 0),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, period_month)
);

SELECT app_enable_tenant_rls('tenant_usage_counters');
GRANT SELECT, INSERT, UPDATE ON tenant_usage_counters TO kawalops_app;

-- 7. Seed 5 Official Subscription Plans (Lite .. Ultra, Monthly & Annual 20% Discount)
INSERT INTO subscription_plans (
    code, name, monthly_price_idr, annual_price_idr,
    max_server_agents, max_domains, max_mobile_scans_per_month,
    max_ai_queries_per_month, max_users, max_remediations_per_month,
    metrics_retention_days, features
) VALUES
    ('lite', 'Lite', 150000, 1440000, 2, 1, 1, 20, 1, 0, 14,
     '{"remediation_mode":"readonly_only","two_person_approval":false,"sso_saml":false,"custom_allowlist_review":false}'::jsonb),
    ('standar', 'Standar', 300000, 2880000, 5, 3, 3, 75, 3, 10, 30,
     '{"remediation_mode":"allowlisted_capped","two_person_approval":false,"sso_saml":false,"custom_allowlist_review":false}'::jsonb),
    ('plus', 'Plus', 600000, 5760000, 12, 8, 10, 250, 5, NULL, 90,
     '{"remediation_mode":"allowlisted_unlimited","two_person_approval":false,"sso_saml":false,"custom_allowlist_review":false}'::jsonb),
    ('pro', 'Pro', 1500000, 14400000, 35, 25, 30, 800, 15, NULL, 180,
     '{"remediation_mode":"allowlisted_unlimited","two_person_approval":true,"sso_saml":false,"custom_allowlist_review":false}'::jsonb),
    ('ultra', 'Ultra', 3000000, 28800000, 80, 60, 100, 2000, NULL, NULL, 365,
     '{"remediation_mode":"allowlisted_unlimited","two_person_approval":true,"sso_saml":true,"custom_allowlist_review":true}'::jsonb)
ON CONFLICT (code) DO UPDATE SET
    name = EXCLUDED.name,
    monthly_price_idr = EXCLUDED.monthly_price_idr,
    annual_price_idr = EXCLUDED.annual_price_idr,
    max_server_agents = EXCLUDED.max_server_agents,
    max_domains = EXCLUDED.max_domains,
    max_mobile_scans_per_month = EXCLUDED.max_mobile_scans_per_month,
    max_ai_queries_per_month = EXCLUDED.max_ai_queries_per_month,
    max_users = EXCLUDED.max_users,
    max_remediations_per_month = EXCLUDED.max_remediations_per_month,
    metrics_retention_days = EXCLUDED.metrics_retention_days,
    features = EXCLUDED.features,
    updated_at = now();

-- 8. Seed Default Indonesian Payment Channel Tariff Baseline
-- Live names/methods/logos are refreshed via BeliBayar `/channels` sync while keeping tariffs intact.
INSERT INTO payment_channels (
    code, name, method, logo_url, fee_percent_ppm, fee_flat_idr, fee_mode, is_active, synced_from_belibayar
) VALUES
    ('QRIS', 'QRIS All Payment', 'qris', NULL, 70000, 0, 'gross_up', true, false),
    ('BRIVA', 'BRI Virtual Account', 'va', NULL, 0, 4000, 'pass_through', true, false),
    ('BNIVA', 'BNI Virtual Account', 'va', NULL, 0, 4000, 'pass_through', true, false),
    ('MANDIRIVA', 'Mandiri Virtual Account', 'va', NULL, 0, 4000, 'pass_through', true, false),
    ('BCAVA', 'BCA Virtual Account', 'va', NULL, 0, 5000, 'pass_through', true, false),
    ('OVO', 'OVO E-Wallet', 'ewallet', NULL, 200000, 0, 'gross_up', true, false),
    ('DANA', 'DANA E-Wallet', 'ewallet', NULL, 150000, 0, 'gross_up', true, false)
ON CONFLICT (code) DO NOTHING;

-- 9. Backfill any existing tenant rows created prior to Migration 000011
INSERT INTO tenant_subscriptions (tenant_id, plan_code, status, billing_cycle, trial_ends_at, current_period_start, current_period_end)
SELECT
    t.tenant_id,
    t.plan_tier,
    CASE
        WHEN t.plan_tier IS NOT NULL THEN 'active'
        WHEN t.trial_ends_at > now() THEN 'trial'
        ELSE 'trial_expired'
    END,
    CASE WHEN t.plan_tier IS NOT NULL THEN 'monthly' ELSE NULL END,
    t.trial_ends_at,
    CASE WHEN t.plan_tier IS NOT NULL THEN t.created_at ELSE NULL END,
    CASE WHEN t.plan_tier IS NOT NULL THEN now() + interval '1 month' ELSE NULL END
FROM tenants t
ON CONFLICT (tenant_id) DO NOTHING;
