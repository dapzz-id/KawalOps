-- Idempotent Seeder: 5 Official Subscription Plans (Lite .. Ultra, 20% Annual Discount)
-- and Default BeliBayar Indonesian Payment Channel Tariff Configurations.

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
ON CONFLICT (code) DO UPDATE SET
    name = EXCLUDED.name,
    method = EXCLUDED.method,
    fee_percent_ppm = EXCLUDED.fee_percent_ppm,
    fee_flat_idr = EXCLUDED.fee_flat_idr,
    fee_mode = EXCLUDED.fee_mode,
    is_active = EXCLUDED.is_active,
    updated_at = now();
