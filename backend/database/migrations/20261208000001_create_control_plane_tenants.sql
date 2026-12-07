CREATE TABLE tenants (
    tenant_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name text NOT NULL CHECK (btrim(name) <> ''),
    slug text NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9]+(-[a-z0-9]+)*$'),
    created_at timestamptz NOT NULL DEFAULT now(),
    trial_ends_at timestamptz NOT NULL DEFAULT (now() + interval '336 hours'),
    plan_tier text CHECK (plan_tier IN ('lite', 'standar', 'plus', 'pro', 'ultra'))
);

SELECT app_enable_tenant_rls('tenants');
GRANT SELECT, INSERT ON tenants TO kawalops_app;
