CREATE TABLE assets (
    tenant_id uuid NOT NULL REFERENCES tenants (tenant_id),
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    name text NOT NULL CHECK (btrim(name) <> ''),
    identifier text NOT NULL CHECK (btrim(identifier) <> ''),
    asset_type text NOT NULL CHECK (asset_type IN ('server', 'domain', 'api_endpoint', 'mobile_app')),
    environment text NOT NULL CHECK (environment IN ('Production', 'Staging', 'QA')),
    labels text[] NOT NULL DEFAULT '{}',
    status text,
    verification_status text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    CHECK (
        (asset_type = 'server' AND status IS NOT NULL
            AND status IN ('pending_enrollment', 'active', 'offline', 'revoked')
            AND verification_status IS NULL)
        OR (asset_type <> 'server' AND status IS NULL AND verification_status IS NOT NULL
            AND verification_status IN ('pending_verification', 'verified'))
    )
);

CREATE INDEX assets_environment_idx ON assets (tenant_id, environment, id);

CREATE FUNCTION guard_asset_status_transition()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF OLD.asset_type <> NEW.asset_type THEN
        RAISE EXCEPTION 'asset type is immutable' USING ERRCODE = '23514';
    END IF;
    IF NEW.asset_type = 'server' AND OLD.status IS DISTINCT FROM NEW.status AND NOT (
        (OLD.status = 'pending_enrollment' AND NEW.status = 'active')
        OR (OLD.status = 'active' AND NEW.status = 'offline')
        OR (OLD.status = 'offline' AND NEW.status IN ('active', 'revoked'))
    ) THEN
        RAISE EXCEPTION 'invalid server asset transition' USING ERRCODE = '23514';
    END IF;
    IF NEW.asset_type <> 'server' AND OLD.identifier IS DISTINCT FROM NEW.identifier THEN
        NEW.verification_status := 'pending_verification';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER assets_guard_status_transition
BEFORE UPDATE ON assets
FOR EACH ROW EXECUTE FUNCTION guard_asset_status_transition();

CREATE TABLE findings (
    tenant_id uuid NOT NULL,
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    asset_id uuid NOT NULL,
    title text NOT NULL CHECK (btrim(title) <> ''),
    base_cvss numeric CHECK (base_cvss BETWEEN 0 AND 10),
    source_severity text NOT NULL CHECK (source_severity IN ('critical', 'high', 'medium', 'low', 'info')),
    exposure text NOT NULL CHECK (exposure IN ('public_and_active_confirmed', 'public_exposed', 'internal_only', 'inactive_package_confirmed')),
    contextual_risk_score numeric NOT NULL CHECK (contextual_risk_score BETWEEN 0 AND 10),
    severity text NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    fingerprint text NOT NULL CHECK (btrim(fingerprint) <> ''),
    status text NOT NULL DEFAULT 'open'
        CHECK (status IN ('open', 'in_progress', 'resolved', 'false_positive', 'accepted_risk')),
    reason text,
    expires_at timestamptz CHECK (expires_at IS NULL OR status = 'accepted_risk'),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES assets (tenant_id, id) ON DELETE CASCADE,
    UNIQUE (tenant_id, asset_id, fingerprint),
    CHECK (
        status NOT IN ('accepted_risk', 'false_positive')
        OR NULLIF(btrim(reason), '') IS NOT NULL
    )
);

CREATE INDEX findings_status_idx ON findings (tenant_id, status, id);
CREATE INDEX findings_severity_idx ON findings (tenant_id, severity, id);

CREATE TABLE notification_channels (
    tenant_id uuid NOT NULL REFERENCES tenants (tenant_id),
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    channel_type text NOT NULL CHECK (channel_type IN ('email', 'slack')),
    email_address text,
    slack_webhook_encrypted bytea,
    enabled boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    CHECK (
        (channel_type = 'email' AND NULLIF(btrim(email_address), '') IS NOT NULL
            AND slack_webhook_encrypted IS NULL)
        OR (channel_type = 'slack' AND email_address IS NULL
            AND octet_length(slack_webhook_encrypted) IS NOT NULL
            AND octet_length(slack_webhook_encrypted) > 0)
    )
);

SELECT app_enable_tenant_rls('assets');
SELECT app_enable_tenant_rls('findings');
SELECT app_enable_tenant_rls('notification_channels');

GRANT SELECT, INSERT, UPDATE, DELETE ON assets, findings, notification_channels TO kawalops_app;
