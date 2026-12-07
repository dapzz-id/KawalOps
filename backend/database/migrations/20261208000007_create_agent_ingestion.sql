CREATE TABLE server_agents (
    tenant_id uuid NOT NULL,
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    asset_id uuid NOT NULL,
    enrolled_at timestamptz NOT NULL DEFAULT now(),
    last_heartbeat_at timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, asset_id),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES assets (tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX server_agents_heartbeat_idx
    ON server_agents (tenant_id, last_heartbeat_at) WHERE revoked_at IS NULL;

CREATE TABLE agent_enrollment_tokens (
    tenant_id uuid NOT NULL,
    asset_id uuid NOT NULL,
    token_hash bytea NOT NULL CHECK (octet_length(token_hash) = 32),
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    revoked_at timestamptz,
    PRIMARY KEY (tenant_id, token_hash),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES assets (tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX agent_enrollment_tokens_asset_idx ON agent_enrollment_tokens (tenant_id, asset_id);

CREATE TABLE agent_certificates (
    tenant_id uuid NOT NULL,
    agent_id uuid NOT NULL,
    fingerprint bytea NOT NULL CHECK (octet_length(fingerprint) = 32),
    issued_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    PRIMARY KEY (tenant_id, fingerprint),
    FOREIGN KEY (tenant_id, agent_id) REFERENCES server_agents (tenant_id, id) ON DELETE CASCADE,
    CHECK (expires_at > issued_at)
);

CREATE INDEX agent_certificates_agent_idx ON agent_certificates (tenant_id, agent_id);

CREATE TABLE sbom_snapshots (
    tenant_id uuid NOT NULL,
    agent_id uuid NOT NULL,
    inventory_hash bytea NOT NULL CHECK (octet_length(inventory_hash) = 32),
    packages jsonb NOT NULL CHECK (jsonb_typeof(packages) = 'array'),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, agent_id),
    FOREIGN KEY (tenant_id, agent_id) REFERENCES server_agents (tenant_id, id) ON DELETE CASCADE
);

-- Public advisories are shared. Tenant inventory and matches stay in tenant-scoped tables.
CREATE TABLE cve_advisories (
    source text NOT NULL,
    advisory_id text NOT NULL,
    ecosystem text NOT NULL,
    package_name text NOT NULL,
    advisory jsonb NOT NULL CHECK (jsonb_typeof(advisory) = 'object'),
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (source, advisory_id, ecosystem, package_name)
);

CREATE INDEX cve_advisories_package_idx ON cve_advisories (ecosystem, package_name);

SELECT app_enable_tenant_rls('server_agents');
SELECT app_enable_tenant_rls('agent_enrollment_tokens');
SELECT app_enable_tenant_rls('agent_certificates');
SELECT app_enable_tenant_rls('sbom_snapshots');

ALTER TABLE cve_advisories ENABLE ROW LEVEL SECURITY;
ALTER TABLE cve_advisories FORCE ROW LEVEL SECURITY;
CREATE POLICY public_advisory_catalog ON cve_advisories TO kawalops_app
    USING (true) WITH CHECK (true);

GRANT SELECT, INSERT, UPDATE, DELETE ON
    server_agents, agent_enrollment_tokens, agent_certificates, sbom_snapshots, cve_advisories
    TO kawalops_app;
