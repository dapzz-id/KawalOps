ALTER TABLE server_agents
    ADD COLUMN remediation_key_fingerprint text
    CHECK (remediation_key_fingerprint ~ '^[a-f0-9]{64}$'),
    ADD COLUMN nginx_targets jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(nginx_targets) = 'object');

CREATE TABLE domain_remediation_targets (
    tenant_id uuid NOT NULL,
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    domain_id uuid NOT NULL,
    domain_identifier text NOT NULL,
    agent_id uuid NOT NULL,
    hostname text NOT NULL,
    config_fingerprint text NOT NULL CHECK (config_fingerprint ~ '^[a-f0-9]{64}$'),
    revoked_at timestamptz,
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, domain_id) REFERENCES assets (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, agent_id) REFERENCES server_agents (tenant_id, id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX domain_remediation_active_target
    ON domain_remediation_targets (tenant_id, domain_id, agent_id) WHERE revoked_at IS NULL;

SELECT app_enable_tenant_rls('domain_remediation_targets');
GRANT SELECT, INSERT, UPDATE ON domain_remediation_targets TO kawalops_app;

ALTER TABLE remediation_jobs ADD COLUMN request_id uuid;
CREATE UNIQUE INDEX remediation_request_once
    ON remediation_jobs (tenant_id, request_id) WHERE request_id IS NOT NULL;

CREATE TABLE server_ssh_profiles (
    tenant_id uuid NOT NULL,
    asset_id uuid NOT NULL,
    host text NOT NULL,
    port integer NOT NULL CHECK (port BETWEEN 1 AND 65535),
    username text NOT NULL,
    host_key_fingerprint text NOT NULL,
    PRIMARY KEY (tenant_id, asset_id),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES assets (tenant_id, id) ON DELETE CASCADE
);

CREATE TABLE server_ssh_verifiers (
    tenant_id uuid NOT NULL,
    asset_id uuid NOT NULL,
    user_id uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    passphrase_hash text NOT NULL,
    PRIMARY KEY (tenant_id, asset_id, user_id),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES server_ssh_profiles (tenant_id, asset_id) ON DELETE CASCADE
);

SELECT app_enable_tenant_rls('server_ssh_profiles');
SELECT app_enable_tenant_rls('server_ssh_verifiers');
GRANT SELECT, INSERT, UPDATE, DELETE ON server_ssh_profiles, server_ssh_verifiers TO kawalops_app;
