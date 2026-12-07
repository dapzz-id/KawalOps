CREATE TABLE asset_credentials (
    tenant_id uuid NOT NULL,
    asset_id uuid NOT NULL,
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    credential_kind text NOT NULL CHECK (credential_kind IN ('dns_txt', 'http', 'agent_enrollment', 'scan_auth')),
    encrypted_secret bytea NOT NULL CHECK (octet_length(encrypted_secret) > 0),
    revoked_at timestamptz,
    PRIMARY KEY (tenant_id, asset_id, id),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES assets (tenant_id, id) ON DELETE CASCADE
);

SELECT app_enable_tenant_rls('asset_credentials');
GRANT SELECT, INSERT, UPDATE, DELETE ON asset_credentials TO kawalops_app;

ALTER TABLE jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE jobs FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_policy ON jobs FOR ALL
USING (tenant_id = app_current_tenant_id() OR (tenant_id IS NULL AND app_current_tenant_id() IS NULL))
WITH CHECK (tenant_id = app_current_tenant_id() OR (tenant_id IS NULL AND app_current_tenant_id() IS NULL));

CREATE INDEX jobs_pending_asset_idx ON jobs (tenant_id, (payload->>'asset_id'))
WHERE status = 'pending' AND tenant_id IS NOT NULL;
