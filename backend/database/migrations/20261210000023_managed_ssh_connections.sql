ALTER TABLE server_agents
    ADD COLUMN managed_ssh_issuer jsonb;

ALTER TABLE managed_ssh_devices
    ADD COLUMN agent_id uuid,
    ADD FOREIGN KEY (tenant_id, agent_id) REFERENCES server_agents (tenant_id, id) ON DELETE CASCADE;

UPDATE managed_ssh_devices d SET agent_id = t.ssh_agent_id
FROM agent_enrollment_tokens t
WHERE (t.tenant_id,t.asset_id,t.managed_ssh_device_id) = (d.tenant_id,d.asset_id,d.id)
  AND t.consumed_at IS NOT NULL AND t.revoked_at IS NULL AND t.ssh_agent_id IS NOT NULL;

CREATE TABLE managed_ssh_connections (
    tenant_id uuid NOT NULL,
    id uuid NOT NULL,
    asset_id uuid NOT NULL,
    agent_id uuid NOT NULL,
    device_id uuid NOT NULL,
    operator_id uuid NOT NULL REFERENCES users(id),
    session_id uuid NOT NULL,
    issuer jsonb NOT NULL,
    host text NOT NULL,
    expires_at timestamptz NOT NULL,
    nonce text NOT NULL,
    signature text NOT NULL,
    certificate text,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, asset_id, device_id),
    FOREIGN KEY (tenant_id, agent_id) REFERENCES server_agents (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, asset_id, device_id) REFERENCES managed_ssh_devices (tenant_id, asset_id, id) ON DELETE CASCADE
);
SELECT app_enable_tenant_rls('managed_ssh_connections');
GRANT SELECT, INSERT, UPDATE, DELETE ON managed_ssh_connections TO kawalops_app;
CREATE INDEX managed_ssh_connections_pending
    ON managed_ssh_connections (tenant_id, agent_id, expires_at) WHERE certificate IS NULL;
