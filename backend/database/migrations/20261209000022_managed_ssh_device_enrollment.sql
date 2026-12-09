CREATE TABLE managed_ssh_devices (
    tenant_id uuid NOT NULL,
    asset_id uuid NOT NULL,
    id uuid NOT NULL,
    operator_id uuid NOT NULL REFERENCES users(id),
    public_key bytea NOT NULL CHECK (octet_length(public_key) = 32),
    created_at timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz,
    PRIMARY KEY (tenant_id, asset_id, id),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES assets (tenant_id, id) ON DELETE CASCADE
);

CREATE TABLE managed_ssh_enrollment_challenges (
    tenant_id uuid NOT NULL,
    asset_id uuid NOT NULL,
    operator_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    session_id uuid NOT NULL,
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    expires_at timestamptz NOT NULL DEFAULT (now() + interval '5 minutes'),
    PRIMARY KEY (tenant_id, asset_id, operator_id),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES assets (tenant_id, id) ON DELETE CASCADE
);

SELECT app_enable_tenant_rls('managed_ssh_devices');
SELECT app_enable_tenant_rls('managed_ssh_enrollment_challenges');

GRANT SELECT, INSERT, UPDATE ON managed_ssh_devices TO kawalops_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON managed_ssh_enrollment_challenges TO kawalops_app;

ALTER TABLE agent_enrollment_tokens
    ADD COLUMN managed_ssh_device_id uuid,
    ADD FOREIGN KEY (tenant_id, asset_id, managed_ssh_device_id)
        REFERENCES managed_ssh_devices (tenant_id, asset_id, id);
