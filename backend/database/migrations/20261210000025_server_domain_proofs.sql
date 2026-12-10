ALTER TABLE server_agents
    ADD COLUMN domain_proof_ready boolean NOT NULL DEFAULT false,
    ADD COLUMN domain_inventory_digest text CHECK (domain_inventory_digest ~ '^[0-9a-f]{64}$');
ALTER TABLE assets ADD COLUMN domain_agent_proof_id uuid;

CREATE TABLE server_domain_proofs (
    tenant_id uuid NOT NULL,
    id uuid NOT NULL,
    asset_id uuid NOT NULL,
    agent_id uuid NOT NULL,
    operator_id uuid NOT NULL REFERENCES users(id),
    dns_host text NOT NULL,
    inventory_fingerprint text NOT NULL CHECK (inventory_fingerprint ~ '^[0-9a-f]{64}$'),
    config_token text NOT NULL CHECK (config_token ~ '^[0-9a-f]{64}$'),
    upload_deadline timestamptz NOT NULL,
    valid_until timestamptz NOT NULL,
    nonce text NOT NULL CHECK (nonce ~ '^[0-9a-f]{32}$'),
    signature text NOT NULL CHECK (signature ~ '^[0-9a-f]{128}$'),
    published_at timestamptz,
    verified_at timestamptz,
    checked_at timestamptz,
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES assets(tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, agent_id) REFERENCES server_agents(tenant_id, id) ON DELETE CASCADE
);
SELECT app_enable_tenant_rls('server_domain_proofs');
GRANT SELECT, INSERT, UPDATE, DELETE ON server_domain_proofs TO kawalops_app;
CREATE INDEX server_domain_proofs_agent_idx ON server_domain_proofs (tenant_id, agent_id, upload_deadline);
CREATE INDEX server_domain_proofs_asset_idx ON server_domain_proofs (tenant_id, asset_id, valid_until);
CREATE INDEX server_domain_proofs_expiry_idx ON server_domain_proofs (tenant_id, valid_until);

CREATE FUNCTION app_current_server_domain_proof(target uuid, proof uuid)
RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT EXISTS (
        SELECT 1 FROM server_domain_proofs p
        JOIN server_agents s ON (s.tenant_id,s.id) = (p.tenant_id,p.agent_id)
        JOIN assets a ON (a.tenant_id,a.id) = (s.tenant_id,s.asset_id)
        WHERE p.asset_id = target AND p.id = proof
          AND p.verified_at IS NOT NULL AND p.valid_until > now()
          AND s.revoked_at IS NULL AND NOT s.retirement_only AND s.domain_proof_ready
          AND s.domain_inventory_at > now() - interval '10 minutes'
          AND s.last_heartbeat_at > now() - interval '3 minutes'
          AND a.status = 'active' AND a.archived_at IS NULL
          AND EXISTS (
              SELECT 1 FROM jsonb_array_elements(s.domain_inventory) AS entry
              WHERE entry @> jsonb_build_object('hostname',p.dns_host,'port',443,'tls',true)
              HAVING count(*) = 1 AND min(entry->>'fingerprint') = p.inventory_fingerprint
          )
    )
$$;
