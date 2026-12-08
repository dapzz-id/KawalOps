-- =============================================================================
-- Migration 000016: Allowlisted Safe Agent Remediation & Local Opt-In Mode
-- =============================================================================

-- 1. Agent-reported runtime remediation capability (default strictly readonly;
-- cannot be flipped remotely from the cloud control plane).
ALTER TABLE server_agents
    ADD COLUMN IF NOT EXISTS remediation_mode text NOT NULL DEFAULT 'readonly'
    CHECK (remediation_mode IN ('readonly', 'remediate_allowlisted'));

-- 2. Signed Allowlisted Playbook Remediation Jobs (Zero RCE, HITL + MFA audited)
CREATE TABLE remediation_jobs (
    tenant_id              uuid NOT NULL REFERENCES tenants (tenant_id),
    id                     uuid NOT NULL DEFAULT gen_random_uuid(),
    asset_id               uuid NOT NULL,
    finding_id             uuid NULL,
    agent_id               uuid NOT NULL,
    playbook_id            text NOT NULL
                           CHECK (playbook_id IN ('pkg.upgrade', 'ssh.harden', 'nginx.headers', 'firewall.rule', 'service.restart')),
    params_json            jsonb NOT NULL CHECK (jsonb_typeof(params_json) = 'object'),
    nonce                  text NOT NULL CHECK (btrim(nonce) <> ''),
    signature_ed25519      text NOT NULL CHECK (btrim(signature_ed25519) <> ''),
    expires_at             timestamptz NOT NULL,
    approved_by_user_id    uuid NOT NULL,
    status                 text NOT NULL DEFAULT 'pending'
                           CHECK (status IN ('pending', 'dispatched', 'running', 'completed', 'failed', 'rolled_back', 'rejected', 'expired')),
    before_state           text NULL,
    after_state            text NULL,
    rollback_performed     boolean NOT NULL DEFAULT false,
    error_message          text NULL,
    dispatched_at          timestamptz NULL,
    completed_at           timestamptz NULL,
    created_at             timestamptz NOT NULL DEFAULT now(),
    updated_at             timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, nonce),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES assets (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, finding_id) REFERENCES findings (tenant_id, id) ON DELETE SET NULL,
    FOREIGN KEY (tenant_id, agent_id) REFERENCES server_agents (tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX remediation_jobs_agent_queue_idx
    ON remediation_jobs (tenant_id, agent_id, status, created_at ASC);
CREATE INDEX remediation_jobs_asset_idx
    ON remediation_jobs (tenant_id, asset_id, created_at DESC);

SELECT app_enable_tenant_rls('remediation_jobs');
GRANT SELECT, INSERT, UPDATE, DELETE ON remediation_jobs TO kawalops_app;
