ALTER TABLE assets ADD COLUMN archived_at timestamptz;
ALTER TABLE server_agents
    ADD COLUMN retirement_only boolean NOT NULL DEFAULT false,
    ADD COLUMN retirement_ready boolean NOT NULL DEFAULT false;

CREATE TABLE agent_retirements (
    tenant_id uuid NOT NULL,
    asset_id uuid NOT NULL,
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    agent_id uuid,
    requested_by uuid NOT NULL REFERENCES users(id),
    status text NOT NULL CHECK (status IN ('pending', 'cleaned', 'manual_required')),
    result_code text,
    nonce text NOT NULL,
    signature text,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    completed_at timestamptz,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, asset_id),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES assets (tenant_id, id),
    FOREIGN KEY (tenant_id, agent_id) REFERENCES server_agents (tenant_id, id),
    CHECK (status <> 'pending' OR (agent_id IS NOT NULL AND signature IS NOT NULL))
);

SELECT app_enable_tenant_rls('agent_retirements');
GRANT SELECT, INSERT, UPDATE ON agent_retirements TO kawalops_app;

CREATE INDEX agent_retirements_pending_expiry ON agent_retirements (expires_at) WHERE status = 'pending';

CREATE FUNCTION expire_agent_retirements() RETURNS bigint
LANGUAGE sql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
    WITH due AS (
        SELECT r.tenant_id, r.id
        FROM agent_retirements r
        JOIN assets a ON (a.tenant_id, a.id) = (r.tenant_id, r.asset_id)
        WHERE r.status = 'pending' AND r.expires_at <= now()
        ORDER BY r.expires_at, r.id
        LIMIT 100
        FOR UPDATE OF a SKIP LOCKED
    ), expired AS (
        UPDATE agent_retirements r
        SET status = 'manual_required', result_code = 'window_expired', completed_at = now()
        FROM due WHERE (r.tenant_id, r.id) = (due.tenant_id, due.id) AND r.status = 'pending'
        RETURNING r.tenant_id, r.asset_id, r.agent_id
    ), agents AS (
        UPDATE server_agents s SET revoked_at = COALESCE(s.revoked_at, now())
        FROM expired r WHERE (s.tenant_id, s.id) = (r.tenant_id, r.agent_id)
        RETURNING s.tenant_id, s.id
    ), revoked_certificates AS (
        UPDATE agent_certificates c SET revoked_at = COALESCE(c.revoked_at, now())
        FROM agents a WHERE (c.tenant_id, c.agent_id) = (a.tenant_id, a.id)
    ), audited AS (
        INSERT INTO audit_logs (tenant_id, action, target_id, details)
        SELECT tenant_id, 'agent.retirement_expired', asset_id,
               jsonb_build_object('agent_id', agent_id, 'result', 'window_expired')
        FROM expired
    )
    SELECT count(*) FROM expired;
$$;

REVOKE ALL ON FUNCTION expire_agent_retirements() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION expire_agent_retirements() TO kawalops_app;
