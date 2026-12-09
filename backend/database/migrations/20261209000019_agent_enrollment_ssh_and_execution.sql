ALTER TABLE server_agents
    ADD COLUMN remediation_execute_enabled boolean NOT NULL DEFAULT false;

-- Preserve previously opted-in deployments with a current paid entitlement.
UPDATE server_agents s
SET remediation_execute_enabled = true
FROM tenant_subscriptions t
WHERE t.tenant_id = s.tenant_id AND t.status = 'active'
  AND t.current_period_end > now()
  AND t.plan_code IN ('standar', 'plus', 'pro', 'ultra')
  AND s.remediation_mode = 'remediate_allowlisted' AND s.revoked_at IS NULL;

ALTER TABLE agent_enrollment_tokens
    ADD COLUMN ssh_operator_id uuid REFERENCES users(id) ON DELETE SET NULL,
    ADD COLUMN ssh_passphrase_hash text,
    ADD COLUMN ssh_agent_id uuid,
    ADD FOREIGN KEY (tenant_id, ssh_agent_id) REFERENCES server_agents (tenant_id, id) ON DELETE CASCADE;

CREATE INDEX agent_enrollment_ssh_pending
    ON agent_enrollment_tokens (tenant_id, ssh_agent_id) WHERE ssh_passphrase_hash IS NOT NULL;

CREATE FUNCTION clear_agent_execute_on_plan_change()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.status IS DISTINCT FROM 'active'
       OR NEW.current_period_end IS NULL OR NEW.current_period_end <= now()
       OR COALESCE(NEW.plan_code NOT IN ('standar', 'plus', 'pro', 'ultra'), true)
       OR (OLD.status = 'active' AND OLD.current_period_end <= now()) THEN
        UPDATE server_agents SET remediation_execute_enabled = false
         WHERE tenant_id = NEW.tenant_id AND remediation_execute_enabled;
        UPDATE remediation_jobs SET status = 'rejected', updated_at = now(),
            error_message = 'tenant_plan_no_execute'
         WHERE tenant_id = NEW.tenant_id AND status = 'pending';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_clear_agent_execute_on_plan_change
AFTER UPDATE OF status, plan_code, current_period_end ON tenant_subscriptions
FOR EACH ROW EXECUTE FUNCTION clear_agent_execute_on_plan_change();
