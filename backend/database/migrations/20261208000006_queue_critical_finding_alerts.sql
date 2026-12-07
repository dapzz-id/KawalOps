CREATE INDEX jobs_notification_throttle_idx ON jobs (tenant_id, (payload->>'channel_id'), available_at DESC)
WHERE queue_name = 'notification';

CREATE FUNCTION enqueue_control_plane_alert(target_tenant uuid, asset uuid, kind text, finding uuid)
RETURNS void
LANGUAGE plpgsql
AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended(target_tenant::text, 6));
    INSERT INTO jobs (queue_name, job_type, tenant_id, payload, available_at)
    SELECT 'notification', kind, target_tenant,
        jsonb_build_object('asset_id', asset, 'finding_id', finding, 'channel_id', c.id),
        GREATEST(now(), (
            SELECT max(j.available_at) + interval '1 minute'
            FROM jobs j WHERE j.tenant_id = target_tenant AND j.queue_name = 'notification'
                AND j.payload->>'channel_id' = c.id::text AND j.available_at > now() - interval '1 minute'
        ))
    FROM notification_channels c WHERE c.tenant_id = target_tenant AND c.enabled;
END
$$;

CREATE FUNCTION queue_critical_finding_alerts()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF NEW.severity = 'critical' AND EXISTS (
        SELECT 1 FROM assets WHERE tenant_id = NEW.tenant_id AND id = NEW.asset_id AND environment = 'Production'
    ) THEN
        PERFORM enqueue_control_plane_alert(NEW.tenant_id, NEW.asset_id, 'finding.critical', NEW.id);
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER findings_queue_critical_alerts
AFTER INSERT ON findings
FOR EACH ROW EXECUTE FUNCTION queue_critical_finding_alerts();

CREATE FUNCTION queue_server_offline_alerts()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    PERFORM enqueue_control_plane_alert(NEW.tenant_id, NEW.id, 'asset.server_offline', NULL);
    RETURN NEW;
END
$$;

CREATE TRIGGER assets_queue_server_offline_alerts
AFTER UPDATE OF status ON assets
FOR EACH ROW WHEN (OLD.status = 'active' AND NEW.status = 'offline')
EXECUTE FUNCTION queue_server_offline_alerts();

CREATE INDEX findings_accepted_risk_expiry_idx ON findings (tenant_id, expires_at)
WHERE status = 'accepted_risk' AND expires_at IS NOT NULL;
