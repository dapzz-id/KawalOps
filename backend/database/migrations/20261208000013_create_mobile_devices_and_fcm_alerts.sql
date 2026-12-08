-- =============================================================================
-- Migration 000013: FCM Mobile Devices Registry & Severity-Grouped Push Alerts
-- =============================================================================

-- 1. Registered Mobile Companion Devices (Tenant-Scoped RLS + User Ownership)
CREATE TABLE mobile_devices (
    tenant_id uuid NOT NULL REFERENCES tenants (tenant_id),
    id uuid NOT NULL DEFAULT gen_random_uuid(),
    user_id uuid NOT NULL,
    device_token text NOT NULL CHECK (btrim(device_token) <> '' AND length(device_token) <= 512),
    platform text NOT NULL DEFAULT 'android' CHECK (platform IN ('android', 'ios')),
    device_name text NULL CHECK (device_name IS NULL OR length(device_name) <= 128),
    app_version text NULL CHECK (app_version IS NULL OR length(app_version) <= 64),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, user_id, device_token),
    FOREIGN KEY (tenant_id, user_id) REFERENCES tenant_memberships (tenant_id, user_id) ON DELETE CASCADE
);

CREATE INDEX mobile_devices_active_tenant_idx
    ON mobile_devices (tenant_id, user_id)
    WHERE revoked_at IS NULL;

SELECT app_enable_tenant_rls('mobile_devices');
GRANT SELECT, INSERT, UPDATE, DELETE ON mobile_devices TO kawalops_app;

CREATE INDEX jobs_fcm_throttle_idx
    ON jobs (tenant_id, job_type, (payload->>'asset_id'), available_at DESC)
    WHERE queue_name = 'fcm';

-- 2. Enqueue throttled FCM push alert job ONLY when the tenant has at least one
-- active (non-revoked) mobile companion device registered. Keeps `notification`
-- queue counts for Email/Slack isolated cleanly.
CREATE OR REPLACE FUNCTION enqueue_fcm_push_alert(
    target_tenant uuid,
    asset uuid,
    kind text,
    alert_severity text,
    finding uuid DEFAULT NULL,
    extra_details jsonb DEFAULT '{}'::jsonb
)
RETURNS void
LANGUAGE plpgsql
AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM mobile_devices md
        WHERE md.tenant_id = target_tenant AND md.revoked_at IS NULL
    ) THEN
        RETURN;
    END IF;

    PERFORM pg_advisory_xact_lock(hashtextextended(target_tenant::text, 16));

    IF EXISTS (
        SELECT 1
        FROM jobs j
        WHERE j.tenant_id = target_tenant
          AND j.queue_name = 'fcm'
          AND j.job_type = kind
          AND COALESCE(j.payload->>'asset_id', '') = COALESCE(asset::text, '')
          AND j.created_at > now() - interval '1 minute'
    ) THEN
        RETURN;
    END IF;

    INSERT INTO jobs (queue_name, job_type, tenant_id, payload, available_at)
    VALUES (
        'fcm',
        kind,
        target_tenant,
        jsonb_build_object(
            'channel_kind', 'fcm',
            'severity', alert_severity,
            'asset_id', asset,
            'finding_id', finding,
            'details', COALESCE(extra_details, '{}'::jsonb)
        ),
        now()
    );
END
$$;

-- Extend existing alert triggers to also enqueue severity-grouped FCM pushes when devices exist
CREATE OR REPLACE FUNCTION queue_critical_finding_alerts()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF NEW.severity = 'critical' AND EXISTS (
        SELECT 1 FROM assets WHERE tenant_id = NEW.tenant_id AND id = NEW.asset_id AND environment = 'Production'
    ) THEN
        PERFORM enqueue_control_plane_alert(NEW.tenant_id, NEW.asset_id, 'finding.critical', NEW.id);
        PERFORM enqueue_fcm_push_alert(NEW.tenant_id, NEW.asset_id, 'finding.critical', 'critical', NEW.id, jsonb_build_object('title', NEW.title));
    END IF;
    RETURN NEW;
END
$$;

CREATE OR REPLACE FUNCTION queue_server_offline_alerts()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    PERFORM enqueue_control_plane_alert(NEW.tenant_id, NEW.id, 'asset.server_offline', NULL);
    PERFORM enqueue_fcm_push_alert(NEW.tenant_id, NEW.id, 'asset.server_offline', 'critical', NULL, jsonb_build_object('asset_name', NEW.name));
    RETURN NEW;
END
$$;

-- Trigger on high CPU / RAM / Disk telemetry spikes (`>= 90%`) in `server_metrics`
CREATE OR REPLACE FUNCTION queue_server_resource_spike_fcm()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF NEW.cpu_usage_pct >= 90.0 OR NEW.ram_usage_pct >= 90.0 OR NEW.disk_usage_pct >= 90.0 THEN
        PERFORM enqueue_fcm_push_alert(
            NEW.tenant_id,
            NEW.server_id,
            'server.resource_spike',
            CASE
                WHEN NEW.cpu_usage_pct >= 95.0 OR NEW.ram_usage_pct >= 95.0 OR NEW.disk_usage_pct >= 95.0 THEN 'critical'
                ELSE 'high'
            END,
            NULL,
            jsonb_build_object(
                'cpu_usage_pct', round(NEW.cpu_usage_pct::numeric, 1),
                'ram_usage_pct', round(NEW.ram_usage_pct::numeric, 1),
                'disk_usage_pct', round(NEW.disk_usage_pct::numeric, 1)
            )
        );
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER server_metrics_queue_spike_fcm
AFTER INSERT ON server_metrics
FOR EACH ROW EXECUTE FUNCTION queue_server_resource_spike_fcm();
