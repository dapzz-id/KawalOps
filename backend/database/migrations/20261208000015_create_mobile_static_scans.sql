-- =============================================================================
-- Migration 000015: Mobile Static Analysis (APK/IPA via Cloudflare R2)
-- =============================================================================

CREATE TABLE mobile_static_scans (
    tenant_id           uuid NOT NULL REFERENCES tenants (tenant_id),
    id                  uuid NOT NULL DEFAULT gen_random_uuid(),
    asset_id            uuid NOT NULL,
    platform            text NOT NULL CHECK (platform IN ('android', 'ios')),
    file_name           text NOT NULL CHECK (btrim(file_name) <> ''),
    object_key          text NOT NULL CHECK (btrim(object_key) <> ''),
    file_size_bytes     bigint NOT NULL CHECK (file_size_bytes BETWEEN 1 AND 157286400),
    sha256_digest       text NULL,
    status              text NOT NULL DEFAULT 'awaiting_upload'
                        CHECK (status IN ('awaiting_upload', 'queued', 'downloading', 'analyzing', 'completed', 'failed')),
    package_identifier  text NULL,
    version_name        text NULL,
    findings_created    integer NOT NULL DEFAULT 0 CHECK (findings_created >= 0),
    findings_updated    integer NOT NULL DEFAULT 0 CHECK (findings_updated >= 0),
    summary_counts      jsonb NOT NULL DEFAULT '{}'::jsonb,
    metrics             jsonb NOT NULL DEFAULT '{}'::jsonb,
    last_error          text NULL,
    job_id              uuid NULL,
    created_by_user_id  uuid NULL,
    purged_at           timestamptz NULL,
    purge_pending       boolean NOT NULL DEFAULT false,
    started_at          timestamptz NULL,
    completed_at        timestamptz NULL,
    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES assets (tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX mobile_static_scans_asset_idx
    ON mobile_static_scans (tenant_id, asset_id, created_at DESC);
CREATE INDEX mobile_static_scans_status_idx
    ON mobile_static_scans (tenant_id, status, created_at DESC);

SELECT app_enable_tenant_rls('mobile_static_scans');
GRANT SELECT, INSERT, UPDATE, DELETE ON mobile_static_scans TO kawalops_app;

-- Extend stale scanner lock reaper to cover both external scans (`scan_run_id`)
-- and mobile static analysis runs (`mobile_scan_id`) running on queue_name = 'scanner'.
CREATE OR REPLACE FUNCTION reap_stale_scanner_jobs(p_stale_after_seconds integer DEFAULT 660)
RETURNS TABLE (job_id uuid, tenant_id uuid, scan_run_id uuid)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    rec RECORD;
BEGIN
    FOR rec IN
        SELECT
            j.id,
            j.tenant_id,
            NULLIF(j.payload->>'scan_run_id', '')::uuid AS ext_run_id,
            NULLIF(j.payload->>'mobile_scan_id', '')::uuid AS mob_scan_id
        FROM jobs j
        WHERE j.queue_name = 'scanner'
          AND j.status = 'running'
          AND j.locked_at IS NOT NULL
          AND j.locked_at < now() - make_interval(secs => GREATEST(p_stale_after_seconds, 60))
    LOOP
        UPDATE jobs jb
        SET status = 'failed',
            last_error = 'scanner_worker_timeout',
            locked_at = NULL,
            locked_by = NULL,
            updated_at = now()
        WHERE jb.id = rec.id;

        IF rec.tenant_id IS NOT NULL AND rec.ext_run_id IS NOT NULL THEN
            UPDATE external_scan_runs esr
            SET status = 'failed',
                stage = 'failed',
                last_error = 'scanner_worker_timeout',
                completed_at = now(),
                updated_at = now()
            WHERE esr.tenant_id = rec.tenant_id
              AND esr.id = rec.ext_run_id
              AND esr.status IN ('pending', 'running');
        END IF;

        IF rec.tenant_id IS NOT NULL AND rec.mob_scan_id IS NOT NULL THEN
            UPDATE mobile_static_scans mss
            SET status = 'failed',
                last_error = 'scanner_worker_timeout',
                purge_pending = CASE WHEN mss.purged_at IS NULL THEN true ELSE mss.purge_pending END,
                completed_at = now(),
                updated_at = now()
            WHERE mss.tenant_id = rec.tenant_id
              AND mss.id = rec.mob_scan_id
              AND mss.status IN ('queued', 'downloading', 'analyzing');
        END IF;

        job_id := rec.id;
        tenant_id := rec.tenant_id;
        scan_run_id := COALESCE(rec.ext_run_id, rec.mob_scan_id);
        RETURN NEXT;
    END LOOP;
END
$$;

REVOKE ALL ON FUNCTION reap_stale_scanner_jobs(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION reap_stale_scanner_jobs(integer) TO kawalops_app;
