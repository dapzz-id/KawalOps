-- =============================================================================
-- Migration 000014: External Web/Network/API Scanner & Asset Ownership Verification
-- =============================================================================

-- 1. Package tier priority on PostgreSQL SKIP LOCKED queue (`concurrency = 1` preserved)
ALTER TABLE jobs
    ADD COLUMN IF NOT EXISTS priority integer NOT NULL DEFAULT 10;

CREATE INDEX IF NOT EXISTS idx_jobs_skip_locked_priority_poll
    ON jobs (queue_name, priority DESC, available_at ASC, created_at ASC)
    WHERE status = 'pending';

-- 2. Track lifetime Trial external scans (`max 2`) & monthly operational counts
ALTER TABLE tenant_usage_counters
    ADD COLUMN IF NOT EXISTS external_scans_used integer NOT NULL DEFAULT 0 CHECK (external_scans_used >= 0);

-- 3. Asset Ownership Verification (DNS TXT, HTTP Probe, or Active Agent Host)
CREATE TABLE asset_verifications (
    tenant_id           uuid NOT NULL REFERENCES tenants (tenant_id),
    id                  uuid NOT NULL DEFAULT gen_random_uuid(),
    asset_id            uuid NOT NULL,
    method              text NOT NULL CHECK (method IN ('dns_txt', 'http_file', 'agent_host')),
    challenge_token     text NOT NULL CHECK (btrim(challenge_token) <> ''),
    dns_record_name     text NOT NULL CHECK (btrim(dns_record_name) <> ''),
    http_probe_path     text NOT NULL CHECK (btrim(http_probe_path) <> ''),
    status              text NOT NULL DEFAULT 'pending'
                        CHECK (status IN ('pending', 'verified', 'failed', 'expired')),
    verified_by_user_id uuid NULL,
    last_error          text NULL,
    expires_at          timestamptz NOT NULL,
    verified_at         timestamptz NULL,
    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES assets (tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX asset_verifications_asset_idx
    ON asset_verifications (tenant_id, asset_id, created_at DESC);

SELECT app_enable_tenant_rls('asset_verifications');
GRANT SELECT, INSERT, UPDATE, DELETE ON asset_verifications TO kawalops_app;

-- 4. Uploaded OpenAPI / Postman Schemas stored in Cloudflare R2 (`tenant_id/schemas/`)
CREATE TABLE api_scan_schemas (
    tenant_id               uuid NOT NULL REFERENCES tenants (tenant_id),
    id                      uuid NOT NULL DEFAULT gen_random_uuid(),
    asset_id                uuid NOT NULL,
    schema_type             text NOT NULL CHECK (schema_type IN ('openapi', 'postman')),
    object_key              text NOT NULL CHECK (btrim(object_key) <> ''),
    file_size_bytes         bigint NOT NULL CHECK (file_size_bytes BETWEEN 1 AND 5242880),
    sha256_digest           text NOT NULL CHECK (btrim(sha256_digest) <> ''),
    encrypted_auth_headers  bytea NULL,
    created_by_user_id      uuid NULL,
    created_at              timestamptz NOT NULL DEFAULT now(),
    updated_at              timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES assets (tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX api_scan_schemas_asset_idx
    ON api_scan_schemas (tenant_id, asset_id, created_at DESC);

SELECT app_enable_tenant_rls('api_scan_schemas');
GRANT SELECT, INSERT, UPDATE, DELETE ON api_scan_schemas TO kawalops_app;

-- 5. External Attack Surface & API DAST Scan Runs (Multi-Stage Progress)
CREATE TABLE external_scan_runs (
    tenant_id            uuid NOT NULL REFERENCES tenants (tenant_id),
    id                   uuid NOT NULL DEFAULT gen_random_uuid(),
    asset_id             uuid NOT NULL,
    schema_id            uuid NULL,
    job_id               uuid NULL,
    trigger_mode         text NOT NULL DEFAULT 'on_demand' CHECK (trigger_mode IN ('on_demand', 'scheduled')),
    scan_scope           text NOT NULL DEFAULT 'full' CHECK (scan_scope IN ('network_tls_http', 'api_dast', 'full')),
    stage                text NOT NULL DEFAULT 'queued'
                         CHECK (stage IN ('queued', 'verifying', 'preparing', 'scanning', 'correlating', 'completed', 'failed')),
    status               text NOT NULL DEFAULT 'pending'
                         CHECK (status IN ('pending', 'running', 'completed', 'failed', 'canceled')),
    tier_priority        integer NOT NULL DEFAULT 10,
    timeout_seconds      integer NOT NULL DEFAULT 600 CHECK (timeout_seconds BETWEEN 30 AND 1800),
    progress_percent     integer NOT NULL DEFAULT 0 CHECK (progress_percent BETWEEN 0 AND 100),
    findings_created     integer NOT NULL DEFAULT 0 CHECK (findings_created >= 0),
    findings_updated     integer NOT NULL DEFAULT 0 CHECK (findings_updated >= 0),
    correlated_findings  integer NOT NULL DEFAULT 0 CHECK (correlated_findings >= 0),
    metrics              jsonb NOT NULL DEFAULT '{}'::jsonb,
    summary              jsonb NOT NULL DEFAULT '{}'::jsonb,
    last_error           text NULL,
    triggered_by_user_id uuid NULL,
    started_at           timestamptz NULL,
    completed_at         timestamptz NULL,
    created_at           timestamptz NOT NULL DEFAULT now(),
    updated_at           timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, asset_id) REFERENCES assets (tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, schema_id) REFERENCES api_scan_schemas (tenant_id, id) ON DELETE SET NULL
);

CREATE INDEX external_scan_runs_asset_idx
    ON external_scan_runs (tenant_id, asset_id, created_at DESC);
CREATE INDEX external_scan_runs_status_idx
    ON external_scan_runs (tenant_id, status, tier_priority DESC, created_at ASC);

SELECT app_enable_tenant_rls('external_scan_runs');
GRANT SELECT, INSERT, UPDATE, DELETE ON external_scan_runs TO kawalops_app;

-- 6. Minimal RLS-Safe Global Scanner Scheduler Peek & Stale Reaper (`concurrency = 1` across tenants)
-- Returns only (job_id, tenant_id) when no `scanner` job is currently running globally.
CREATE OR REPLACE FUNCTION peek_next_scanner_job()
RETURNS TABLE (job_id uuid, tenant_id uuid)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM jobs j
        WHERE j.queue_name = 'scanner'
          AND j.status = 'running'
    ) THEN
        RETURN;
    END IF;

    RETURN QUERY
    SELECT j.id, j.tenant_id
    FROM jobs j
    WHERE j.queue_name = 'scanner'
      AND j.status = 'pending'
      AND j.available_at <= now()
      AND j.attempts < j.max_attempts
      AND j.tenant_id IS NOT NULL
    ORDER BY j.priority DESC, j.available_at ASC, j.created_at ASC
    LIMIT 1;
END
$$;

REVOKE ALL ON FUNCTION peek_next_scanner_job() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION peek_next_scanner_job() TO kawalops_app;

-- Reaps stale scanner locks if a worker crashed or exceeded timeout without corrupting cross-tenant data.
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
        SELECT j.id, j.tenant_id, NULLIF(j.payload->>'scan_run_id', '')::uuid AS run_id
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

        IF rec.tenant_id IS NOT NULL AND rec.run_id IS NOT NULL THEN
            UPDATE external_scan_runs esr
            SET status = 'failed',
                stage = 'failed',
                last_error = 'scanner_worker_timeout',
                completed_at = now(),
                updated_at = now()
            WHERE esr.tenant_id = rec.tenant_id
              AND esr.id = rec.run_id
              AND esr.status IN ('pending', 'running');
        END IF;

        job_id := rec.id;
        tenant_id := rec.tenant_id;
        scan_run_id := rec.run_id;
        RETURN NEXT;
    END LOOP;
END
$$;

REVOKE ALL ON FUNCTION reap_stale_scanner_jobs(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION reap_stale_scanner_jobs(integer) TO kawalops_app;
