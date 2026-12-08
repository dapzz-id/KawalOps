-- =============================================================================
-- Migration 000017: Compliance PDF Reports, RLS Isolation, & Queue Helpers
-- =============================================================================

CREATE TABLE compliance_reports (
    tenant_id           uuid NOT NULL REFERENCES tenants (tenant_id),
    id                  uuid NOT NULL DEFAULT gen_random_uuid(),
    framework           text NOT NULL CHECK (framework IN (
                            'technical_summary',
                            'executive_technical',
                            'uu_pdp',
                            'iso_27001',
                            'ojk_bi'
                        )),
    title               text NOT NULL CHECK (btrim(title) <> ''),
    status              text NOT NULL DEFAULT 'pending' CHECK (status IN (
                            'pending',
                            'rendering',
                            'ready',
                            'failed'
                        )),
    plan_code_snapshot  text NOT NULL CHECK (btrim(plan_code_snapshot) <> ''),
    object_key          text NULL,
    file_size_bytes     bigint NULL CHECK (file_size_bytes IS NULL OR file_size_bytes > 0),
    sha256_digest       text NULL,
    disclaimer_version  text NOT NULL DEFAULT 'v1-automated-vs-ptaas',
    summary_metrics     jsonb NOT NULL DEFAULT '{}'::jsonb,
    control_mappings    jsonb NOT NULL DEFAULT '[]'::jsonb,
    last_error          text NULL,
    job_id              uuid NULL,
    created_by_user_id  uuid NOT NULL,
    retention_days      integer NOT NULL CHECK (retention_days BETWEEN 30 AND 365),
    expires_at          timestamptz NOT NULL,
    generated_at        timestamptz NULL,
    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, id)
);

CREATE INDEX compliance_reports_tenant_created_idx
    ON compliance_reports (tenant_id, created_at DESC, id DESC);
CREATE INDEX compliance_reports_status_idx
    ON compliance_reports (tenant_id, status, expires_at);

SELECT app_enable_tenant_rls('compliance_reports');
GRANT SELECT, INSERT, UPDATE, DELETE ON compliance_reports TO kawalops_app;

-- Minimal RLS-safe global scheduler peek for `compliance_pdf.generate` jobs on `queue_name = 'default'`.
-- Returns strictly `(job_id, tenant_id)` without exposing payload or cross-tenant metadata.
CREATE OR REPLACE FUNCTION peek_next_report_job()
RETURNS TABLE (job_id uuid, tenant_id uuid)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
    SELECT j.id, j.tenant_id
    FROM jobs j
    WHERE j.queue_name = 'default'
      AND j.job_type = 'compliance_pdf.generate'
      AND j.status = 'pending'
      AND j.available_at <= now()
      AND j.attempts < j.max_attempts
      AND j.tenant_id IS NOT NULL
    ORDER BY j.priority DESC, j.available_at ASC, j.created_at ASC
    LIMIT 1;
$$;

REVOKE ALL ON FUNCTION peek_next_report_job() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION peek_next_report_job() TO kawalops_app;

-- Reaps stale `compliance_pdf.generate` worker leases that exceeded timeout.
CREATE OR REPLACE FUNCTION reap_stale_report_jobs(p_stale_after_seconds integer DEFAULT 300)
RETURNS TABLE (job_id uuid, tenant_id uuid, report_id uuid)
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
            NULLIF(j.payload->>'report_id', '')::uuid AS target_report_id
        FROM jobs j
        WHERE j.queue_name = 'default'
          AND j.job_type = 'compliance_pdf.generate'
          AND j.status = 'running'
          AND j.locked_at IS NOT NULL
          AND j.locked_at < now() - make_interval(secs => GREATEST(p_stale_after_seconds, 60))
    LOOP
        UPDATE jobs jb
        SET status = 'failed',
            last_error = 'report_worker_timeout',
            locked_at = NULL,
            locked_by = NULL,
            updated_at = now()
        WHERE jb.id = rec.id;

        IF rec.tenant_id IS NOT NULL AND rec.target_report_id IS NOT NULL THEN
            UPDATE compliance_reports cr
            SET status = 'failed',
                last_error = 'report_worker_timeout',
                updated_at = now()
            WHERE cr.tenant_id = rec.tenant_id
              AND cr.id = rec.target_report_id
              AND cr.status IN ('pending', 'rendering');
        END IF;

        job_id := rec.id;
        tenant_id := rec.tenant_id;
        report_id := rec.target_report_id;
        RETURN NEXT;
    END LOOP;
END
$$;

REVOKE ALL ON FUNCTION reap_stale_report_jobs(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION reap_stale_report_jobs(integer) TO kawalops_app;
