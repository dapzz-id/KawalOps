-- =============================================================================
-- Migration 000010: Finding `last_seen_at` & CVE Advisory Sync Indexing
-- =============================================================================

ALTER TABLE findings
    ADD COLUMN IF NOT EXISTS last_seen_at timestamptz NOT NULL DEFAULT now();

CREATE INDEX IF NOT EXISTS cve_advisories_lower_pkg_idx
    ON cve_advisories (lower(package_name), ecosystem);

-- Deduplicate queued CVE matcher jobs per tenant/agent while pending
CREATE UNIQUE INDEX IF NOT EXISTS idx_jobs_pending_cve_match_agent
    ON jobs (tenant_id, (payload->>'agent_id'))
    WHERE queue_name = 'default'
      AND job_type = 'cve.match_agent'
      AND status = 'pending';
