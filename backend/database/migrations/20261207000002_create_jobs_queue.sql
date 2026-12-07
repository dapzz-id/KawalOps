-- =============================================================================
-- Migration 0002: Transactional Job Queue (`FOR UPDATE SKIP LOCKED`)
-- =============================================================================
-- Replaces external brokers (Redis/RabbitMQ) on the 4 GB Bootstrap VPS and
-- enforces hard `concurrency = 1` for the `scanner` queue at the index level.

CREATE TABLE IF NOT EXISTS jobs (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    queue_name      varchar(64) NOT NULL DEFAULT 'default',
    job_type        varchar(128) NOT NULL,
    tenant_id       uuid NULL,
    payload         jsonb NOT NULL DEFAULT '{}'::jsonb,
    status          varchar(32) NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'running', 'completed', 'failed')),
    attempts        integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    max_attempts    integer NOT NULL DEFAULT 3 CHECK (max_attempts >= 1),
    available_at    timestamptz NOT NULL DEFAULT NOW(),
    locked_at       timestamptz NULL,
    locked_by       varchar(128) NULL,
    last_error      text NULL,
    created_at      timestamptz NOT NULL DEFAULT NOW(),
    updated_at      timestamptz NOT NULL DEFAULT NOW()
);

-- Optimized index for non-blocking `SELECT ... FOR UPDATE SKIP LOCKED` worker claims
CREATE INDEX IF NOT EXISTS idx_jobs_skip_locked_poll
    ON jobs (queue_name, available_at ASC, created_at ASC)
    WHERE status = 'pending';

-- Database-level guarantee that at most ONE (`concurrency = 1`) scanner job can be `running`
CREATE UNIQUE INDEX IF NOT EXISTS idx_jobs_single_active_scanner
    ON jobs (queue_name)
    WHERE queue_name = 'scanner' AND status = 'running';

GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE jobs TO kawalops_app;
