-- =============================================================================
-- Migration 0003: Time-Range Partitioned `server_metrics` & Retention Helpers
-- =============================================================================
-- Protects the 40 GB NVMe VPS disk by enabling O(1) `DROP TABLE` partition
-- rotation for raw 7-14 day telemetry metrics while enforcing tenant RLS.

CREATE TABLE IF NOT EXISTS server_metrics (
    tenant_id        uuid NOT NULL,
    server_id        uuid NOT NULL,
    recorded_at      timestamptz NOT NULL,
    cpu_usage_pct    real NOT NULL CHECK (cpu_usage_pct >= 0.0 AND cpu_usage_pct <= 100.0),
    ram_usage_pct    real NOT NULL CHECK (ram_usage_pct >= 0.0 AND ram_usage_pct <= 100.0),
    disk_usage_pct   real NOT NULL CHECK (disk_usage_pct >= 0.0 AND disk_usage_pct <= 100.0),
    disk_read_bps    bigint NOT NULL DEFAULT 0 CHECK (disk_read_bps >= 0),
    disk_write_bps   bigint NOT NULL DEFAULT 0 CHECK (disk_write_bps >= 0),
    load_avg_1m      real NOT NULL DEFAULT 0.0 CHECK (load_avg_1m >= 0.0),
    services_healthy boolean NOT NULL DEFAULT true,
    created_at       timestamptz NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, server_id, recorded_at)
) PARTITION BY RANGE (recorded_at);

CREATE INDEX IF NOT EXISTS idx_server_metrics_server_time
    ON server_metrics (tenant_id, server_id, recorded_at DESC);

SELECT app_enable_tenant_rls('server_metrics');
GRANT SELECT, INSERT ON TABLE server_metrics TO kawalops_app;

-- Creates an isolated daily partition (`server_metrics_yYYYYmMMdDD`) with RLS enabled
CREATE OR REPLACE FUNCTION ensure_server_metrics_daily_partition(target_date date)
RETURNS text
LANGUAGE plpgsql
AS $$
DECLARE
    partition_name text := format('server_metrics_y%s', to_char(target_date, 'YYYY"m"MM"d"DD'));
    range_start    timestamptz := (target_date::timestamp AT TIME ZONE 'UTC');
    range_end      timestamptz := ((target_date + 1)::timestamp AT TIME ZONE 'UTC');
BEGIN
    IF to_regclass(format('public.%I', partition_name)) IS NULL THEN
        EXECUTE format(
            'CREATE TABLE %I PARTITION OF server_metrics FOR VALUES FROM (%L) TO (%L)',
            partition_name,
            range_start,
            range_end
        );
        PERFORM app_enable_tenant_rls(format('public.%I', partition_name)::regclass);
        EXECUTE format('GRANT SELECT, INSERT ON TABLE %I TO kawalops_app', partition_name);
    END IF;

    RETURN partition_name;
END;
$$;

-- Drops daily partitions strictly older than `retention_days` (clamped to >= 7 days)
-- avoiding heavy `DELETE` bloat and vacuum overhead on the 40 GB NVMe disk.
CREATE OR REPLACE FUNCTION drop_expired_server_metrics_partitions(retention_days integer DEFAULT 14)
RETURNS integer
LANGUAGE plpgsql
AS $$
DECLARE
    effective_days integer := GREATEST(retention_days, 7);
    cutoff_suffix  text := to_char((CURRENT_TIMESTAMP AT TIME ZONE 'UTC')::date - effective_days, 'YYYY"m"MM"d"DD');
    dropped_total  integer := 0;
    rec            record;
BEGIN
    FOR rec IN
        SELECT c.relname AS child_name
        FROM pg_inherits i
        JOIN pg_class c ON c.oid = i.inhrelid
        JOIN pg_class p ON p.oid = i.inhparent
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public'
          AND p.relname = 'server_metrics'
          AND c.relname ~ '^server_metrics_y[0-9]{4}m[0-9]{2}d[0-9]{2}$'
          AND substring(c.relname FROM 'server_metrics_y(.*)$') < cutoff_suffix
    LOOP
        EXECUTE format('DROP TABLE IF EXISTS public.%I', rec.child_name);
        dropped_total := dropped_total + 1;
    END LOOP;

    RETURN dropped_total;
END;
$$;

-- Seed initial partitions for current UTC day and next UTC day
SELECT ensure_server_metrics_daily_partition((CURRENT_TIMESTAMP AT TIME ZONE 'UTC')::date);
SELECT ensure_server_metrics_daily_partition((CURRENT_TIMESTAMP AT TIME ZONE 'UTC')::date + 1);
