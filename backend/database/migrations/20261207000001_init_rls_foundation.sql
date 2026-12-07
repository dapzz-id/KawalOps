-- =============================================================================
-- Migration 0001: PostgreSQL 16 Multi-Tenant Row-Level Security (RLS) Foundation
-- =============================================================================
-- Enforces deny-by-default tenant isolation via `app.current_tenant_id` and
-- ensures a dedicated non-superuser runtime role (`kawalops_app`) with NOBYPASSRLS.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kawalops_app') THEN
        CREATE ROLE kawalops_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    ELSE
        ALTER ROLE kawalops_app NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
END
$$;

GRANT USAGE ON SCHEMA public TO kawalops_app;

-- Safely reads `app.current_tenant_id` bound via `SELECT set_config('app.current_tenant_id', ..., true)`.
-- Returns NULL when unset or malformed so RLS policies fail closed (deny-by-default).
CREATE OR REPLACE FUNCTION app_current_tenant_id()
RETURNS uuid
LANGUAGE plpgsql
STABLE
AS $$
DECLARE
    raw_val text;
BEGIN
    raw_val := NULLIF(current_setting('app.current_tenant_id', true), '');
    IF raw_val IS NULL THEN
        RETURN NULL;
    END IF;
    RETURN raw_val::uuid;
EXCEPTION
    WHEN invalid_text_representation THEN
        RETURN NULL;
END;
$$;

-- Helper procedure applying strict `ENABLE` + `FORCE ROW LEVEL SECURITY` and a uniform
-- `tenant_isolation_policy` on any table carrying a `tenant_id uuid` column.
CREATE OR REPLACE FUNCTION app_enable_tenant_rls(target_table regclass)
RETURNS void
LANGUAGE plpgsql
AS $$
BEGIN
    EXECUTE format('ALTER TABLE %s ENABLE ROW LEVEL SECURITY', target_table);
    EXECUTE format('ALTER TABLE %s FORCE ROW LEVEL SECURITY', target_table);
    EXECUTE format('DROP POLICY IF EXISTS tenant_isolation_policy ON %s', target_table);
    EXECUTE format(
        'CREATE POLICY tenant_isolation_policy ON %s FOR ALL USING (tenant_id = app_current_tenant_id()) WITH CHECK (tenant_id = app_current_tenant_id())',
        target_table
    );
END;
$$;
