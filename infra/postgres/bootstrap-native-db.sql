-- =============================================================================
-- KawalOps — Skrip Inisialisasi Role & Database PostgreSQL 16 Native (Lokal OS)
-- =============================================================================
-- Jalankan satu kali sebagai user `postgres` di host Ubuntu 24.04 LTS:
--   sudo -u postgres psql -v ON_ERROR_STOP=1 -f infra/postgres/bootstrap-native-db.sql
-- Setelah database dibuat, ubah password kedua role menggunakan password kuat
-- yang sesuai dengan berkas `/opt/kawalops/.env` sebelum menjalankan migrasi SQLx.

DO $$
BEGIN
    -- 1. Role pemilik skema untuk eksekusi migrasi DDL (`DATABASE_MIGRATION_URL`)
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kawalops_admin') THEN
        CREATE ROLE kawalops_admin LOGIN CREATEDB NOSUPERUSER NOCREATEROLE
            PASSWORD 'replace_with_strong_superuser_password';
    END IF;

    -- 2. Role runtime aplikasi dengan NOBYPASSRLS ketat (`DATABASE_URL`)
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kawalops_app') THEN
        CREATE ROLE kawalops_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS
            PASSWORD 'replace_with_strong_app_password';
    ELSE
        ALTER ROLE kawalops_app NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
END
$$;

-- Buat database `kawalops` apabila belum tersedia (dijalankan melalui `\gexec` psql)
SELECT 'CREATE DATABASE kawalops OWNER kawalops_admin ENCODING ''UTF8'''
WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'kawalops')\gexec

\connect kawalops

CREATE EXTENSION IF NOT EXISTS pgcrypto;
GRANT CONNECT ON DATABASE kawalops TO kawalops_app;
GRANT USAGE ON SCHEMA public TO kawalops_app;
