# Proposal

## Why

Sebagai platform SaaS keamanan multi-tenant, KawalOps memerlukan Control Plane otoritatif yang menjamin isolasi data antar-organisasi pada level database, mewajibkan Multi-Factor Authentication (MFA), menegakkan kontrol akses berbasis peran (RBAC), serta menyediakan manajemen inventaris aset, siklus hidup tiket kerentanan, dan kanal peringatan insiden dasar (Email & Slack) di Fase 1 MVP.

## What Changes

- Mengimplementasikan alur registrasi tenant/organisasi, autentikasi pengguna wajib **Multi-Factor Authentication (MFA/TOTP)**, manajemen token sesi aman, dan pencatatan *immutable audit trail* atas seluruh aksi sensitif.
- Mengimplementasikan middleware `AuthJwt`, `TenantRlsContext` (menyetel `SET LOCAL app.current_tenant_id` pada setiap transaksi PostgreSQL), `RbacGuard`, dan `RateLimiter`.
- Menegakkan 5 peran **Role-Based Access Control (RBAC)** sesuai PRD Bagian 5.1: `Owner`, `Admin`, `Security Analyst`, `DevOps`, dan `Read-Only Auditor`.
- Membangun modul manajemen hierarki aset organisasi (server, domain eksternal, API endpoints, aplikasi mobile) yang dikelompokkan berdasarkan environment (`Production`, `Staging`, `QA`) dengan perlindungan kuota per tier paket.
- Membangun modul manajemen temuan kerentanan (*findings*) dengan kalkulasi skor risiko berbasis CVSS + konteks eksploitabilitas dan pelacakan status siklus hidup tiket (`Open`, `In Progress`, `Resolved`, `False Positive`, `Accepted Risk`).
- Mengimplementasikan layanan notifikasi insiden kritis Fase 1 melalui **Email** dan **Slack Webhook** yang diproses secara asinkron lewat antrean PostgreSQL `SKIP LOCKED`.

## Capabilities

### New Capabilities
- `identity-rbac-rls`: Autentikasi pengguna dengan kewajiban MFA, manajemen sesi, isolasi transaksi multi-tenant PostgreSQL RLS (`TenantRlsContext`), otorisasi 5 peran RBAC, dan pencatatan *immutable audit log*.
- `asset-finding-notifications`: Pengelolaan inventaris aset multi-environment, manajemen siklus hidup tiket temuan risiko (CVSS kontekstual), serta pengiriman notifikasi peringatan insiden dasar via Email dan Slack.

### Modified Capabilities

## Impact

- **Kode terdampak (saat fase `apply`):** `backend/database/migrations/` (tabel `tenants`, `users`, `tenant_memberships`, `mfa_factors`, `assets`, `findings`, `notification_channels`, `audit_logs` beserta policy RLS), `backend/database/seeders/` (role RBAC), `backend/src/app/http/{controllers,middleware,requests,resources}`, `backend/src/app/{models,services,jobs}`, dan `backend/src/routes/api.rs`.
- **Ketergantungan:** Membutuhkan selesainya `01-bootstrap-infra-and-rust-skeleton`.
- **Di luar cakupan (Fase 2/3):** Integrasi SSO/SAML Enterprise, integrasi dua arah Jira/GitHub Issues & Microsoft Teams, verifikasi DNS/HTTP untuk pemindaian eksternal aktif, serta generator laporan PDF kepatuhan.
