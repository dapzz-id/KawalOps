# Tasks

## 1. Skema Database Multi-Tenant, RLS, & Immutable Audit Logs

- [ ] 1.1 Buat migrasi tabel `tenants`, `users`, `tenant_memberships` (5 role RBAC), `user_sessions`, dan `mfa_factors` beserta kebijakan PostgreSQL RLS
- [ ] 1.2 Buat migrasi tabel `assets` (tipe aset & environment `Production`/`Staging`/`QA`), `findings` (skor CVSS, skor risiko kontekstual, fingerprint deduplikasi, & status tiket), serta `notification_channels` (Email & Slack) dengan `FORCE ROW LEVEL SECURITY`
- [ ] 1.3 Buat migrasi tabel `audit_logs` dengan proteksi *append-only* (pencabutan privilege `UPDATE`/`DELETE` & trigger penolak modifikasi)
- [ ] 1.4 Buat seeder referensi matriks izin 5 role RBAC di `backend/database/seeders/`

## 2. Autentikasi, Kewajiban MFA, & Middleware Isolasi Tenant

- [ ] 2.1 Implementasikan `AuthService` dan `MfaService` (hashing Argon2id terukur, enkripsi secret TOTP AES-256-GCM, kode pemulihan, penerbitan & pencabutan sesi) di `backend/src/app/services/`
- [ ] 2.2 Implementasikan middleware `AuthJwt`, `TenantRlsContext` (`set_config('app.current_tenant_id', ..., true)`), `RbacGuard`, dan `RateLimiter` di `backend/src/app/http/middleware/`
- [ ] 2.3 Implementasikan controller, DTO validasi request, dan serializer resource untuk endpoint registrasi, login, setup/verifikasi MFA, manajemen anggota tim RBAC, serta pembacaan `audit_logs`

## 3. Modul Aset, Siklus Hidup Temuan, & Ringkasan Postur Risiko

- [ ] 3.1 Implementasikan CRUD & filter inventaris aset per environment beserta endpoint penghapusan aset otoritatif (*Pessimistic Confirmation*) di `app/http/controllers/asset_controller.rs`
- [ ] 3.2 Implementasikan endpoint daftar, detail, filter, dan perubahan status triage temuan (`Open`, `In Progress`, `Resolved`, `False Positive`, serta `Accepted Risk` wajib alasan tertulis) di `app/http/controllers/finding_controller.rs`
- [ ] 3.3 Implementasikan endpoint ringkasan KPI eksekutif dashboard (skor risiko global, jumlah server aktif/offline, distribusi temuan per tingkat keparahan)

## 4. Notifikasi Asinkron Email & Slack serta Pengujian Keamanan

- [ ] 4.1 Implementasikan konfigurasi kanal notifikasi tenant (Email & Slack Webhook terenkripsi) beserta job pengiriman asinkron dengan retry/throttling di `backend/src/app/jobs/`
- [ ] 4.2 Tulis integration tests (`cargo test`) yang memverifikasi: penolakan akses tanpa MFA, matriks 5 role RBAC, isolasi lintas tenant (uji anti-IDOR RLS antara `Tenant A` dan `Tenant B`), serta penolakan `UPDATE`/`DELETE` pada `audit_logs`
- [ ] 4.3 Perbarui Bagian 3 (AI Changelog) dan Bagian 4 (Next Steps) pada `docs/AI_HANDOFF.md`
