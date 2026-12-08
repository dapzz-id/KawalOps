# Tasks

## 1. Skema Database, RBAC, & Kontrak Katalog Playbook (`backend/`)

- [ ] 1.1 Buat migrasi PostgreSQL 16 tabel `remediation_jobs` (terproteksi `FORCE ROW LEVEL SECURITY` role `kawalops_app` `NOBYPASSRLS`, kolom `asset_id`, `finding_id`, `agent_id`, `playbook_id`, `params_json`, `nonce`, `signature_ed25519`, `expires_at`, `approved_by_user_id`, `status`, `before_state`, `after_state`, `rollback_performed`, `error_message`) dan kolom `remediation_mode` pada `server_agents`
- [ ] 1.2 Perbarui `backend/database/seeders/control_plane_rbac.json` menambahkan izin `remediation.read` dan `remediation.execute` (`owner`, `admin`, `devops`), serta perbarui `SubscriptionQuotaGuard` untuk penegakan `max_remediations_per_month` (`Trial`/`Lite` ditolak)

## 2. Layanan Penandatanganan Playbook, MFA HITL, & Transport mTLS (`backend/src/`)

- [ ] 2.1 Implementasikan `RemediationCatalogService` (validasi ketat enum 5 allowlisted playbooks + regex parameter anti-metakarakter shell + penandatanganan Ed25519 + verifikasi TOTP MFA sebelum menyetujui job)
- [ ] 2.2 Implementasikan `RemediationController` (`POST /api/v1/remediations`, `GET /api/v1/remediations`, `GET /api/v1/remediations/:id`) dan perluas `agent_controller.rs` pada jalur mTLS untuk mendistribusikan `remediation_jobs` bertanda tangan ketika heartbeat masuk serta menerima laporan hasil eksekusi + audit log (`before_state`, `after_state`, `rolled_back`)

## 3. Eksekutor Aman Opt-In Lokal pada `kawalops-agent` (`agent/src/`)

- [ ] 3.1 Tambahkan opsi CLI lokal `--mode=remediate-allowlisted` pada `agent/src/` (mempertahankan `--mode=readonly` sebagai default mutlak serta menolak eksekusi remediasi jika flag runtime bukan `remediate-allowlisted`) dan sinkronkan status mode pada heartbeat mTLS
- [ ] 3.2 Implementasikan verifikator tanda tangan Ed25519 + replay-nonce store lokal + `PlaybookExecutor` menggunakan `Command::args` langsung (nol `sh -c`) untuk `pkg.upgrade`, `ssh.harden`, `nginx.headers`, `firewall.rule` (anti-lockout SSH), dan `service.restart`
- [ ] 3.3 Implementasikan pengambil snapshot lokal, validator *dry-run* (`sshd -t`, `nginx -t`), post-change healthcheck, dan mekanisme **auto-rollback** (tetap menjaga `SafeFsReader` hardcoded deny-list terhadap file sensitif sistem)

## 4. Verifikasi Build, Anti-RCE/Rollback Tests, & Dokumentasi

- [ ] 4.1 Jalankan unit & integration tests di `agent/` (verifikasi penolakan mode `readonly`, penolakan signature palsu/replay/shell injection, anti-lockout port SSH, dan auto-rollback snapshot) serta `cargo test -- --include-ignored --test-threads=1` di `backend/` pada PostgreSQL 16 (`kawalops_app`)
- [ ] 4.2 Verifikasi `openspec validate --all --strict --no-interactive` serta perbarui Bagian 3 dan Bagian 4 pada `docs/AI_HANDOFF.md`
