# Design

## Context

Modul A (Control Plane & Multi-Tenant Dashboard) pada PRD v1.9 menjadi tulang punggung otorisasi bagi Web Dashboard React, Mobile Companion App Flutter, maupun pengelolaan Server Agent. Di atas fondasi Rust bergaya Laravel dari Change 01, seluruh operasi multi-tenant harus aman dari kebocoran lintas organisasi tanpa menambah beban memori di luar anggaran ~50–120 MB RAM Backend Rust.

## Goals / Non-Goals

**Goals:**
- Menyediakan autentikasi kuat berbasis Argon2id + JWT/opaque session terproteksi + kewajiban TOTP MFA.
- Mengunci isolasi data multi-tenant menggunakan transaksi PostgreSQL RLS (`TenantRlsContext`) pada seluruh tabel domain.
- Mengimplementasikan 5 peran RBAC (`Owner`, `Admin`, `Security Analyst`, `DevOps`, `Read-Only Auditor`) dan *append-only* `audit_logs`.
- Menyediakan REST API cepat untuk inventaris aset (`Production`, `Staging`, `QA`), triage siklus hidup temuan, ringkasan KPI skor risiko dashboard, dan pengiriman alert asinkron Email + Slack.

**Non-Goals:**
- SSO/SAML Enterprise, Jira/GitHub Issues 2-way sync, dan Microsoft Teams ditunda ke Fase 3 sesuai Roadmap PRD Bagian 9.
- Eksekusi pemindaian eksternal domain/IP aktif ditunda ke Fase 2 (meskipun entitas aset tetap disiapkan sesuai hierarki aset Modul A).

## Decisions

1. **Pola Scoped RLS Transaction (`TenantDbTx`):**
   - *Keputusan:* Middleware/extractor `TenantRlsContext` memulai atau membungkus akses repositori dengan mengeksekusi `SELECT set_config('app.current_tenant_id', $1, true)` (`is_local = true` dalam transaksi).
   - *Alasan:* `set_config(..., true)` berlaku eksklusif selama transaksi berlangsung sehingga koneksi yang kembali ke pool `SQLx`/`SeaORM` dijamin tidak pernah membawa residu `tenant_id` ke request berikutnya.
2. **Penyimpanan Rahasia TOTP & Webhook Slack Terenkripsi AES-256-GCM:**
   - *Keputusan:* Secret TOTP MFA pengguna dan URL Slack incoming webhook tenant disimpan terenkripsi AES-256-GCM di kolom database menggunakan master encryption key dari environment (`config/app.rs`), sedangkan password di-hash dengan Argon2id (parameter memori terukur agar tidak memicu lonjakan RAM tinggi saat login serentak di VPS 4 GB).
   - *Alasan:* Memenuhi NFR PRD Bagian 7 (enkripsi AES-256 at-rest untuk token/rahasia) sekaligus menjaga anggaran RAM VPS 4 GB.
3. **Immutable Audit Logs pada Level PostgreSQL:**
   - *Keputusan:* Tabel `audit_logs` diproteksi dengan trigger `BEFORE UPDATE OR DELETE` yang melempar exception serta pencabutan privilege `UPDATE, DELETE, TRUNCATE` dari user database aplikasi.
   - *Alasan:* Menjamin kepatuhan investigasi audit UU PDP & ISO 27001 sebagaimana dipersyaratkan pada PRD Bagian 6.
4. **Pengiriman Notifikasi via Job Queue Internal:**
   - *Keputusan:* Pengiriman SMTP/HTTP Email dan Slack Webhook tidak dipanggil sinkron di dalam HTTP request controller, melainkan dimasukkan sebagai job ke antrean PostgreSQL `SKIP LOCKED` dengan deduplikasi/throttling per insiden.
   - *Alasan:* Menjaga latensi API triage dan ingestion tetap rendah (< 50 ms di sisi server) serta mencegah *alert storm* saat gangguan jaringan.

## Risks / Trade-offs

- **[Risiko] Parameter memori Argon2id terlalu besar dapat menyebabkan lonjakan RAM apabila terjadi burst login/brute-force:**
  - *Mitigasi:* Pasang `RateLimiter` ketat pada endpoint `/api/v1/auth/*` dan batasi konkurensi hashing menggunakan semaphore Tokio pada `AuthService`.
- **[Risiko] Penyedia SMTP/Email API belum dikunci spesifik di PRD:**
  - *Mitigasi:* Bangun trait `EmailProvider` generik (mendukung SMTP standar & HTTP provider) di `app/services/notification_service.rs` dan catat konfirmasi kredensial SMTP/Email transaksional di `OPEN QUESTIONS` bila diperlukan untuk staging.
