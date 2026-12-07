# Proposal

## Why

Daftar temuan CVE dan miskonfigurasi CIS mentah sering kali sulit diterjemahkan dengan cepat oleh tim DevOps/SysAdmin menjadi langkah perbaikan yang aman, sementara menjalankan model AI lokal mustahil dilakukan di atas VPS 4 GB RAM; oleh karena itu KawalOps membutuhkan **AI Security Copilot v1** berbasis External Managed LLM API (*Zero Data Retention*) yang dilindungi penyensoran rahasia lokal (DLP) dan PostgreSQL Semantic Cache agar hemat biaya serta patuh UU PDP.

## What Changes

- Mengimplementasikan **Deterministic Secret Redaction Pipeline** (`SecretRedaction` service) di Backend Rust yang wajib menyensor API key, token JWT/Bearer, password, private key, connection string, serta data pribadi/PII sebelum metadata temuan dikirim ke API LLM eksternal.
- Mengintegrasikan **External Managed LLM API** (dengan kontrak *Zero Data Retention* sehingga menambah 0 MB beban RAM model di VPS 4 GB) untuk menghasilkan penjelasan risiko dalam Bahasa Indonesia atau Inggris, alasan prioritas perbaikan, serta potongan konfigurasi/perintah perbaikan siap salin (*copy-ready remediation guidance*).
- Menerapkan validasi ketat output AI terhadap **skema JSON terstruktur** (anti-*prompt injection*) agar respons AI murni berupa panduan tervalidasi dan tidak dapat menyuntikkan perintah shell liar atau skrip berbahaya.
- Mengimplementasikan **PostgreSQL Semantic / Canonical Cache** agar panduan perbaikan atas CVE atau aturan CIS umum pada kombinasi OS dan paket yang sama dapat digunakan ulang secara instan tanpa pemanggilan token LLM berulang, sambil menjamin nol kebocoran data spesifik tenant.
- Menegakkan batas kuota bulanan query AI Security Copilot sesuai tier paket langganan (`Lite`: 20, `Standar`: 75, `Plus`: 250, `Pro`: 800, `Ultra`: 2.000 query/bulan).

## Capabilities

### New Capabilities
- `ai-copilot-guidance`: Panduan remediasi kontekstual AI Security Copilot v1 dengan pipeline penyensoran rahasia lokal (DLP), integrasi External LLM API *Zero Data Retention*, validasi output JSON anti-*prompt injection*, PostgreSQL Semantic Cache, dan penegakan kuota query per tier paket.

### Modified Capabilities

## Impact

- **Kode terdampak (saat fase `apply`):** `backend/src/config/ai.rs`, `backend/src/app/services/{secret_redaction_service.rs, copilot_service.rs}`, `backend/src/app/http/controllers/copilot_controller.rs`, `backend/src/routes/api.rs`, serta migrasi tabel `copilot_semantic_cache` dan `tenant_ai_usage_logs`.
- **Ketergantungan:** Membutuhkan `02-control-plane-auth-rbac` (entitas temuan & RLS), `03-kawalops-agent-readonly` (konteks CVE & CIS Benchmarks), `04-billing-belibayar-dynamic` (`SubscriptionQuotaGuard`), serta keputusan Owner atas Open Question #3 (konfirmasi provider & kredensial External LLM API Zero-Retention).
- **Di luar cakupan (Fase 2):** Eksekusi otomatis *Safe 1-Click Agent Remediation* (`--mode=remediate-allowlisted` dengan HITL Approval & Auto-Rollback) belum diaktifkan pada Fase 1 MVP; Copilot v1 murni menghasilkan panduan perbaikan siap salin.
