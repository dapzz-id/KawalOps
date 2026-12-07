# Tasks

## 1. Konfigurasi, Skema Cache PostgreSQL, & Pencatatan Kuota AI

- [ ] 1.1 Buat konfigurasi `backend/src/config/ai.rs` (endpoint External LLM API Zero-Retention, timeout, batas token, dan parameter model sesuai konfirmasi Open Question #3)
- [ ] 1.2 Buat migrasi tabel `copilot_semantic_cache` (kunci kanonis bebas data tenant, payload JSON tervalidasi, TTL) dan tabel `tenant_ai_usage_logs` (terproteksi PostgreSQL RLS untuk perhitungan kuota bulanan per tenant dan penyimpanan hasil panduan per temuan)

## 2. Deterministic Secret Redaction Pipeline (DLP)

- [ ] 2.1 Implementasikan `SecretRedaction` service di `backend/src/app/services/secret_redaction_service.rs` yang menyensor JWT, Bearer/API keys, blok kunci privat PEM, password dalam connection string, alamat IP privat/hostname, serta PII (email/nomor telepon) ditambah detektor token berentropi tinggi
- [ ] 2.2 Tulis rangkaian unit test korpus rahasia tiruan untuk memastikan 100% pola sensitif tersensor sebelum pembentukan prompt LLM

## 3. Copilot Service, Validasi JSON Ketat, & Endpoint API

- [ ] 3.1 Implementasikan `CopilotService` (ekstraksi atribut allowlist kanonis, pengecekan `copilot_semantic_cache`, pemanggilan External LLM API Zero-Retention, validasi ketat skema `CopilotGuidanceResponse`, dan integrasi `SubscriptionQuotaGuard`)
- [ ] 3.2 Implementasikan `copilot_controller.rs`, DTO request (`finding_id`, pilihan bahasa `id`/`en`), dan serializer resource pada `backend/src/routes/api.rs` dengan otorisasi RBAC dan isolasi `TenantRlsContext`

## 4. Pengujian Integrasi & Dokumentasi Handoff

- [ ] 4.1 Tulis integration tests (`cargo test` dengan mock LLM server) yang memverifikasi: redaksi DLP sebelum pengiriman HTTP, cache hit pada permintaan CVE kanonis kedua tanpa panggilan HTTP ulang, penolakan payload JSON LLM yang menyimpang/terinjeksi, serta penolakan saat kuota paket bulanan habis
- [ ] 4.2 Perbarui Bagian 3 (AI Changelog) dan Bagian 4 (Next Steps) pada `docs/AI_HANDOFF.md`
