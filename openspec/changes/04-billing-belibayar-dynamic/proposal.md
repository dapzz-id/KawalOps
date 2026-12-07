# Proposal

## Why

Agar model bisnis SaaS KawalOps dapat menerima pembayaran langganan Rupiah secara otomatis dengan penerimaan bersih 100% sesuai harga paket sekaligus mematuhi kebijakan Google Play Billing, Backend Rust memerlukan modul billing dan checkout web terintegrasi **BeliBayar** (`https://app.belibayar.id`) yang menghitung biaya admin dinamis per kanal pembayaran di sisi server dan memverifikasi webhook secara kriptografis serta idempoten.

## What Changes

- Menyiapkan katalog dan penegakan kuota 5 tier paket harga resmi KawalOps (`Lite` Rp 150.000, `Standar` Rp 300.000, `Plus` Rp 600.000, `Pro` Rp 1.500.000, dan `Ultra` Rp 3.000.000 per bulan, beserta opsi tahunan hemat 20%) sesuai tabel PRD Bagian 10.1.
- Mengimplementasikan sinkronisasi kanal pembayaran aktif dari BeliBayar (QRIS, Virtual Account Bank, E-Wallet, kanal ritel) beserta struktur tarif dinamisnya (tarif persentase $r$, nominal tetap/flat $F$, atau kombinasi keduanya).
- Mengimplementasikan service `BeliBayarFee` di Backend Rust yang menghitung biaya admin 100% ditanggung pembeli secara *server-side* (mendukung skema *fee pass-through* $\text{Harga} + (\text{Harga} \times r) + F$ maupun rumus *gross-up* $\lceil (\text{Harga} + F) / (1 - r) \rceil$) serta menampilkan rincian transparan (`Subtotal Harga Paket`, `Biaya Admin Kanal Pembayaran`, `Total Bayar`) untuk Web Checkout.
- Mengimplementasikan pembuatan transaksi & invoice **Web Dashboard Checkout Only** (menolak inisiasi checkout dari klien aplikasi Android guna mematuhi kebijakan Google Play Billing).
- Mengimplementasikan endpoint webhook BeliBayar (`routes/webhooks.rs`) dengan middleware `WebhookSignatureVerifier`, validasi kecocokan nominal tagihan, penguncian `idempotency_key`, dan *auto-provisioning* kuota paket tenant secara atomik.

## Capabilities

### New Capabilities
- `belibayar-dynamic-billing`: Pengelolaan 5 tier langganan & kuota tenant, integrasi Web Checkout BeliBayar, kalkulasi *server-side* biaya admin kanal pembayaran dinamis ditanggung pembeli, serta auto-provisioning langganan melalui webhook berverifikasi signature dan idempoten.

### Modified Capabilities

## Impact

- **Kode terdampak (saat fase `apply`):** `backend/src/config/belibayar.rs`, `backend/src/routes/{api.rs, webhooks.rs}`, `backend/src/app/http/middleware/webhook_signature_verifier.rs`, `backend/src/app/http/controllers/billing_controller.rs`, `backend/src/app/services/belibayar_fee_service.rs`, `backend/database/migrations/` (tabel `subscription_plans`, `tenant_subscriptions`, `payment_channels`, `billing_invoices`, `webhook_events`), serta `backend/database/seeders/` (seeder 5 paket Lite..Ultra).
- **Ketergantungan:** Membutuhkan `01-bootstrap-infra-and-rust-skeleton` dan `02-control-plane-auth-rbac` (`Owner`/`Admin` RBAC, RLS, & `audit_logs`), serta jawaban Project Owner atas Open Question #1 (dokumentasi spesifik endpoint API & algoritma signature webhook `https://app.belibayar.id`).
- **Di luar cakupan:** Pembayaran in-app di dalam aplikasi Android (dilarang keras demi kepatuhan model B2B Companion App Google Play Store) dan portal pemesanan add-on PTaaS kustom (Fase 3).
