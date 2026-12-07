# Tasks

## 1. Skema Database Billing, Katalog 5 Paket, & Seeder

- [x] 1.1 Buat migrasi tabel `subscription_plans`, `tenant_subscriptions`, `payment_channels`, `billing_invoices`, dan `webhook_events` (dengan constraint unik idempotensi) beserta kebijakan PostgreSQL RLS pada tabel milik tenant
- [x] 1.2 Buat seeder resmi 5 paket harga (`Lite` Rp 150.000, `Standar` Rp 300.000, `Plus` Rp 600.000, `Pro` Rp 1.500.000, `Ultra` Rp 3.000.000 bulanan & tahunan diskon 20%) lengkap dengan seluruh kuota teknis sesuai tabel PRD Bagian 10.1 di `backend/database/seeders/`

## 2. Mesin Kalkulasi Biaya Dinamis & Integrasi API BeliBayar

- [x] 2.1 Implementasikan konfigurasi `backend/src/config/belibayar.rs` dan service `BeliBayarFee` menggunakan aritmetika integer presisi tinggi untuk skema *fee pass-through* maupun *gross-up* (`div_ceil`) tanpa floating-point drift
- [x] 2.2 Implementasikan client/adapter HTTP BeliBayar beserta job sinkronisasi daftar kanal pembayaran aktif & struktur tarifnya
- [x] 2.3 Implementasikan service penegakan kuota langganan (`SubscriptionQuotaGuard`) yang digunakan lintas modul (registrasi Server Agent, undangan anggota tim, dan batas query AI Copilot)

## 3. Endpoint Web Checkout & Pemrosesan Webhook Idempoten

- [x] 3.1 Implementasikan endpoint katalog paket, simulasi rincian biaya kanal (`checkout/preview`), pembuatan sesi pembayaran otoritatif (`checkout/sessions` khusus Web Dashboard bagi `Owner`/`Admin`), dan riwayat invoice di `billing_controller.rs`
- [x] 3.2 Implementasikan middleware `WebhookSignatureVerifier` (perbandingan *constant-time* pada raw body) dan handler `/webhooks/belibayar` pada `routes/webhooks.rs` dengan penguncian transaksi atomik, validasi kecocokan nominal, auto-provisioning paket, serta pencatatan ke `audit_logs`

## 4. Pengujian Aritmetika, Keamanan Webhook, & Dokumentasi Handoff

- [x] 4.1 Tulis unit & integration tests (`cargo test`) yang memverifikasi: ketepatan rumus *pass-through* dan *gross-up* hingga presisi Rp 1 pada berbagai kombinasi `r` dan `F`, penolakan manipulasi harga dari payload klien, penolakan signature/nominal webhook tidak valid, idempotensi pengiriman webhook ganda, serta ketiadaan field checkout URL pada endpoint profil mobile
- [x] 4.2 Perbarui Bagian 3 (AI Changelog) dan Bagian 4 (Next Steps) pada `docs/AI_HANDOFF.md`
