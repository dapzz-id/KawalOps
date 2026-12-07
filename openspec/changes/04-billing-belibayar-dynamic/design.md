# Design

## Context

Unit economics KawalOps pada PRD v1.9 Bagian 10.1–10.2 bertumpu pada prinsip **0% potongan biaya payment gateway bagi Business Owner** (seluruh biaya admin dinamis kanal BeliBayar ditanggung transparan oleh pembeli), sehingga Break-Even Point (BEP) VPS 4 GB tercapai hanya dengan 2 pelanggan paket `Lite` atau 1 pelanggan `Standar`. Selain itu, alur pembayaran harus terisolasi di Web Dashboard agar aplikasi Android Flutter lolos review Google Play Store sebagai B2B Companion App.

## Goals / Non-Goals

**Goals:**
- Menyimpan harga paket dan kalkulasi tarif dalam satuan integer Rupiah penuh (`i64`, tanpa floating-point inaccuracy pada nominal uang) dengan aritmetika rasional/basis-point presisi tinggi untuk faktor persentase $r$.
- Menyediakan adapter `BeliBayarClient` yang bersih di `app/services/` sehingga spesifikasi kontrak HTTP `https://app.belibayar.id` terenkapsulasi rapi pada satu modul.
- Menjamin aktivasi kuota langganan bersifat *exactly-once* melalui kombinasi tabel `webhook_events` unik + `SELECT ... FOR UPDATE` pada baris `billing_invoices`.

**Non-Goals:**
- Tidak menyimpan data kartu kredit/instrumen pembayaran sensitif di server KawalOps (seluruh pemrosesan instrumen bayar ditangani di halaman/kanal resmi BeliBayar).
- Tidak membangun UI atau deep-link pembayaran di dalam aplikasi Android Flutter.

## Decisions

1. **Aritmetika Integer & Basis Points untuk Rumus Pass-Through dan Gross-Up:**
   - *Keputusan:* Seluruh harga paket dan biaya flat $F$ direpresentasikan sebagai `i64` (Rupiah utuh), sedangkan tarif persentase $r$ direpresentasikan dalam skala *parts-per-million / basis points* (mis. `0.7%` = `70_000 / 10_000_000`) menggunakan pembulatan ke atas (`div_ceil`) pada integer 128-bit (`i128`) untuk rumus gross-up $\lceil (\text{Harga} + F) / (1 - r) \rceil$.
   - *Alasan:* Menghindari kesalahan pembulatan `f64` IEEE-754 yang dapat menyebabkan selisih Rp 1 antara nominal invoice dan potongan gateway.
2. **Pemisahan Endpoint Quote Preview vs Authoritative Checkout:**
   - *Keputusan:* Menyediakan `POST /api/v1/billing/checkout/preview` (cepat & bebas efek samping untuk pembaruan rincian biaya saat pembeli mengganti pilihan kanal QRIS/VA/E-Wallet di layar checkout) dan `POST /api/v1/billing/checkout/sessions` (*Pessimistic Confirmation* yang mengunci snapshot tarif ke `billing_invoices` dan membuat sesi bayar di BeliBayar).
   - *Alasan:* Memberikan transparansi biaya real-time kepada pembeli sekaligus menjamin integritas angka final yang ditagihkan.
3. **Verifikasi Signature pada Raw Request Bytes + Atomic Provisioning:**
   - *Keputusan:* Middleware `WebhookSignatureVerifier` membaca raw bytes body sebelum deserialisasi JSON, memverifikasi signature menggunakan perbandingan waktu-konstan (*constant-time comparison*), lalu service billing mengeksekusi transaksi DB tunggal yang mencatat `webhook_events`, mengunci `billing_invoices`, memverifikasi `paid_amount == total_payable_amount`, memperbarui `tenant_subscriptions`, dan mencatat `audit_logs`.
   - *Alasan:* Mencegah serangan *replay*, *race condition* pengiriman webhook paralel, dan manipulasi JSON whitespace.

## Risks / Trade-offs

- **[Risiko] Spesifikasi detail payload endpoint & header signature BeliBayar masih berada pada Open Question #1:**
  - *Mitigasi:* Isolasi antarmuka eksternal ke dalam trait `PaymentGatewayAdapter` (`sync_channels`, `create_checkout`, `verify_webhook`) sehingga seluruh logika domain kuota, aritmetika gross-up/pass-through, dan transaksi idempoten dapat diuji penuh dengan unit/integration test, lalu diikat ke spesifikasi HTTP resmi BeliBayar segera setelah dokumentasi API diberikan Owner.
- **[Risiko] Perubahan tarif kanal BeliBayar di tengah sesi checkout pengguna:**
  - *Mitigasi:* Snapshot konfigurasi tarif disimpan pada saat pembuatan `billing_invoices` dengan masa kedaluwarsa invoice singkat, disertai sinkronisasi berkala daftar kanal aktif BeliBayar melalui background job ringan.
