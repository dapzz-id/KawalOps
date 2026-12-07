# Spec Delta

## Purpose

Menyelenggarakan manajemen langganan multi-tier KawalOps, kalkulasi *server-side* biaya admin dinamis BeliBayar yang ditanggung penuh oleh pembeli secara transparan di Web Dashboard, serta aktivasi kuota otomatis melalui pemrosesan webhook yang aman dan idempoten.

## ADDED Requirements

### Requirement: Katalog 5 Tier Paket Langganan dan Penegakan Kuota Tenant
Sistem MUST mengelola 5 tier paket resmi sesuai PRD Bagian 10.1 (`Lite` Rp 150.000/bln, `Standar` Rp 300.000/bln, `Plus` Rp 600.000/bln, `Pro` Rp 1.500.000/bln, `Ultra` Rp 3.000.000/bln, serta siklus tahunan diskon 20%) beserta batas kuota masing-masing paket (jumlah active server agent, domain, mobile static scan, kuota query AI Copilot bulanan, retensi data, dan batas anggota tim).

#### Scenario: Penegakan batas kuota paket langganan aktif
- **WHEN** sebuah tenant pada paket `Lite` (kuota maksimal 2 Active Server Agent dan 1 User) mencoba mendaftarkan Server Agent ke-3 atau mengundang anggota tim ke-2
- **THEN** Backend Rust MUST menolak permintaan dengan status `402 Payment Required` atau `403 Forbidden` terstruktur yang menjelaskan batas kuota paket saat ini

### Requirement: Kalkulasi Server-Side Biaya Admin Dinamis BeliBayar
Backend Rust (`BeliBayarFee` service) MUST menyinkronkan kanal pembayaran aktif dari BeliBayar dan menghitung seluruh rincian biaya admin secara eksklusif di sisi server (mengabaikan nilai nominal atau biaya apa pun yang dikirim dari sisi browser) sehingga pembeli menanggung 100% biaya kanal pembayaran dan merchant menerima 100% nominal harga paket bersih.

#### Scenario: Perhitungan mode Fee Pass-Through dan Gross-Up per kanal
- **WHEN** pengguna `Owner` atau `Admin` memilih paket langganan dan salah satu kanal pembayaran aktif (dengan tarif persentase `r` dan/atau biaya tetap `F`) di layar Web Checkout
- **THEN** Backend Rust MUST mengembalikan rincian `subtotal_amount`, `admin_fee_amount`, dan `total_payable_amount` menggunakan rumus *fee pass-through* `Harga + (Harga * r) + F` atau rumus *gross-up* `ceil((Harga + F) / (1 - r))` sesuai perilaku potongan kanal BeliBayar agar dana bersih diterima tepat 100% sebesar harga paket

#### Scenario: Penolakan manipulasi nominal dari payload klien
- **WHEN** request pembuatan checkout dari browser menyertakan parameter harga atau biaya admin yang dimodifikasi secara manual
- **THEN** Backend Rust MUST mengabaikan atau menolak angka dari klien dan selalu menghitung tagihan berdasarkan harga katalog paket di database server serta konfigurasi tarif kanal BeliBayar terbaru

### Requirement: Pembatasan Web Dashboard Checkout Only
Endpoint pembuatan sesi checkout dan URL pembayaran BeliBayar SHALL dibatasi khusus untuk sesi Web Dashboard (`Owner`/`Admin`) dan tidak pernah mengekspos tautan atau alur checkout langganan pada payload API profil aplikasi Mobile Companion Android.

#### Scenario: Respons status langganan bersih untuk klien Mobile Companion
- **WHEN** klien aplikasi Flutter Android mengambil informasi profil tenant dan kuota aktif
- **THEN** respons API MUST hanya memuat nama tier paket dan pemakaian kuota teknis tanpa menyertakan URL checkout eksternal BeliBayar maupun CTA pembelian demi kepatuhan Google Play Billing Policy

### Requirement: Verifikasi Kriptografis, Validasi Nominal, dan Idempotensi Webhook BeliBayar
Setiap callback webhook pembayaran dari BeliBayar MUST melewati verifikasi signature kriptografis pada raw body, pencocokan nominal transaksi terhadap `total_payable_amount` invoice di database, dan pengecekan `idempotency_key` di dalam satu transaksi PostgreSQL atomik sebelum mengaktifkan atau memperpanjang paket tenant.

#### Scenario: Penolakan webhook dengan signature tidak valid atau selisih nominal
- **WHEN** endpoint `/webhooks/belibayar` menerima payload dengan signature HMAC yang tidak cocok atau nominal bayar lebih rendah dari `total_payable_amount` pada invoice
- **THEN** middleware dan service billing MUST menolak aktivasi langganan, mencatat percobaan anomali ke log keamanan/`audit_logs`, dan tidak mengubah kuota paket tenant

#### Scenario: Pemrosesan idempoten atas pengiriman ulang webhook yang sama
- **WHEN** BeliBayar mengirimkan ulang webhook berstatus `PAID` untuk `event_id` atau `invoice_id` yang sudah pernah diproses sukses sebelumnya
- **THEN** sistem MUST mendeteksi duplikasi berdasarkan kunci idempotensi, mencegah perpanjangan masa aktif ganda, dan mengembalikan status `200 OK` secara aman
