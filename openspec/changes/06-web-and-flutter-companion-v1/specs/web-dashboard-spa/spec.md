# Spec Delta

## Purpose

Menyajikan antarmuka Web Control Plane KawalOps yang sangat responsif, bebas beban memori SSR pada VPS 4 GB, dan menerapkan pemisahan tegas antara interaksi *Optimistic UI* berisiko rendah dengan *Pessimistic Confirmation* pada tindakan berdampak keamanan maupun finansial.

## ADDED Requirements

### Requirement: Arsitektur Static SPA dengan Skeleton Shimmer dan Zero Layout Shift
Web Dashboard MUST dibangun sebagai aplikasi statis React Vite + Tailwind CSS + TanStack Query (SWR) yang disajikan langsung dari `frontend/dist` oleh Nginx native (~30–50 MB RAM, 0 MB Node.js SSR di VPS) dan menggantikan *full-page blocking spinner* dengan komponen **Skeleton Shimmer** pada pemuatan halaman awal guna menjaga *Cumulative Layout Shift* (CLS) di bawah 0,1.

#### Scenario: Pemuatan awal dashboard eksekutif dan tabel temuan
- **WHEN** pengguna membuka halaman Executive Dashboard, daftar Server Agent, atau tabel temuan CVE saat data sedang diambil dari API
- **THEN** antarmuka MUST merender kerangka Skeleton Shimmer berdimensi stabil (CLS < 0,1) beserta Top Progress Bar non-blocking tanpa menampilkan *full-page blocking spinner*

### Requirement: Pemisahan Ketat Optimistic UI vs Pessimistic Confirmation
Web Dashboard MUST menerapkan *Optimistic UI* (pembaruan visual < 50 ms disertai *automatic rollback* dan toast Retry/Undo bila gagal) hanya untuk aksi operasional berisiko rendah, serta mewajibkan *Pessimistic Confirmation* (menunggu respons otoritatif Backend Rust dengan indikator *button loading spinner*) untuk seluruh aksi kritis keamanan, akses, dan pembayaran.

#### Scenario: Optimistic UI dengan automatic rollback pada triage status temuan
- **WHEN** pengguna mengubah status tiket temuan dari `Open` menjadi `In Progress` dan permintaan API gagal akibat gangguan jaringan atau penolakan server
- **THEN** UI MUST memperbarui tampilan status secara instan (< 50 ms) saat diklik, lalu secara otomatis mengembalikan (*rollback*) status ke `Open` dan menampilkan toast non-blocking beserta tombol `Retry` ketika respons gagal diterima

#### Scenario: Pessimistic Confirmation pada pencabutan sertifikat Agent dan perubahan RBAC
- **WHEN** pengguna `Owner` atau `Admin` mencabut sertifikat mTLS sebuah Server Agent, menghapus aset permanen, atau mengubah peran RBAC/MFA anggota tim
- **THEN** UI MUST menampilkan dialog konfirmasi eksplisit dengan *button loading spinner* dan menahan perubahan status akhir sampai Backend Rust mengembalikan respons sukses yang otoritatif

### Requirement: Onboarding Agent Satu Baris, Panel AI Copilot, dan Checkout Transparan BeliBayar
Web Dashboard SHALL menyediakan alur pendaftaran Server Agent satu baris untuk mencapai *Time-to-First-Value* < 5 menit, panel panduan perbaikan siap salin dari AI Security Copilot v1 pada detail temuan, serta halaman Web Checkout BeliBayar yang memperbarui rincian biaya admin kanal secara transparan dan real-time.

#### Scenario: Transparansi rincian biaya admin saat memilih kanal pembayaran BeliBayar
- **WHEN** pengguna `Owner` atau `Admin` memilih paket langganan dan mengganti metode kanal pembayaran (misalnya dari QRIS ke Virtual Account) pada halaman Web Checkout
- **THEN** UI MUST meminta kalkulasi *server-side* dari Backend Rust dan menampilkan secara eksplisit `Subtotal Harga Paket`, `Biaya Admin Kanal Pembayaran`, serta `Total Bayar` sebelum tombol konfirmasi pembayaran dapat diproses
