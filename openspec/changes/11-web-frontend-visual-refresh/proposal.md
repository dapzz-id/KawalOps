# Proposal

## Why

Navigasi dan tabel KawalOps memakai banyak teks 11–12 px, sementara header menampilkan potongan URL. Pengguna lanjut usia perlu membaca prioritas dan menemukan tindakan dengan mudah, sementara operator keamanan tetap perlu melihat status dan rincian teknis saat menindaklanjuti temuan.

## What Changes

- Rapikan navigasi, identitas workspace, hierarki dashboard, serta halaman masuk dan MFA. Gunakan label Indonesia yang ringkas dan pertahankan istilah teknis yang diperlukan untuk pekerjaan keamanan.
- Seragamkan ukuran teks, jarak, kontras, fokus keyboard, dan bidang sentuh di halaman web yang ada, termasuk filter, tabel, dialog, dan panel detail.
- Susun ulang konten untuk ponsel, tablet, dan desktop. Tampilkan data lebar dalam area gulir yang terlokalisasi saat format tabel atau kode perlu dipertahankan.
- Pertahankan rute, data, izin, kontrak API, dan alur tindakan yang sudah berjalan.

## Capabilities

### New Capabilities

- `web-interface-accessibility` mencakup keterbacaan, navigasi, dan tata letak responsif Web SPA.

### Modified Capabilities

## Impact

Implementasi mencakup presentasi di `frontend/src/` dan metadata bahasa halaman web bila diperlukan. Dependensi, konfigurasi deployment, backend, agent, dan Flutter berada di luar cakupan.
