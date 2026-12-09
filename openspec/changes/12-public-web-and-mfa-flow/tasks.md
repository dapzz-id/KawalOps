# Tasks

## 1. Halaman publik dan rancangan web

- [x] 1.1 Buat landing page dengan demo lokal interaktif berlabel, daftar fitur, cara kerja, dan CTA. Periksa tab demo, penanganan temuan contoh, pertanyaan umum, dan tata letak pada lebar 320, 768, dan 1440 CSS px, termasuk keyboard dan zoom 200 persen.
- [x] 1.2 Terapkan komposisi baru layar akun dan dasbor. Uji navigasi antara landing page, login, daftar, ringkasan, dan tautan langsung ke rute lama, termasuk penolakan pengalihan ke tujuan eksternal.

## 2. Pemisahan MFA

- [x] 2.1 Batasi aktivasi TOTP pada tantangan yang diotorisasi server dan hilangkan opsi setup dari login biasa Web SPA. Uji bahwa tantangan verifikasi tidak dapat meminta kunci aktivasi, kode MFA dan kode pemulihan tetap berfungsi, dan QR muncul saat registrasi yang sah.
- [x] 2.2 Gunakan tautan email sekali pakai untuk melanjutkan registrasi yang terputus dan penyiapan ulang. Uji hingga MFA aktif, termasuk penolakan tautan kedaluwarsa dan kompatibilitas Flutter.

## 3. Verifikasi integrasi

- [x] 3.1 Jalankan `npm run test`, `npm run build`, tes autentikasi backend yang relevan, dan `openspec validate 12-public-web-and-mfa-flow --strict`. Catat pemeriksaan rute, tampilan, dan alur akses dalam handoff sebelum rilis.
