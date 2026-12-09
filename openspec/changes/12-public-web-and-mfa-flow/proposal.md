# Proposal

## Why

Layar login Web SPA masih menawarkan pembuatan QR MFA pada tantangan masuk. Pengguna yang sudah memiliki MFA seharusnya langsung diminta memasukkan kode. Penyegaran sebelumnya memperbesar tipografi dan menyelaraskan komponen, tetapi login masih berupa kartu tunggal dan KawalOps belum memiliki halaman publik yang menjelaskan produk.

## What Changes

- Pisahkan verifikasi MFA untuk login dari aktivasi MFA pada pendaftaran atau pemulihan yang diotorisasi server. Pertahankan kode pemulihan untuk login biasa.
- Hadirkan landing page publik di `/` dengan penjelasan produk, fitur yang sudah tersedia, serta tautan **Masuk** dan **Daftar organisasi**.
- Rancang ulang komposisi landing page, akun, navigasi, dan dashboard. Susun ringkasan risiko serta tindakan prioritas sebelum rincian teknis. Pertahankan aksesibilitas, izin, dan alur operasional yang ada.

## Capabilities

### New Capabilities

- `public-product-web` mencakup halaman publik, akses ke akun, dan hierarki dashboard responsif.
- `mfa-challenge-separation` mencakup pemisahan izin aktivasi faktor dari izin verifikasi untuk masuk.

### Modified Capabilities

## Impact

Perubahan mencakup Web SPA, kontrol aktivasi MFA pada backend, dan kompatibilitas alur MFA untuk klien yang memakai API yang sama. Rute operasional selain alamat ringkasan tetap tersedia dengan izin yang sama. Mekanisme deploy tetap menggunakan Vite dan Nginx.
