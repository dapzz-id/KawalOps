# Proposal

## Why

Menambahkan satu server saat ini dapat memerlukan impor key perangkat, pengaturan ulang passphrase, aktivasi penerbit SSH, dan konfigurasi relay per server. Pengguna juga melihat dua panel akses SSH dan daftar origin remediasi Nginx pada alur yang sama.

## What Changes

- Siapkan perangkat SSH browser menggunakan satu passphrase baru dan MFA saat Add Server. Setelah enrollment berhasil, operator bisa memakai passphrase tersebut dari browser yang sama.
- Sertakan pemasangan penerbit OpenSSH terkelola dalam perintah enrollment. Gunakan akun `kawalops` dan port 22 untuk konfigurasi baru yang cocok. Simpan dan laporkan fingerprint host melalui enrollment agent.
- Usulkan transport outbound mTLS melalui agent untuk server yang terdaftar, dengan tujuan SSH yang ditetapkan lokal. Hilangkan konfigurasi relay dan IP publik per server dari alur pengguna baru.
- Tampilkan prompt shell `user@hostname:direktori$` secara otomatis untuk akun yang dibuat installer. Direktori mengikuti perintah `cd`.
- Pertahankan identitas agent, passphrase dan perangkat SSH yang sudah terdaftar pada update. Penerbit yang sudah bekerja dipakai kembali.
- Tampilkan satu panel SSH terkelola di detail server. Hapus checkbox persiapan penerbit serta pemilihan origin Nginx dari dialog Add Server dan Update Agent. Siapkan remediasi Nginx dari konteks domain yang dipilih dan konfirmasi admin host.

## Capabilities

### New Capabilities

- `server-ssh-enrollment` mengatur kesiapan SSH browser sejak enrollment, update server, dan batas konfigurasi lokal.

### Modified Capabilities

## Impact

Perluasan Fase 2 yang membuat Change 16 dan 17 terhubung melalui satu enrollment. Menyentuh React, key store browser, Rust, RLS PostgreSQL, installer dan agent Linux, Nginx API dan OpenSSH. Dashboard dan API tetap memakai domain produksi saat ini. Fase 1 tetap menyediakan enrollment dan monitoring agent secara read-only. Pengeditan umum virtual host Change 15 mengikuti spesifikasinya sendiri.
