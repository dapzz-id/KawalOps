# Proposal

## Why

Akses SSH terkelola saat ini memerlukan aplikasi penghubung Windows dan impor profil. Operator ingin membuka terminal KawalOps langsung dari dashboard dan memasukkan passphrase pada browser yang sudah terdaftar.

## What Changes

- Tombol **Buka SSH** membuka dialog terminal interaktif di dashboard produksi. Perangkat browser didaftarkan sekali dengan MFA. Penggunaan berikutnya memakai sesi dashboard dan passphrase perangkat.
- Gunakan akun non-root, profil host yang dipin, sertifikat pendek, serta persetujuan lokal yang sudah dipakai oleh SSH terkelola Change 16.
- Tambahkan otorisasi satu kali dan transport WebSocket terbatas untuk membawa koneksi SSH terenkripsi dari browser ke endpoint OpenSSH aset yang diotorisasi.
- Kaitkan sesi browser dengan logout, pencabutan perangkat, pengarsipan dan uninstall. Audit menyimpan peristiwa sesi dan hasilnya.

## Capabilities

### New Capabilities

- `browser-ssh-terminal` mencakup pendaftaran perangkat browser, pembukaan terminal, pembatasan koneksi, dan pencabutan sesi SSH browser.

### Modified Capabilities

## Impact

Bergantung pada Change 16 untuk perangkat, pin host, dan issuer sertifikat serta Change 14 untuk pencabutan dan retirement. Dampak direncanakan pada React, otorisasi Rust/PostgreSQL, dan jalur WebSocket Nginx produksi. Dashboard dan API mempertahankan domain yang ada. Akses dilayani oleh OpenSSH host dengan identitas operator.
