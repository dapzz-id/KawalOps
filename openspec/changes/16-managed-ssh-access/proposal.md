# Proposal

## Why

Fitur Add Server dapat sekaligus menyiapkan akses SSH operator yang bisa dicabut. Operator perlu membuka koneksi berikutnya dengan passphrase key SSH dan memutus akses yang dibuat KawalOps ketika server dihapus dari dashboard.

## What Changes

- Minta passphrase baru dan MFA saat pendaftaran server sebelum menunjukkan perintah instalasi. Buat key SSH pengguna terpisah dari kredensial agent dan simpan private key dalam bentuk terenkripsi di perangkat pengguna.
- Gunakan akun `kawalops` dan port 22 sebagai nilai awal. Pembuatan akun lokal dan aktivasi SSH terkelola memerlukan persetujuan lokal untuk uninstall dari dashboard dengan MFA. Catat akun buatan installer untuk retirement.
- Pasang otorisasi publik SSH yang dibatasi pada server dan akun OS yang dipilih admin ketika menjalankan installer. Gunakan OpenSSH dari perangkat operator, dengan sertifikat SSH berdurasi pendek dan pemeriksaan fingerprint host.
- Simpan hanya material publik, metadata, dan verifier Argon2id bila diperlukan di Control Plane. Untuk operator dengan sesi web sah dan perangkat terdaftar, pembukaan SSH berikutnya memakai passphrase key secara lokal.
- Hubungkan pencabutan akses ke proses Uninstall & Arsipkan. Tolak penerbitan sertifikat baru segera, lalu bersihkan otorisasi SSH, file, dan unit milik KawalOps dari host yang dapat dijangkau melalui Change 14. Tampilkan hasil yang belum dikonfirmasi bila host offline.

## Capabilities

### New Capabilities

- `managed-ssh-access` mencakup penerbitan, penggunaan, dan pencabutan akses SSH per operator, perangkat, dan server.

### Modified Capabilities

## Impact

Perluasan setelah MVP untuk wizard React, backend Rust, PostgreSQL RLS, installer dan agent Linux, OpenSSH lokal, dan lifecycle Change 14. Membutuhkan persetujuan admin host untuk akun tujuan dan uji di Linux staging. Akses SSH dilayani OpenSSH yang sudah ada di server. Fitur ini tidak menambah perantara terminal ke Control Plane.
