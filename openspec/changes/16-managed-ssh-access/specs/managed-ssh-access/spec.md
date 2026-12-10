# Spec Delta

## Purpose

Memberikan akses OpenSSH operator yang terpisah dari agent, dapat diotorisasi per server, dan dapat dicabut melalui lifecycle KawalOps.

## ADDED Requirements

### Requirement: Enrollment Operator Sebelum Penerbitan Perintah

Wizard Add Server MUST meminta passphrase baru dan MFA sebelum menerbitkan perintah instalasi. Private key SSH operator MUST dienkripsi dan disimpan pada perangkat. Backend MUST mengikat public key serta token sekali pakai ke tenant, server, operator, dan perangkat yang tepat.

#### Scenario: Operator menyelesaikan wizard

- **WHEN** operator membuat passphrase dan berhasil membuktikan pendaftaran perangkat dengan MFA
- **THEN** dashboard MUST menyediakan perintah enrollment berumur pendek dan MUST mengecualikan passphrase serta private key dari perintah, API, dan log

### Requirement: Akses SSH Perangkat Terdaftar

KawalOps MUST menerbitkan akses OpenSSH berumur pendek untuk public key operator yang terdaftar setelah memeriksa izin dan kondisi server. Installer MUST memerlukan persetujuan lokal untuk memasang otorisasi akun tujuan. Key operator, kredensial mTLS, dan tanda tangan pekerjaan agent MUST memiliki lingkup masing-masing.

#### Scenario: Admin mengaktifkan SSH terkelola dari installer

- **WHEN** admin memilih menyiapkan SSH terkelola dan menyetujui izin uninstall dengan mengetik `ya` atau izin yang sama sudah terpasang dan terverifikasi
- **THEN** installer MUST menawarkan akun `kawalops` dan port 22 sebagai default, hanya membuat akun default yang belum ada setelah persetujuan lokal, serta mencatat kepemilikan akun buatan installer untuk cleanup
- **AND** apabila izin uninstall belum tersedia, installer MUST melewati aktivasi SSH terkelola

#### Scenario: Operator kembali membuka SSH

- **WHEN** operator memiliki sesi web sah, perangkat terdaftar, dan server aktif dengan akses SSH yang sudah diizinkan
- **THEN** operator MUST dapat membuka OpenSSH menggunakan passphrase key lokal tanpa memasukkan ulang password akun OS, dan klien MUST menolak perubahan fingerprint host yang belum diotorisasi

#### Scenario: Perangkat atau tenant tidak sesuai

- **WHEN** public key atau permintaan datang dari perangkat yang belum terdaftar atau tenant lain
- **THEN** backend dan penerbit pada host MUST menolak permintaan tersebut

### Requirement: Pencabutan Akses Bersama Retirement

Control Plane MUST menutup penerbitan SSH baru segera setelah revoke atau uninstall disetujui. Host yang menerima tugas retirement sah MUST membersihkan otorisasi dan berkas milik KawalOps sesuai inventaris instalasi, menjaga akses administrator pelanggan, dan melaporkan hasil. Control Plane MUST menyimpan arsip dan audit tenant.

#### Scenario: Host online menerima tugas uninstall

- **WHEN** host mengonfirmasi penghentian akses dan pembersihan komponen KawalOps yang diotorisasi
- **THEN** dashboard MUST menampilkan hasil host dan mencabut kredensial mTLS retirement terakhir

#### Scenario: Host offline sebelum pembersihan

- **WHEN** Control Plane tidak menerima konfirmasi host
- **THEN** dashboard MUST menampilkan pembersihan belum terkonfirmasi. Sertifikat yang telah diterbitkan MUST berakhir sesuai TTL, dan dashboard hanya boleh mengonfirmasi penghentian sesi yang benar-benar dilaporkan host
