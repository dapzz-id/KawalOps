# Spec Delta

## Purpose

Menyiapkan verifikasi tanda tangan remediasi pada agent sejak instalasi awal agar administrator tidak perlu memasang key saat naik paket.

## ADDED Requirements

### Requirement: Provisioning Public Key Terautentikasi

Installer MUST memvalidasi public key remediasi Ed25519 terhadap fingerprint tepercaya dari Control Plane, memasangnya atomik dalam konfigurasi milik admin host, dan memeriksa kesiapan key setelah enrollment. Key remediasi MUST terpisah dari key rilis, SSH dan mTLS. Private signing key MUST tetap di backend.

#### Scenario: Instalasi pertama pada paket Lite

- **WHEN** installer menjalankan enrollment dengan materi key yang valid pada tenant Lite
- **THEN** installer MUST memasang public key remediasi dan memulai agent dalam mode readonly tanpa memberikan izin remediasi

#### Scenario: Instalasi menemukan key yang berbeda

- **WHEN** fingerprint tidak cocok atau instalasi ulang mencoba mengganti pin yang sudah dipasang
- **THEN** installer MUST menolak perubahan dengan pesan konfigurasi yang jelas, tanpa menimpa key yang dipercaya

### Requirement: Upgrade Paket dan Agent Lama

Dashboard MUST membedakan kelayakan paket, status key, dan opt-in lokal. Backend dan agent MUST mempertahankan penolakan perintah ketika mode masih readonly. Administrator MUST memiliki prosedur lokal untuk memasang key pada agent lama dan memperbarui pin saat rotasi.

#### Scenario: Tenant naik dari Lite ke Standar

- **WHEN** paket tenant berubah ke Standar dan key sudah terpasang tetapi agent masih readonly
- **THEN** dashboard MUST menampilkan kebutuhan aktivasi lokal dan backend MUST menolak pengiriman job sampai agent melaporkan mode yang sesuai

### Requirement: Perintah Update Agent Terdaftar

Dashboard MUST menyediakan perintah update untuk agent yang terdaftar dan belum dicabut. Installer MUST memverifikasi rilis bertanda tangan dan kecocokan identitas agent serta tenant dengan host sebelum mengganti biner. Update MUST mempertahankan identitas mTLS, konfigurasi layanan dan mode lokal.

#### Scenario: Perintah update dijalankan di server lain

- **WHEN** identitas mTLS lokal tidak cocok dengan agent dan tenant yang dipilih
- **THEN** installer MUST berhenti sebelum mengganti biner atau mengubah Nginx

### Requirement: Izin Lokal dan Toggle Execute

Instalasi MUST mulai dengan Read Only di Control Plane. Admin host MAY mengizinkan mode allowlisted melalui konfirmasi lokal pada installer. Toggle Execute MUST memerlukan MFA, RBAC, fingerprint key yang cocok, dan paket Standar atau lebih tinggi. Backend MUST memeriksa gerbang kembali ketika menerbitkan serta mengirim job dan MUST menjaga mode runtime agent sebagai keputusan lokal.

#### Scenario: Paket turun atau toggle dimatikan

- **WHEN** tenant tidak lagi memenuhi paket atau operator mematikan Execute
- **THEN** backend MUST memblokir dispatch dan membatalkan job remediasi yang masih pending. Upgrade berikutnya MUST memerlukan persetujuan ulang untuk Execute
