# Spec Delta

## Purpose

Melepas akses agent dan mengarsipkan riwayat Server dengan konfirmasi operator dan bukti pembersihan host.

## ADDED Requirements

### Requirement: Konfirmasi Uninstall dan Arsip Server

Dashboard MUST meminta konfirmasi yang menampilkan server tujuan, jenis tindakan, dan cakupan pembersihan. Backend MUST memeriksa tenant, RBAC, dan MFA segar. Hapus Server dari dashboard MUST mengarsipkan aset dan mempertahankan riwayatnya dengan RLS, serta mencatat transisi pada audit append-only.

#### Scenario: Operator mengonfirmasi tindakan

- **WHEN** operator berizin mengonfirmasi **Uninstall & Arsipkan**
- **THEN** Control Plane MUST mengakhiri akses operasional dan menampilkan status terpisah untuk pencabutan akses, arsip, dan pembersihan host

#### Scenario: Konfirmasi diulang

- **WHEN** permintaan yang sama diulang saat retirement berlangsung atau sudah selesai
- **THEN** backend MUST mengembalikan status yang berlaku tanpa membuat pekerjaan uninstall baru

### Requirement: Pelepasan Lokal yang Diotorisasi

Control Plane MUST membatasi kanal agent semasa retirement pada tugas dan laporan pembersihan sampai TTL. Agent MUST menerima hanya operasi uninstall tetap yang ditandatangani dan telah diizinkan secara lokal. Helper MUST membatasi perubahan pada komponen yang terbukti dikelola KawalOps, dan MUST memvalidasi atau memulihkan konfigurasi layanan bila pembersihan berpotensi mengganggu host.

#### Scenario: Host online dan memberi izin lokal

- **WHEN** agent yang cocok menerima tugas valid dan melaporkan hasil pembersihan
- **THEN** Control Plane MUST menyimpan bukti, mencabut kredensial terakhir, dan menampilkan status pembersihan sesuai hasil laporan

#### Scenario: Host offline atau tidak mengizinkan uninstall

- **WHEN** host belum menerima tugas sampai TTL atau izin lokal tidak tersedia
- **THEN** Control Plane MUST mencabut akses dan mengarsipkan aset dengan status pembersihan yang memerlukan tindakan lokal

#### Scenario: Cabut akses segera

- **WHEN** operator memberi konfirmasi untuk pencabutan segera
- **THEN** Control Plane MUST mencabut kredensial segera dan menampilkan bahwa pembersihan host belum terverifikasi
