# Spec Delta

## Purpose

Mengelola virtual host Nginx dan Apache pada Server yang terdaftar serta menghubungkan domain yang terbukti dimiliki ke alur Pemindaian Web & API yang sudah ada.

## ADDED Requirements

### Requirement: Inventaris Domain Nginx dan Apache

Agent MUST mendeteksi layanan aktif dan melaporkan inventaris virtual host eksplisit secara terbatas melalui mTLS. Backend MUST mengikat setiap laporan pada agent dan tenant yang benar. Dashboard MUST menampilkan status inventaris, waktu pembaruan, dan entri yang memerlukan pemeriksaan lokal.

#### Scenario: Nginx dan Apache aktif pada host yang sama

- **WHEN** agent melaporkan dua layanan aktif dengan listener yang berbeda
- **THEN** tab Domain MUST menampilkan daemon dan listener yang melayani tiap nama, serta menandai entri yang tumpang tindih untuk pemeriksaan lokal

#### Scenario: Inventaris lama atau berisi wildcard

- **WHEN** agent belum mendukung inventaris, laporan tidak lagi segar, atau hostname diwakili wildcard
- **THEN** dashboard MUST menunjukkan keadaan tersebut dan backend MUST menolak pemakaian entri itu sebagai bukti domain

### Requirement: Tambah dan Edit Virtual Host Terkelola

Control Plane MUST membatasi perubahan pada operasi terstruktur di konfigurasi yang diotorisasi admin lokal serta memeriksa paket Standar atau lebih tinggi, RBAC, MFA segar, konfirmasi, dan kesiapan agent. Agent MUST memeriksa tanda tangan, TTL, nonce, identitas, fingerprint serta lingkup lokal sebelum menulis, lalu memvalidasi sintaks dan memulihkan snapshot saat gagal.

#### Scenario: Operator menyetujui perubahan domain terkelola

- **WHEN** operator yang berizin mengonfirmasi perubahan pada host siap Execute
- **THEN** agent MUST menerapkan perubahan menggunakan adapter daemon yang tepat, memvalidasi sintaks sebelum reload, dan melaporkan hasil akhir

#### Scenario: Paket di bawah Standar atau konfigurasi berubah di luar dashboard

- **WHEN** pengguna mencoba mengubah virtual host pada paket di bawah Standar, atau fingerprint konfigurasi lokal berubah setelah persetujuan
- **THEN** sistem MUST menolak penulisan dan menampilkan alasan yang dapat ditindaklanjuti

### Requirement: Bukti Kepemilikan Publik Berbasis Agent

Backend MUST menawarkan verifikasi kelompok untuk hostname eksplisit dari agent aktif tenant yang sama. Setiap hostname MUST membuktikan jalur publik yang tepat dengan challenge khusus target, berumur pendek, dan tervalidasi melalui HTTPS sebelum dapat memakai metode verifikasi berbasis agent.

#### Scenario: Beberapa domain terbukti dilayani server terhubung

- **WHEN** operator berizin memilih beberapa domain, lalu tiap domain berhasil membuktikan challenge masing-masing
- **THEN** domain yang lulus MUST tampil sebagai target terverifikasi yang dapat dipilih untuk Pemindaian Web & API sesuai batas paket

#### Scenario: CDN tidak meneruskan bukti atau domain menuju server yang berbeda

- **WHEN** Control Plane gagal membuktikan bahwa respons publik berasal dari jalur yang diotorisasi pada agent
- **THEN** hasil MUST tetap belum terverifikasi dan metode DNS TXT atau HTTP yang sudah tersedia tetap dapat dipakai oleh operator berizin

### Requirement: Otorisasi Pemindaian Tetap Terikat pada Target

Gerbang Web & API MUST memeriksa bukti yang masih berlaku untuk hostname dan origin yang tepat pada saat antre dan saat worker mulai. Backend MUST mencabut kelayakan dari metode agent saat agen dicabut, server diarsipkan, bukti kedaluwarsa, atau pemetaan berubah. Kebijakan SSRF dan isolasi worker yang berlaku MUST tetap ditegakkan.

#### Scenario: Agent dicabut setelah pemindaian masuk antrean

- **WHEN** bukti agen menjadi tidak berlaku sebelum worker mulai dan tidak tersedia metode lain yang masih sah
- **THEN** worker MUST menolak pekerjaan sebelum membuat koneksi ke target dan mencatat alasan yang aman bagi tenant
