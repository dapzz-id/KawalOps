# Spec Delta

## Purpose

Menyediakan agen server statis ringan (`kawalops-agent`) yang beroperasi eksklusif dalam mode *read-only* dengan komunikasi keluar mTLS, penegakan daftar blokir berkas sensitif permanen, dan pengiriman telemetri kesehatan host yang hemat sumber daya.

## ADDED Requirements

### Requirement: Profil Resource Ringan dan Mode Default Read-Only
Biner `kawalops-agent` MUST dikompilasi sebagai single static binary tanpa ketergantungan runtime eksternal yang menjaga konsumsi RAM di bawah 30 MB dan rata-rata CPU di bawah 2% pada host klien, serta secara bawaan berjalan ketat dalam `--mode=readonly` tanpa kapabilitas eksekusi perintah dari cloud (nol RCE dan nol upload skrip bebas).

#### Scenario: Instalasi dan operasi dalam batas memori 30 MB
- **WHEN** administrator menjalankan perintah instalasi satu baris dan menyalakan `kawalops-agent` pada server target
- **THEN** proses instalasi hingga agent melapor aktif MUST selesai di bawah 2 menit, berjalan dengan flag `--mode=readonly`, dan mempertahankan konsumsi memori RSS di bawah 30 MB

#### Scenario: Penolakan instruksi eksekusi dari jaringan pada mode Read-Only
- **WHEN** terdapat payload respons tidak valid atau upaya menyisipkan perintah modifikasi sistem dari jaringan ke `kawalops-agent` pada Fase 1
- **THEN** biner agent MUST mengabaikan dan menolak aksi tersebut karena tidak memuat eksekutor shell bebas dan berjalan eksklusif pada jalur pembacaan telemetri

### Requirement: Komunikasi Outbound-Only dengan Mutual TLS dan Rotasi Sertifikat
`kawalops-agent` MUST menginisiasi seluruh koneksi secara *outbound-only* menuju Ingestion Gateway KawalOps menggunakan protokol terenkripsi TLS 1.3 dengan autentikasi dua arah **Mutual TLS (mTLS)** tanpa membuka port *listening* inbound pada host klien.

#### Scenario: Pendaftaran awal dan rotasi sertifikat mTLS
- **WHEN** `kawalops-agent` pertama kali dijalankan menggunakan *one-time enrollment token* milik tenant
- **THEN** Backend Rust MUST memvalidasi kuota active server agent sesuai paket tenant, menerbitkan sertifikat klien mTLS berumur terbatas yang terikat pada `tenant_id` dan `agent_id`, langsung menghanguskan token pendaftaran sekali pakai tersebut, dan mendukung pembaruan sertifikat otomatis sebelum kedaluwarsa

#### Scenario: Revokasi otoritatif sertifikat Server Agent
- **WHEN** `Owner` atau `Admin` mencabut akses sebuah Server Agent dari dashboard
- **THEN** Backend Rust MUST menandai sertifikat mTLS agent ke daftar revokasi secara sinkron sebelum mengembalikan respons sukses (*Pessimistic Confirmation*) dan menolak seluruh pengiriman telemetri berikutnya dari sertifikat tersebut dengan `401 Unauthorized`

### Requirement: Hardcoded Deny-List Pembacaan Berkas Sensitif
Biner `kawalops-agent` MUST menerapkan filter *hardcoded deny-list* yang tidak dapat dimatikan melalui konfigurasi apa pun untuk mencegah pembacaan atau pengiriman isi berkas sensitif: `/etc/shadow`, `/etc/gshadow`, `/etc/sudoers`, `~/.ssh/*`, `*.env`, `*.pem`, `*.key`, `/var/lib/postgresql/*`, `/var/lib/mysql/*`, `~/.aws/*`, `~/.gcp/*`, kode sumber aplikasi, dan data bisnis/PII klien.

#### Scenario: Pencegahan akses ke berkas dalam daftar blokir
- **WHEN** modul inspeksi konfigurasi atau pembaca berkas internal mencoba membuka path yang cocok dengan pola *hardcoded deny-list* (seperti `/etc/shadow` atau `/var/www/app/.env`)
- **THEN** lapisan akses filesystem internal agent MUST memblokir operasi `open`/`read` sebelum berkas dibaca ke memori dan tidak pernah menyertakan kontennya dalam payload telemetri

### Requirement: Ingestion Telemetri Kesehatan Host dan Deteksi Server Offline
Agent SHALL mengirimkan metrik kesehatan host (utilisasi CPU, RAM, Disk I/O, dan status layanan inti) setiap interval 30–60 detik ke endpoint ingestion Backend Rust untuk disimpan pada tabel partisi `server_metrics`, serta memicu peringatan ketika heartbeat agent terputus.

#### Scenario: Deteksi server offline melampaui ambang batas heartbeat
- **WHEN** sebuah `kawalops-agent` aktif tidak mengirimkan heartbeat telemetri melampaui ambang toleransi yang ditetapkan (misalnya 3 interval berturut-turut)
- **THEN** background job pemantau di Backend Rust MUST memperbarui status server menjadi `Offline` dan menjadwalkan pengiriman notifikasi insiden berprioritas tinggi ke kanal peringatan aktif tenant
