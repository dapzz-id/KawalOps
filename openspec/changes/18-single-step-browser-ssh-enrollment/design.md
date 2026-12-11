# Design

## Context

Change 16 sudah mengikat perangkat ke enrollment token dan menyiapkan penerbit OpenSSH. Change 17 sudah mengenkripsi perangkat browser di IndexedDB dan membuka SSH melalui relay systemd yang diberi alamat per aset. Dua jalur ini masih memakai penyimpanan dan konfirmasi yang berbeda. Dropdown origin di modal saat ini berasal dari daftar aset HTTPS yang memenuhi syarat untuk persiapan playbook header.

## Goals / Non-Goals

- Satu perintah enrollment per VPS, dengan persetujuan host di installer dan pendaftaran perangkat di browser yang sama.
- Satu endpoint OpenSSH loopback per aset dari profil lokal yang tervalidasi. Akses operator memakai OpenSSH standar, sertifikat pendek, pemeriksaan host key, dan satu sesi interaktif.
- Pertahankan penggunaan domain produksi dan lifecycle retirement dari Change 14. Perubahan konfigurasi web dilakukan lewat mekanisme remediasi lokal yang sudah dibatasi.

## Decisions

1. **Enrollment perangkat.** Pakai penyimpanan IndexedDB Change 17 dan pembuktian key Change 16. Kaitkan status perangkat sementara dengan challenge dan token enrollment yang berumur pendek. Pertahankan perangkat valid bila percobaan baru gagal atau kedaluwarsa. Bind perangkat ke agent setelah token dikonsumsi. Otorisasi, bukti kepemilikan key, dan MFA tetap diperiksa di backend dalam konteks RLS. Impor berkas hanya relevan untuk klien lokal yang sudah ada.
2. **Installer idempoten.** Perintah Add Server mencakup setup penerbit. Installer menunjukkan persetujuan lokal untuk akun SSH dan uninstall, menggunakan konfigurasi lokal yang sudah sah bila tersedia, dan melakukan validasi OpenSSH sebelum reload. Konflik lokal mempertahankan akses admin dan dilaporkan sebagai kesiapan SSH terpisah dari enrollment monitoring. Update memakai profil, identitas mTLS, dan akun yang ada. Untuk host lama yang belum memiliki penerbit, update dapat menawarkan persetujuan dan persiapan di terminal yang sama.
3. **Transport outbound mTLS.** Pertahankan SSH end-to-end dari worker browser ke OpenSSH. Setelah tiket sekali pakai disetujui, backend mengaitkan browser dengan stream outbound mTLS dari agent yang sama melalui route API khusus yang dilindungi autentikasi agent yang sudah ada. Agent membuka koneksi hanya ke listener loopback pada profil root yang sudah disetujui. Binding aset, agent, tenant, perangkat, kesiapan, dan TTL diperiksa pada kedua sisi sebelum relay. Tujuan TCP berasal dari profil lokal dan protokol hanya menerima data SSH untuk sesi tersebut. Port 22 publik, IP origin yang diinput operator, dan unit proxy per aset menjadi kebutuhan jalur rollout Change 17 yang sudah ada. Jalur tersebut masih dapat dipakai selama migrasi server lama.
4. **Batas operasional.** Gunakan transport aktif per sesi dengan batas frame, buffer, laju, waktu dan kuota yang sesuai dengan Change 17. Antrean penerbitan pada heartbeat dapat tetap digunakan sementara. UI membedakan tahap membuka key, menunggu sertifikat, dan menyambungkan. Pencabutan, logout, dan retirement menutup transport, menolak tiket lanjutan, dan membersihkan artefak terkelola sesuai Change 14. Audit memuat metadata status dan waktu. Uji target RAM agent di bawah 30 MB, backend dalam batas systemd 256 MB, dan slice 4 GiB dengan beban satu worker scanner.
5. **Nginx berdasarkan domain.** Pindahkan persiapan origin ke detail domain atau temuan remediasi yang memiliki hostname jelas dan terverifikasi. Gunakan ulang persetujuan lokal, preflight topologi, snapshot, validasi, reload dan rollback Change 13. Pada Add Server dan Update Agent, abaikan persiapan origin remediasi sehingga konfigurasi Certbot, alias, vhost ambigu, Apache, dan host tanpa web server tidak menghambat instalasi. Verifikasi kepemilikan Change 15 tetap memakai jalurnya sendiri.

6. **Prompt shell bawaan.** Installer mengikat konfigurasi prompt ke akun `kawalops` yang tercatat sebagai buatan KawalOps. OpenSSH menyetel path startup shell hanya untuk akun tersebut. Script membaca username dan hostname dari host, dan shell mengevaluasi direktori kerja pada setiap prompt. Installer memvalidasi konfigurasi efektif dan memulihkan file yang baru dibuat jika konfigurasi bentrok. Retirement membersihkan file terkelola yang masih cocok.

## Risks / Trade-offs

- Perubahan dari relay IP statis ke stream agent memperluas protokol. Uji isolasi tenant dan aset, pemutusan saat host hilang, pemakaian ulang tiket, pencabutan, dan penolakan permintaan tujuan yang tidak cocok sebelum aktivasi.
- Konflik konfigurasi lokal dapat menyebabkan SSH belum siap meskipun agent sehat. Tampilkan status yang merujuk ke hasil installer dan pertahankan koneksi admin.
- Pemasangan/rotasi atau penghapusan penyimpanan browser memerlukan pemulihan perangkat dengan MFA. Perangkat yang masih ada tetap membuka key dengan passphrase semula.

## Migration Plan

1. Deploy backend, rule proxy mTLS, dan SPA melalui domain produksi dengan jalur baru berada di balik flag. Verifikasi isolasi egress dan kapasitas di staging.
2. Publikasikan installer dan binary agent dari revisi yang sama di prefix R2 baru. Uji Add Server satu kali pada host baru serta update pada host yang sudah memakai relay Change 17.
3. Alihkan hanya aset yang sudah melaporkan kesiapan transport baru. Pada rollback, matikan jalur baru dan gunakan relay Change 17 yang sebelumnya diotorisasi bila tersedia. Pertahankan key perangkat, identitas mTLS dan konfigurasi admin host.
