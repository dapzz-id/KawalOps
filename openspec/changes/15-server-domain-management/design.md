# Design

## Context

Change 13 melaporkan hostname Nginx yang diotorisasi untuk remediasi clickjacking. Laporan itu bukan inventaris virtual host umum. Change 07 mengizinkan bukti kepemilikan dari Server Agent aktif. Bukti tersebut harus terhubung ke hostname publik yang benar, karena deklarasi virtual host lokal dapat berisi nama yang mengarah ke server lain.

## Goals / Non-Goals

- Tampilkan virtual host dari konfigurasi efektif Nginx dan Apache, termasuk ketika keduanya aktif pada server yang sama.
- Impor domain yang sudah terdeteksi dan kelola virtual host terdaftar melalui formulir yang dibatasi.
- Gunakan ulang otorisasi, kuota, antrean, dan pemeriksaan defensif Web & API yang sudah ada.
- Rilis ini mengecualikan pengelolaan DNS, penerbitan atau perubahan sertifikat, penggunaan wildcard sebagai bukti, edit directive bebas, dan perubahan pada konfigurasi yang belum diotorisasi oleh admin host.

## Decisions

1. **Inventaris per listener.** Pisahkan kolektor Nginx dan Apache. Agent mendeteksi layanan aktif dan mengevaluasi konfigurasi efektif dengan sumber file yang dibatasi, waktu dan ukuran maksimum, serta penolakan symlink lintas batas dan berkas rahasia. Laporan mTLS hanya membawa nama kanonis eksplisit, daemon, protokol, port, fingerprint konfigurasi, dan waktu pemeriksaan. Jangan kirim isi file, kredensial, atau nama origin privat dari konfigurasi. Pencocokan inventaris memakai hostname kanonis secara utuh. Untuk Nginx di depan Apache, konfigurasi dengan konflik, atau alias yang tidak dapat dipetakan dengan pasti, pertahankan inventaris dan minta pemilihan atau otorisasi lokal sebelum perubahan.
2. **Tambah dan edit yang dapat diprediksi.** Usulan daftar awal untuk review Owner adalah hostname dan alias eksplisit, redirect HTTP ke HTTPS pada host yang sama, serta header keamanan dengan nilai dari pilihan tetap. Gunakan profil situs dan listener yang telah dibuat atau diizinkan admin lokal. Bind konfigurasi yang dipilih ke fingerprint dari inventaris agar perubahan paralel tidak menimpa konfigurasi lebih baru. Virtual host yang sudah ada dapat diimpor untuk inventaris tanpa edit; admin host harus mengotorisasi pengelolaan sebelum dashboard dapat mengubahnya. Rilis awal tidak menerima document root baru, upstream bebas, atau edit listener dan sertifikat. Pekerjaan bertanda tangan terikat tenant, agent, operasi, hostname, fingerprint, nonce, dan TTL. Server Read Only atau paket di bawah Standar dapat membaca inventaris tetapi backend menolak perubahan daemon.
3. **Validasi di host.** Gunakan adapter terpisah untuk `nginx -t` dan `apachectl configtest` dengan path dan target reload tetap. Simpan snapshot lokal, tulis atomik ke ruang konfigurasi terkelola, lalu uji sintaks sebelum reload. Lakukan pemeriksaan lokal terhadap listener dan hostname yang bersangkutan. Pulihkan snapshot jika validasi atau reload gagal. Dashboard menunggu hasil otoritatif dan menampilkan audit ringkas, tanpa konfigurasi mentah.
4. **Bukti domain dari agent.** Operator berizin dapat memilih beberapa domain inventaris sekaligus. Control Plane mengeluarkan challenge unik dan berumur pendek per kombinasi tenant, agent, hostname, dan endpoint yang diizinkan. Agent menyajikan bukti melalui jalur verifikasi terbatas yang telah disiapkan admin host untuk virtual host tersebut. Publikasi respons hanya mengubah state verifikasi agent, sehingga pengujian domain dapat tersedia bagi host Read Only yang sudah menyiapkan jalur tersebut. Control Plane perlu menerima hasil yang cocok melalui HTTPS publik dengan sertifikat valid dan pemeriksaan SSRF yang sudah berlaku. Token hanya berlaku untuk percobaan dan target yang sama, tanpa redirect ke origin lain. Jika CDN atau reverse proxy meneruskan jalur verifikasi ke host yang tepat, bukti dapat berhasil. Untuk CDN yang menyajikan respons sendiri atau saat bukti endpoint tidak sampai, operator masih dapat memakai verifikasi DNS TXT atau HTTP yang ada.
5. **Penerapan pada Web & API.** Terapkan kuota dan RBAC aset pada impor. Simpan bukti berumur terbatas di bawah RLS. Verifikasi hostname tepat dan kecocokan origin endpoint API saat antre dan saat job mulai. Bukti agent kehilangan kelayakan saat agent dicabut, aset Server diarsipkan, pemetaan berubah, atau bukti kedaluwarsa. Bukti DNS TXT atau HTTP yang tetap valid diproses melalui jalur yang sudah ada. Pertahankan pembatasan redirect, pemeriksaan SSRF, kuota, dan serialisasi worker dari Change 07.
6. **Anggaran dan kompatibilitas.** Gunakan payload inventaris berdelta, batas laporan dan interval pengecekan, serta antrean PostgreSQL yang sudah ada. Agent lama masih dapat mengirim telemetri tanpa inventaris. Target anggaran tetap 30 MB untuk agent, 256 MB untuk backend, dan maksimum satu worker scanner pada VPS 4 GB. Tidak membutuhkan daemon permanen tambahan.

## Risks / Trade-offs

- Beberapa host memakai konfigurasi multi-daemon, wildcard, include eksternal, atau reverse proxy yang tidak dapat dipetakan secara unik. Perlakukan host ini sebagai inventaris atau verifikasi manual sampai tersedia bukti yang tepat.
- Menyajikan challenge pada vhost publik membutuhkan izin lokal satu kali dan setelan forwarding yang sesuai. Batas ini bisa membatasi otomatisasi pada vhost lama yang belum mengadopsi konfigurasi terkelola.
- Terapkan migrasi secara bertahap. Terbitkan installer dan biner bertanda tangan dari revisi sama ke prefix baru R2 sebelum mengubah versi agent pilihan backend.

## Urutan Rilis yang Direncanakan

1. Verifikasi staging untuk Nginx dan Apache, lalu siapkan rilis backend, SPA, installer dan biner agent dari komit rilis yang sama. Catat versi serta nomor migrasi yang benar sebelum menerbitkan runbook implementasi.
2. Unggah installer, biner untuk arsitektur target, checksum SHA-256, dan tanda tangan Ed25519 ke prefix versi baru di Cloudflare R2. Verifikasi objek yang diperlukan sudah tersedia sebelum menerbitkan perintah update.
3. Pada VPS Control Plane `maisarinalvin`, cadangkan basis data sesuai prosedur deployment, pasang backend rilis dan terapkan migrasi, setel `AGENT_RELEASE_VERSION` ke prefix R2 tadi, lalu restart dan periksa health API. Publikasikan build SPA yang sesuai setelah API sehat.
4. Pada VPS terkelola seperti `akarvana`, ambil perintah update terbaru dari detail server di dashboard. Update di tempat harus mempertahankan identitas mTLS. Inventaris muncul setelah agent mengirim laporan. Admin lokal kemudian dapat mengotorisasi pengelolaan virtual host yang dipilih.
5. Periksa satu hostname terdeteksi, satu bukti HTTPS, dan satu keadaan yang semestinya ditolak sebelum memperluas rollout. Perintah rilis dan rollback final dimasukkan ke runbook saat implementasi.
