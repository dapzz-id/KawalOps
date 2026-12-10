# Uji staging SSH terkelola KawalOps

Change 16 memisahkan key akses pengguna dari agent mTLS dan dari penanda tangan pekerjaan remediasi. Gunakan VPS staging Linux dengan OpenSSH yang dikelola `ssh.service`, akun non-root, dan akses pemulihan admin. Gunakan Change 14 dan Change 16 dari revisi rilis yang sama.

## Setup per perangkat

1. Dari dashboard staging, tambah server dan centang **Siapkan perangkat SSH terkelola**. Buat passphrase, unduh `kawalops-ssh-device.json`, lalu pilih berkas yang sama untuk membuktikan bahwa key dapat dibuka. Masukkan MFA dan salin perintah.
2. Jalankan perintah di VPS staging. Uji jawaban selain `ya` pada prompt izin uninstall dan pastikan SSH tetap belum aktif. Ulangi dengan `ya`, gunakan Enter untuk akun `kawalops` dan port 22 atau pilih akun non-root dan port OpenSSH yang sudah berlaku, lalu konfirmasi akses SSH. Installer memasang CA khusus dan socket penerbit setelah memeriksa perubahan pada konfigurasi efektif untuk akun itu dan root. Jika konfigurasi kustom ditolak, tinjau host secara lokal. Pengujian kegagalan harus tetap membiarkan login admin semula berhasil.
3. Pada komputer Windows, build `cargo build --release --locked --manifest-path ssh-connector/Cargo.toml`. Simpan executable di lokasi yang dapat dibaca akun Windows Anda. Jalankan `ssh-connector/register-windows-protocol.ps1 -Executable <path-to-exe>` sekali untuk mendaftarkan protokol.
4. Di detail server, pilih perangkat dan klik **Siapkan koneksi SSH**. Setelah status siap, unduh profil sekali. Cocokkan fingerprint host dengan yang diverifikasi admin. Jalankan `kawalops-ssh-connector.exe register kawalops-server.json kawalops-ssh-device.json` pada komputer operator.
5. Klik **Buka SSH** sebelum sertifikat berakhir. Aplikasi penghubung meminta passphrase perangkat dan membuka OpenSSH lokal. Ulangi dengan fingerprint salah atau sertifikat kedaluwarsa pada fixture untuk memastikan penolakan.

## Agen yang sudah terdaftar

Di detail server pilih **Update Agent & Siapkan Domain**, aktifkan **Siapkan penerbit SSH terkelola**, lalu jalankan perintah baru di VPS staging. Izin lokal tetap diminta dan identitas mTLS serta mode agent dipertahankan. Setelah penerbit muncul di detail server, gunakan **Tambah perangkat** untuk mendaftarkan key baru dengan MFA. Gunakan **Cabut perangkat** dan kode MFA baru jika key hilang atau diganti.

## Pencabutan dan rilis

Konfirmasi revoke memblokir permintaan dan menghapus tiket yang tersimpan di Control Plane. Sertifikat yang sudah diambil berakhir sesuai TTL, maksimum lima menit. Uninstall dengan izin lokal menghapus drop-in, socket, CA dan berkas pemasangan yang tercatat dalam manifest. Host offline, konfigurasi yang diubah, atau pemasangan lama tanpa manifest dapat memerlukan cleanup manual. Dashboard perlu membedakan hasil yang dikonfirmasi dan cleanup yang belum terkonfirmasi. Jangan menghentikan sesi SSH pelanggan sebagai pengganti pembersihan komponen KawalOps.

Uji Ubuntu 24.04 terisolasi memakai systemd, Polkit dan OpenSSH untuk menerbitkan sertifikat, membuka SSH, menjalankan unit uninstall bertanda tangan, menolak koneksi baru dengan sertifikat yang sama, dan memverifikasi key admin pelanggan masih berfungsi. Sesi SSH lama tetap berjalan. Tes PostgreSQL memverifikasi status backend secara terpisah. Uji browser Windows hingga laporan mTLS dari VPS eksternal masih diperlukan. Urutan build, migrasi, R2 dan aktivasi ada di [panduan deployment](MANAGED_SSH_DEPLOYMENT.md).
