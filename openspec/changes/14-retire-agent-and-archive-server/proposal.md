# Proposal

## Why

Dashboard saat ini mengonfirmasi pencabutan agent dan penghapusan aset, tetapi belum melepas instalasi KawalOps dari host. Penghapusan permanen juga dapat menghilangkan riwayat terkait aset. Operator perlu menonaktifkan server melalui dialog yang jelas, membersihkan komponen KawalOps pada host yang sebelumnya memberi izin lokal, dan tetap dapat meninjau riwayatnya.

## What Changes

- Ganti aksi penghapusan server dari dashboard dengan **Uninstall & Arsipkan**. Dialog menampilkan nama server, cakupan pembersihan, akses yang dicabut, dan status yang mungkin muncul jika agent offline.
- Hubungkan dialog Revoke ke pilihan **Uninstall & Arsipkan** dan pertahankan **Cabut Akses Sekarang** untuk keadaan darurat. Gunakan konfirmasi backend, RBAC dan MFA segar.
- Terapkan decommission melalui kanal agent outbound mTLS yang sudah ada. Host hanya menerima tindakan lokal yang telah diizinkan admin, menggunakan operasi uninstall terkompilasi dan bertanda tangan.
- Simpan identitas dan riwayat server pada Control Plane sebagai arsip tenant. Cabut kredensial operasional dan profil SSH KawalOps serta tulis riwayat decommission ke audit append-only.

## Capabilities

### New Capabilities

- `server-agent-retirement` mengatur pelepasan agent dan pengarsipan server dengan audit.

### Modified Capabilities

## Impact

Perluasan Fase 2 setelah MVP menyentuh dashboard, kontrol akses dan audit PostgreSQL, agent Linux dan installer. Control Plane `maisarinalvin` tetap melayani tenant dan server lain. Inventaris serta pengelolaan virtual host Nginx/Apache dan verifikasi domain otomatis dilacak sebagai perubahan terpisah.
