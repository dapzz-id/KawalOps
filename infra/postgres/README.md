# Panduan Tuning & Inisialisasi PostgreSQL 16 Native (VPS 4 GB RAM)

Direktori ini berisi konfigurasi untuk instance **PostgreSQL 16 lokal (native)** yang terpasang langsung di Ubuntu 24.04 LTS (`127.0.0.1:5432`).

## Langkah Penerapan di Server Linux

1. **Pasang Drop-In Konfigurasi Memori & RLS (`shared_buffers = 512MB`):**
   ```bash
   sudo cp infra/postgres/99-kawalops-tuning.conf /etc/postgresql/16/main/conf.d/99-kawalops-tuning.conf
   sudo chown postgres:postgres /etc/postgresql/16/main/conf.d/99-kawalops-tuning.conf
   sudo chmod 0640 /etc/postgresql/16/main/conf.d/99-kawalops-tuning.conf
   sudo systemctl restart postgresql
   ```

2. **Verifikasi Parameter Aktif PostgreSQL 16:**
   ```bash
   sudo -u postgres psql -c "SHOW listen_addresses;"
   sudo -u postgres psql -c "SHOW shared_buffers;"
   sudo -u postgres psql -c "SHOW row_security;"
   ```
   Pastikan `listen_addresses` bernilai `127.0.0.1`, `shared_buffers` bernilai `512MB`, dan `row_security` bernilai `on`.

3. **Inisialisasi Database & Role Non-Superuser (`NOBYPASSRLS`):**
   Sesuaikan password di `bootstrap-native-db.sql` (atau ubah dengan `ALTER ROLE` setelahnya) agar selaras dengan `.env`, lalu jalankan:
   ```bash
   sudo -u postgres psql -v ON_ERROR_STOP=1 -f infra/postgres/bootstrap-native-db.sql
   ```
