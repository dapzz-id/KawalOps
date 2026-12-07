# KawalOps Database Seeders (`backend/database/seeders/`)

Direktori ini menampung berkas seeder data referensi deterministik (idempoten via `ON CONFLICT DO UPDATE / DO NOTHING`) sesuai struktur direktori standar Laravel pada `AGENTS.md`:

- **Change `02-control-plane-auth-rbac`:** Seeder matriks izin 5 peran RBAC (`Owner`, `Admin`, `Security Analyst`, `DevOps`, `Read-Only Auditor`).
- **Change `04-billing-belibayar-dynamic`:** Seeder resmi 5 tier paket langganan Rupiah (`Lite`, `Standar`, `Plus`, `Pro`, `Ultra` bulanan & tahunan diskon 20%) beserta batas kuota per paket dan daftar awal kanal pembayaran BeliBayar.
