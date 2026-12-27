# DevSecOps Patch Management & Rotasi Secrets

Simulasi lengkap untuk **Patch Management** dan **Rotasi Secrets** dalam pipeline DevSecOps.

## Komponen

### 1. Base Image Management
- Scanning container base images (Alpine, Ubuntu, Node, Python, Nginx, Golang, Redis, Postgres)
- Deteksi CVE dan kerentanan pada image
- Patch otomatis dengan update tag ke versi terbaru
- Validasi manifest dan SHA256 digest

### 2. Secret Rotation (Vault/KMS)
- Rotasi kredensial dan sertifikat via HashiCorp Vault
- Integrasi AWS KMS & AWS Secrets Manager
- Rotasi Azure Key Vault
- Kebijakan rotasi otomatis (30-365 hari)
- Audit trail setiap rotasi

### 3. Audit Remediation & Bug Bounty
- Deteksi temuan audit (Static Analysis, Dependency Scan, Container Scan)
- Temuan dari Bug Bounty program
- Remediasi berbasis prioritas severity (Critical → High → Medium → Low)
- Evidence tracking untuk setiap remediasi
- Compliance score calculation

## Struktur

```
Patch Management & Rotasi Secrets/
├── Cargo.toml          # Konfigurasi Rust project
├── Cargo.lock
├── .gitignore
├── src/
│   ├── main.rs         # Orkestrator utama
│   ├── models.rs       # Shared data models
│   ├── base_image.rs   # Modul Base Image Management
│   ├── vault_kms.rs    # Modul Secret Rotation
│   └── remediation.rs  # Modul Audit Remediation
├── output/
│   ├── image_manifest_*.json
│   ├── secret_rotation_audit.json
│   ├── remediation_report.json
│   └── final_report_*.json
└── README.md
```

## Cara Menjalankan

```bash
# Build
cargo build --release

# Run simulasi
cargo run --release
```

## Output

Simulasi menghasilkan:
- **Image Manifest**: JSON manifest untuk setiap image yang di-patch
- **Secret Rotation Audit**: Log audit untuk setiap rotasi secret
- **Remediation Report**: Laporan remediasi temuan audit
- **Final Report**: Ringkasan keseluruhan simulasi dengan compliance score

## Testing

Semua phase memiliki validasi otomatis:
- ✅ Base images tidak memiliki vulnerability setelah patch
- ✅ Secret rotation menghasilkan unique hashes
- ✅ Findings remediasi dalam urutan severity
- ✅ Semua evidence tercatat
- ✅ Image digest valid SHA256
- ✅ File output generated

## Tech Stack

- **Rust** (2021 edition)
- **SHA256** hashing via `sha2` crate
- **UUID v4** untuk unique identifiers
- **Serde/JSON** untuk serialisasi output
- **Chrono** untuk timestamp
