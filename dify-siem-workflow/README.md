# SIEM Blind Spot Detection - Dify Workflow

Project ini merupakan implementasi workflow Dify untuk PT Smart Asia Energy berdasarkan PDF "NEXT_STEPS_DATA.pdf".

## Deskripsi
Workflow ini mengimplementasikan sistem deteksi blind spot SIEM yang terintegrasi dengan framework MITRE ATT&CK untuk menganalisis security events secara otomatis.

## Fitur
- 12 Deteksi Rules MITRE ATT&CK (RULE-001 s/d RULE-012)
- 8 Log Sources (Cloud GCP, AWS, Azure, On-Prem, K8s, Network, Endpoint, Applications)
- 5 Attack Scenarios (APT Supply Chain, Ransomware, Cloud IAM, K8s Escape, DNS Exfil)
- 6 APT Groups (APT28, APT29, Lazarus, Cloud APT, K8s Team, Data Theft Squad)
- 8 Blind Spot Types
- 9-Step Incident Response Procedure
- 41 Prometheus Metrics
- Pipeline Health Assessment
- KPI Tracking (MTTD, MTTR, Detection Accuracy, False Positive Rate)
- Compliance Framework (ISO 27001, NIST, PCI-DSS)

## Struktur Workflow
```
START (Input)
  │
  ▼
MITRE Classification (Code Node)
  ├──→ Threat Intelligence Enrichment (Code Node)
  ├──→ IR Plan (Code Node)
  └──→ Pipeline Health (Code Node)
        │
        ▼
Final Security Report (Code Node)
        │
        ▼
END (Output: Report, Classification, Threat Intel, IR Plan, Pipeline)
```

## Setup
1. Jalankan Dify di http://localhost:8080
2. Login dengan admin@qcpack.local / QcPack2026!
3. Buat workflow baru dengan script `dify_test_siem.py`
4. Jalankan test untuk memverifikasi workflow

## Testing
```bash
python dify_test_siem.py
```

### Test Cases
1. Brute Force SSH (RULE-001) - Credential Access
2. SQL Injection (RULE-002) - Initial Access
3. DNS Exfiltration + Blind Spot (RULE-003) - Exfiltration

## API
Endpoint: `POST http://localhost:8080/v1/workflows/run`
Header: `Authorization: Bearer <api_key>`
