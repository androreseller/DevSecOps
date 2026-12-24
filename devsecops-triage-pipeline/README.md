# DevSecOps Triage Vulnerabilities & CI/CD Pipeline

A Rust-based DevSecOps automation tool that simulates a complete vulnerability management workflow:
**Scanning → Triage → Prioritization → CI/CD Pipeline Decision → Remediation**.

## Overview

This project simulates a realistic DevSecOps pipeline with the following capabilities:

- **Multi-source vulnerability scanning**: SAST, DAST, SCA, and Container Image scans
- **CVE prioritization engine**: Score-based ranking with exploitability, impact, and environmental factors
- **Developer team triage**: Automatic assignment based on vulnerability type and expertise
- **SLA management**: Time-based deadlines per severity level
- **CI/CD pipeline blocking**: Gatekeeping based on vulnerability thresholds
- **Export to JSON & CSV**: Report generation for documentation and sharing

## Project Structure

```
DevSecOps/
└── devsecops-triage-pipeline/        # Rust sub-project
    ├── Cargo.toml                    # Workspace manifest
    ├── Cargo.lock
    ├── README.md
    ├── .gitignore
    ├── vulnerability-models/         # Data structures (CVE, Severity, etc.)
    ├── scanner-sim/                  # Simulated scans (SAST, DAST, SCA, Container)
    ├── triage-engine/                # Prioritization & SLA engine
    ├── ci-pipeline/                  # CI/CD pipeline decision logic
    ├── exporter/                     # JSON & CSV report exporter
    └── devsecops-app/                # Main application binary
```

## Features

### 1. Security Scanning (Simulated)
| Scanner | Tool | Purpose |
|---------|------|---------|
| SAST | SimulatedCodeQube | Static code analysis |
| DAST | SimulatedBurpSuitePro | Dynamic web application testing |
| SCA | SimulatedDependabot+OSV | Dependency vulnerability checking |
| Container | SimulatedTrivy+Grype | Container image scanning |

### 2. Triage & Prioritization
- **CVE scoring**: CVSS-based with environmental factor multipliers
- **Priority ranking**: Sorted by weighted score (exploitability × impact × environmental)
- **Auto-assignment**: Matches vulnerability type to developer specialty
- **SLA deadlines**: Critical (4h), High (24h), Medium (72h), Low (168h)

### 3. CI/CD Pipeline Gates
- **Blocks deployment** on critical vulnerabilities
- **Configurable thresholds** for high/medium vulnerability counts
- **Security sign-off** requirement
- **Stage-by-stage** pipeline visibility

### 4. Export & Reporting
- **JSON**: Full scan results, triage reports, pipeline results
- **CSV**: Triage decisions, priority rankings, summary statistics

## Quick Start

```bash
# Navigate to the sub-project
cd devsecops-triage-pipeline/

# Build
cargo build

# Run simulation
cargo run --bin devsecops-app

# Run tests
cargo test
```

## Test Results

| Crate | Tests | Status |
|-------|-------|--------|
| vulnerability-models | 5 | ✅ Pass |
| scanner-sim | 8 | ✅ Pass |
| triage-engine | 9 | ✅ Pass |
| ci-pipeline | 5 | ✅ Pass |
| exporter | 2 | ✅ Pass |
| **Total** | **29** | **All Passing** |

## Output

After running, export files are generated in `./output/`:
- `scan_results.json` - Raw scan data from all scanners
- `triage_report.json` - Complete triage report with decisions
- `pipeline_result.json` - CI/CD pipeline decision results
- `vulnerabilities_all.json` - All discovered vulnerabilities
- `triage_decisions.csv` - CSV export of triage decisions
- `priority_ranking.csv` - CSV export of prioritized CVEs
- `summary_statistics.csv` - Summary statistics

## License

MIT
