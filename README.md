# DevSecOps Simulation Toolkit — Complete Security Pipeline

> **Complete DevSecOps security automation suite** — Gitleaks, Semgrep, SonarQube, Trivy, OPA integrated into a single pipeline.

## 🚀 Quick Start

### 1. Setup All Tools (Linux / WSL / Jenkins Agent)
```bash
bash setup-complete.sh .
```

### 2. Run SonarQube (Docker)
```bash
docker compose -f ~/.devsecops/docker-compose.yml up -d
# Visit: http://localhost:9000
# Login: admin / admin
```

### 3. Quick Scan (All Tools)
```bash
# Run all security scans on the project
gitleaks detect --source=. --config=.gitleaks-config.toml --report-format=json --report-path=gitleaks-report.json
semgrep --config=semgrep-config.yaml --config=p/community --json --output=semgrep-report.json .
trivy config --severity CRITICAL,HIGH --format json --output=trivy-iac.json .
trivy fs --security checks=vuln,secret,config --format json --output=trivy-sca.json .
```

---

## 📊 Pipeline Architecture

```
┌──────────────────────────────────────────────────────────────┐
│                    Jenkins CI/CD Pipeline                     │
│                                                              │
│  1. Checkout ──→ 2. Rust Build ──→ 3. Gitleaks              │
│                                          ↓                   │
│  4. Semgrep SAST ──→ 5. SonarQube ──→ 6. Docker Build       │
│                                          ↓                   │
│  7. Trivy Container ──→ 8. Trivy IaC/K8s ──→ 9. OPA Policy  │
│                                          ↓                   │
│                     10. Report Generation                     │
│                     11. Deploy (main only)                    │
└──────────────────────────────────────────────────────────────┘
```

---

## 🔧 Tools & Configuration

### Gitleaks — Secret Detection
- **Config**: `.gitleaks-config.toml`
- **Custom Rules**:
  - `rust-hardcoded-password` — Hardcoded passwords in Rust code
  - `rust-hardcoded-apikey` — Hardcoded API keys
  - `rust-hardcoded-db-url` — Hardcoded database URLs
  - `aws-access-key-custom` — AWS Access Key patterns
- **Allowlisted Paths**: `target/`, `.git/`, reports, docs, samples

### Semgrep — SAST (Custom Rules)
- **Config**: `semgrep-config.yaml`
- **Custom Rules**:
  - `rust-hardcoded-credential` — Rust credential detection
  - `rust-debug-mode-const` — Debug mode in source
  - `rust-no-tls-verify` — TLS verification disabled
  - `common-hardcoded-secret` — Secrets in config files (YAML/JSON/TOML)
  - `common-sql-injection` — SQL injection patterns
  - `common-weak-crypto` — Weak hash algorithms (MD5, SHA1)
  - `common-command-injection` — Command injection
  - `common-excessive-permissions` — File permission issues
- **Community Rules**: `p/community` (225+ rules)

### SonarQube — Full SAST Analysis
- **Config**: `sonar-project.properties`
- **Project Key**: `devsecops-sim`
- **Quality Gate**: A (best) rating required
- **Languages**: Rust (`.rs`), TOML, YAML, JSON

### Trivy — Multi-Scanner
- **Container Scan**: Docker image CVE detection
- **IaC Scan**: Terraform + K8s misconfiguration detection
- **SCA Scan**: Dependency vulnerability detection
- **Secret Scan**: Embedded secrets in files

### OPA/Rego — Policy-as-Code
- **Policies**: `policies/opa/`
  - `deny_secrets.rego` — Block secrets in deployments
  - `require_labels.rego` — Require security labels
  - `restrict_services.rego` — Restrict service types

---

## 📁 Project Structure

```
DevSecOps/
├── Cargo.toml                    # Rust project manifest
├── Dockerfile                    # Secure multi-stage build
├── .gitleaks-config.toml         # Gitleaks configuration
├── semgrep-config.yaml           # Semgrep custom rules
├── sonar-project.properties      # SonarQube configuration
├── setup-complete.sh             # Setup + scan automation
├── Jenkinsfile                   # Jenkins pipeline (CI/CD)
├── src/                          # Rust source code
│   ├── lib.rs                    # Library exports (15 modules)
│   ├── main.rs                   # CLI entry point
│   ├── scanner.rs                # Unified security scanner
│   ├── triage.rs                 # Vulnerability triage
│   ├── release_gate.rs           # Release security gates
│   ├── cspm.rs                   # Cloud security posture
│   └── ... (19 files total)
├── tests/
│   └── integration_tests.rs      # Integration tests
├── policies/
│   ├── opa/                      # OPA/Rego policies
│   │   ├── deny_secrets.rego
│   │   ├── require_labels.rego
│   │   └── restrict_services.rego
│   ├── kyverno/                  # Kyverno K8s policies
│   │   ├── deny-privileged-pods.yaml
│   │   └── require-security-context.yaml
│   └── terraform/                # Terraform security rules
│       ├── compliance.tf
│       └── security_rules.tf
├── samples/
│   ├── k8s_manifests/            # K8s deployment samples
│   │   ├── insecure_deployment.yaml  # Intentionally insecure
│   │   ├── secure_deployment.yaml    # Hardened version
│   │   └── service_account.yaml
│   ├── tf_samples/               # Terraform samples
│   │   ├── insecure.tf             # Intentionally insecure
│   │   └── secure.tf               # Compliant version
│   └── ci_samples/               # CI/CD pipeline samples
│       ├── Jenkinsfile             # Complete pipeline
│       └── Dockerfile              # Pipeline Dockerfile
└── .gitignore
```

---

## 🔍 Scan Results (Live)

| Tool | Findings | Details |
|---|---|---|
| **Gitleaks** | 12 secrets | Hardcoded passwords, API keys, DB URLs in Security-Architecture-Review/ |
| **Semgrep** | 0 findings | Clean — no custom rule patterns matched |
| **Trivy IaC** | ~50 misconfigs | K8s: 10 findings, Terraform: 40+ findings |
| **Trivy SCA** | Clean | No critical/high dependency vulns |

---

## 📊 Quality Gate Thresholds

| Check | Threshold | Action |
|---|---|---|
| CVE Critical (Container) | 0 | **BLOCK** |
| CVE High (Container) | 0 | **BLOCK** |
| CVE Medium (Container) | 10 | Warning |
| Secret Detection | Any | **BLOCK** |
| SonarQube Quality | A rating | **BLOCK** |

---

## 🛠️ Jenkins Setup

### Prerequisites
1. **Jenkins** installed
2. **Plugins**: Git, Pipeline, HTML Publisher
3. **Credentials**: Add `SONARQUBE_TOKEN` (get from SonarQube UI)
4. **Tools installed on agent**: Trivy, Gitleaks, Semgrep, SonarQube Scanner

### Pipeline Configuration
1. **New Item** → Pipeline
2. **Pipeline Definition**: `Pipeline script from SCM`
3. **SCM**: Git → Your repository URL
4. **Script Path**: `Jenkinsfile`
5. **Build Now**

### SonarQube Setup
1. Start: `docker compose up -d` (in `~/.devsecops/`)
2. Open: `http://localhost:9000`
3. Login: `admin` / `admin`
4. Create project → get Token
5. Jenkins: `Manage → Credentials → SONARQUBE_TOKEN`

---

## 📖 References

- **Trivy**: https://github.com/aquasecurity/trivy
- **Gitleaks**: https://github.com/gitleaks/gitleaks
- **Semgrep**: https://semgrep.dev
- **SonarQube**: https://www.sonarsource.com/products/sonarqube
- **OPA**: https://www.openpolicyagent.org
- **Kyverno**: https://kyverno.dev

---

## 📅 Version

- **Version**: 2.0.0
- **Last Updated**: 2026-12-30
- **License**: MIT
