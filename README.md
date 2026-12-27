# DevSecOps Deep Work: Security Automation & IaC

> **Policy-as-Code | Terraform Hardening | Kubernetes Hardening | CI/CD Guardrails**

A comprehensive DevSecOps security automation toolkit built in **Rust** that simulates and enforces security best practices across your infrastructure-as-code and CI/CD pipelines.

## 🚀 Features

### 1. OPA / Rego Policy-as-Code Engine
- Lightweight Rego policy evaluation engine
- Pre-loaded security policies for Kubernetes, Terraform, and CI/CD
- Policy categories: Security, Compliance, Network, Secrets, RBAC
- Severity levels: Critical, High, Medium, Low, Info

### 2. Kyverno Policy Engine
- Simulates Kyverno ClusterPolicy evaluation
- Validates privileged containers, security context, image tags, resource limits
- Supports validate, mutate, and generate policy types

### 3. Terraform Security Hardening
- 8+ built-in security rules for AWS, Azure, GCP
- Checks: S3 public access, RDS encryption, Security Group exposure, EBS encryption, IAM root keys, CloudTrail multi-region
- Plan JSON analysis and Terraform file scanning

### 4. Kubernetes Security Hardening (CIS Benchmark)
- CIS Kubernetes Benchmark checks (5.2.1 - 5.7.2)
- Validates: privileged containers, privilege escalation, root containers, capabilities, host namespaces, secrets exposure
- YAML/JSON manifest analysis

### 5. CI/CD Pipeline Guardrails
- GitHub Actions and GitLab CI security rules
- Checks: PR checkout vulnerabilities, pinned versions, secret exposure, least privilege, runner security

## 📁 Project Structure

```
DevSecOps/
├── src/
│   ├── lib.rs              # Library exports
│   ├── main.rs             # CLI entry point
│   ├── policy.rs           # OPA/Rego policy engine
│   ├── kyverno.rs          # Kyverno policy engine
│   ├── terraform_hardening.rs  # Terraform security analyzer
│   ├── k8s_hardening.rs    # Kubernetes CIS Benchmark hardener
│   ├── ci_cd_guardrails.rs     # CI/CD pipeline guardrails
│   └── scanner.rs          # Unified security scanner
├── policies/
│   ├── opa/                # Rego policy files
│   ├── kyverno/            # Kyverno ClusterPolicy YAML
│   └── terraform/          # Terraform security templates
├── samples/
│   ├── k8s_manifests/      # K8s manifest samples
│   ├── tf_samples/         # Terraform config samples
│   └── ci_samples/         # CI/CD pipeline samples
├── tests/
│   └── integration_tests.rs
├── Cargo.toml
└── README.md
```

## 🛠️ Build & Run

```bash
# Build
cargo build --release

# Run full security simulation
cargo run

# Run all tests
cargo test

# Run integration tests
cargo test --test integration_tests
```

## 📊 Simulation Output

The simulator runs through 6 sections:

1. **OPA Policy-as-Code Engine** - Evaluates security policies against K8s manifests
2. **Kyverno Policy Engine** - Validates pod security contexts
3. **Terraform Security Hardening** - Scans for misconfigurations
4. **Kubernetes Hardening** - CIS Benchmark compliance
5. **CI/CD Guardrails** - Pipeline security validation
6. **Unified Scanner** - End-to-end security scoring

## 🔑 Security Rules

| Rule ID | Category | Description |
|---------|----------|-------------|
| `deny_secrets_in_configmaps` | Secrets | Prevent secrets in ConfigMaps |
| `restrict_external_services` | Network | Require network policies for LB services |
| `require-standard-labels` | Compliance | Mandate app/env/team/owner labels |
| `disallow-privileged` | Pod Security | Block privileged containers |
| `require-security-context` | Pod Security | Require runAsNonRoot |
| `require-image-tag` | Supply Chain | Block `:latest` tags |
| `require-resource-limits` | Resource Mgmt | Mandate CPU/memory limits |
| `AWS-S3-01` | Storage | Block S3 public access |
| `AWS-RDS-01` | Database | Require RDS encryption |
| `AWS-SG-01` | Network | Block SSH from 0.0.0.0/0 |
| `GITHUB-ACTIONS-01` | Code Injection | Prevent PR checkout vulnerability |
| `GITHUB-ACTIONS-02` | Supply Chain | Pin action versions |
| `GITHUB-ACTIONS-03` | Secrets | No secret exposure in logs |
| `GITHUB-ACTIONS-04` | Least Privilege | Restrict write permissions |
| `GITHUB-ACTIONS-05` | Runner Security | No untrusted self-hosted runners |
| `GITHUB-ACTIONS-06` | Workflow Security | Require reviewers for production |

## 📝 License

MIT
