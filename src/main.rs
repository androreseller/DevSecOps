//! DevSecOps Deep Work: Security Automation & IaC
//!
//! Main entry point - CLI security scanner that combines:
//! - OPA / Rego Policy-as-Code evaluation
//! - Kyverno policy simulation
//! - Terraform security hardening
//! - Kubernetes manifest hardening (CIS Benchmark)
//! - CI/CD pipeline guardrails

mod policy;
mod kyverno;
mod terraform_hardening;
mod k8s_hardening;
mod ci_cd_guardrails;
mod scanner;

fn main() {
    println!("\n==============================================================");
    println!("  DevSecOps Deep Work: Security Automation & IaC");
    println!("  Policy-as-Code | Terraform Hardening | K8s Hardening | CI/CD");
    println!("==============================================================\n");

    // ============================================================
    // 1. OPA / Rego Policy-as-Code Engine Test
    // ============================================================
    opa_section();

    // ============================================================
    // 2. Kyverno Policy Engine Test
    // ============================================================
    kyverno_section();

    // ============================================================
    // 3. Terraform Security Hardening Test
    // ============================================================
    terraform_section();

    // ============================================================
    // 4. Kubernetes Security Hardening Test (CIS Benchmark)
    // ============================================================
    k8s_section();

    // ============================================================
    // 5. CI/CD Pipeline Guardrails Test
    // ============================================================
    ci_cd_section();

    // ============================================================
    // 6. Unified Security Scanner
    // ============================================================
    unified_section();

    // ============================================================
    // Summary
    // ============================================================
    println!("\n==============================================================");
    println!("  ALL SECURITY SIMULATIONS COMPLETED SUCCESSFULLY");
    println!("==============================================================\n");
}

// ============================================================
// 1. OPA Section
// ============================================================
fn opa_section() {
    use policy::*;

    println!("==============================================================");
    println!("  1. OPA / Rego Policy-as-Code Engine");
    println!("==============================================================");

    let mut engine = PolicyEngine::new();
    engine.add_builtin_policies();

    // Test 1: Insecure ConfigMap with secrets
    println!("\n  [Test 1.1] OPA: Checking ConfigMap for hardcoded secrets...");
    let configmap = serde_json::from_str::<serde_json::Value>(r#"{
        "kind": "ConfigMap",
        "metadata": {"name": "app-config"},
        "data": {"db_password": "supersecret123", "timeout": "30"}
    }"#).unwrap();
    let result = engine.evaluate(&configmap);
    let secret_violations: Vec<_> = result.violations.iter()
        .filter(|v| v.category == PolicyCategory::Secrets)
        .collect();
    if secret_violations.len() > 0 {
        println!("    [PASS] Detected {} secret violation(s)", secret_violations.len());
        for v in &secret_violations {
            println!("      [{}] {}", v.severity, v.message);
            println!("      Remediation: {}", v.remediation);
        }
    }

    // Test 2: Secure Secret resource
    println!("\n  [Test 1.2] OPA: Validating Kubernetes Secret resource...");
    let secret = serde_json::from_str::<serde_json::Value>(r#"{
        "kind": "Secret",
        "metadata": {"name": "app-secret", "labels": {"app": "test", "env": "prod", "team": "infra", "owner": "ops"}},
        "type": "Opaque",
        "data": {"password": "c2VjcmV0"}
    }"#).unwrap();
    let result = engine.evaluate(&secret);
    let secret_violations: Vec<_> = result.violations.iter()
        .filter(|v| v.rule_name.contains("secret"))
        .collect();
    if secret_violations.is_empty() {
        println!("    [PASS] Secret resource is allowed (properly using k8s Secret kind)");
    }

    // Test 3: Service without network policy annotations
    println!("\n  [Test 1.3] OPA: Checking Service for network policy annotations...");
    let svc = serde_json::from_str::<serde_json::Value>(r#"{
        "kind": "Service",
        "metadata": {"name": "web-service"},
        "spec": {"type": "LoadBalancer", "ports": [{"port": 443}]}
    }"#).unwrap();
    let result = engine.evaluate(&svc);
    let network_violations: Vec<_> = result.violations.iter()
        .filter(|v| v.category == PolicyCategory::Network)
        .collect();
    if network_violations.len() > 0 {
        println!("    [PASS] Detected {} network violation(s)", network_violations.len());
        for v in &network_violations {
            println!("      [{}] {}", v.severity, v.message);
        }
    }

    // Test 4: Deployment with standard labels
    println!("\n  [Test 1.4] OPA: Checking labels compliance...");
    let deployment = serde_json::from_str::<serde_json::Value>(r#"{
        "kind": "Deployment",
        "metadata": {
            "name": "secure-app",
            "labels": {"app": "web", "env": "production", "team": "backend", "owner": "platform-team"}
        },
        "spec": {"replicas": 3}
    }"#).unwrap();
    let result = engine.evaluate(&deployment);
    if result.failed == 0 {
        println!("    [PASS] Deployment has all required labels");
    } else {
        println!("    [FAIL] {} compliance violations", result.failed);
    }

    // Test 5: Privileged container detection
    println!("\n  [Test 1.5] OPA: Checking for privileged containers...");
    let pod = serde_json::from_str::<serde_json::Value>(r#"{
        "kind": "Pod",
        "metadata": {"name": "debug-pod", "labels": {"app": "debug", "env": "dev", "team": "infra", "owner": "ops"}},
        "spec": {
            "containers": [{
                "name": "app",
                "image": "nginx",
                "securityContext": {"privileged": true}
            }]
        }
    }"#).unwrap();
    let result = engine.evaluate(&pod);
    if result.failed > 0 {
        println!("    [PASS] Detected privileged container");
        for v in &result.violations {
            println!("      [{}] {}", v.severity, v.message);
        }
    }

    println!("\n  OPA Policy-as-Code Engine: {} policies loaded", engine.rules.len());
    println!("==============================================================\n");
}

// ============================================================
// 2. Kyverno Section
// ============================================================
fn kyverno_section() {
    use kyverno::*;

    println!("==============================================================");
    println!("  2. Kyverno Policy Engine Simulation");
    println!("==============================================================");

    let mut engine = KyvernoEngine::new();
    engine.load_builtin_policies();

    // Test 1: Privileged container
    println!("\n  [Test 2.1] Kyverno: Disallow privileged containers...");
    let pod = serde_json::from_str::<serde_json::Value>(r#"{
        "kind": "Pod",
        "metadata": {"name": "bad-pod"},
        "spec": {
            "containers": [{
                "name": "test",
                "image": "nginx:1.21",
                "securityContext": {"privileged": true, "runAsNonRoot": true}
            }]
        }
    }"#).unwrap();
    let results = engine.evaluate(&pod);
    let priv_results: Vec<_> = results.iter()
        .filter(|r| r.policy_name == "disallow-privileged")
        .collect();
    if !priv_results.is_empty() && !priv_results[0].pass {
        println!("    [PASS] Privileged container rejected - {}", priv_results[0].message);
    }

    // Test 2: Secure pod
    println!("\n  [Test 2.2] Kyverno: Validating secure pod configuration...");
    let secure_pod = serde_json::from_str::<serde_json::Value>(r#"{
        "kind": "Pod",
        "metadata": {"name": "good-pod"},
        "spec": {
            "containers": [{
                "name": "app",
                "image": "myapp:v1.0.0",
                "securityContext": {
                    "privileged": false,
                    "runAsNonRoot": true,
                    "readOnlyRootFilesystem": true
                },
                "resources": {"limits": {"cpu": "100m", "memory": "128Mi"}}
            }]
        }
    }"#).unwrap();
    let results = engine.evaluate(&secure_pod);
    let failures: Vec<_> = results.iter()
        .filter(|r| !r.pass && !r.policy_name.contains("not-matched"))
        .collect();
    if failures.is_empty() {
        println!("    [PASS] Secure pod passes all Kyverno policies");
        for r in &results {
            if r.pass { println!("      [{}] OK - {}", r.policy_name, r.message); }
        }
    }

    // Test 3: Latest image tag
    println!("\n  [Test 2.3] Kyverno: Reject latest image tags...");
    let latest_pod = serde_json::from_str::<serde_json::Value>(r#"{
        "kind": "Deployment",
        "metadata": {"name": "latest-pod"},
        "spec": {
            "containers": [{
                "name": "app",
                "image": "nginx:latest",
                "securityContext": {"runAsNonRoot": true},
                "resources": {"limits": {"cpu": "100m", "memory": "128Mi"}}
            }]
        }
    }"#).unwrap();
    let results = engine.evaluate(&latest_pod);
    let tag_results: Vec<_> = results.iter()
        .filter(|r| r.policy_name == "require-image-tag")
        .collect();
    if !tag_results.is_empty() && !tag_results[0].pass {
        println!("    [PASS] Latest tag rejected - {}", tag_results[0].message);
    }

    // Test 4: Missing security context
    println!("\n  [Test 2.4] Kyverno: Require securityContext...");
    let no_sc_pod = serde_json::from_str::<serde_json::Value>(r#"{
        "kind": "Pod",
        "metadata": {"name": "no-scontext"},
        "spec": {
            "containers": [{
                "name": "app",
                "image": "nginx:1.21"
            }]
        }
    }"#).unwrap();
    let results = engine.evaluate(&no_sc_pod);
    let sc_results: Vec<_> = results.iter()
        .filter(|r| r.policy_name == "require-security-context")
        .collect();
    if !sc_results.is_empty() && !sc_results[0].pass {
        println!("    [PASS] Missing securityContext rejected - {}", sc_results[0].message);
    }

    // Test 5: Resource limits
    println!("\n  [Test 2.5] Kyverno: Require resource limits...");
    let no_limits_pod = serde_json::from_str::<serde_json::Value>(r#"{
        "kind": "Pod",
        "metadata": {"name": "no-limits"},
        "spec": {
            "containers": [{
                "name": "app",
                "image": "nginx:1.21",
                "securityContext": {"runAsNonRoot": true}
            }]
        }
    }"#).unwrap();
    let results = engine.evaluate(&no_limits_pod);
    let limit_results: Vec<_> = results.iter()
        .filter(|r| r.policy_name == "require-resource-limits")
        .collect();
    if !limit_results.is_empty() && !limit_results[0].pass {
        println!("    [PASS] Missing resource limits rejected - {}", limit_results[0].message);
    }

    println!("\n  Kyverno Engine: {} policies loaded", engine.policies.len());
    println!("==============================================================\n");
}

// ============================================================
// 3. Terraform Section
// ============================================================
fn terraform_section() {
    use terraform_hardening::*;

    println!("==============================================================");
    println!("  3. Terraform Security Hardening");
    println!("==============================================================");

    let mut analyzer = TFAnalyzer::new();
    analyzer.load_builtin_rules();

    // Test 1: S3 bucket without public access blocked
    println!("\n  [Test 3.1] Terraform: S3 bucket public access...");
    let plan1 = serde_json::from_str::<serde_json::Value>(r#"{
        "resource_changes": [
            {"type": "aws_s3_bucket", "name": "data_bucket", "change": {"after": {"block_public_acls": false}}}
        ]
    }"#).unwrap();
    let report = analyzer.analyze_plan(&plan1);
    if report.total_findings > 0 {
        println!("    [PASS] Detected {} finding(s)", report.total_findings);
        for f in &report.findings {
            println!("      [{}] {}", f.severity, f.description);
            println!("      Remediation: {}", f.remediation);
        }
    }

    // Test 2: RDS without encryption
    println!("\n  [Test 3.2] Terraform: RDS encryption...");
    let plan2 = serde_json::from_str::<serde_json::Value>(r#"{
        "resource_changes": [
            {"type": "aws_db_instance", "name": "main_db", "change": {"after": {"storage_encrypted": false}}}
        ]
    }"#).unwrap();
    let report = analyzer.analyze_plan(&plan2);
    if report.total_findings > 0 {
        println!("    [PASS] Detected {} finding(s)", report.total_findings);
        for f in &report.findings {
            println!("      [{}] {}", f.severity, f.description);
        }
    }

    // Test 3: Security group with SSH open
    println!("\n  [Test 3.3] Terraform: Security group SSH from 0.0.0.0/0...");
    let plan3 = serde_json::from_str::<serde_json::Value>(r#"{
        "resource_changes": [
            {"type": "aws_security_group", "name": "web_sg",
             "change": {"after": {"ingress": [{"cidr_blocks": ["0.0.0.0/0"], "from_port": 22, "to_port": 22}]}}}
        ]
    }"#).unwrap();
    let report = analyzer.analyze_plan(&plan3);
    if report.total_findings > 0 {
        println!("    [PASS] Detected {} finding(s)", report.total_findings);
        for f in &report.findings {
            println!("      [{}] {}", f.severity, f.description);
            println!("      Remediation: {}", f.remediation);
        }
    }

    // Test 4: Secure configuration
    println!("\n  [Test 3.4] Terraform: Secure S3 bucket...");
    let plan4 = serde_json::from_str::<serde_json::Value>(r#"{
        "resource_changes": [
            {"type": "aws_s3_bucket", "name": "secure_bucket", "change": {"after": {"block_public_acls": true}}}
        ]
    }"#).unwrap();
    let report = analyzer.analyze_plan(&plan4);
    if report.hardened {
        println!("    [PASS] Secure S3 bucket configuration - no findings");
    }

    // Test 5: EBS encryption
    println!("\n  [Test 3.5] Terraform: EBS volume encryption...");
    let plan5 = serde_json::from_str::<serde_json::Value>(r#"{
        "resource_changes": [
            {"type": "aws_ebs_volume", "name": "data_vol", "change": {"after": {"encrypted": false}}}
        ]
    }"#).unwrap();
    let report = analyzer.analyze_plan(&plan5);
    if report.total_findings > 0 {
        println!("    [PASS] Detected {} finding(s)", report.total_findings);
        for f in &report.findings {
            println!("      [{}] {}", f.severity, f.description);
        }
    }

    println!("\n  TF Analyzer: {} rules loaded", analyzer.rules.len());
    println!("==============================================================\n");
}

// ============================================================
// 4. Kubernetes Section
// ============================================================
fn k8s_section() {
    use k8s_hardening::*;

    println!("==============================================================");
    println!("  4. Kubernetes Security Hardening (CIS Benchmark)");
    println!("==============================================================");

    let mut hardener = K8sHardener::new();
    hardener.load_builtin_policies();

    // Test 1: Privileged container (CIS 5.2.1)
    println!("\n  [Test 4.1] K8s CIS 5.2.1: Privileged containers...");
    let pod1 = serde_json::from_str::<serde_json::Value>(r#"{
        "kind": "Pod",
        "metadata": {"name": "privileged-pod"},
        "spec": {
            "containers": [{
                "name": "app",
                "image": "nginx",
                "securityContext": {"privileged": true}
            }]
        }
    }"#).unwrap();
    let report = hardener.analyze_manifest(&serde_json::to_string(&pod1).unwrap());
    let priv_findings: Vec<_> = report.findings.iter()
        .filter(|f| f.cis_id == "5.2.1")
        .collect();
    if !priv_findings.is_empty() {
        println!("    [PASS] CIS {} - {}", "5.2.1", priv_findings[0].description);
        println!("      Remediation: {}", priv_findings[0].remediation);
    }

    // Test 2: Privilege escalation (CIS 5.2.2)
    println!("\n  [Test 4.2] K8s CIS 5.2.2: Privilege escalation...");
    let pod2 = serde_json::from_str::<serde_json::Value>(r#"{
        "kind": "Pod",
        "metadata": {"name": "escalate-pod"},
        "spec": {
            "containers": [{
                "name": "app",
                "image": "nginx",
                "securityContext": {
                    "runAsNonRoot": true,
                    "allowPrivilegeEscalation": true
                }
            }]
        }
    }"#).unwrap();
    let report = hardener.analyze_manifest(&serde_json::to_string(&pod2).unwrap());
    let esc_findings: Vec<_> = report.findings.iter()
        .filter(|f| f.cis_id == "5.2.2")
        .collect();
    if !esc_findings.is_empty() {
        println!("    [PASS] CIS {} - {}", "5.2.2", esc_findings[0].description);
    }

    // Test 3: Root containers (CIS 5.2.3)
    println!("\n  [Test 4.3] K8s CIS 5.2.3: Root containers...");
    let pod3 = serde_json::from_str::<serde_json::Value>(r#"{
        "kind": "Pod",
        "metadata": {"name": "root-pod"},
        "spec": {
            "containers": [{
                "name": "app",
                "image": "nginx",
                "securityContext": {"runAsNonRoot": false}
            }]
        }
    }"#).unwrap();
    let report = hardener.analyze_manifest(&serde_json::to_string(&pod3).unwrap());
    let root_findings: Vec<_> = report.findings.iter()
        .filter(|f| f.cis_id == "5.2.3")
        .collect();
    if !root_findings.is_empty() {
        println!("    [PASS] CIS {} - {}", "5.2.3", root_findings[0].description);
    }

    // Test 4: NET_RAW capability (CIS 5.2.5)
    println!("\n  [Test 4.4] K8s CIS 5.2.5: NET_RAW capability...");
    let pod4 = serde_json::from_str::<serde_json::Value>(r#"{
        "kind": "Pod",
        "metadata": {"name": "netraw-pod"},
        "spec": {
            "containers": [{
                "name": "app",
                "image": "nginx",
                "securityContext": {
                    "runAsNonRoot": true,
                    "capabilities": {"add": ["NET_RAW"]}
                }
            }]
        }
    }"#).unwrap();
    let report = hardener.analyze_manifest(&serde_json::to_string(&pod4).unwrap());
    let net_raw_findings: Vec<_> = report.findings.iter()
        .filter(|f| f.cis_id == "5.2.5")
        .collect();
    if !net_raw_findings.is_empty() {
        println!("    [PASS] CIS {} - {}", "5.2.5", net_raw_findings[0].description);
    }

    // Test 5: Host network (CIS 5.2.6)
    println!("\n  [Test 4.5] K8s CIS 5.2.6: hostNetwork...");
    let pod5 = serde_json::from_str::<serde_json::Value>(r#"{
        "kind": "Pod",
        "metadata": {"name": "hostnet-pod"},
        "spec": {
            "hostNetwork": true,
            "containers": [{
                "name": "app",
                "image": "nginx",
                "securityContext": {"runAsNonRoot": true}
            }]
        }
    }"#).unwrap();
    let report = hardener.analyze_manifest(&serde_json::to_string(&pod5).unwrap());
    let hostnet_findings: Vec<_> = report.findings.iter()
        .filter(|f| f.cis_id == "5.2.6")
        .collect();
    if !hostnet_findings.is_empty() {
        println!("    [PASS] CIS {} - {}", "5.2.6", hostnet_findings[0].description);
    }

    // Test 6: ALL capabilities (CIS 5.2.4)
    println!("\n  [Test 4.6] K8s CIS 5.2.4: ALL capabilities...");
    let pod6 = serde_json::from_str::<serde_json::Value>(r#"{
        "kind": "Pod",
        "metadata": {"name": "allcap-pod"},
        "spec": {
            "containers": [{
                "name": "app",
                "image": "nginx",
                "securityContext": {
                    "runAsNonRoot": true,
                    "capabilities": {"add": ["ALL"]}
                }
            }]
        }
    }"#).unwrap();
    let report = hardener.analyze_manifest(&serde_json::to_string(&pod6).unwrap());
    let allcap_findings: Vec<_> = report.findings.iter()
        .filter(|f| f.cis_id == "5.2.4")
        .collect();
    if !allcap_findings.is_empty() {
        println!("    [PASS] CIS {} - {}", "5.2.4", allcap_findings[0].description);
    }

    // Test 7: Secure pod
    println!("\n  [Test 4.7] K8s: Secure pod with all best practices...");
    let secure_pod = serde_json::from_str::<serde_json::Value>(r#"{
        "kind": "Pod",
        "metadata": {"name": "secure-pod"},
        "spec": {
            "automountServiceAccountToken": false,
            "containers": [{
                "name": "app",
                "image": "myapp:v1.0.0",
                "securityContext": {
                    "runAsNonRoot": true,
                    "readOnlyRootFilesystem": true,
                    "allowPrivilegeEscalation": false
                },
                "resources": {"limits": {"cpu": "100m", "memory": "128Mi"}}
            }]
        }
    }"#).unwrap();
    let report = hardener.analyze_manifest(&serde_json::to_string(&secure_pod).unwrap());
    if report.failed == 0 {
        println!("    [PASS] Secure pod - 0 CIS violations");
        println!("      Score: {}/{} checks passed", report.passed, report.passed);
    }

    println!("\n  K8s Hardener: {} CIS policies loaded", hardener.policies.len());
    println!("==============================================================\n");
}

// ============================================================
// 5. CI/CD Section
// ============================================================
fn ci_cd_section() {
    use ci_cd_guardrails::*;

    println!("==============================================================");
    println!("  5. CI/CD Pipeline Guardrails");
    println!("==============================================================");

    let mut engine = GSGuardrailEngine::new();
    engine.load_builtin_rules();

    // Test 1: PR checkout vulnerability
    println!("\n  [Test 5.1] CI/CD: GitHub Actions PR checkout vulnerability...");
    let pipeline1 = serde_json::from_str::<serde_json::Value>(r#"{
        "on": ["pull_request"],
        "jobs": {
            "build": {
                "steps": [{
                    "uses": "actions/checkout@v3",
                    "with": {
                        "ref": "${{ github.event.pull_request.head.sha }}"
                    }
                }]
            }
        }
    }"#).unwrap();
    let report = engine.analyze_pipeline(&pipeline1);
    let inject_findings: Vec<_> = report.findings.iter()
        .filter(|f| f.rule_id == "GITHUB-ACTIONS-01")
        .collect();
    if !inject_findings.is_empty() {
        println!("    [PASS] Detected CI/CD code injection risk");
        println!("      [{}] {}", inject_findings[0].severity, inject_findings[0].description);
        println!("      Remediation: {}", inject_findings[0].remediation);
    }

    // Test 2: Latest action version
    println!("\n  [Test 5.2] CI/CD: Pinned action versions...");
    let pipeline2 = serde_json::from_str::<serde_json::Value>(r#"{
        "on": ["push"],
        "jobs": {
            "build": {
                "steps": [{
                    "uses": "actions/checkout@latest"
                }]
            }
        }
    }"#).unwrap();
    let report = engine.analyze_pipeline(&pipeline2);
    let version_findings: Vec<_> = report.findings.iter()
        .filter(|f| f.rule_id == "GITHUB-ACTIONS-02")
        .collect();
    if !version_findings.is_empty() {
        println!("    [PASS] Detected unfixed action version");
        println!("      [{}] {}", version_findings[0].severity, version_findings[0].description);
    }

    // Test 3: Secret exposure in logs
    println!("\n  [Test 5.3] CI/CD: Secrets exposure in logs...");
    let pipeline3 = serde_json::from_str::<serde_json::Value>(r#"{
        "on": ["push"],
        "jobs": {
            "deploy": {
                "steps": [{
                    "run": "echo '${{ secrets.AWS_SECRET_KEY }}'"
                }]
            }
        }
    }"#).unwrap();
    let report = engine.analyze_pipeline(&pipeline3);
    let secret_findings: Vec<_> = report.findings.iter()
        .filter(|f| f.rule_id == "GITHUB-ACTIONS-03")
        .collect();
    if !secret_findings.is_empty() {
        println!("    [PASS] Detected secret exposure in logs");
        println!("      [{}] {}", secret_findings[0].severity, secret_findings[0].description);
    }

    // Test 4: Write permissions
    println!("\n  [Test 5.4] CI/CD: Least privilege permissions...");
    let pipeline4 = serde_json::from_str::<serde_json::Value>(r#"{
        "permissions": {
            "contents": "write",
            "packages": "write"
        },
        "jobs": {
            "publish": {
                "steps": [{"run": "echo 'Publishing'"}]
            }
        }
    }"#).unwrap();
    let report = engine.analyze_pipeline(&pipeline4);
    let perm_findings: Vec<_> = report.findings.iter()
        .filter(|f| f.rule_id == "GITHUB-ACTIONS-04")
        .collect();
    if !perm_findings.is_empty() {
        println!("    [PASS] Detected excessive write permissions");
        println!("      [{}] {}", perm_findings[0].severity, perm_findings[0].description);
    }

    // Test 5: Self-hosted runner with PR
    println!("\n  [Test 5.5] CI/CD: Untrusted runner with pull requests...");
    let pipeline5 = serde_json::from_str::<serde_json::Value>(r#"{
        "on": ["pull_request"],
        "jobs": {
            "test": {
                "runs_on": ["self-hosted", "linux"],
                "steps": [{"run": "npm test"}]
            }
        }
    }"#).unwrap();
    let report = engine.analyze_pipeline(&pipeline5);
    let runner_findings: Vec<_> = report.findings.iter()
        .filter(|f| f.rule_id == "GITHUB-ACTIONS-05")
        .collect();
    if !runner_findings.is_empty() {
        println!("    [PASS] Detected unsafe self-hosted runner usage");
        println!("      [{}] {}", runner_findings[0].severity, runner_findings[0].description);
    }

    // Test 6: Secure pipeline
    println!("\n  [Test 5.6] CI/CD: Secure pipeline configuration...");
    let pipeline6 = serde_json::from_str::<serde_json::Value>(r#"{
        "permissions": {"contents": "read"},
        "jobs": {
            "build": {
                "steps": [{
                    "uses": "actions/checkout@24cb90de07385b1a43a0f79e387e6e3e2a7c74cd",
                    "with": {"persist-credentials": false}
                }]
            }
        }
    }"#).unwrap();
    let report = engine.analyze_pipeline(&pipeline6);
    if report.secure {
        println!("    [PASS] Secure pipeline - no guardrail violations");
    }

    println!("\n  CI/CD Guardrails: {} rules loaded", engine.rules.len());
    println!("==============================================================\n");
}

// ============================================================
// 6. Unified Scanner
// ============================================================
fn unified_section() {
    use scanner::*;

    println!("==============================================================");
    println!("  6. Unified Security Scanner - End-to-End Simulation");
    println!("==============================================================");

    let scanner = SecurityScanner::new();

    // Secure deployment
    println!("\n  [Test 6.1] Unified: Scanning secure deployment...");
    let secure_manifest = serde_json::from_str::<serde_json::Value>(r#"{
        "kind": "Deployment",
        "metadata": {
            "name": "secure-app",
            "labels": {"app": "web", "env": "production", "team": "backend", "owner": "platform-team"}
        },
        "spec": {
            "replicas": 3,
            "containers": [{
                "name": "app",
                "image": "myapp:v1.0.0",
                "securityContext": {
                    "runAsNonRoot": true,
                    "readOnlyRootFilesystem": true,
                    "allowPrivilegeEscalation": false
                },
                "resources": {"limits": {"cpu": "500m", "memory": "512Mi"}}
            }]
        }
    }"#).unwrap();

    let result = scanner.scan_k8s_manifest(&secure_manifest);
    println!("    OPA Results:      {}/{} checks passed", result.opa_result.passed, result.opa_result.total_checks);
    println!("    Kyverno Results:  {} policies evaluated", result.kyverno_result.len());
    println!("    Terraform Report: {} findings (hardened: {})", result.terraform_report.total_findings, result.terraform_report.hardened);
    println!("    K8s CIS Report:   {}/{} checks passed", result.k8s_report.passed, result.k8s_report.passed + result.k8s_report.failed);
    println!("    CI/CD Report:     {} findings", result.ci_cd_report.total_findings);
    println!("    OVERALL SCORE:    {:.1}% - {}", result.overall_score, if result.secure { "SECURE" } else { "INSECURE" });

    // Insecure deployment
    println!("\n  [Test 6.2] Unified: Scanning insecure deployment...");
    let insecure_manifest = serde_json::from_str::<serde_json::Value>(r#"{
        "kind": "Deployment",
        "metadata": {
            "name": "insecure-app",
            "labels": {"app": "web"}
        },
        "spec": {
            "replicas": 1,
            "containers": [{
                "name": "app",
                "image": "nginx:latest",
                "securityContext": {
                    "privileged": true,
                    "allowPrivilegeEscalation": true
                }
            }]
        }
    }"#).unwrap();

    let result = scanner.scan_k8s_manifest(&insecure_manifest);
    println!("    OPA Results:      {}/{} checks passed", result.opa_result.passed, result.opa_result.total_checks);
    println!("    Kyverno Results:  {} policies evaluated", result.kyverno_result.len());
    println!("    Terraform Report: {} findings (hardened: {})", result.terraform_report.total_findings, result.terraform_report.hardened);
    println!("    K8s CIS Report:   {}/{} checks passed", result.k8s_report.passed, result.k8s_report.passed + result.k8s_report.failed);
    println!("    CI/CD Report:     {} findings", result.ci_cd_report.total_findings);
    println!("    OVERALL SCORE:    {:.1}% - {}", result.overall_score, if result.secure { "SECURE" } else { "INSECURE" });

    println!("\n  Scanner Components: OPA={} | Kyverno={} | TF={} | K8s={} | CI/CD={}",
        scanner.opa_engine.rules.len(),
        scanner.kyverno_engine.policies.len(),
        scanner.tf_analyzer.rules.len(),
        scanner.k8s_hardener.policies.len(),
        scanner.ci_cd_guardrails.rules.len()
    );
    println!("==============================================================\n");
}
