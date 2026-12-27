//! Integration Tests for DevSecOps Security Scanner
//!
//! Comprehensive end-to-end tests covering all security modules.

use serde_json::json;

fn parse_json(s: &str) -> serde_json::Value {
    serde_json::from_str(s).unwrap()
}

#[test]
fn test_full_opa_policy_evaluation() {
    use devsecops_lib::policy::*;

    let mut engine = PolicyEngine::new();
    engine.add_builtin_policies();

    // Insecure ConfigMap
    let insecure = parse_json(r#"{
        "kind": "ConfigMap",
        "metadata": {"name": "insecure-cm"},
        "data": {"db_password": "password123"}
    }"#);
    let result = engine.evaluate(&insecure);
    assert!(result.failed > 0, "Should detect secrets in ConfigMap");

    // Secure Deployment with all labels
    let secure = parse_json(r#"{
        "kind": "Deployment",
        "metadata": {
            "name": "secure-deploy",
            "labels": {"app": "web", "env": "prod", "team": "ops", "owner": "admin"}
        },
        "spec": {"replicas": 2}
    }"#);
    let result = engine.evaluate(&secure);
    assert_eq!(result.failed, 0, "Secure deployment should pass");
}

#[test]
fn test_full_kyverno_evaluation() {
    use devsecops_lib::kyverno::*;

    let mut engine = KyvernoEngine::new();
    engine.load_builtin_policies();

    let pod = parse_json(r#"{
        "kind": "Pod",
        "metadata": {"name": "test-pod"},
        "spec": {
            "containers": [{
                "name": "app",
                "image": "nginx:latest",
                "securityContext": {"privileged": true}
            }]
        }
    }"#);
    let results = engine.evaluate(&pod);
    let failures: Vec<_> = results.iter().filter(|r| !r.pass).collect();
    assert!(failures.len() > 0, "Should detect multiple policy violations");
}

#[test]
fn test_full_terraform_hardening() {
    use devsecops_lib::terraform_hardening::*;

    let mut analyzer = TFAnalyzer::new();
    analyzer.load_builtin_rules();

    let plan = json!({
        "resource_changes": [
            {
                "type": "aws_security_group",
                "name": "web_sg",
                "change": {"after": {"ingress": [{"cidr_blocks": ["0.0.0.0/0"], "from_port": 22}]}}
            },
            {
                "type": "aws_s3_bucket",
                "name": "data_bucket",
                "change": {"after": {"block_public_acls": false}}
            },
            {
                "type": "aws_db_instance",
                "name": "main_db",
                "change": {"after": {"storage_encrypted": false}}
            }
        ]
    });

    let report = analyzer.analyze_plan(&plan);
    assert!(report.total_findings >= 3, "Should detect at least 3 findings");
    assert_eq!(report.critical, 1, "Should have 1 critical finding (SSH open)");
}

#[test]
fn test_full_k8s_hardening() {
    use devsecops_lib::k8s_hardening::*;

    let mut hardener = K8sHardener::new();
    hardener.load_builtin_policies();

    let pod = parse_json(r#"{
        "kind": "Pod",
        "metadata": {"name": "hardened-pod"},
        "spec": {
            "containers": [{
                "name": "app",
                "image": "nginx",
                "securityContext": {"privileged": true, "runAsNonRoot": false}
            }]
        }
    }"#);
    let report = hardener.analyze_manifest(&serde_json::to_string(&pod).unwrap());
    assert!(report.total_findings >= 2, "Should detect privileged + root container");
    assert!(report.findings.iter().any(|f| f.cis_id == "5.2.1"));
    assert!(report.findings.iter().any(|f| f.cis_id == "5.2.3"));
}

#[test]
fn test_full_ci_cd_guardrails() {
    use devsecops_lib::ci_cd_guardrails::*;

    let mut engine = GSGuardrailEngine::new();
    engine.load_builtin_rules();

    let pipeline = json!({
        "on": ["pull_request"],
        "permissions": {"contents": "write"},
        "jobs": {
            "build": {
                "runs_on": ["self-hosted"],
                "steps": [
                    {"uses": "actions/checkout@latest", "with": {"ref": "refs/pull/123/merge"}},
                    {"run": "echo '${{ secrets.TOKEN }}'"}
                ]
            }
        }
    });

    let report = engine.analyze_pipeline(&pipeline);
    assert!(report.critical > 0, "Should detect critical security issues");
    assert!(!report.secure, "Pipeline should not be secure");
    assert!(report.total_findings >= 3, "Should detect multiple guardrail violations");
}

#[test]
fn test_unified_scanner_secure_deployment() {
    use devsecops_lib::scanner::*;

    let scanner = SecurityScanner::new();
    let manifest = parse_json(r#"{
        "kind": "Pod",
        "metadata": {
            "name": "secure-app",
            "labels": {"app": "web", "env": "prod", "team": "ops", "owner": "admin"}
        },
        "spec": {
            "automountServiceAccountToken": false,
            "containers": [{
                "name": "app",
                "image": "myapp:v1",
                "securityContext": {
                    "runAsNonRoot": true,
                    "readOnlyRootFilesystem": true,
                    "allowPrivilegeEscalation": false
                },
                "resources": {"limits": {"cpu": "100m", "memory": "128Mi"}}
            }]
        }
    }"#);

    let result = scanner.scan_k8s_manifest(&manifest);
    assert!(result.secure, "Secure deployment should pass");
    assert!(result.overall_score > 80.0, "Secure deployment should have high score");
}

#[test]
fn test_unified_scanner_insecure_deployment() {
    use devsecops_lib::scanner::*;

    let scanner = SecurityScanner::new();
    let manifest = parse_json(r#"{
        "kind": "Deployment",
        "metadata": {
            "name": "insecure-app",
            "labels": {"app": "web"}
        },
        "spec": {
            "containers": [{
                "name": "app",
                "image": "nginx:latest",
                "securityContext": {"privileged": true}
            }]
        }
    }"#);

    let result = scanner.scan_k8s_manifest(&manifest);
    assert!(!result.secure, "Insecure deployment should fail");
    assert!(result.overall_score < 90.0, "Insecure deployment should have lower score");
}

#[test]
fn test_all_engine_rules_loaded() {
    use devsecops_lib::scanner::*;

    let scanner = SecurityScanner::new();

    // Verify all engines have rules loaded
    assert!(scanner.opa_engine.rules.len() > 0, "OPA rules not loaded");
    assert!(scanner.kyverno_engine.policies.len() > 0, "Kyverno policies not loaded");
    assert!(scanner.tf_analyzer.rules.len() > 0, "TF rules not loaded");
    assert!(scanner.k8s_hardener.policies.len() > 0, "K8s policies not loaded");
    assert!(scanner.ci_cd_guardrails.rules.len() > 0, "CI/CD rules not loaded");
}

#[test]
fn test_cis_benchmark_coverage() {
    use devsecops_lib::k8s_hardening::*;

    let mut hardener = K8sHardener::new();
    hardener.load_builtin_policies();

    // Verify we cover key CIS benchmarks by checking policy names
    let policy_names: Vec<&str> = hardener.policies.iter()
        .map(|p| p.name.as_str())
        .collect();

    // Verify we cover key CIS benchmarks
    assert!(policy_names.iter().any(|&n| n.contains("privileged")), "Missing CIS 5.2.1 (privileged), names: {:?}", policy_names);
    assert!(policy_names.iter().any(|&n| n.contains("escalation")), "Missing CIS 5.2.2 (privilege escalation)");
    assert!(policy_names.iter().any(|&n| n.contains("root")), "Missing CIS 5.2.3 (root containers)");
}

#[test]
fn test_policy_severity_hierarchy() {
    use devsecops_lib::policy::*;

    let mut engine = PolicyEngine::new();
    engine.add_builtin_policies();

    let severities: Vec<String> = engine.rules.iter()
        .map(|r| format!("{:?}", r.severity))
        .collect();

    assert!(severities.iter().any(|s| s.contains("Critical")), "Should have Critical severity");
    assert!(severities.iter().any(|s| s.contains("High")), "Should have High severity");
    assert!(severities.iter().any(|s| s.contains("Medium")), "Should have Medium severity");
}
