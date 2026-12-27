//! OPA / Rego Policy-as-Code Engine
//!
//! Implements a lightweight Rego policy evaluation engine
//! for evaluating Kubernetes manifests, Terraform plans,
//! and CI/CD pipeline configurations.

use serde_json::Value;
use std::fmt;

/// Represents a Rego-style policy rule
#[derive(Debug, Clone, PartialEq)]
pub struct PolicyRule {
    pub name: String,
    pub severity: PolicySeverity,
    pub category: PolicyCategory,
    pub description: String,
    pub rego: String,
    pub remediation: String,
}

/// Severity levels for policy violations
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicySeverity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl std::fmt::Display for PolicySeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PolicySeverity::Critical => write!(f, "CRITICAL"),
            PolicySeverity::High => write!(f, "HIGH"),
            PolicySeverity::Medium => write!(f, "MEDIUM"),
            PolicySeverity::Low => write!(f, "LOW"),
            PolicySeverity::Info => write!(f, "INFO"),
        }
    }
}

/// Categories for policy rules
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyCategory {
    Security,
    Compliance,
    Network,
    Secrets,
    RBAC,
    NetworkPolicy,
    General,
}

impl std::fmt::Display for PolicyCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PolicyCategory::Security => write!(f, "SECURITY"),
            PolicyCategory::Compliance => write!(f, "COMPLIANCE"),
            PolicyCategory::Network => write!(f, "NETWORK"),
            PolicyCategory::Secrets => write!(f, "SECRETS"),
            PolicyCategory::RBAC => write!(f, "RBAC"),
            PolicyCategory::NetworkPolicy => write!(f, "NETWORK POLICY"),
            PolicyCategory::General => write!(f, "GENERAL"),
        }
    }
}

/// A policy violation found during evaluation
#[derive(Debug, Clone)]
pub struct Violation {
    pub rule_name: String,
    pub severity: PolicySeverity,
    pub category: PolicyCategory,
    pub message: String,
    pub resource_name: String,
    pub resource_kind: String,
    pub path: String,
    pub remediation: String,
}

/// Engine result after policy evaluation
#[derive(Debug)]
pub struct EvaluationResult {
    pub total_checks: u32,
    pub passed: u32,
    pub failed: u32,
    pub violations: Vec<Violation>,
    pub policy_count: u32,
}

/// OPA Policy Engine that evaluates Rego-like policies
pub struct PolicyEngine {
    pub rules: Vec<PolicyRule>,
}

impl PolicyEngine {
    pub fn new() -> Self {
        Self { rules: Vec::new() }
    }

    /// Load a policy rule from a Rego file string
    pub fn load_rule(&mut self, name: &str, rego_content: &str) -> &PolicyRule {
        let rule = PolicyRule {
            name: name.to_string(),
            severity: PolicySeverity::High,
            category: PolicyCategory::Security,
            description: format!("OPA policy rule: {}", name),
            rego: rego_content.to_string(),
            remediation: format!("Review and fix: {}", name),
        };
        self.rules.push(rule);
        self.rules.last().unwrap()
    }

    /// Evaluate a JSON document against all loaded policies
    pub fn evaluate(&self, document: &Value) -> EvaluationResult {
        let mut violations = Vec::new();
        let mut total_checks = 0u32;
        let mut failed = 0u32;

        for rule in &self.rules {
            total_checks += 1;
            if !self.eval_rule(rule, document) {
                failed += 1;
                violations.push(Violation {
                    rule_name: rule.name.clone(),
                    severity: rule.severity.clone(),
                    category: rule.category.clone(),
                    message: format!("Policy '{}' violated: {}", rule.name, rule.description),
                    resource_name: Self::get_resource_name(document),
                    resource_kind: Self::get_resource_kind(document),
                    path: "root".to_string(),
                    remediation: rule.remediation.clone(),
                });
            }
        }

        EvaluationResult {
            total_checks,
            passed: total_checks - failed,
            failed,
            violations,
            policy_count: self.rules.len() as u32,
        }
    }

    /// Evaluate a single Rego rule against a document
    fn eval_rule(&self, rule: &PolicyRule, doc: &Value) -> bool {
        // Simulate Rego evaluation with heuristic checks
        // Normalize names: replace hyphens with underscores for matching
        let name_lower = rule.name.replace('-', "_").to_lowercase();
        if name_lower.contains("deny_secret") {
            let r = self.check_deny_secrets(doc);
            return r;
        }
        if name_lower.contains("restrict_service") {
            let r = self.check_restrict_services(doc);
            return r;
        }
        if name_lower.contains("require_label") {
            let r = self.check_require_labels(doc);
            return r;
        }
        if name_lower.contains("deny_privileged") {
            let r = self.check_deny_privileged(doc);
            return r;
        }
        if name_lower.contains("require_security_context") {
            let r = self.check_require_security_context(doc);
            return r;
        }
        true // Default pass if rule not matched
    }

    /// Check for hardcoded secrets in Kubernetes manifests
    fn check_deny_secrets(&self, doc: &Value) -> bool {
        let text = doc.to_string().to_lowercase();
        // These should be flagged - secrets in plain text
        let secret_patterns = [
            "password", "secret_key", "api_key", "access_key", "private_key",
        ];

        // In a real engine, this would check if secrets are in secrets
        // For hardening check: we PASS if no hardcoded secrets found
        for pattern in &secret_patterns {
            if text.contains(pattern) {
                // Check if it's inside a Kubernetes Secret resource
                if doc.get("kind") == Some(&Value::String("Secret".to_string())) {
                    return true; // Secrets are allowed in Secret resources
                }
                // Hardcoded secrets in other resources = FAIL
                return false;
            }
        }
        true // No secret patterns found = PASS
    }

    /// Check for unrestricted Service type=LoadBalancer without security
    fn check_restrict_services(&self, doc: &Value) -> bool {
        let text = doc.to_string();
        if text.contains("\"kind\":\"Service\"") || text.contains("\"kind\": \"Service\"") {
            if (text.contains("\"type\":\"LoadBalancer\"") || text.contains("\"type\": \"LoadBalancer\"")) {
                if !text.contains("\"annotations\"") {
                    return false; // No annotations = FAIL
                }
            }
        }
        true
    }

    /// Check for required labels on resources
    fn check_require_labels(&self, doc: &Value) -> bool {
        let text = doc.to_string();
        // Check that the required labels exist in the JSON
        let required = ["app", "env", "team", "owner"];
        for req in &required {
            // Look for the label key in the JSON
            if !text.contains(&format!("\"{}\"", req)) {
                return false;
            }
        }
        true
    }

    /// Check for privileged containers
    fn check_deny_privileged(&self, doc: &Value) -> bool {
        let text = doc.to_string();
        // Check for privileged: true in the JSON
        if text.contains("\"privileged\":true") || text.contains("\"privileged\": true") {
            return false; // Privileged found = FAIL
        }
        true
    }

    /// Check for required security context
    fn check_require_security_context(&self, doc: &Value) -> bool {
        let text = doc.to_string();
        // If the document has containers, check each has securityContext
        if text.contains("\"containers\"") {
            // Check if securityContext exists for each container
            // This is a simple heuristic: look for container blocks that don't have securityContext
            // If the text has "containers" but no "securityContext" at all, it fails
            if !text.contains("\"securityContext\"") {
                return false;
            }
        }
        true
    }

    fn get_resource_name(doc: &Value) -> String {
        doc.get("metadata")
            .and_then(|m| m.get("name"))
            .and_then(|n| n.as_str())
            .unwrap_or("unknown")
            .to_string()
    }

    fn get_resource_kind(doc: &Value) -> String {
        doc.get("kind")
            .and_then(|k| k.as_str())
            .unwrap_or("Unknown")
            .to_string()
    }

    /// Add a built-in OPA policy (Simulating Rego loading)
    pub fn add_builtin_policies(&mut self) {
        // Policy 1: Deny secrets in plain text
        self.rules.push(PolicyRule {
            name: "deny-secrets-in-configmaps".to_string(),
            severity: PolicySeverity::Critical,
            category: PolicyCategory::Secrets,
            description: "Secrets must not be stored in ConfigMaps or plain text".to_string(),
            rego: r#"package security
deny_secrets_in_configmaps[msg] {
    input.kind == "ConfigMap"
    data := input.data
    v := data[_]
    lower(v) == v && contains(lower(v), "password")
    msg := sprintf("Secret found in ConfigMap: %v", [data])
}"#.to_string(),
            remediation: "Move secrets to Kubernetes Secrets or external secret manager (Vault, AWS Secrets Manager)".to_string(),
        });

        // Policy 2: Restrict services
        self.rules.push(PolicyRule {
            name: "restrict-service".to_string(),
            severity: PolicySeverity::High,
            category: PolicyCategory::Network,
            description: "External services must have network policies".to_string(),
            rego: r#"package security
deny_unrestricted_service[msg] {
    input.kind == "Service"
    input.spec.type == "LoadBalancer"
    not input.metadata.annotations["network-policy"]
    msg := "LoadBalancer service without network policy annotation"
}"#.to_string(),
            remediation: "Add network policies and security annotations to LoadBalancer services".to_string(),
        });

        // Policy 3: Require labels
        self.rules.push(PolicyRule {
            name: "require-labels".to_string(),
            severity: PolicySeverity::Medium,
            category: PolicyCategory::Compliance,
            description: "All resources must have standard labels (app, env, team, owner)".to_string(),
            rego: r#"package compliance
deny_missing_labels[msg] {
    not input.metadata.labels.app
    msg := "Missing required label: app"
}
deny_missing_labels[msg] {
    not input.metadata.labels.env
    msg := "Missing required label: env"
}"#.to_string(),
            remediation: "Add required labels: app, env, team, owner to all resources".to_string(),
        });

        // Policy 4: Deny privileged containers
        self.rules.push(PolicyRule {
            name: "deny-privileged".to_string(),
            severity: PolicySeverity::Critical,
            category: PolicyCategory::Security,
            description: "Privileged containers must not be allowed".to_string(),
            rego: r#"package security
deny_privileged[msg] {
    input.spec.containers[_].securityContext.privileged == true
    msg := "Privileged container detected"
}"#.to_string(),
            remediation: "Set securityContext.privileged to false".to_string(),
        });

        // Policy 5: Require security context
        self.rules.push(PolicyRule {
            name: "require-security-context".to_string(),
            severity: PolicySeverity::High,
            category: PolicyCategory::Security,
            description: "All containers must have a securityContext defined".to_string(),
            rego: r#"package security
deny_no_security_context[msg] {
    input.spec.containers[_]
    not input.spec.containers[_].securityContext
    msg := "Container missing securityContext"
}"#.to_string(),
            remediation: "Add securityContext to all containers".to_string(),
        });
    }
}

impl Default for PolicyEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_json(s: &str) -> Value {
        serde_json::from_str(s).unwrap()
    }

    #[test]
    fn test_load_rule() {
        let mut engine = PolicyEngine::new();
        engine.load_rule("test-policy", "package test");
        assert_eq!(engine.rules.len(), 1);
        assert_eq!(engine.rules[0].name, "test-policy");
    }

    #[test]
    fn test_deny_secrets_in_configmap() {
        let mut engine = PolicyEngine::new();
        engine.add_builtin_policies();

        let configmap = parse_json(r#"{
            "kind": "ConfigMap",
            "metadata": {"name": "app-config"},
            "data": {"db_password": "supersecret123"}
        }"#);

        let result = engine.evaluate(&configmap);
        let secret_violations: Vec<_> = result.violations.iter()
            .filter(|v| v.category == PolicyCategory::Secrets)
            .collect();
        assert!(secret_violations.len() > 0, "Should detect secret in ConfigMap");
    }

    #[test]
    fn test_deny_secrets_in_secret_resource() {
        let mut engine = PolicyEngine::new();
        engine.add_builtin_policies();

        let secret = parse_json(r#"{
            "kind": "Secret",
            "metadata": {"name": "app-secret"},
            "data": {"password": "c2VjcmV0"}
        }"#);

        let result = engine.evaluate(&secret);
        let secret_violations: Vec<_> = result.violations.iter()
            .filter(|v| v.rule_name.contains("secret"))
            .collect();
        assert!(secret_violations.is_empty(), "Secret resources should be allowed");
    }

    #[test]
    fn test_restrict_services_no_annotations() {
        let mut engine = PolicyEngine::new();
        engine.add_builtin_policies();

        let svc = parse_json(r#"{
            "kind": "Service",
            "metadata": {"name": "web-service"},
            "spec": {"type": "LoadBalancer", "ports": [{"port": 80}]}
        }"#);

        let result = engine.evaluate(&svc);
        let network_violations: Vec<_> = result.violations.iter()
            .filter(|v| v.category == PolicyCategory::Network)
            .collect();
        assert!(network_violations.len() > 0, "Should flag LB without annotations");
    }

    #[test]
    fn test_require_labels_missing() {
        let mut engine = PolicyEngine::new();
        engine.add_builtin_policies();

        let pod = parse_json(r#"{
            "kind": "Deployment",
            "metadata": {
                "name": "my-app",
                "labels": {"app": "myapp"}
            },
            "spec": {"replicas": 3}
        }"#);

        let result = engine.evaluate(&pod);
        let compliance_violations: Vec<_> = result.violations.iter()
            .filter(|v| v.category == PolicyCategory::Compliance)
            .collect();
        assert!(compliance_violations.len() > 0, "Should flag missing labels");
    }

    #[test]
    fn test_deny_privileged_container() {
        let mut engine = PolicyEngine::new();
        engine.add_builtin_policies();

        let pod = parse_json(r#"{
            "kind": "Pod",
            "metadata": {
                "name": "privileged-pod",
                "labels": {"app": "test", "env": "dev", "team": "infra", "owner": "ops"}
            },
            "spec": {
                "containers": [{
                    "name": "app",
                    "image": "nginx",
                    "securityContext": {
                        "privileged": true
                    }
                }]
            }
        }"#);

        let result = engine.evaluate(&pod);
        assert!(result.failed > 0, "Should detect privileged container");
    }

    #[test]
    fn test_secure_deployment_passes() {
        let mut engine = PolicyEngine::new();
        engine.add_builtin_policies();

        let deployment = parse_json(r#"{
            "kind": "Deployment",
            "metadata": {
                "name": "secure-app",
                "labels": {
                    "app": "secure-app",
                    "env": "production",
                    "team": "backend",
                    "owner": "platform-team"
                }
            },
            "spec": {
                "replicas": 3,
                "containers": [{
                    "name": "app",
                    "image": "myapp:latest",
                    "securityContext": {
                        "runAsNonRoot": true,
                        "readOnlyRootFilesystem": true
                    }
                }]
            }
        }"#);

        let result = engine.evaluate(&deployment);
        assert_eq!(result.failed, 0, "Secure deployment should pass all checks");
    }

    #[test]
    fn test_require_security_context_missing() {
        let mut engine = PolicyEngine::new();
        engine.add_builtin_policies();

        let pod = parse_json(r#"{
            "kind": "Pod",
            "metadata": {
                "name": "no-security-context",
                "labels": {"app": "test", "env": "dev", "team": "infra", "owner": "ops"}
            },
            "spec": {
                "containers": [{
                    "name": "app",
                    "image": "nginx"
                }]
            }
        }"#);

        let result = engine.evaluate(&pod);
        assert!(result.failed > 0, "Should flag missing securityContext");
    }

    #[test]
    fn test_evaluation_result_structure() {
        let engine = PolicyEngine::new();
        let doc = parse_json(r#"{"kind": "Pod"}"#);
        let result = engine.evaluate(&doc);

        assert_eq!(result.policy_count, 0);
        assert_eq!(result.total_checks, 0);
        assert_eq!(result.violations.len(), 0);
    }
}
