//! Kyverno Policy Engine
//!
//! Implements Kyverno-style policy evaluation for Kubernetes resources.
//! Kyverno policies use YAML-based rules for mutate, validate, and generate.

use serde_json::Value;

/// Kyverno policy rule types
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KyvernoRuleType {
    Validate,
    Mutate,
    Generate,
}

/// Kyverno policy match/exclude
#[derive(Debug, Clone)]
pub struct KyvernoMatch {
    pub kinds: Vec<String>,
    pub namespaces: Vec<String>,
    pub resources: Vec<String>,
}

/// Kyverno validation rule
#[derive(Debug, Clone)]
pub struct KyvernoValidationRule {
    pub name: String,
    pub message: String,
    pub rule_type: KyvernoRuleType,
    pub severity: String,
    pub apply_rules: Vec<String>,
    pub pattern: Value,
    pub deny_condition: Value,
}

/// A Kyverno ClusterPolicy
#[derive(Debug, Clone)]
pub struct KyvernoPolicy {
    pub name: String,
    pub description: String,
    pub rules: Vec<KyvernoValidationRule>,
}

/// Result of Kyverno policy evaluation
#[derive(Debug)]
pub struct KyvernoResult {
    pub policy_name: String,
    pub rule_name: String,
    pub pass: bool,
    pub message: String,
}

/// Kyverno Policy Engine
pub struct KyvernoEngine {
    pub policies: Vec<KyvernoPolicy>,
}

impl KyvernoEngine {
    pub fn new() -> Self {
        Self { policies: Vec::new() }
    }

    /// Evaluate a Kubernetes resource against all Kyverno policies
    pub fn evaluate(&self, resource: &Value) -> Vec<KyvernoResult> {
        let mut results = Vec::new();

        for policy in &self.policies {
            for rule in &policy.rules {
                let result = self.eval_rule(resource, rule, &policy.name);
                results.push(result);
            }
        }

        results
    }

    /// Evaluate a single Kyverno rule
    fn eval_rule(&self, resource: &Value, rule: &KyvernoValidationRule, policy_name: &str) -> KyvernoResult {
        let resource_kind = resource.get("kind")
            .and_then(|k| k.as_str())
            .unwrap_or("")
            .to_string();

        // Match resource kind
        if !rule.apply_rules.contains(&resource_kind) {
            return KyvernoResult {
                policy_name: format!("skip-{}-not-matched", rule.name),
                rule_name: rule.name.clone(),
                pass: true,
                message: format!("Resource {} not matched by rule {}", resource_kind, rule.name),
            };
        }

        // Validate privileged: disallow privileged containers
        if rule.name.contains("privileged") {
            return self.check_no_privileged(resource, rule);
        }

        // Validate security context
        if rule.name.contains("security-context") {
            return self.check_security_context(resource, rule);
        }

        // Validate image tag
        if rule.name.contains("image-tag") {
            return self.check_image_tag(resource, rule);
        }

        // Validate resource limits
        if rule.name.contains("resource-limits") {
            return self.check_resource_limits(resource, rule);
        }

        KyvernoResult {
            policy_name: policy_name.to_string(),
            rule_name: rule.name.clone(),
            pass: true,
            message: "No policy violation found".to_string(),
        }
    }

    fn check_no_privileged(&self, resource: &Value, rule: &KyvernoValidationRule) -> KyvernoResult {
        if let Some(spec) = resource.get("spec") {
            if let Some(containers) = spec.get("containers") {
                if let Some(arr) = containers.as_array() {
                    for container in arr {
                        if let Some(sec) = container.get("securityContext") {
                            if let Some(privileged) = sec.get("privileged") {
                                if privileged.as_bool() == Some(true) {
                                    return KyvernoResult {
                                        policy_name: "disallow-privileged".to_string(),
                                        rule_name: rule.name.clone(),
                                        pass: false,
                                        message: "Privileged containers are not allowed".to_string(),
                                    };
                                }
                            }
                        }
                    }
                }
            }
        }
        KyvernoResult {
            policy_name: "disallow-privileged".to_string(),
            rule_name: rule.name.clone(),
            pass: true,
            message: "No privileged containers found".to_string(),
        }
    }

    fn check_security_context(&self, resource: &Value, rule: &KyvernoValidationRule) -> KyvernoResult {
        if let Some(spec) = resource.get("spec") {
            if let Some(containers) = spec.get("containers") {
                if let Some(arr) = containers.as_array() {
                    for container in arr {
                        if container.get("securityContext").is_none() {
                            return KyvernoResult {
                                policy_name: "require-security-context".to_string(),
                                rule_name: rule.name.clone(),
                                pass: false,
                                message: "securityContext is required for all containers".to_string(),
                            };
                        }
                        if let Some(sec) = container.get("securityContext") {
                            if sec.get("runAsNonRoot").is_none() {
                                return KyvernoResult {
                                    policy_name: "require-security-context".to_string(),
                                    rule_name: rule.name.clone(),
                                    pass: false,
                                    message: "runAsNonRoot must be set in securityContext".to_string(),
                                };
                            }
                        }
                    }
                }
            }
        }
        KyvernoResult {
            policy_name: "require-security-context".to_string(),
            rule_name: rule.name.clone(),
            pass: true,
            message: "All containers have proper securityContext".to_string(),
        }
    }

    fn check_image_tag(&self, resource: &Value, rule: &KyvernoValidationRule) -> KyvernoResult {
        if let Some(spec) = resource.get("spec") {
            if let Some(containers) = spec.get("containers") {
                if let Some(arr) = containers.as_array() {
                    for container in arr {
                        if let Some(image) = container.get("image").and_then(|i| i.as_str()) {
                            if image.ends_with(":latest") || !image.contains(':') {
                                return KyvernoResult {
                                    policy_name: "require-image-tag".to_string(),
                                    rule_name: rule.name.clone(),
                                    pass: false,
                                    message: format!("Image '{}' must use a specific tag, not 'latest'", image),
                                };
                            }
                        }
                    }
                }
            }
        }
        KyvernoResult {
            policy_name: "require-image-tag".to_string(),
            rule_name: rule.name.clone(),
            pass: true,
            message: "All images use specific tags".to_string(),
        }
    }

    fn check_resource_limits(&self, resource: &Value, rule: &KyvernoValidationRule) -> KyvernoResult {
        if let Some(spec) = resource.get("spec") {
            if let Some(containers) = spec.get("containers") {
                if let Some(arr) = containers.as_array() {
                    for container in arr {
                        let has_limits = container
                            .get("resources")
                            .and_then(|r| r.get("limits"))
                            .is_some();
                        if !has_limits {
                            return KyvernoResult {
                                policy_name: "require-resource-limits".to_string(),
                                rule_name: rule.name.clone(),
                                pass: false,
                                message: "Resource limits (cpu, memory) are required".to_string(),
                            };
                        }
                    }
                }
            }
        }
        KyvernoResult {
            policy_name: "require-resource-limits".to_string(),
            rule_name: rule.name.clone(),
            pass: true,
            message: "All containers have resource limits".to_string(),
        }
    }

    /// Load built-in Kyverno policies
    pub fn load_builtin_policies(&mut self) {
        // Policy 1: Disallow Privileged Containers
        self.policies.push(KyvernoPolicy {
            name: "disallow-privileged".to_string(),
            description: "Disallow privileged containers in any workload".to_string(),
            rules: vec![KyvernoValidationRule {
                name: "deny-privileged-containers".to_string(),
                message: "Privileged containers are not allowed".to_string(),
                rule_type: KyvernoRuleType::Validate,
                severity: "critical".to_string(),
                apply_rules: vec!["Pod".to_string(), "Deployment".to_string(), "DaemonSet".to_string(), "StatefulSet".to_string()],
                pattern: Value::Null,
                deny_condition: Value::Bool(true),
            }],
        });

        // Policy 2: Require security context
        self.policies.push(KyvernoPolicy {
            name: "require-security-context".to_string(),
            description: "Require securityContext with runAsNonRoot on all containers".to_string(),
            rules: vec![KyvernoValidationRule {
                name: "require-security-context".to_string(),
                message: "securityContext with runAsNonRoot is required".to_string(),
                rule_type: KyvernoRuleType::Validate,
                severity: "high".to_string(),
                apply_rules: vec!["Pod".to_string(), "Deployment".to_string(), "DaemonSet".to_string(), "StatefulSet".to_string()],
                pattern: Value::Null,
                deny_condition: Value::Bool(true),
            }],
        });

        // Policy 3: Require image tag
        self.policies.push(KyvernoPolicy {
            name: "require-image-tag".to_string(),
            description: "Require all containers to use specific image tags (no 'latest')".to_string(),
            rules: vec![KyvernoValidationRule {
                name: "require-image-tag".to_string(),
                message: "Image must use a specific tag, not 'latest'".to_string(),
                rule_type: KyvernoRuleType::Validate,
                severity: "medium".to_string(),
                apply_rules: vec!["Pod".to_string(), "Deployment".to_string(), "DaemonSet".to_string(), "StatefulSet".to_string()],
                pattern: Value::Null,
                deny_condition: Value::Bool(true),
            }],
        });

        // Policy 4: Require resource limits
        self.policies.push(KyvernoPolicy {
            name: "require-resource-limits".to_string(),
            description: "Require CPU and memory resource limits on all containers".to_string(),
            rules: vec![KyvernoValidationRule {
                name: "require-resource-limits".to_string(),
                message: "Resource limits (cpu, memory) are required".to_string(),
                rule_type: KyvernoRuleType::Validate,
                severity: "medium".to_string(),
                apply_rules: vec!["Pod".to_string(), "Deployment".to_string(), "DaemonSet".to_string(), "StatefulSet".to_string()],
                pattern: Value::Null,
                deny_condition: Value::Bool(true),
            }],
        });
    }
}

impl Default for KyvernoEngine {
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
    fn test_privileged_container_rejected() {
        let mut engine = KyvernoEngine::new();
        engine.load_builtin_policies();

        let pod = parse_json(r#"{
            "kind": "Pod",
            "metadata": {"name": "bad-pod"},
            "spec": {
                "containers": [{
                    "name": "test",
                    "image": "nginx:1.21",
                    "securityContext": {"privileged": true, "runAsNonRoot": true}
                }]
            }
        }"#);

        let results = engine.evaluate(&pod);
        let priv_results: Vec<_> = results.iter()
            .filter(|r| r.policy_name == "disallow-privileged")
            .collect();
        assert!(!priv_results.is_empty());
        assert!(!priv_results[0].pass, "Privileged container should be rejected");
    }

    #[test]
    fn test_secure_pod_passes_all() {
        let mut engine = KyvernoEngine::new();
        engine.load_builtin_policies();

        let pod = parse_json(r#"{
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
                    "resources": {
                        "limits": {"cpu": "100m", "memory": "128Mi"},
                        "requests": {"cpu": "50m", "memory": "64Mi"}
                    }
                }]
            }
        }"#);

        let results = engine.evaluate(&pod);
        for r in &results {
            if r.policy_name != "skip-pod-not-matched" {
                assert!(r.pass, "Secure pod should pass {}: {}", r.policy_name, r.message);
            }
        }
    }

    #[test]
    fn test_missing_security_context() {
        let mut engine = KyvernoEngine::new();
        engine.load_builtin_policies();

        let pod = parse_json(r#"{
            "kind": "Pod",
            "metadata": {"name": "no-scontext"},
            "spec": {
                "containers": [{
                    "name": "app",
                    "image": "nginx:1.21"
                }]
            }
        }"#);

        let results = engine.evaluate(&pod);
        let sc_results: Vec<_> = results.iter()
            .filter(|r| r.policy_name == "require-security-context")
            .collect();
        assert!(!sc_results.is_empty());
        assert!(!sc_results[0].pass, "Missing securityContext should be rejected");
    }

    #[test]
    fn test_latest_image_tag_rejected() {
        let mut engine = KyvernoEngine::new();
        engine.load_builtin_policies();

        let pod = parse_json(r#"{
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
        }"#);

        let results = engine.evaluate(&pod);
        let tag_results: Vec<_> = results.iter()
            .filter(|r| r.policy_name == "require-image-tag")
            .collect();
        assert!(!tag_results.is_empty());
        assert!(!tag_results[0].pass, "latest image tag should be rejected");
    }

    #[test]
    fn test_missing_resource_limits() {
        let mut engine = KyvernoEngine::new();
        engine.load_builtin_policies();

        let pod = parse_json(r#"{
            "kind": "Pod",
            "metadata": {"name": "no-limits"},
            "spec": {
                "containers": [{
                    "name": "app",
                    "image": "nginx:1.21",
                    "securityContext": {"runAsNonRoot": true}
                }]
            }
        }"#);

        let results = engine.evaluate(&pod);
        let limit_results: Vec<_> = results.iter()
            .filter(|r| r.policy_name == "require-resource-limits")
            .collect();
        assert!(!limit_results.is_empty());
        assert!(!limit_results[0].pass, "Missing resource limits should be rejected");
    }

    #[test]
    fn test_non_matching_kind_skipped() {
        let mut engine = KyvernoEngine::new();
        engine.load_builtin_policies();

        let svc = parse_json(r#"{
            "kind": "Service",
            "metadata": {"name": "web-service"},
            "spec": {"type": "ClusterIP", "ports": [{"port": 80}]}
        }"#);

        let results = engine.evaluate(&svc);
        // Service should skip all Kyverno workload rules
        for r in &results {
            assert!(r.pass || r.policy_name.contains("not-matched"),
                "Service should not trigger workload policies");
        }
    }
}
