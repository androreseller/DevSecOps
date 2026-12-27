//! Kubernetes Security Hardening
//!
//! Static analysis of Kubernetes manifests to enforce security best practices.
//! Checks for CIS Kubernetes Benchmark violations.

use serde_json::Value;
use std::fs;

/// CIS Kubernetes Benchmark level
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CISLevel {
    Level1,
    Level2,
}

impl std::fmt::Display for CISLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CISLevel::Level1 => write!(f, "CIS Level 1"),
            CISLevel::Level2 => write!(f, "CIS Level 2"),
        }
    }
}

/// K8s security finding
#[derive(Debug, Clone)]
pub struct K8SFinding {
    pub cis_id: String,
    pub severity: String,
    pub cis_level: CISLevel,
    pub resource_kind: String,
    pub resource_name: String,
    pub description: String,
    pub remediation: String,
    pub category: K8sSecurityCategory,
}

/// Security categories for K8s checks
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum K8sSecurityCategory {
    PodSecurity,
    RBAC,
    NetworkPolicy,
    Secrets,
    Workload,
    ServiceAccount,
    AuditLogging,
    General,
}

impl std::fmt::Display for K8sSecurityCategory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            K8sSecurityCategory::PodSecurity => write!(f, "Pod Security"),
            K8sSecurityCategory::RBAC => write!(f, "RBAC"),
            K8sSecurityCategory::NetworkPolicy => write!(f, "Network Policy"),
            K8sSecurityCategory::Secrets => write!(f, "Secrets"),
            K8sSecurityCategory::Workload => write!(f, "Workload"),
            K8sSecurityCategory::ServiceAccount => write!(f, "Service Account"),
            K8sSecurityCategory::AuditLogging => write!(f, "Audit Logging"),
            K8sSecurityCategory::General => write!(f, "General"),
        }
    }
}

/// K8s manifest analysis report
#[derive(Debug)]
pub struct K8sReport {
    pub file_path: String,
    pub total_resources: u32,
    pub total_findings: u32,
    pub passed: u32,
    pub failed: u32,
    pub findings: Vec<K8SFinding>,
    pub compliant: bool,
}

/// Kubernetes Security Hardener
pub struct K8sHardener {
    pub policies: Vec<K8sPolicy>,
}

/// A K8s security policy check
#[derive(Debug, Clone)]
pub struct K8sPolicy {
    pub name: String,
    pub description: String,
    pub cis_level: CISLevel,
    pub severity: String,
    pub category: K8sSecurityCategory,
    pub check: fn(&Value, &str, &str) -> Option<K8SFinding>,
}

impl K8sHardener {
    pub fn new() -> Self {
        Self { policies: Vec::new() }
    }

    /// Load built-in K8s security policies (CIS Benchmark)
    pub fn load_builtin_policies(&mut self) {
        // 5.2.1 - Minimize admission of privileged containers
        self.policies.push(K8sPolicy {
            name: "no-privileged-containers".to_string(),
            description: "Minimize the admission of privileged containers".to_string(),
            cis_level: CISLevel::Level1,
            severity: "Critical".to_string(),
            category: K8sSecurityCategory::PodSecurity,
            check: |doc, _kind, _name| {
                if let Some(spec) = doc.get("spec") {
                    if let Some(containers) = spec.get("containers") {
                        if let Some(arr) = containers.as_array() {
                            for container in arr {
                                if let Some(sc) = container.get("securityContext") {
                                    if sc.get("privileged").and_then(|p| p.as_bool()) == Some(true) {
                                        return Some(K8SFinding {
                                            cis_id: "5.2.1".to_string(),
                                            severity: "Critical".to_string(),
                                            cis_level: CISLevel::Level1,
                                            resource_kind: "container".to_string(),
                                            resource_name: container.get("name")
                                                .and_then(|n| n.as_str())
                                                .unwrap_or("unknown")
                                                .to_string(),
                                            description: "Container is running as privileged".to_string(),
                                            remediation: "Set securityContext.privileged = false or remove it".to_string(),
                                            category: K8sSecurityCategory::PodSecurity,
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
                None
            },
        });

        // 5.2.2 - Minimize admission of containers with allowPrivilegeEscalation
        self.policies.push(K8sPolicy {
            name: "no-privilege-escalation".to_string(),
            description: "Minimize the admission of containers with allowPrivilegeEscalation".to_string(),
            cis_level: CISLevel::Level1,
            severity: "High".to_string(),
            category: K8sSecurityCategory::PodSecurity,
            check: |doc, _kind, _name| {
                if let Some(spec) = doc.get("spec") {
                    if let Some(containers) = spec.get("containers") {
                        if let Some(arr) = containers.as_array() {
                            for container in arr {
                                if let Some(sc) = container.get("securityContext") {
                                    if sc.get("allowPrivilegeEscalation")
                                        .and_then(|p| p.as_bool()) == Some(true) {
                                        return Some(K8SFinding {
                                            cis_id: "5.2.2".to_string(),
                                            severity: "High".to_string(),
                                            cis_level: CISLevel::Level1,
                                            resource_kind: "container".to_string(),
                                            resource_name: container.get("name")
                                                .and_then(|n| n.as_str())
                                                .unwrap_or("unknown")
                                                .to_string(),
                                            description: "Container allows privilege escalation".to_string(),
                                            remediation: "Set securityContext.allowPrivilegeEscalation = false".to_string(),
                                            category: K8sSecurityCategory::PodSecurity,
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
                None
            },
        });

        // 5.2.3 - Minimize admission of root containers
        self.policies.push(K8sPolicy {
            name: "no-root-containers".to_string(),
            description: "Minimize the admission of root containers".to_string(),
            cis_level: CISLevel::Level1,
            severity: "High".to_string(),
            category: K8sSecurityCategory::PodSecurity,
            check: |doc, _kind, _name| {
                if let Some(spec) = doc.get("spec") {
                    if let Some(containers) = spec.get("containers") {
                        if let Some(arr) = containers.as_array() {
                            for container in arr {
                                if let Some(sc) = container.get("securityContext") {
                                    if sc.get("runAsNonRoot").and_then(|r| r.as_bool()) == Some(false) {
                                        return Some(K8SFinding {
                                            cis_id: "5.2.3".to_string(),
                                            severity: "High".to_string(),
                                            cis_level: CISLevel::Level1,
                                            resource_kind: "container".to_string(),
                                            resource_name: container.get("name")
                                                .and_then(|n| n.as_str())
                                                .unwrap_or("unknown")
                                                .to_string(),
                                            description: "Container may run as root".to_string(),
                                            remediation: "Set securityContext.runAsNonRoot = true".to_string(),
                                            category: K8sSecurityCategory::PodSecurity,
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
                None
            },
        });

        // 5.2.4 - Minimize containers with added capabilities
        self.policies.push(K8sPolicy {
            name: "no-added-capabilities".to_string(),
            description: "Minimize the admission of containers with added capabilities".to_string(),
            cis_level: CISLevel::Level1,
            severity: "Medium".to_string(),
            category: K8sSecurityCategory::PodSecurity,
            check: |doc, _kind, _name| {
                if let Some(spec) = doc.get("spec") {
                    if let Some(containers) = spec.get("containers") {
                        if let Some(arr) = containers.as_array() {
                            for container in arr {
                                if let Some(sec) = container.get("securityContext") {
                                    if let Some(cap) = sec.get("capabilities") {
                                        if let Some(add) = cap.get("add") {
                                            if let Some(arr) = add.as_array() {
                                                for cap_val in arr {
                                                    if cap_val.as_str() == Some("ALL") {
                                                        return Some(K8SFinding {
                                                            cis_id: "5.2.4".to_string(),
                                                            severity: "Medium".to_string(),
                                                            cis_level: CISLevel::Level1,
                                                            resource_kind: "container".to_string(),
                                                            resource_name: container.get("name")
                                                                .and_then(|n| n.as_str())
                                                                .unwrap_or("unknown")
                                                                .to_string(),
                                                            description: "Container has ALL capabilities added".to_string(),
                                                            remediation: "Remove ALL from capabilities.add".to_string(),
                                                            category: K8sSecurityCategory::PodSecurity,
                                                        });
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                None
            },
        });

        // 5.2.5 - Minimize containers with NET_RAW capability
        self.policies.push(K8sPolicy {
            name: "no-net-raw".to_string(),
            description: "Minimize the admission of containers with NET_RAW capability".to_string(),
            cis_level: CISLevel::Level1,
            severity: "Medium".to_string(),
            category: K8sSecurityCategory::PodSecurity,
            check: |doc, _kind, _name| {
                if let Some(spec) = doc.get("spec") {
                    if let Some(containers) = spec.get("containers") {
                        if let Some(arr) = containers.as_array() {
                            for container in arr {
                                if let Some(sec) = container.get("securityContext") {
                                    if let Some(cap) = sec.get("capabilities") {
                                        if let Some(add) = cap.get("add") {
                                            if let Some(arr) = add.as_array() {
                                                for cap_val in arr {
                                                    if cap_val.as_str() == Some("NET_RAW") {
                                                        return Some(K8SFinding {
                                                            cis_id: "5.2.5".to_string(),
                                                            severity: "Medium".to_string(),
                                                            cis_level: CISLevel::Level1,
                                                            resource_kind: "container".to_string(),
                                                            resource_name: container.get("name")
                                                                .and_then(|n| n.as_str())
                                                                .unwrap_or("unknown")
                                                                .to_string(),
                                                            description: "Container has NET_RAW capability".to_string(),
                                                            remediation: "Remove NET_RAW from capabilities.add".to_string(),
                                                            category: K8sSecurityCategory::PodSecurity,
                                                        });
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                None
            },
        });

        // 5.2.6 - Minimize containers with hostNetwork
        self.policies.push(K8sPolicy {
            name: "no-host-network".to_string(),
            description: "Minimize admission of pods with hostNetwork".to_string(),
            cis_level: CISLevel::Level1,
            severity: "High".to_string(),
            category: K8sSecurityCategory::PodSecurity,
            check: |doc, _kind, _name| {
                if let Some(spec) = doc.get("spec") {
                    if let Some(host_net) = spec.get("hostNetwork") {
                        if host_net.as_bool() == Some(true) {
                            return Some(K8SFinding {
                                cis_id: "5.2.6".to_string(),
                                severity: "High".to_string(),
                                cis_level: CISLevel::Level1,
                                resource_kind: "pod".to_string(),
                                resource_name: doc.get("metadata")
                                    .and_then(|m| m.get("name"))
                                    .and_then(|n| n.as_str())
                                    .unwrap_or("unknown")
                                    .to_string(),
                                description: "Pod uses hostNetwork".to_string(),
                                remediation: "Remove hostNetwork: true from pod spec".to_string(),
                                category: K8sSecurityCategory::PodSecurity,
                            });
                        }
                    }
                }
                None
            },
        });

        // 5.2.7 - Minimize containers with hostPID
        self.policies.push(K8sPolicy {
            name: "no-host-pid".to_string(),
            description: "Minimize admission of pods with hostPID".to_string(),
            cis_level: CISLevel::Level1,
            severity: "High".to_string(),
            category: K8sSecurityCategory::PodSecurity,
            check: |doc, _kind, _name| {
                if let Some(spec) = doc.get("spec") {
                    if let Some(host_pid) = spec.get("hostPID") {
                        if host_pid.as_bool() == Some(true) {
                            return Some(K8SFinding {
                                cis_id: "5.2.7".to_string(),
                                severity: "High".to_string(),
                                cis_level: CISLevel::Level1,
                                resource_kind: "pod".to_string(),
                                resource_name: doc.get("metadata")
                                    .and_then(|m| m.get("name"))
                                    .and_then(|n| n.as_str())
                                    .unwrap_or("unknown")
                                    .to_string(),
                                description: "Pod uses hostPID".to_string(),
                                remediation: "Remove hostPID: true from pod spec".to_string(),
                                category: K8sSecurityCategory::PodSecurity,
                            });
                        }
                    }
                }
                None
            },
        });

        // 5.2.8 - Minimize containers with hostIPC
        self.policies.push(K8sPolicy {
            name: "no-host-ipc".to_string(),
            description: "Minimize admission of pods with hostIPC".to_string(),
            cis_level: CISLevel::Level1,
            severity: "High".to_string(),
            category: K8sSecurityCategory::PodSecurity,
            check: |doc, _kind, _name| {
                if let Some(spec) = doc.get("spec") {
                    if let Some(host_ipc) = spec.get("hostIPC") {
                        if host_ipc.as_bool() == Some(true) {
                            return Some(K8SFinding {
                                cis_id: "5.2.8".to_string(),
                                severity: "High".to_string(),
                                cis_level: CISLevel::Level1,
                                resource_kind: "pod".to_string(),
                                resource_name: doc.get("metadata")
                                    .and_then(|m| m.get("name"))
                                    .and_then(|n| n.as_str())
                                    .unwrap_or("unknown")
                                    .to_string(),
                                description: "Pod uses hostIPC".to_string(),
                                remediation: "Remove hostIPC: true from pod spec".to_string(),
                                category: K8sSecurityCategory::PodSecurity,
                            });
                        }
                    }
                }
                None
            },
        });

        // 5.7.1 - Prefer using secrets as files over env vars
        self.policies.push(K8sPolicy {
            name: "secrets-as-env-vars".to_string(),
            description: "Prefer using secrets as files over environment variables".to_string(),
            cis_level: CISLevel::Level1,
            severity: "Medium".to_string(),
            category: K8sSecurityCategory::Secrets,
            check: |doc, _kind, _name| {
                if let Some(spec) = doc.get("spec") {
                    if let Some(containers) = spec.get("containers") {
                        if let Some(arr) = containers.as_array() {
                            for container in arr {
                                if let Some(env) = container.get("env") {
                                    if let Some(env_arr) = env.as_array() {
                                        for env_var in env_arr {
                                            if env_var.get("valueFrom").and_then(|vf| vf.get("secretKeyRef")).is_some() {
                                                return Some(K8SFinding {
                                                    cis_id: "5.7.1".to_string(),
                                                    severity: "Medium".to_string(),
                                                    cis_level: CISLevel::Level1,
                                                    resource_kind: "container".to_string(),
                                                    resource_name: container.get("name")
                                                        .and_then(|n| n.as_str())
                                                        .unwrap_or("unknown")
                                                        .to_string(),
                                                    description: "Secret exposed as environment variable".to_string(),
                                                    remediation: "Use secret volumes instead of env vars for sensitive data".to_string(),
                                                    category: K8sSecurityCategory::Secrets,
                                                });
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                None
            },
        });

        // 5.7.2 - Prefer using ServiceAccounts
        self.policies.push(K8sPolicy {
            name: "no-default-sa".to_string(),
            description: "Minimize the auto-mounting of ServiceAccount tokens".to_string(),
            cis_level: CISLevel::Level1,
            severity: "Medium".to_string(),
            category: K8sSecurityCategory::ServiceAccount,
            check: |doc, _kind, _name| {
                if let Some(spec) = doc.get("spec") {
                    if let Some(auto) = spec.get("automountServiceAccountToken") {
                        if auto.as_bool() == Some(true) {
                            return Some(K8SFinding {
                                cis_id: "5.7.2".to_string(),
                                severity: "Medium".to_string(),
                                cis_level: CISLevel::Level1,
                                resource_kind: "pod".to_string(),
                                resource_name: doc.get("metadata")
                                    .and_then(|m| m.get("name"))
                                    .and_then(|n| n.as_str())
                                    .unwrap_or("unknown")
                                    .to_string(),
                                description: "Pod auto-mounts ServiceAccount token".to_string(),
                                remediation: "Set automountServiceAccountToken = false".to_string(),
                                category: K8sSecurityCategory::ServiceAccount,
                            });
                        }
                    }
                }
                None
            },
        });
    }

    /// Analyze a Kubernetes manifest (YAML/JSON)
    pub fn analyze_manifest(&self, content: &str) -> K8sReport {
        let mut findings = Vec::new();
        let mut total_resources = 0u32;

        // Parse YAML/JSON - try JSON first, then YAML
        let mut docs: Vec<Value> = Vec::new();
        if content.contains("kind:") {
            // Parse YAML-style content
            let parts: Vec<&str> = content.split("---").collect();
            for part in parts {
                let part = part.trim();
                if part.is_empty() || part == "." { continue; }
                if let Ok(json) = serde_json::from_str(part) {
                    docs.push(json);
                } else {
                    // Try to extract kind and name for basic checks
                    let kind = extract_field(part, "kind");
                    let name = extract_field(part, "name");
                    if kind.is_some() || name.is_some() {
                        // Create a minimal JSON for analysis
                        let mut map = serde_json::Map::new();
                        if let Some(k) = kind { map.insert("kind".to_string(), Value::String(k)); }
                        if let Some(n) = name {
                            let mut meta = serde_json::Map::new();
                            meta.insert("name".to_string(), Value::String(n));
                            map.insert("metadata".to_string(), Value::Object(meta));
                        }
                        docs.push(Value::Object(map));
                    }
                }
            }
        } else if let Ok(doc) = serde_json::from_str::<Value>(content) {
            docs.push(doc);
        }

        let mut passed = 0u32;
        let mut failed = 0u32;

        for doc in &docs {
            if doc.get("kind").is_some() {
                total_resources += 1;
            }
            let kind = doc.get("kind")
                .and_then(|k| k.as_str())
                .unwrap_or("")
                .to_string();
            let name = doc.get("metadata")
                .and_then(|m| m.get("name"))
                .and_then(|n| n.as_str())
                .unwrap_or("unknown")
                .to_string();

            for policy in &self.policies {
                let should_check = should_check_kind(&kind);
                if !should_check { continue; }

                let total_checks_before = findings.len();
                if let Some(finding) = (policy.check)(doc, &kind, &name) {
                    findings.push(finding);
                }
                let checks = findings.len() - total_checks_before;
                if checks == 0 {
                    passed += 1;
                } else {
                    failed += 1;
                }
            }
        }

        K8sReport {
            file_path: "<manifest>".to_string(),
            total_resources,
            total_findings: failed,
            passed,
            failed,
            findings,
            compliant: failed == 0,
        }
    }

    /// Analyze from file path
    pub fn analyze_file(&self, file_path: &str) -> K8sReport {
        let content = match fs::read_to_string(file_path) {
            Ok(c) => c,
            Err(_) => return K8sReport {
                file_path: file_path.to_string(),
                total_resources: 0, total_findings: 0,
                passed: 0, failed: 0,
                findings: Vec::new(), compliant: true,
            },
        };
        let mut report = self.analyze_manifest(&content);
        report.file_path = file_path.to_string();
        report
    }
}

impl Default for K8sHardener {
    fn default() -> Self {
        Self::new()
    }
}

fn should_check_kind(kind: &str) -> bool {
    matches!(kind, "Pod" | "Deployment" | "StatefulSet" | "DaemonSet" | "ReplicaSet" | "Job" | "CronJob")
}

fn extract_field(content: &str, field: &str) -> Option<String> {
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with(&format!("{}:", field)) || trimmed.starts_with(&format!("{}: ", field)) {
            let value = trimmed.split_once(':').and_then(|(_, v)| v.trim().trim_matches('"').trim_matches('\'').strip_prefix(" ")).map(|s| s.to_string());
            return value;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_json(s: &str) -> Value {
        serde_json::from_str(s).unwrap()
    }

    #[test]
    fn test_hardener_initialization() {
        let hardener = K8sHardener::new();
        assert_eq!(hardener.policies.len(), 0);
    }

    #[test]
    fn test_load_builtin_policies() {
        let mut hardener = K8sHardener::new();
        hardener.load_builtin_policies();
        assert!(hardener.policies.len() > 0, "Should have builtin policies");
    }

    #[test]
    fn test_privileged_container_detected() {
        let mut hardener = K8sHardener::new();
        hardener.load_builtin_policies();

        let pod = parse_json(r#"{
            "kind": "Pod",
            "metadata": {"name": "bad-pod"},
            "spec": {
                "containers": [{
                    "name": "app",
                    "image": "nginx",
                    "securityContext": {"privileged": true}
                }]
            }
        }"#);

        let report = hardener.analyze_manifest(&serde_json::to_string(&pod).unwrap());
        let priv_findings: Vec<_> = report.findings.iter()
            .filter(|f| f.cis_id == "5.2.1")
            .collect();
        assert!(!priv_findings.is_empty(), "Should detect privileged container");
    }

    #[test]
    fn test_secure_pod_passes() {
        let mut hardener = K8sHardener::new();
        hardener.load_builtin_policies();

        let pod = parse_json(r#"{
            "kind": "Pod",
            "metadata": {"name": "secure-pod"},
            "spec": {
                "containers": [{
                    "name": "app",
                    "image": "myapp:v1",
                    "securityContext": {
                        "runAsNonRoot": true,
                        "readOnlyRootFilesystem": true,
                        "allowPrivilegeEscalation": false
                    }
                }]
            }
        }"#);

        let report = hardener.analyze_manifest(&serde_json::to_string(&pod).unwrap());
        assert_eq!(report.failed, 0, "Secure pod should have no failures");
    }

    #[test]
    fn test_host_network_detected() {
        let mut hardener = K8sHardener::new();
        hardener.load_builtin_policies();

        let pod = parse_json(r#"{
            "kind": "Pod",
            "metadata": {"name": "host-net-pod"},
            "spec": {
                "hostNetwork": true,
                "containers": [{
                    "name": "app",
                    "image": "nginx",
                    "securityContext": {"runAsNonRoot": true}
                }]
            }
        }"#);

        let report = hardener.analyze_manifest(&serde_json::to_string(&pod).unwrap());
        let host_net_findings: Vec<_> = report.findings.iter()
            .filter(|f| f.cis_id == "5.2.6")
            .collect();
        assert!(!host_net_findings.is_empty(), "Should detect hostNetwork");
    }

    #[test]
    fn test_net_raw_cap_detected() {
        let mut hardener = K8sHardener::new();
        hardener.load_builtin_policies();

        let pod = parse_json(r#"{
            "kind": "Pod",
            "metadata": {"name": "net-raw-pod"},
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
        }"#);

        let report = hardener.analyze_manifest(&serde_json::to_string(&pod).unwrap());
        let net_raw_findings: Vec<_> = report.findings.iter()
            .filter(|f| f.cis_id == "5.2.5")
            .collect();
        assert!(!net_raw_findings.is_empty(), "Should detect NET_RAW");
    }

    #[test]
    fn test_root_container_detected() {
        let mut hardener = K8sHardener::new();
        hardener.load_builtin_policies();

        let pod = parse_json(r#"{
            "kind": "Pod",
            "metadata": {"name": "root-pod"},
            "spec": {
                "containers": [{
                    "name": "app",
                    "image": "nginx",
                    "securityContext": {"runAsNonRoot": false}
                }]
            }
        }"#);

        let report = hardener.analyze_manifest(&serde_json::to_string(&pod).unwrap());
        let root_findings: Vec<_> = report.findings.iter()
            .filter(|f| f.cis_id == "5.2.3")
            .collect();
        assert!(!root_findings.is_empty(), "Should detect root container");
    }

    #[test]
    fn test_capabilities_all_detected() {
        let mut hardener = K8sHardener::new();
        hardener.load_builtin_policies();

        let pod = parse_json(r#"{
            "kind": "Pod",
            "metadata": {"name": "all-cap-pod"},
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
        }"#);

        let report = hardener.analyze_manifest(&serde_json::to_string(&pod).unwrap());
        let cap_findings: Vec<_> = report.findings.iter()
            .filter(|f| f.cis_id == "5.2.4")
            .collect();
        assert!(!cap_findings.is_empty(), "Should detect ALL capabilities");
    }

    #[test]
    fn test_service_secret_env_var() {
        let mut hardener = K8sHardener::new();
        hardener.load_builtin_policies();

        let pod = parse_json(r#"{
            "kind": "Pod",
            "metadata": {"name": "secret-env-pod"},
            "spec": {
                "automountServiceAccountToken": false,
                "containers": [{
                    "name": "app",
                    "image": "nginx",
                    "securityContext": {"runAsNonRoot": true},
                    "env": [{
                        "name": "DB_PASSWORD",
                        "valueFrom": {"secretKeyRef": {"name": "db-secret", "key": "password"}}
                    }]
                }]
            }
        }"#);

        let report = hardener.analyze_manifest(&serde_json::to_string(&pod).unwrap());
        let secret_findings: Vec<_> = report.findings.iter()
            .filter(|f| f.cis_id == "5.7.1")
            .collect();
        assert!(!secret_findings.is_empty(), "Should detect secret as env var");
    }

    #[test]
    fn test_auto_mount_sa_token() {
        let mut hardener = K8sHardener::new();
        hardener.load_builtin_policies();

        let pod = parse_json(r#"{
            "kind": "Pod",
            "metadata": {"name": "sa-mount-pod"},
            "spec": {
                "automountServiceAccountToken": true,
                "containers": [{
                    "name": "app",
                    "image": "nginx",
                    "securityContext": {"runAsNonRoot": true}
                }]
            }
        }"#);

        let report = hardener.analyze_manifest(&serde_json::to_string(&pod).unwrap());
        let sa_findings: Vec<_> = report.findings.iter()
            .filter(|f| f.cis_id == "5.7.2")
            .collect();
        assert!(!sa_findings.is_empty(), "Should detect auto-mount of SA token");
    }

    #[test]
    fn test_service_not_checked() {
        let mut hardener = K8sHardener::new();
        hardener.load_builtin_policies();

        let svc = parse_json(r#"{
            "kind": "Service",
            "metadata": {"name": "web-service"},
            "spec": {"type": "ClusterIP", "ports": [{"port": 80}]}
        }"#);

        let report = hardener.analyze_manifest(&serde_json::to_string(&svc).unwrap());
        // Service should not trigger any pod security policy checks
        assert_eq!(report.failed, 0, "Service kind should not be checked for pod security");
    }
}
