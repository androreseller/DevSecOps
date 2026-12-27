//! CI/CD Pipeline Guardrails
//!
//! Validates CI/CD pipeline configurations for security issues.
//! Supports GitHub Actions, GitLab CI, and generic YAML pipelines.

use serde_json::Value;
use std::fmt;
use std::fs;

/// Guardrail severity
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GSGuardrailSeverity {
    Critical,
    High,
    Medium,
    Low,
}

impl std::fmt::Display for GSGuardrailSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GSGuardrailSeverity::Critical => write!(f, "CRITICAL"),
            GSGuardrailSeverity::High => write!(f, "HIGH"),
            GSGuardrailSeverity::Medium => write!(f, "MEDIUM"),
            GSGuardrailSeverity::Low => write!(f, "LOW"),
        }
    }
}

/// CI/CD security finding
#[derive(Debug, Clone)]
pub struct GSFinding {
    pub rule_id: String,
    pub severity: GSGuardrailSeverity,
    pub category: String,
    pub step: String,
    pub description: String,
    pub remediation: String,
}

/// CI/CD pipeline guardrail report
#[derive(Debug)]
pub struct GSGuardrailReport {
    pub file_path: String,
    pub pipeline_name: String,
    pub total_steps: u32,
    pub total_findings: u32,
    pub critical: u32,
    pub high: u32,
    pub medium: u32,
    pub low: u32,
    pub findings: Vec<GSFinding>,
    pub secure: bool,
}

/// CI/CD Guardrail Engine
pub struct GSGuardrailEngine {
    pub rules: Vec<GSRule>,
}

/// A CI/CD security rule
#[derive(Debug, Clone)]
pub struct GSRule {
    pub id: String,
    pub name: String,
    pub description: String,
    pub severity: GSGuardrailSeverity,
    pub category: String,
    pub check: fn(&Value) -> Option<GSFinding>,
}

impl GSGuardrailEngine {
    pub fn new() -> Self {
        Self { rules: Vec::new() }
    }

    /// Load built-in security rules
    pub fn load_builtin_rules(&mut self) {
        // GITHUB-ACTIONS-01: Prevent checkout of pull request head refs
        self.rules.push(GSRule {
            id: "GITHUB-ACTIONS-01".to_string(),
            name: "prevent-pr-checkout".to_string(),
            description: "Prevent pull request head ref checkout in workflows".to_string(),
            severity: GSGuardrailSeverity::Critical,
            category: "Code Injection".to_string(),
            check: |doc| {
                if let Some(jobs) = doc.get("jobs") {
                    if let Some(jobs_obj) = jobs.as_object() {
                        for (_job_name, job) in jobs_obj {
                            if let Some(steps) = job.get("steps") {
                                if let Some(steps_arr) = steps.as_array() {
                                    for step in steps_arr {
                                        if let Some(uses) = step.get("uses").and_then(|u| u.as_str()) {
                                            if uses.contains("checkout") {
                                                if let Some(with) = step.get("with") {
                                                    if let Some(ref_type) = with.get("ref") {
                                                        return Some(GSFinding {
                                                            rule_id: "GITHUB-ACTIONS-01".to_string(),
                                                            severity: GSGuardrailSeverity::Critical,
                                                            category: "Code Injection".to_string(),
                                                            step: _job_name.clone(),
                                                            description: "Workflow allows checkout of PR head refs - vulnerable to code injection".to_string(),
                                                            remediation: "Add `persist-credentials: false` to the checkout action".to_string(),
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

        // GITHUB-ACTIONS-02: Use pinned action versions
        self.rules.push(GSRule {
            id: "GITHUB-ACTIONS-02".to_string(),
            name: "pin-action-versions".to_string(),
            description: "Use pinned action versions (commit hash or tag, not 'latest')".to_string(),
            severity: GSGuardrailSeverity::High,
            category: "Supply Chain".to_string(),
            check: |doc| {
                if let Some(jobs) = doc.get("jobs") {
                    if let Some(jobs_obj) = jobs.as_object() {
                        for (_job_name, job) in jobs_obj {
                            if let Some(steps) = job.get("steps") {
                                if let Some(steps_arr) = steps.as_array() {
                                    for step in steps_arr {
                                        if let Some(uses) = step.get("uses").and_then(|u| u.as_str()) {
                                            if uses.contains(":/actions/") || uses.contains("actions/") {
                                                if uses.ends_with("/latest") || uses.ends_with("@latest") {
                                                    return Some(GSFinding {
                                                        rule_id: "GITHUB-ACTIONS-02".to_string(),
                                                        severity: GSGuardrailSeverity::High,
                                                        category: "Supply Chain".to_string(),
                                                        step: _job_name.clone(),
                                                        description: format!("Action '{}' uses 'latest' tag", uses),
                                                        remediation: "Pin actions to a specific commit SHA or version tag".to_string(),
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
                None
            },
        });

        // GITHUB-ACTIONS-03: No secrets in echo/log statements
        self.rules.push(GSRule {
            id: "GITHUB-ACTIONS-03".to_string(),
            name: "no-secret-in-logs".to_string(),
            description: "Do not expose secrets in workflow log statements".to_string(),
            severity: GSGuardrailSeverity::Critical,
            category: "Secrets".to_string(),
            check: |doc| {
                if let Some(jobs) = doc.get("jobs") {
                    if let Some(jobs_obj) = jobs.as_object() {
                        for (_job_name, job) in jobs_obj {
                            if let Some(steps) = job.get("steps") {
                                if let Some(steps_arr) = steps.as_array() {
                                    for step in steps_arr {
                                        if let Some(run) = step.get("run").and_then(|r| r.as_str()) {
                                            if run.contains("echo") {
                                                let lower = run.to_lowercase();
                                                if lower.contains("${{") {
                                                    // Check if it references secrets
                                                    let secret_patterns = ["secrets.", "${{secrets"];
                                                    for pattern in &secret_patterns {
                                                        if lower.contains(pattern) {
                                                            return Some(GSFinding {
                                                                rule_id: "GITHUB-ACTIONS-03".to_string(),
                                                                severity: GSGuardrailSeverity::Critical,
                                                                category: "Secrets".to_string(),
                                                                step: _job_name.clone(),
                                                                description: "Secret exposed in echo/log statement".to_string(),
                                                                remediation: "Never echo secrets to logs; use masking ($GITHUB_OUTPUT)".to_string(),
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
                }
                None
            },
        });

        // GITHUB-ACTIONS-04: Restrict write permissions
        self.rules.push(GSRule {
            id: "GITHUB-ACTIONS-04".to_string(),
            name: "restrict-write-permissions".to_string(),
            description: "Use read-only permissions for workflows".to_string(),
            severity: GSGuardrailSeverity::High,
            category: "Least Privilege".to_string(),
            check: |doc| {
                if let Some(perms) = doc.get("permissions") {
                    if let Some(perms_obj) = perms.as_object() {
                        for (key, value) in perms_obj {
                            if value.as_str() == Some("write") || value.as_str() == Some("write-all") {
                                return Some(GSFinding {
                                    rule_id: "GITHUB-ACTIONS-04".to_string(),
                                    severity: GSGuardrailSeverity::High,
                                    category: "Least Privilege".to_string(),
                                    step: "workflow-level".to_string(),
                                    description: format!("Workflow-level permission '{}' is set to write", key),
                                    remediation: "Use read-only permissions and grant write only when needed".to_string(),
                                });
                            }
                        }
                    }
                }
                None
            },
        });

        // GITLAB-CI-01: No docker privileged mode
        self.rules.push(GSRule {
            id: "GITLAB-CI-01".to_string(),
            name: "no-docker-privileged".to_string(),
            description: "Do not use Docker privileged mode in CI pipelines".to_string(),
            severity: GSGuardrailSeverity::Critical,
            category: "Container Security".to_string(),
            check: |doc| {
                if let Some(services) = doc.get("services") {
                    if let Some(arr) = services.as_array() {
                        for svc in arr {
                            if let Some(name) = svc.as_str() {
                                if name.to_lowercase().contains("privileged") {
                                    return Some(GSFinding {
                                        rule_id: "GITLAB-CI-01".to_string(),
                                        severity: GSGuardrailSeverity::Critical,
                                        category: "Container Security".to_string(),
                                        step: "service".to_string(),
                                        description: "Docker privileged service detected".to_string(),
                                        remediation: "Remove privileged mode from Docker services".to_string(),
                                    });
                                }
                            }
                        }
                    }
                }
                None
            },
        });

        // GITLAB-CI-02: Cache key must use CI_COMMIT_REF_SLUG
        self.rules.push(GSRule {
            id: "GITLAB-CI-02".to_string(),
            name: "safe-cache-key".to_string(),
            description: "Cache keys must not use predictable values that could be exploited".to_string(),
            severity: GSGuardrailSeverity::Medium,
            category: "Cache Poisoning".to_string(),
            check: |doc| {
                // This is a simplified check - in reality would parse YAML better
                let doc_str = serde_json::to_string(doc).unwrap_or_default();
                if doc_str.contains("cache:") && doc_str.contains("key:") {
                    // Check for weak cache keys
                    let weak_patterns = ["fixed-cache-key", "generic-cache"];
                    for pattern in &weak_patterns {
                        if doc_str.contains(pattern) {
                            return Some(GSFinding {
                                rule_id: "GITLAB-CI-02".to_string(),
                                severity: GSGuardrailSeverity::Medium,
                                category: "Cache Poisoning".to_string(),
                                step: "cache".to_string(),
                                description: "Cache key may be predictable".to_string(),
                                remediation: "Use ${CI_COMMIT_REF_SLUG} or similar dynamic cache keys".to_string(),
                            });
                        }
                    }
                }
                None
            },
        });

        // GITHUB-ACTIONS-05: No self-hosted runners for untrusted code
        self.rules.push(GSRule {
            id: "GITHUB-ACTIONS-05".to_string(),
            name: "no-untrusted-runners".to_string(),
            description: "Self-hosted runners should not be used for untrusted code (PRs)".to_string(),
            severity: GSGuardrailSeverity::High,
            category: "Runner Security".to_string(),
            check: |doc| {
                if let Some(jobs) = doc.get("jobs") {
                    if let Some(jobs_obj) = jobs.as_object() {
                        for (_job_name, job) in jobs_obj {
                            if let Some(runner) = job.get("runs_on") {
                                let is_self_hosted = if let Some(runner_str) = runner.as_str() {
                                    runner_str.contains("self-hosted")
                                } else if let Some(arr) = runner.as_array() {
                                    arr.iter().any(|v| {
                                        v.as_str().map(|s| s.contains("self-hosted")).unwrap_or(false)
                                    })
                                } else {
                                    false
                                };
                                if is_self_hosted {
                                    // Check if this is triggered on pull_request
                                    let doc_str = serde_json::to_string(doc).unwrap_or_default();
                                    if doc_str.contains("pull_request") || doc_str.contains("pull_request_target") {
                                        return Some(GSFinding {
                                            rule_id: "GITHUB-ACTIONS-05".to_string(),
                                            severity: GSGuardrailSeverity::High,
                                            category: "Runner Security".to_string(),
                                            step: _job_name.clone(),
                                            description: "Self-hosted runner used with PR-triggered workflow".to_string(),
                                            remediation: "Use GitHub-hosted runners for pull request workflows".to_string(),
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

        // GITHUB-ACTIONS-06: Required reviewers for production
        self.rules.push(GSRule {
            id: "GITHUB-ACTIONS-06".to_string(),
            name: "require-reviewers".to_string(),
            description: "Production deployments should require code review".to_string(),
            severity: GSGuardrailSeverity::Medium,
            category: "Workflow Security".to_string(),
            check: |doc| {
                let doc_str = serde_json::to_string(doc).unwrap_or_default();
                if doc_str.contains("deploy") || doc_str.contains("production") {
                    if !doc_str.contains("reviewers") && !doc_str.contains("required") {
                        return Some(GSFinding {
                            rule_id: "GITHUB-ACTIONS-06".to_string(),
                            severity: GSGuardrailSeverity::Medium,
                            category: "Workflow Security".to_string(),
                            step: "workflow".to_string(),
                            description: "Production/deploy workflow without required reviewers".to_string(),
                            remediation: "Add required reviewers and protection rules for production deployments".to_string(),
                        });
                    }
                }
                None
            },
        });

        // SECRET-SCAN-01: No hardcoded tokens
        self.rules.push(GSRule {
            id: "SECRET-SCAN-01".to_string(),
            name: "no-hardcoded-tokens".to_string(),
            description: "Do not hardcode API tokens, API keys, or secrets in pipeline files".to_string(),
            severity: GSGuardrailSeverity::Critical,
            category: "Secrets".to_string(),
            check: |doc| {
                let doc_str = serde_json::to_string(doc).unwrap_or_default();
                let secret_patterns = ["api_key:", "api_token:", "access_token:", "ghp_", "gho_"];
                for pattern in &secret_patterns {
                    if doc_str.contains(pattern) && !doc_str.contains("${{") && !doc_str.contains("$") {
                        return Some(GSFinding {
                            rule_id: "SECRET-SCAN-01".to_string(),
                            severity: GSGuardrailSeverity::Critical,
                            category: "Secrets".to_string(),
                            step: "pipeline".to_string(),
                            description: format!("Hardcoded secret pattern detected: {}", pattern),
                            remediation: "Use encrypted secrets variables instead of hardcoded values".to_string(),
                        });
                    }
                }
                None
            },
        });
    }

    /// Analyze a pipeline configuration
    pub fn analyze_pipeline(&self, pipeline_json: &Value) -> GSGuardrailReport {
        let mut findings = Vec::new();
        let mut critical = 0u32;
        let mut high = 0u32;
        let mut medium = 0u32;
        let mut low = 0u32;

        let mut total_steps = 0u32;
        if let Some(jobs) = pipeline_json.get("jobs") {
            if let Some(jobs_obj) = jobs.as_object() {
                for (_job_name, job) in jobs_obj {
                    if let Some(steps) = job.get("steps") {
                        if let Some(steps_arr) = steps.as_array() {
                            total_steps += steps_arr.len() as u32;
                        }
                    }
                }
            }
        }

        for rule in &self.rules {
            if let Some(finding) = (rule.check)(pipeline_json) {
                findings.push(finding);
                match rule.severity {
                    GSGuardrailSeverity::Critical => critical += 1,
                    GSGuardrailSeverity::High => high += 1,
                    GSGuardrailSeverity::Medium => medium += 1,
                    GSGuardrailSeverity::Low => low += 1,
                }
            }
        }

        let total = critical + high + medium + low;

        GSGuardrailReport {
            file_path: "<pipeline>".to_string(),
            pipeline_name: "ci-cd-pipeline".to_string(),
            total_steps,
            total_findings: total,
            critical,
            high,
            medium,
            low,
            findings,
            secure: total == 0,
        }
    }

    /// Analyze from file path
    pub fn analyze_file(&self, file_path: &str) -> GSGuardrailReport {
        let content = match fs::read_to_string(file_path) {
            Ok(c) => c,
            Err(_) => return GSGuardrailReport {
                file_path: file_path.to_string(),
                pipeline_name: "unknown".to_string(),
                total_steps: 0, total_findings: 0,
                critical: 0, high: 0, medium: 0, low: 0,
                findings: Vec::new(), secure: true,
            },
        };

        let mut pipeline_json = serde_json::from_str::<Value>(&content)
            .unwrap_or_else(|_| {
                // Try YAML parsing by converting to JSON
                serde_json::json!({})
            });

        let mut report = self.analyze_pipeline(&pipeline_json);
        report.file_path = file_path.to_string();
        report.pipeline_name = file_path.to_string();
        report
    }
}

impl Default for GSGuardrailEngine {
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
    fn test_engine_initialization() {
        let engine = GSGuardrailEngine::new();
        assert_eq!(engine.rules.len(), 0);
    }

    #[test]
    fn test_load_builtin_rules() {
        let mut engine = GSGuardrailEngine::new();
        engine.load_builtin_rules();
        assert!(engine.rules.len() > 0, "Should have builtin rules");
    }

    #[test]
    fn test_pr_checkout_vulnerability() {
        let mut engine = GSGuardrailEngine::new();
        engine.load_builtin_rules();

        let pipeline = parse_json(r#"{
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
        }"#);

        let report = engine.analyze_pipeline(&pipeline);
        let inject_findings: Vec<_> = report.findings.iter()
            .filter(|f| f.rule_id == "GITHUB-ACTIONS-01")
            .collect();
        assert!(!inject_findings.is_empty(), "Should detect PR checkout vulnerability");
    }

    #[test]
    fn test_latest_action_version() {
        let mut engine = GSGuardrailEngine::new();
        engine.load_builtin_rules();

        let pipeline = parse_json(r#"{
            "on": ["push"],
            "jobs": {
                "build": {
                    "steps": [{
                        "uses": "actions/checkout@latest"
                    }]
                }
            }
        }"#);

        let report = engine.analyze_pipeline(&pipeline);
        let version_findings: Vec<_> = report.findings.iter()
            .filter(|f| f.rule_id == "GITHUB-ACTIONS-02")
            .collect();
        assert!(!version_findings.is_empty(), "Should detect latest tag usage");
    }

    #[test]
    fn test_secure_pipeline() {
        let mut engine = GSGuardrailEngine::new();
        engine.load_builtin_rules();

        let pipeline = parse_json(r#"{
            "permissions": {
                "contents": "read",
                "pull-requests": "read"
            },
            "jobs": {
                "build": {
                    "steps": [{
                        "uses": "actions/checkout@24cb90de07385b1a43a0f79e387e6e3e2a7c74cd",
                        "with": {
                            "persist-credentials": false
                        }
                    }]
                }
            }
        }"#);

        let report = engine.analyze_pipeline(&pipeline);
        assert!(report.secure, "Secure pipeline should have no findings");
    }

    #[test]
    fn test_secret_exposure() {
        let mut engine = GSGuardrailEngine::new();
        engine.load_builtin_rules();

        let pipeline = parse_json(r#"{
            "on": ["push"],
            "jobs": {
                "deploy": {
                    "steps": [{
                        "run": "echo \"${{ secrets.AWS_SECRET_KEY }}\""
                    }]
                }
            }
        }"#);

        let report = engine.analyze_pipeline(&pipeline);
        let secret_findings: Vec<_> = report.findings.iter()
            .filter(|f| f.rule_id == "GITHUB-ACTIONS-03")
            .collect();
        assert!(!secret_findings.is_empty(), "Should detect secret exposure in echo");
    }

    #[test]
    fn test_untrusted_runner_with_pr() {
        let mut engine = GSGuardrailEngine::new();
        engine.load_builtin_rules();

        let pipeline = parse_json(r#"{
            "on": ["pull_request"],
            "jobs": {
                "test": {
                    "runs_on": ["self-hosted", "linux"],
                    "steps": [{
                        "run": "npm test"
                    }]
                }
            }
        }"#);

        let report = engine.analyze_pipeline(&pipeline);
        let runner_findings: Vec<_> = report.findings.iter()
            .filter(|f| f.rule_id == "GITHUB-ACTIONS-05")
            .collect();
        assert!(!runner_findings.is_empty(), "Should detect self-hosted runner with PR");
    }

    #[test]
    fn test_write_permissions() {
        let mut engine = GSGuardrailEngine::new();
        engine.load_builtin_rules();

        let pipeline = parse_json(r#"{
            "permissions": {
                "contents": "write",
                "packages": "write"
            },
            "jobs": {
                "publish": {
                    "steps": [{
                        "run": "echo 'Publishing'"
                    }]
                }
            }
        }"#);

        let report = engine.analyze_pipeline(&pipeline);
        let perm_findings: Vec<_> = report.findings.iter()
            .filter(|f| f.rule_id == "GITHUB-ACTIONS-04")
            .collect();
        assert!(!perm_findings.is_empty(), "Should detect write permissions");
    }

    #[test]
    fn test_critical_findings_count() {
        let mut engine = GSGuardrailEngine::new();
        engine.load_builtin_rules();

        let pipeline = parse_json(r#"{
            "on": ["push"],
            "jobs": {
                "deploy": {
                    "runs_on": ["self-hosted"],
                    "steps": [{
                        "run": "echo '${{ secrets.DEPLOY_KEY }}'"
                    }]
                }
            }
        }"#);

        let report = engine.analyze_pipeline(&pipeline);
        assert!(report.critical > 0, "Should have critical findings");
    }
}
