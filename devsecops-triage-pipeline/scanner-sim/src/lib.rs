//! # Scanner Simulation
//!
//! Mensimulasikan hasil scan dari 4 jenis scanner: SAST, DAST, SCA, dan Container Image.

use vulnerability_models::{ScanResult, ScanSource, Severity, Vulnerability, VulnerabilityType};

/// Generate hasil simulasi SAST scan
pub fn simulate_sast_scan() -> ScanResult {
    let mut result = ScanResult::new(
        "SAST-20241224-001",
        "SimulatedCodeQube (SAST)",
        ScanSource::Sast,
        "2024-12-24T08:00:00Z",
        "https://github.com/company/webapp",
    );

    result.vulnerabilities.extend(vec![
        Vulnerability {
            id: "VULN-SAST-001".into(),
            cve_id: "CVE-2024-1001".into(),
            severity: Severity::Critical,
            cvss_score: 9.8,
            scan_source: ScanSource::Sast,
            vuln_type: VulnerabilityType::SqlInjection,
            title: "SQL Injection in Login Endpoint".into(),
            description: "User input directly concatenated into SQL query in login controller without parameterized queries.".into(),
            file_path: Some("src/controllers/auth_controller.py".into()),
            line_number: Some(45),
            package_name: None,
            package_version: None,
            image_name: None,
            image_tag: None,
            remediation: "Use parameterized queries / prepared statements. Implement input validation and sanitization.".into(),
            references: vec![
                "https://owasp.org/www-community/attacks/SQL_Injection".into(),
                "https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-1001".into(),
            ],
        },
        Vulnerability {
            id: "VULN-SAST-002".into(),
            cve_id: "CVE-2024-1002".into(),
            severity: Severity::Critical,
            cvss_score: 9.1,
            scan_source: ScanSource::Sast,
            vuln_type: VulnerabilityType::CommandInjection,
            title: "OS Command Injection in File Upload".into(),
            description: "Shell command executed with unsanitized user input from file upload form.".into(),
            file_path: Some("src/utils/file_processor.sh".into()),
            line_number: Some(112),
            package_name: None,
            package_version: None,
            image_name: None,
            image_tag: None,
            remediation: "Avoid using system/shell commands with user input. Use safe APIs.".into(),
            references: vec![
                "https://owasp.org/www-community/attacks/Command_Injection".into(),
            ],
        },
        Vulnerability {
            id: "VULN-SAST-003".into(),
            cve_id: "CVE-2024-1003".into(),
            severity: Severity::High,
            cvss_score: 7.5,
            scan_source: ScanSource::Sast,
            vuln_type: VulnerabilityType::CrossSiteScripting,
            title: "Reflected XSS in Search Form".into(),
            description: "User search query reflected in HTML response without proper encoding.".into(),
            file_path: Some("src/views/search.html".into()),
            line_number: Some(28),
            package_name: None,
            package_version: None,
            image_name: None,
            image_tag: None,
            remediation: "Implement output encoding/context-aware escaping. Use Content Security Policy.".into(),
            references: vec![
                "https://owasp.org/www-community/attacks/xss/".into(),
            ],
        },
        Vulnerability {
            id: "VULN-SAST-004".into(),
            cve_id: "CVE-2024-1004".into(),
            severity: Severity::High,
            cvss_score: 8.2,
            scan_source: ScanSource::Sast,
            vuln_type: VulnerabilityType::HardcodedCredentials,
            title: "Hardcoded Database Credentials in Source".into(),
            description: "Database password found hardcoded in configuration file committed to repository.".into(),
            file_path: Some("config/database.yml".into()),
            line_number: Some(12),
            package_name: None,
            package_version: None,
            image_name: None,
            image_tag: None,
            remediation: "Use environment variables or secrets manager (AWS Secrets Manager / HashiCorp Vault).".into(),
            references: vec![],
        },
        Vulnerability {
            id: "VULN-SAST-005".into(),
            cve_id: "CVE-2024-1005".into(),
            severity: Severity::Medium,
            cvss_score: 5.3,
            scan_source: ScanSource::Sast,
            vuln_type: VulnerabilityType::PathTraversal,
            title: "Directory Traversal in File Download".into(),
            description: "File path constructed from user input without proper validation.".into(),
            file_path: Some("src/services/download_service.go".into()),
            line_number: Some(67),
            package_name: None,
            package_version: None,
            image_name: None,
            image_tag: None,
            remediation: "Validate and sanitize file paths. Use allowlist approach.".into(),
            references: vec![],
        },
    ]);

    result
}

/// Generate hasil simulasi DAST scan
pub fn simulate_dast_scan() -> ScanResult {
    let mut result = ScanResult::new(
        "DAST-20241224-001",
        "SimulatedBurpSuitePro (DAST)",
        ScanSource::Dast,
        "2024-12-24T09:00:00Z",
        "https://staging.company.com",
    );

    result.vulnerabilities.extend(vec![
        Vulnerability {
            id: "VULN-DAST-001".into(),
            cve_id: "CVE-2024-2001".into(),
            severity: Severity::Critical,
            cvss_score: 9.3,
            scan_source: ScanSource::Dast,
            vuln_type: VulnerabilityType::SqlInjection,
            title: "SQL Injection in API Endpoint /api/v1/users".into(),
            description: "Parameter 'id' in GET /api/v1/users?id= is vulnerable to SQL injection. Blind time-based injection confirmed.".into(),
            remediation: "Use parameterized queries. Implement API-level input validation and WAF rules.".into(),
            file_path: None,
            line_number: None,
            package_name: None,
            package_version: None,
            image_name: None,
            image_tag: None,
            references: vec![
                "https://owasp.org/www-project-web-security-testing-guide/".into(),
            ],
        },
        Vulnerability {
            id: "VULN-DAST-002".into(),
            cve_id: "CVE-2024-2002".into(),
            severity: Severity::High,
            cvss_score: 7.6,
            scan_source: ScanSource::Dast,
            vuln_type: VulnerabilityType::CrossSiteScripting,
            title: "Stored XSS in Comment Section".into(),
            description: "JavaScript code stored in comment field executed when rendering page. Session hijacking possible.".into(),
            remediation: "Sanitize all user input. Implement Content Security Policy. Use HttpOnly cookies.".into(),
            file_path: None,
            line_number: None,
            package_name: None,
            package_version: None,
            image_name: None,
            image_tag: None,
            references: vec![],
        },
        Vulnerability {
            id: "VULN-DAST-003".into(),
            cve_id: "CVE-2024-2003".into(),
            severity: Severity::High,
            cvss_score: 7.2,
            scan_source: ScanSource::Dast,
            vuln_type: VulnerabilityType::SensitiveDataExposure,
            title: "Sensitive Data Exposure - API Response".into(),
            description: "API response contains PII (email, phone, address) in unencrypted format. No rate limiting detected.".into(),
            remediation: "Encrypt sensitive fields. Implement rate limiting. Use HTTPS for all endpoints.".into(),
            file_path: None,
            line_number: None,
            package_name: None,
            package_version: None,
            image_name: None,
            image_tag: None,
            references: vec![],
        },
        Vulnerability {
            id: "VULN-DAST-004".into(),
            cve_id: "CVE-2024-2004".into(),
            severity: Severity::Medium,
            cvss_score: 5.0,
            scan_source: ScanSource::Dast,
            vuln_type: VulnerabilityType::Misconfiguration,
            title: "Missing Security Headers".into(),
            description: "Response missing X-Content-Type-Options, X-Frame-Options, Strict-Transport-Security headers.".into(),
            remediation: "Configure web server to include security headers. Use security middleware.".into(),
            file_path: None,
            line_number: None,
            package_name: None,
            package_version: None,
            image_name: None,
            image_tag: None,
            references: vec![],
        },
    ]);

    result
}

/// Generate hasil simulasi SCA scan
pub fn simulate_sca_scan() -> ScanResult {
    let mut result = ScanResult::new(
        "SCA-20241224-001",
        "SimulatedDependabot+OSV (SCA)",
        ScanSource::Sca,
        "2024-12-24T10:00:00Z",
        "https://github.com/company/webapp",
    );

    result.vulnerabilities.extend(vec![
        Vulnerability {
            id: "VULN-SCA-001".into(),
            cve_id: "CVE-2024-3001".into(),
            severity: Severity::Critical,
            cvss_score: 9.8,
            scan_source: ScanSource::Sca,
            vuln_type: VulnerabilityType::OutdatedDependency,
            title: "Log4j Remote Code Execution (Log4Shell variant)".into(),
            description: "log4j-core 2.14.1 is vulnerable to remote code execution via JNDI lookup. CVSS 9.8.".into(),
            remediation: "Upgrade log4j-core to >= 2.20.0 immediately. Audit all transitive dependencies.".into(),
            file_path: None,
            line_number: None,
            package_name: Some("log4j-core".into()),
            package_version: Some("2.14.1".into()),
            image_name: None,
            image_tag: None,
            references: vec![
                "https://nvd.nist.gov/vuln/detail/CVE-2024-3001".into(),
            ],
        },
        Vulnerability {
            id: "VULN-SCA-002".into(),
            cve_id: "CVE-2024-3002".into(),
            severity: Severity::Critical,
            cvss_score: 9.1,
            scan_source: ScanSource::Sca,
            vuln_type: VulnerabilityType::OutdatedDependency,
            title: "Spring Framework RCE".into(),
            description: "spring-core 5.3.27 vulnerable to remote code execution via data binding.".into(),
            remediation: "Upgrade spring-core to >= 5.3.31 or 6.x.".into(),
            file_path: None,
            line_number: None,
            package_name: Some("spring-core".into()),
            package_version: Some("5.3.27".into()),
            image_name: None,
            image_tag: None,
            references: vec![
                "https://nvd.nist.gov/vuln/detail/CVE-2024-3002".into(),
            ],
        },
        Vulnerability {
            id: "VULN-SCA-003".into(),
            cve_id: "CVE-2024-3003".into(),
            severity: Severity::High,
            cvss_score: 7.5,
            scan_source: ScanSource::Sca,
            vuln_type: VulnerabilityType::OutdatedDependency,
            title: "Jakarta EE Deserialization RCE".into(),
            description: "javax.servlet-api 4.0.1 has insecure deserialization leading to RCE.".into(),
            remediation: "Upgrade javax.servlet-api to >= 4.0.4.".into(),
            file_path: None,
            line_number: None,
            package_name: Some("javax.servlet-api".into()),
            package_version: Some("4.0.1".into()),
            image_name: None,
            image_tag: None,
            references: vec![],
        },
        Vulnerability {
            id: "VULN-SCA-004".into(),
            cve_id: "CVE-2024-3004".into(),
            severity: Severity::High,
            cvss_score: 7.8,
            scan_source: ScanSource::Sca,
            vuln_type: VulnerabilityType::OutdatedDependency,
            title: "Prototype Pollution in Lodash".into(),
            description: "lodash 4.17.19 vulnerable to prototype pollution affecting Node.js projects.".into(),
            remediation: "Upgrade lodash to >= 4.17.21.".into(),
            file_path: None,
            line_number: None,
            package_name: Some("lodash".into()),
            package_version: Some("4.17.19".into()),
            image_name: None,
            image_tag: None,
            references: vec![],
        },
        Vulnerability {
            id: "VULN-SCA-005".into(),
            cve_id: "CVE-2024-3005".into(),
            severity: Severity::Medium,
            cvss_score: 5.5,
            scan_source: ScanSource::Sca,
            vuln_type: VulnerabilityType::OutdatedDependency,
            title: "Regular Expression Denial of Service (ReDoS)".into(),
            description: "node-regex 1.2.0 vulnerable to ReDoS on crafted input patterns.".into(),
            remediation: "Upgrade node-regex to >= 1.3.0.".into(),
            file_path: None,
            line_number: None,
            package_name: Some("node-regex".into()),
            package_version: Some("1.2.0".into()),
            image_name: None,
            image_tag: None,
            references: vec![],
        },
        Vulnerability {
            id: "VULN-SCA-006".into(),
            cve_id: "CVE-2024-3006".into(),
            severity: Severity::Low,
            cvss_score: 3.1,
            scan_source: ScanSource::Sca,
            vuln_type: VulnerabilityType::SensitiveDataExposure,
            title: "Verbose Error Messages in Debug Build".into(),
            description: "express 4.17.1 exposes detailed error stack traces in development mode.".into(),
            remediation: "Disable debug mode in production. Set NODE_ENV=production.".into(),
            file_path: None,
            line_number: None,
            package_name: Some("express".into()),
            package_version: Some("4.17.1".into()),
            image_name: None,
            image_tag: None,
            references: vec![],
        },
    ]);

    result
}

/// Generate hasil simulasi Container Image scan
pub fn simulate_container_scan() -> ScanResult {
    let mut result = ScanResult::new(
        "CONTAINER-20241224-001",
        "SimulatedTrivy+Grype (Container)",
        ScanSource::Container,
        "2024-12-24T11:00:00Z",
        "registry.company.com/webapp:v2.1.0",
    );

    result.vulnerabilities.extend(vec![
        Vulnerability {
            id: "VULN-CONT-001".into(),
            cve_id: "CVE-2024-4001".into(),
            severity: Severity::Critical,
            cvss_score: 9.9,
            scan_source: ScanSource::Container,
            vuln_type: VulnerabilityType::PrivilegeEscalation,
            title: "Container Privilege Escalation via Kubernetes API".into(),
            description: "Container running as root with privileged flag. Can access host filesystem and escalate privileges.".into(),
            remediation: "Run containers as non-root user. Drop ALL capabilities. Use security contexts.".into(),
            file_path: None,
            line_number: None,
            package_name: None,
            package_version: None,
            image_name: Some("registry.company.com/webapp".into()),
            image_tag: Some("v2.1.0".into()),
            references: vec![
                "https://kubernetes.io/docs/concepts/security/".into(),
            ],
        },
        Vulnerability {
            id: "VULN-CONT-002".into(),
            cve_id: "CVE-2024-4002".into(),
            severity: Severity::High,
            cvss_score: 7.8,
            scan_source: ScanSource::Container,
            vuln_type: VulnerabilityType::OutdatedDependency,
            title: "Base Image CVE: Alpine 3.16 libcrypto".into(),
            description: "Base image alpine:3.16 contains libcrypto 1.1.1t with known vulnerabilities.".into(),
            remediation: "Rebuild image with alpine:3.20 or use distroless/base as base image.".into(),
            file_path: None,
            line_number: None,
            package_name: None,
            package_version: None,
            image_name: Some("registry.company.com/webapp".into()),
            image_tag: Some("v2.1.0".into()),
            references: vec![],
        },
        Vulnerability {
            id: "VULN-CONT-003".into(),
            cve_id: "CVE-2024-4003".into(),
            severity: Severity::High,
            cvss_score: 8.1,
            scan_source: ScanSource::Container,
            vuln_type: VulnerabilityType::Misconfiguration,
            title: "Dockerfile Uses 'latest' Tag (Unpinned)".into(),
            description: "Dockerfile uses 'FROM node:latest' which is unpinned. Builds are non-reproducible.".into(),
            remediation: "Pin all image tags to specific versions. Use SHA256 digests.".into(),
            file_path: Some("Dockerfile".into()),
            line_number: None,
            package_name: None,
            package_version: None,
            image_name: Some("registry.company.com/webapp".into()),
            image_tag: Some("v2.1.0".into()),
            references: vec![],
        },
        Vulnerability {
            id: "VULN-CONT-004".into(),
            cve_id: "CVE-2024-4004".into(),
            severity: Severity::Medium,
            cvss_score: 6.5,
            scan_source: ScanSource::Container,
            vuln_type: VulnerabilityType::SensitiveDataExposure,
            title: "Secrets Found in Image Layers".into(),
            description: "SSH private key detected in Docker image layer history. Cannot be removed by re-commit.".into(),
            remediation: "Use multi-stage builds. Never commit secrets. Use Docker BuildKit secrets.".into(),
            file_path: None,
            line_number: None,
            package_name: None,
            package_version: None,
            image_name: Some("registry.company.com/webapp".into()),
            image_tag: Some("v2.1.0".into()),
            references: vec![],
        },
        Vulnerability {
            id: "VULN-CONT-005".into(),
            cve_id: "CVE-2024-4005".into(),
            severity: Severity::Medium,
            cvss_score: 5.9,
            scan_source: ScanSource::Container,
            vuln_type: VulnerabilityType::Misconfiguration,
            title: "Exposed Ports Without Access Control".into(),
            description: "Container exposes port 8080 and 9090 without network policies. Sensitive management port exposed.".into(),
            remediation: "Use Kubernetes NetworkPolicy. Only expose necessary ports.".into(),
            file_path: None,
            line_number: None,
            package_name: None,
            package_version: None,
            image_name: Some("registry.company.com/webapp".into()),
            image_tag: Some("v2.1.0".into()),
            references: vec![],
        },
    ]);

    result
}

/// Jalankan semua simulasi scan dan kembalikan daftar ScanResult
pub fn run_all_simulations() -> Vec<ScanResult> {
    vec![
        simulate_sast_scan(),
        simulate_dast_scan(),
        simulate_sca_scan(),
        simulate_container_scan(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sast_scan_returns_vulnerabilities() {
        let result = simulate_sast_scan();
        assert!(result.scan_id.contains("SAST"));
        assert!(!result.vulnerabilities.is_empty());
        assert_eq!(result.vulnerabilities.len(), 5);
    }

    #[test]
    fn test_dast_scan_returns_vulnerabilities() {
        let result = simulate_dast_scan();
        assert!(result.scan_id.contains("DAST"));
        assert!(!result.vulnerabilities.is_empty());
        assert_eq!(result.vulnerabilities.len(), 4);
    }

    #[test]
    fn test_sca_scan_returns_vulnerabilities() {
        let result = simulate_sca_scan();
        assert!(result.scan_id.contains("SCA"));
        assert!(!result.vulnerabilities.is_empty());
        assert_eq!(result.vulnerabilities.len(), 6);
    }

    #[test]
    fn test_container_scan_returns_vulnerabilities() {
        let result = simulate_container_scan();
        assert!(result.scan_id.contains("CONTAINER"));
        assert!(!result.vulnerabilities.is_empty());
        assert_eq!(result.vulnerabilities.len(), 5);
    }

    #[test]
    fn test_all_simulations_return_results() {
        let results = run_all_simulations();
        assert_eq!(results.len(), 4);
        for r in &results {
            assert!(!r.vulnerabilities.is_empty(), "Scan {} should have vulnerabilities", r.scan_id);
        }
    }

    #[test]
    fn test_total_vulnerability_count() {
        let results = run_all_simulations();
        let total: usize = results.iter().map(|r| r.vulnerabilities.len()).sum();
        assert_eq!(total, 20); // 5 + 4 + 6 + 5 = 20
    }

    #[test]
    fn test_sast_critical_count() {
        let result = simulate_sast_scan();
        let criticals: Vec<_> = result.vulnerabilities.iter()
            .filter(|v| v.severity == Severity::Critical)
            .collect();
        assert_eq!(criticals.len(), 2);
    }

    #[test]
    fn test_sca_critical_count() {
        let result = simulate_sca_scan();
        let criticals: Vec<_> = result.vulnerabilities.iter()
            .filter(|v| v.severity == Severity::Critical)
            .collect();
        assert_eq!(criticals.len(), 2);
    }
}
