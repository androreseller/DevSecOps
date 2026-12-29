//! # DevSecOps Daily Simulation Toolkit
//!
//! A comprehensive DevSecOps simulation toolkit built in **Rust** that covers
//! all 15 daily security tasks:
//!
//! 1. **Security & Architecture Review** — PR review, IAM, network policy, secrets audit
//! 2. **Patch Management & Secrets Rotation** — Base image updates, credential rotation
//! 3. **Threat Modeling & Architecture Review** — STRIDE-based threat modeling
//! 4. **Vulnerability Triage & CI/CD Pipeline** — SAST/DAST/SCA/container triage
//! 5. **Cloud Posture (CSPM) & Compliance** — ISO 27001, SOC 2, drift detection
//! 6. **Monitoring Alert & System Health** — SIEM/SOAR, Falco/K8s alerts, night anomalies
//! 7. **Mentoring & Documentation** — Code review sessions, runbooks, training
//! 8. **Daily Stand-up** — Team synchronization summary
//! 9. **Deep Work: Security Automation & IaC** — Policy-as-code, Terraform, K8s hardening
//! 10. **Wrap-up & On-Call Handover** — Ticket updates, risk log
//! 11. **Release Quality & Security Gate** — Pre-deployment security verification
//! 12. **Sprint Planning & CVE Priorities** — Backlog remediation planning
//! 13. **Tech Debt & Post-Mortem** — Weekly debt resolution, incident learning
//! 14. **Incident Simulation & Compliance Audit** — Tabletop, chaos drill, evidence
//! 15. **Infrastructure Hardening** — Image updates, IAM least-privilege, FP reduction

pub mod policy;
pub mod kyverno;
pub mod terraform_hardening;
pub mod k8s_hardening;
pub mod ci_cd_guardrails;
pub mod scanner;
pub mod threat_model;
pub mod security_review;
pub mod triage;
pub mod cspm;
pub mod monitoring;
pub mod runbook;
pub mod release_gate;
pub mod sprint;
pub mod postmortem;
pub mod incident_sim;
pub mod infra_hardening;

// Re-export all public types
pub use policy::*;
pub use kyverno::*;
pub use terraform_hardening::*;
pub use k8s_hardening::*;
pub use ci_cd_guardrails::*;
pub use scanner::*;
pub use threat_model::*;
pub use security_review::*;
pub use triage::*;
pub use cspm::*;
pub use monitoring::*;
pub use runbook::*;
pub use release_gate::*;
pub use sprint::*;
pub use postmortem::*;
pub use incident_sim::*;
pub use infra_hardening::*;
