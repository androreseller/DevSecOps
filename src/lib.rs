//! DevSecOps Deep Work: Security Automation & IaC
//!
//! A comprehensive DevSecOps toolkit that provides:
//! - Policy-as-Code (OPA/Kyverno) evaluation
//! - Terraform security hardening
//! - Kubernetes manifest hardening & validation
//! - CI/CD pipeline guardrails

pub mod policy;
pub mod kyverno;
pub mod terraform_hardening;
pub mod k8s_hardening;
pub mod ci_cd_guardrails;
pub mod scanner;

pub use policy::*;
pub use kyverno::*;
pub use terraform_hardening::*;
pub use k8s_hardening::*;
pub use ci_cd_guardrails::*;
pub use scanner::*;
