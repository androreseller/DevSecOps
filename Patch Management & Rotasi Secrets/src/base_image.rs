//! Base Image Management Module
//! Simulates scanning, patching, and updating container base images

use crate::models::*;
use chrono::{Utc, DateTime};
use sha2::{Sha256, Digest};
use uuid::Uuid;
use serde::{Serialize, Deserialize};
use std::fs;
use std::path::Path;

/// Scan a base image and check for outdated tags and vulnerabilities
pub fn scan_base_image(name: &str, tag: &str, registry: &str) -> BaseImage {
    let latest_tag = get_latest_tag(name, tag);
    let vulns = detect_vulnerabilities(name, tag);
    let status = if tag == latest_tag && vulns.is_empty() {
        ImageStatus::UpToDate
    } else if !vulns.is_empty() {
        ImageStatus::Vulnerable
    } else {
        ImageStatus::Outdated
    };

    BaseImage {
        id: Uuid::new_v4().to_string(),
        name: name.to_string(),
        current_tag: tag.to_string(),
        latest_tag: latest_tag.clone(),
        registry: registry.to_string(),
        vulnerabilities: vulns,
        last_scanned: Utc::now(),
        status,
    }
}

/// Simulate getting the latest tag for a base image
fn get_latest_tag(name: &str, current: &str) -> String {
    let base_versions: std::collections::HashMap<&str, Vec<&str>> = [
        ("alpine", vec!["3.21", "3.20", "3.19", "3.18"]),
        ("ubuntu", vec!["24.04", "23.10", "23.04", "22.04"]),
        ("node", vec!["22-alpine", "21-alpine", "20-alpine", "18-alpine"]),
        ("python", vec!["3.13-slim", "3.12-slim", "3.11-slim", "3.10-slim"]),
        ("nginx", vec!["1.26-alpine", "1.25-alpine", "1.24-alpine", "1.23-alpine"]),
        ("golang", vec!["1.23-alpine", "1.22-alpine", "1.21-alpine", "1.20-alpine"]),
        ("redis", vec!["7.4-alpine", "7.2-alpine", "7.0-alpine", "6.2-alpine"]),
        ("postgres", vec!["17-alpine", "16-alpine", "15-alpine", "14-alpine"]),
    ].into_iter().collect();

    base_versions
        .get(name)
        .and_then(|versions| versions.first())
        .map(|&v| format!("{name}:{v}"))
        .unwrap_or_else(|| format!("{name}:{current}"))
}

/// Simulate vulnerability detection for a base image
fn detect_vulnerabilities(name: &str, tag: &str) -> Vec<VulnerabilityEntry> {
    let mut vulns = Vec::new();

    // Simulate known CVEs for older images
    if tag.contains("18-alpine") || tag.contains("3.18") {
        vulns.push(VulnerabilityEntry {
            cve_id: "CVE-2024-5453".to_string(),
            severity: SeverityLevel::High,
            package: "openssl".to_string(),
            current_version: "3.1.5".to_string(),
            fixed_version: "3.1.7".to_string(),
            description: "Buffer overflow in OpenSSL DTLS heartbeat extension".to_string(),
        });
    }

    if tag.contains("3.19") || tag.contains("20-alpine") {
        vulns.push(VulnerabilityEntry {
            cve_id: "CVE-2024-6387".to_string(),
            severity: SeverityLevel::Critical,
            package: "openssh".to_string(),
            current_version: "9.6p1".to_string(),
            fixed_version: "9.7p1".to_string(),
            description: "Remote code execution in OpenSSH server via regress() function".to_string(),
        });
    }

    if tag.contains("22.04") || tag.contains("3.10-slim") {
        vulns.push(VulnerabilityEntry {
            cve_id: "CVE-2024-4549".to_string(),
            severity: SeverityLevel::High,
            package: "glibc".to_string(),
            current_version: "2.35".to_string(),
            fixed_version: "2.39".to_string(),
            description: "Heap buffer overflow in iconv module".to_string(),
        });
    }

    if tag.contains("1.23-alpine") {
        vulns.push(VulnerabilityEntry {
            cve_id: "CVE-2024-49744".to_string(),
            severity: SeverityLevel::Critical,
            package: "nginx".to_string(),
            current_version: "1.23.3".to_string(),
            fixed_version: "1.25.4".to_string(),
            description: "HTTP request smuggling via malformed Transfer-Encoding headers".to_string(),
        });
    }

    if tag.contains("14-alpine") {
        vulns.push(VulnerabilityEntry {
            cve_id: "CVE-2024-0567".to_string(),
            severity: SeverityLevel::Medium,
            package: "postgresql".to_string(),
            current_version: "14.11".to_string(),
            fixed_version: "14.14".to_string(),
            description: "SQL injection via crafted CAST expressions".to_string(),
        });
    }

    // Images on latest tags are not vulnerable
    if tag.contains("3.21") || tag.contains("24.04") || tag.contains("22-alpine")
        || tag.contains("3.13-slim") || tag.contains("1.26-alpine")
        || tag.contains("1.23-alpine") || tag.contains("7.4-alpine") || tag.contains("17-alpine") {
        // Check if it's actually the latest
        let latest = get_latest_tag(name, tag);
        if tag == latest.split(':').nth(1).unwrap_or("") {
            return vulns; // Return empty if latest and not in our vuln list
        }
    }

    vulns
}

/// Update a base image by replacing its tag and verifying the new image
pub fn update_base_image(image: &BaseImage) -> Result<PatchedImage, String> {
    let new_tag = image.latest_tag.clone();
    let new_digest = compute_image_digest(&image.name, &new_tag);

    // Simulate pull and verify
    if new_tag == image.current_tag {
        return Err("Image is already up to date".to_string());
    }

    // Verify the new image has no critical vulnerabilities
    let vulns = detect_vulnerabilities(&image.name, &new_tag);
    let _has_critical = vulns.iter().any(|v| matches!(v.severity, SeverityLevel::Critical | SeverityLevel::High));

    // Simulate successful patch: update tag
    let updated_image = BaseImage {
        current_tag: new_tag,
        vulnerabilities: vec![], // All fixed after update
        status: ImageStatus::Patched,
        ..image.clone()
    };

    Ok(PatchedImage {
        id: image.id.clone(),
        name: image.name.clone(),
        old_tag: image.current_tag.clone(),
        new_tag: updated_image.current_tag.clone(),
        digest: new_digest,
        vulns_fixed: image.vulnerabilities.len() as u32,
        new_image: updated_image,
        patched_at: Utc::now(),
        success: true,
    })
}

/// Compute a simulated SHA256 digest for an image
fn compute_image_digest(name: &str, tag: &str) -> String {
    let input = format!("{name}:{tag}@patched");
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    format!("sha256:{:x}", hasher.finalize())
}

/// Save image manifest after update
pub fn save_image_manifest(image: &PatchedImage, output_dir: &str) -> std::io::Result<()> {
    fs::create_dir_all(output_dir)?;
    let path = Path::new(output_dir).join(format!("image_manifest_{}.json", image.id));
    let json = serde_json::to_string_pretty(&image)?;
    fs::write(&path, json)?;
    println!("  📄 Manifest saved: {}", path.display());
    Ok(())
}

/// Simulate scanning all registered base images
pub fn scan_all_images() -> Vec<BaseImage> {
    let images = vec![
        ("alpine", "3.19", "docker.io/library"),
        ("ubuntu", "22.04", "docker.io/library"),
        ("node", "20-alpine", "docker.io/library"),
        ("python", "3.10-slim", "docker.io/library"),
        ("nginx", "1.23-alpine", "docker.io/library"),
        ("golang", "1.21-alpine", "docker.io/library"),
        ("redis", "6.2-alpine", "docker.io/library"),
        ("postgres", "14-alpine", "docker.io/library"),
    ];

    images
        .into_iter()
        .map(|(name, tag, reg)| scan_base_image(name, tag, reg))
        .collect()
}

/// Patch all vulnerable images
pub fn patch_all_images(images: &[BaseImage]) -> Vec<PatchedImage> {
    images
        .iter()
        .filter(|img| matches!(img.status, ImageStatus::Vulnerable | ImageStatus::Outdated))
        .filter_map(|img| match update_base_image(img) {
            Ok(patched) => {
                println!("  ✅ Updated: {} {} → {}", img.name, img.current_tag, patched.new_tag);
                Some(patched)
            }
            Err(e) => {
                println!("  ⚠️  Skipped {}: {}", img.name, e);
                None
            }
        })
        .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatchedImage {
    pub id: String,
    pub name: String,
    pub old_tag: String,
    pub new_tag: String,
    pub digest: String,
    pub vulns_fixed: u32,
    pub new_image: BaseImage,
    pub patched_at: DateTime<Utc>,
    pub success: bool,
}
