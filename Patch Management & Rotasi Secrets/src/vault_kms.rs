//! Vault / KMS Secret Rotation Module
//! Simulates credential rotation, certificate management, and secret lifecycle

use crate::models::*;
use chrono::{DateTime, Utc, Duration};
use serde::{Serialize, Deserialize};
use sha2::{Sha256, Digest};
use uuid::Uuid;
use std::fs;
use std::path::Path;

/// Generate a simulated new secret value (rotated)
fn generate_new_secret(secret_type: &SecretType) -> String {
    let base = Uuid::new_v4().to_string().replace("-", "");
    match secret_type {
        SecretType::ApiKey => format!("ak_live_{}_{}", &base[..8], &base[8..16]),
        SecretType::DatabasePassword => format!("P@ssw0rd_{}_{}", &base[..8], &base[16..24]),
        SecretType::JwtSigningKey => format!("jwt_{}_{}", &base[..16], &base[16..]),
        SecretType::TlsCertificate => format!("cert_{}_{}", &base[..8], &base[8..16]),
        SecretType::AwsAccessKey => format!("AKIAIOSFODNN7_{}", &base[..12]),
        SecretType::Generic => format!("sec_{}_{}", &base[..8], &base[8..16]),
    }
}

/// Simulate AWS KMS key generation for secret encryption
fn simulate_kms_encrypt(plaintext: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(plaintext.as_bytes());
    hasher.update(b"kms-vault-salt-2024");
    format!("aws:kms:encrypt:{:x}", hasher.finalize())
}

/// Simulate HashiCorp Vault KV v2 write
fn simulate_vault_write(namespace: &str, path: &str, data: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(namespace.as_bytes());
    hasher.update(path.as_bytes());
    hasher.update(data.as_bytes());
    format!("vault:v2:write:{:x}", hasher.finalize())
}

/// Create a secret entry for rotation simulation
pub fn create_secret(
    name: &str,
    secret_type: SecretType,
    provider: SecretProvider,
    interval_days: u32,
) -> SecretEntry {
    let rotation_policy = RotationPolicy {
        interval_days,
        auto_rotate: true,
        max_versions: 5,
    };

    let new_secret = generate_new_secret(&secret_type);
    let now = Utc::now();
    SecretEntry {
        id: Uuid::new_v4().to_string(),
        name: name.to_string(),
        secret_type,
        provider,
        current_version: new_secret,
        previous_version: None,
        last_rotated: now,
        next_rotation: now + Duration::days(interval_days as i64),
        rotation_policy,
        status: SecretStatus::Active,
    }
}

/// Rotate a single secret
pub fn rotate_secret(secret: &SecretEntry) -> Result<RotatedSecret, String> {
    if secret.status == SecretStatus::Revoked {
        return Err(format!("Secret '{}' is revoked, cannot rotate", secret.name));
    }

    let prev_version = secret.current_version.clone();
    let new_version = generate_new_secret(&secret.secret_type);

    // Simulate encryption with KMS
    let encrypted_value = simulate_kms_encrypt(&new_version);

    // Simulate Vault write
    let vault_ref = simulate_vault_write("devsecops", &format!("/secret/{}", secret.name), &encrypted_value);

    let rotated = RotatedSecret {
        id: secret.id.clone(),
        name: secret.name.clone(),
        old_version_hash: sha256(&prev_version),
        new_version_hash: sha256(&new_version),
        encrypted_value: encrypted_value.clone(),
        vault_reference: vault_ref,
        provider: secret.provider.clone(),
        rotated_at: Utc::now(),
        next_rotation: Utc::now() + Duration::days(secret.rotation_policy.interval_days as i64),
        success: true,
        status: SecretStatus::Active,
    };

    Ok(rotated)
}

fn sha256(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    format!("{:x}", hasher.finalize())
}

/// Check if secrets need rotation (expired)
pub fn check_rotation_needed(secrets: &[SecretEntry]) -> (Vec<&SecretEntry>, Vec<&SecretEntry>) {
    let now = Utc::now();
    let expired: Vec<&SecretEntry> = secrets
        .iter()
        .filter(|s| now >= s.next_rotation)
        .collect();
    let upcoming: Vec<&SecretEntry> = secrets
        .iter()
        .filter(|s| now < s.next_rotation && (s.next_rotation - now).num_days() <= 7)
        .collect();
    (expired, upcoming)
}

/// Execute full rotation cycle for all secrets
pub fn full_rotation_cycle(secrets: &[SecretEntry], output_dir: &str) -> Vec<RotatedSecret> {
    let (expired, upcoming) = check_rotation_needed(secrets);

    let mut results = Vec::new();

    println!("\n  🔑 Checking expired secrets...");
    if expired.is_empty() {
        println!("  ℹ️  No expired secrets found");
    }
    for s in &expired {
        println!("  ⏰ Expired: {} (last rotated: {})", s.name, s.last_rotated.format("%Y-%m-%d %H:%M:%S UTC"));
    }

    println!("\n  🔑 Checking upcoming rotation (within 7 days)...");
    if upcoming.is_empty() {
        println!("  ℹ️  No secrets due for rotation soon");
    }
    for s in &upcoming {
        println!("  ⚡ Upcoming: {} (due: {})", s.name, s.next_rotation.format("%Y-%m-%d"));
    }

    println!("\n  🔄 Rotating all active secrets...");
    for secret in secrets {
        match rotate_secret(secret) {
            Ok(rotated) => {
                println!("  ✅ Rotated: {} ({} → {})", secret.name, &rotated.old_version_hash[..8], &rotated.new_version_hash[..8]);
                results.push(rotated);
            }
            Err(e) => {
                println!("  ❌ Failed to rotate {}: {}", secret.name, e);
            }
        }
    }

    // Save rotation audit log
    save_rotation_audit(&results, output_dir);

    results
}

/// Save rotation audit log
fn save_rotation_audit(results: &[RotatedSecret], output_dir: &str) {
    fs::create_dir_all(output_dir).ok();
    let path = Path::new(output_dir).join("secret_rotation_audit.json");
    let json = serde_json::to_string_pretty(&results).unwrap_or_default();
    fs::write(&path, json).ok();
    println!("  📄 Rotation audit saved: {}", path.display());
}

/// Revoke a secret
pub fn revoke_secret(secret: &SecretEntry) -> String {
    let mut hasher = Sha256::new();
    hasher.update(secret.current_version.as_bytes());
    let revoked_hash = format!("{:x}", hasher.finalize());

    println!("  🔒 Revoked secret: {} → {}", secret.name, revoked_hash);
    revoked_hash
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RotatedSecret {
    pub id: String,
    pub name: String,
    pub old_version_hash: String,
    pub new_version_hash: String,
    pub encrypted_value: String,
    pub vault_reference: String,
    pub provider: SecretProvider,
    pub rotated_at: DateTime<Utc>,
    pub next_rotation: DateTime<Utc>,
    pub success: bool,
    pub status: SecretStatus,
}

/// Get sample secrets for simulation
pub fn get_sample_secrets() -> Vec<SecretEntry> {
    let now = Utc::now();

    vec![
        create_secret("db-master-password", SecretType::DatabasePassword, SecretProvider::HashiCorpVault, 30),
        create_secret("api-gateway-key", SecretType::ApiKey, SecretProvider::AwsSecretsManager, 90),
        create_secret("jwt-signing-key", SecretType::JwtSigningKey, SecretProvider::AwsKms, 60),
        create_secret("tls-cert-main", SecretType::TlsCertificate, SecretProvider::HashiCorpVault, 365),
        create_secret("aws-deploy-key", SecretType::AwsAccessKey, SecretProvider::AwsSecretsManager, 30),
        create_secret("redis-auth", SecretType::DatabasePassword, SecretProvider::AzureKeyVault, 90),
        create_secret("slack-webhook", SecretType::ApiKey, SecretProvider::HashiCorpVault, 180),
        create_secret("stripe-api-key", SecretType::ApiKey, SecretProvider::AwsSecretsManager, 60),
    ]
}
