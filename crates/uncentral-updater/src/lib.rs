//! Ed25519 2-of-3 threshold-signed release update verifier with anti-rollback protection.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uncentral_crypto::verify_domain_signature;

/// Domain separation prefix for signed release manifests.
pub const DOMAIN_RELEASE_MANIFEST: &[u8] = b"uncentral:release-manifest:v1";

/// Update verification errors.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum UpdateError {
    #[error("insufficient valid signatures: needed {required}, verified {verified}")]
    InsufficientSignatures { required: usize, verified: usize },
    #[error("rollback rejected: manifest build {manifest_build} <= current build {current_build}")]
    RollbackDetected {
        manifest_build: u64,
        current_build: u64,
    },
    #[error("no artifact entry found for platform {0}")]
    MissingPlatformArtifact(String),
    #[error("artifact sha-256 mismatch: expected {expected}, actual {actual}")]
    ArtifactDigestMismatch { expected: String, actual: String },
    #[error("manifest parse error: {0}")]
    ParseError(String),
    #[error("io error: {0}")]
    Io(String),
}

/// Platform-specific binary artifact entry inside a signed release manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseArtifact {
    pub platform: String,
    pub url: String,
    pub sha256_hex: String,
    pub size_bytes: u64,
}

/// Canonical release manifest payload signed by offline maintainers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseManifest {
    pub version: String,
    pub monotonic_build_id: u64,
    pub published_at_unix: i64,
    pub release_notes: String,
    pub artifacts: Vec<ReleaseArtifact>,
}

/// Detached maintainer signature over canonical manifest JSON bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestSignature {
    pub key_id: String,
    pub pubkey_ed25519_hex: String,
    pub signature_ed25519_hex: String,
}

/// Envelope fetched from GitHub Releases or IPFS/IPNS mirror.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedReleaseEnvelope {
    pub manifest_json: String,
    pub signatures: Vec<ManifestSignature>,
}

/// Verifier configured with pinned offline Ed25519 release keys and a threshold (e.g., 2-of-3).
#[derive(Debug, Clone)]
pub struct UpdateVerifier {
    trusted_pubkeys: Vec<[u8; 32]>,
    threshold: usize,
    current_build_id: u64,
}

impl UpdateVerifier {
    /// Creates a new verifier with pinned public keys, signature threshold, and current build ID.
    pub fn new(trusted_pubkeys: Vec<[u8; 32]>, threshold: usize, current_build_id: u64) -> Self {
        Self {
            trusted_pubkeys,
            threshold: threshold.max(1),
            current_build_id,
        }
    }

    /// Verifies threshold Ed25519 signatures and anti-rollback build ID on an update envelope.
    pub fn verify_envelope(
        &self,
        envelope: &SignedReleaseEnvelope,
    ) -> Result<ReleaseManifest, UpdateError> {
        let mut verified_keys: BTreeSet<[u8; 32]> = BTreeSet::new();
        let payload = envelope.manifest_json.as_bytes();

        for sig_entry in &envelope.signatures {
            let Ok(pk_vec) = hex::decode(&sig_entry.pubkey_ed25519_hex) else {
                continue;
            };
            let Ok(pk): Result<[u8; 32], _> = pk_vec.try_into() else {
                continue;
            };
            if !self.trusted_pubkeys.contains(&pk) || verified_keys.contains(&pk) {
                continue;
            }
            let Ok(sig_vec) = hex::decode(&sig_entry.signature_ed25519_hex) else {
                continue;
            };
            let Ok(sig): Result<[u8; 64], _> = sig_vec.try_into() else {
                continue;
            };
            if verify_domain_signature(&pk, DOMAIN_RELEASE_MANIFEST, payload, &sig).is_ok() {
                verified_keys.insert(pk);
            }
        }

        if verified_keys.len() < self.threshold {
            return Err(UpdateError::InsufficientSignatures {
                required: self.threshold,
                verified: verified_keys.len(),
            });
        }

        let manifest: ReleaseManifest = serde_json::from_str(&envelope.manifest_json)
            .map_err(|e| UpdateError::ParseError(e.to_string()))?;

        if manifest.monotonic_build_id <= self.current_build_id {
            return Err(UpdateError::RollbackDetected {
                manifest_build: manifest.monotonic_build_id,
                current_build: self.current_build_id,
            });
        }

        Ok(manifest)
    }

    /// Verifies a downloaded artifact file against the signed manifest's SHA-256 digest.
    pub fn verify_artifact_file(
        manifest: &ReleaseManifest,
        platform: &str,
        artifact_path: &Path,
    ) -> Result<ReleaseArtifact, UpdateError> {
        let artifact = manifest
            .artifacts
            .iter()
            .find(|a| a.platform == platform)
            .cloned()
            .ok_or_else(|| UpdateError::MissingPlatformArtifact(platform.to_owned()))?;

        let data = fs::read(artifact_path).map_err(|e| UpdateError::Io(e.to_string()))?;
        let digest = hex::encode(Sha256::digest(&data));
        if !digest.eq_ignore_ascii_case(&artifact.sha256_hex) {
            return Err(UpdateError::ArtifactDigestMismatch {
                expected: artifact.sha256_hex,
                actual: digest,
            });
        }
        Ok(artifact)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uncentral_crypto::LocalIdentity;

    fn sign_manifest(json: &str, id: &LocalIdentity, key_id: &str) -> ManifestSignature {
        let sig = id.sign_domain(DOMAIN_RELEASE_MANIFEST, json.as_bytes());
        ManifestSignature {
            key_id: key_id.to_owned(),
            pubkey_ed25519_hex: hex::encode(id.public_key_bytes()),
            signature_ed25519_hex: hex::encode(sig),
        }
    }

    #[test]
    fn enforces_two_of_three_signatures_and_blocks_rollback() {
        let k1 = LocalIdentity::generate();
        let k2 = LocalIdentity::generate();
        let k3 = LocalIdentity::generate();
        let rogue = LocalIdentity::generate();

        let verifier = UpdateVerifier::new(
            vec![
                k1.public_key_bytes(),
                k2.public_key_bytes(),
                k3.public_key_bytes(),
            ],
            2,
            10,
        );

        let manifest = ReleaseManifest {
            version: String::from("0.2.0"),
            monotonic_build_id: 11,
            published_at_unix: 1_750_000_000,
            release_notes: String::from("Security update"),
            artifacts: vec![ReleaseArtifact {
                platform: String::from("aarch64-apple-darwin"),
                url: String::from("https://example.invalid/uncentral.dmg"),
                sha256_hex: "00".repeat(32),
                size_bytes: 1234,
            }],
        };
        let manifest_json = serde_json::to_string(&manifest).unwrap();

        // 1 trusted + 1 untrusted rogue key MUST FAIL
        let insufficient = SignedReleaseEnvelope {
            manifest_json: manifest_json.clone(),
            signatures: vec![
                sign_manifest(&manifest_json, &k1, "k1"),
                sign_manifest(&manifest_json, &rogue, "rogue"),
            ],
        };
        assert_eq!(
            verifier.verify_envelope(&insufficient),
            Err(UpdateError::InsufficientSignatures {
                required: 2,
                verified: 1
            })
        );

        // 2 trusted keys SUCCEED
        let valid = SignedReleaseEnvelope {
            manifest_json: manifest_json.clone(),
            signatures: vec![
                sign_manifest(&manifest_json, &k1, "k1"),
                sign_manifest(&manifest_json, &k3, "k3"),
            ],
        };
        assert_eq!(verifier.verify_envelope(&valid).unwrap(), manifest);

        // Rollback build_id <= 10 MUST FAIL even with 2 valid signatures
        let mut old = manifest;
        old.monotonic_build_id = 10;
        let old_json = serde_json::to_string(&old).unwrap();
        let rollback = SignedReleaseEnvelope {
            manifest_json: old_json.clone(),
            signatures: vec![
                sign_manifest(&old_json, &k1, "k1"),
                sign_manifest(&old_json, &k2, "k2"),
            ],
        };
        assert_eq!(
            verifier.verify_envelope(&rollback),
            Err(UpdateError::RollbackDetected {
                manifest_build: 10,
                current_build: 10
            })
        );
    }
}
