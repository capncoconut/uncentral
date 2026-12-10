//! Ed25519 2-of-3 threshold-signed release update verifier with anti-rollback protection.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;
use std::time::Duration;

use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::io::AsyncWriteExt;
use uncentral_core::NetworkMode;
use uncentral_crypto::{ct_eq_32, verify_domain_signature};

/// Domain separation prefix for signed release manifests.
pub const DOMAIN_RELEASE_MANIFEST: &[u8] = b"uncentral:release-manifest:v1";
/// Default GitHub Releases signed update manifest URL (can be overridden with an IPFS/IPNS mirror).
pub const DEFAULT_UPDATE_MANIFEST_URL: &str = "https://github.com/wrong-nebula/uncentral/releases/latest/download/release-manifest.signed.json";
const MAX_ENVELOPE_BYTES: usize = 256 * 1024;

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
    #[error("artifact size mismatch: expected {expected} bytes, actual {actual} bytes")]
    ArtifactSizeMismatch { expected: u64, actual: u64 },
    #[error("manifest parse error: {0}")]
    ParseError(String),
    #[error("io error: {0}")]
    Io(String),
    #[error("network or transport error: {0}")]
    Network(String),
    #[error("unsafe update URL rejected (HTTPS required): {0}")]
    UnsafeUrl(String),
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

    /// Verifies a downloaded artifact file against the signed manifest's exact size and
    /// SHA-256 digest using bounded-memory streaming I/O and constant-time comparison.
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

        let expected_bytes = hex::decode(artifact.sha256_hex.trim()).map_err(|_| {
            UpdateError::ParseError(String::from("invalid artifact sha256_hex in manifest"))
        })?;
        let expected_digest: [u8; 32] = expected_bytes.try_into().map_err(|_| {
            UpdateError::ParseError(String::from("artifact sha256_hex must be 32 bytes"))
        })?;

        let file = File::open(artifact_path).map_err(|e| UpdateError::Io(e.to_string()))?;
        let mut reader = BufReader::with_capacity(64 * 1024, file);
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; 64 * 1024];
        let mut actual_size: u64 = 0;
        loop {
            let n = reader
                .read(&mut buf)
                .map_err(|e| UpdateError::Io(e.to_string()))?;
            if n == 0 {
                break;
            }
            actual_size = actual_size.saturating_add(n as u64);
            if artifact.size_bytes > 0 && actual_size > artifact.size_bytes {
                return Err(UpdateError::ArtifactSizeMismatch {
                    expected: artifact.size_bytes,
                    actual: actual_size,
                });
            }
            hasher.update(&buf[..n]);
        }

        if artifact.size_bytes > 0 && actual_size != artifact.size_bytes {
            return Err(UpdateError::ArtifactSizeMismatch {
                expected: artifact.size_bytes,
                actual: actual_size,
            });
        }

        let actual_digest: [u8; 32] = hasher.finalize().into();
        if !ct_eq_32(&actual_digest, &expected_digest) {
            return Err(UpdateError::ArtifactDigestMismatch {
                expected: artifact.sha256_hex,
                actual: hex::encode(actual_digest),
            });
        }
        Ok(artifact)
    }
}

/// Returns the canonical platform artifact key for the current OS & CPU architecture.
pub const fn current_platform_tag() -> &'static str {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        "macos-arm64"
    }
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    {
        "macos-x86_64"
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        "linux-x86_64"
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        "linux-aarch64"
    }
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    {
        "windows-x86_64"
    }
    #[cfg(not(any(
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "aarch64"),
        all(target_os = "windows", target_arch = "x86_64"),
    )))]
    {
        "unknown"
    }
}

fn validate_update_url(raw: &str) -> Result<(), UpdateError> {
    let trimmed = raw.trim();
    let parsed =
        url::Url::parse(trimmed).map_err(|_| UpdateError::UnsafeUrl(trimmed.to_owned()))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(UpdateError::UnsafeUrl(trimmed.to_owned()));
    }
    match parsed.scheme() {
        "https" if parsed.host().is_some() => Ok(()),
        "http" => match parsed.host() {
            Some(url::Host::Domain(d)) if d.eq_ignore_ascii_case("localhost") => Ok(()),
            Some(url::Host::Ipv4(ip)) if ip.is_loopback() => Ok(()),
            Some(url::Host::Ipv6(ip)) if ip.is_loopback() => Ok(()),
            _ => Err(UpdateError::UnsafeUrl(trimmed.to_owned())),
        },
        _ => Err(UpdateError::UnsafeUrl(trimmed.to_owned())),
    }
}

fn build_update_client(network_mode: &NetworkMode) -> Result<reqwest::Client, UpdateError> {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .referer(false)
        .user_agent(if network_mode.is_stealth() {
            "Mozilla/5.0"
        } else {
            "Uncentral-Updater/0.1"
        });
    if let Some(proxy_url) = network_mode
        .stealth_socks5h_proxy()
        .map_err(|e| UpdateError::Network(format!("{e} (fail-closed in Stealth mode)")))?
    {
        let proxy =
            reqwest::Proxy::all(&proxy_url).map_err(|e| UpdateError::Network(e.to_string()))?;
        builder = builder.no_proxy().proxy(proxy);
    }
    builder
        .build()
        .map_err(|e| UpdateError::Network(e.to_string()))
}

/// Fetches a signed release envelope JSON from GitHub Releases or an IPFS/IPNS HTTPS gateway,
/// enforcing HTTPS-only, Stealth `socks5h://` fail-closed routing, and a 256 KiB payload bound.
pub async fn fetch_signed_envelope(
    envelope_url: &str,
    network_mode: &NetworkMode,
) -> Result<SignedReleaseEnvelope, UpdateError> {
    validate_update_url(envelope_url)?;
    let client = build_update_client(network_mode)?;
    let resp = client
        .get(envelope_url)
        .send()
        .await
        .map_err(|e| UpdateError::Network(e.to_string()))?
        .error_for_status()
        .map_err(|e| UpdateError::Network(e.to_string()))?;

    let mut body = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let bytes = chunk.map_err(|e| UpdateError::Network(e.to_string()))?;
        if body.len().saturating_add(bytes.len()) > MAX_ENVELOPE_BYTES {
            return Err(UpdateError::ParseError(String::from(
                "signed release envelope exceeds 256 KiB safety limit",
            )));
        }
        body.extend_from_slice(&bytes);
    }
    serde_json::from_slice(&body).map_err(|e| UpdateError::ParseError(e.to_string()))
}

/// Fetches and cryptographically verifies a release envelope against threshold Ed25519 maintainer
/// keys and anti-rollback build ID, returning the verified [`ReleaseManifest`] and matching
/// platform [`ReleaseArtifact`].
pub async fn check_for_update(
    envelope_url: &str,
    verifier: &UpdateVerifier,
    platform: &str,
    network_mode: &NetworkMode,
) -> Result<(ReleaseManifest, ReleaseArtifact), UpdateError> {
    let envelope = fetch_signed_envelope(envelope_url, network_mode).await?;
    let manifest = verifier.verify_envelope(&envelope)?;
    let artifact = manifest
        .artifacts
        .iter()
        .find(|a| a.platform == platform)
        .cloned()
        .ok_or_else(|| UpdateError::MissingPlatformArtifact(platform.to_owned()))?;
    validate_update_url(&artifact.url)?;
    Ok((manifest, artifact))
}

/// Streams a signed release artifact to `dest_path` and verifies exact size + constant-time SHA-256.
/// Deletes `dest_path` automatically if verification fails.
pub async fn download_and_verify_artifact(
    manifest: &ReleaseManifest,
    platform: &str,
    dest_path: &Path,
    network_mode: &NetworkMode,
) -> Result<ReleaseArtifact, UpdateError> {
    let artifact = manifest
        .artifacts
        .iter()
        .find(|a| a.platform == platform)
        .cloned()
        .ok_or_else(|| UpdateError::MissingPlatformArtifact(platform.to_owned()))?;
    validate_update_url(&artifact.url)?;

    let client = build_update_client(network_mode)?;
    let resp = client
        .get(&artifact.url)
        .send()
        .await
        .map_err(|e| UpdateError::Network(e.to_string()))?
        .error_for_status()
        .map_err(|e| UpdateError::Network(e.to_string()))?;

    let mut file = tokio::fs::File::create(dest_path)
        .await
        .map_err(|e| UpdateError::Io(e.to_string()))?;
    let mut written: u64 = 0;
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let bytes = chunk.map_err(|e| UpdateError::Network(e.to_string()))?;
        written = written.saturating_add(bytes.len() as u64);
        if artifact.size_bytes > 0 && written > artifact.size_bytes {
            drop(file);
            let _ = std::fs::remove_file(dest_path);
            return Err(UpdateError::ArtifactSizeMismatch {
                expected: artifact.size_bytes,
                actual: written,
            });
        }
        file.write_all(&bytes)
            .await
            .map_err(|e| UpdateError::Io(e.to_string()))?;
    }
    file.flush()
        .await
        .map_err(|e| UpdateError::Io(e.to_string()))?;
    drop(file);

    match UpdateVerifier::verify_artifact_file(manifest, platform, dest_path) {
        Ok(verified) => Ok(verified),
        Err(err) => {
            let _ = std::fs::remove_file(dest_path);
            Err(err)
        }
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

    #[test]
    fn streaming_artifact_verification_enforces_size_and_ct_sha256() {
        let tmp = tempfile::tempdir().unwrap();
        let artifact_path = tmp.path().join("uncentral.dmg");
        let payload = b"uncentral-signed-release-payload-bytes";
        std::fs::write(&artifact_path, payload).unwrap();
        let good_sha = hex::encode(Sha256::digest(payload));

        let manifest = ReleaseManifest {
            version: String::from("0.2.0"),
            monotonic_build_id: 12,
            published_at_unix: 1_750_000_000,
            release_notes: String::from("Hardened release"),
            artifacts: vec![ReleaseArtifact {
                platform: String::from("aarch64-apple-darwin"),
                url: String::from("https://example.invalid/uncentral.dmg"),
                sha256_hex: good_sha.clone(),
                size_bytes: payload.len() as u64,
            }],
        };
        assert!(
            UpdateVerifier::verify_artifact_file(&manifest, "aarch64-apple-darwin", &artifact_path)
                .is_ok()
        );

        let mut bad_size = manifest.clone();
        bad_size.artifacts[0].size_bytes = (payload.len() + 1) as u64;
        assert!(matches!(
            UpdateVerifier::verify_artifact_file(&bad_size, "aarch64-apple-darwin", &artifact_path),
            Err(UpdateError::ArtifactSizeMismatch { .. })
        ));

        let mut bad_hash = manifest;
        bad_hash.artifacts[0].sha256_hex = "ff".repeat(32);
        assert!(matches!(
            UpdateVerifier::verify_artifact_file(&bad_hash, "aarch64-apple-darwin", &artifact_path),
            Err(UpdateError::ArtifactDigestMismatch { .. })
        ));
    }

    #[tokio::test]
    async fn fetches_verifies_and_downloads_signed_update_and_fails_closed_in_stealth() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use uncentral_core::StealthConfig;

        let k1 = LocalIdentity::generate();
        let k2 = LocalIdentity::generate();
        let k3 = LocalIdentity::generate();

        let payload = b"uncentral-v0.2.0-verified-binary-bytes";
        let payload_sha = hex::encode(Sha256::digest(payload));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let manifest = ReleaseManifest {
            version: String::from("0.2.0"),
            monotonic_build_id: 999,
            published_at_unix: 1_760_000_000,
            release_notes: String::from("Signed release test"),
            artifacts: vec![ReleaseArtifact {
                platform: String::from(current_platform_tag()),
                url: format!("http://{addr}/artifact.bin"),
                sha256_hex: payload_sha,
                size_bytes: payload.len() as u64,
            }],
        };
        let manifest_json = serde_json::to_string(&manifest).unwrap();
        let envelope = SignedReleaseEnvelope {
            manifest_json: manifest_json.clone(),
            signatures: vec![
                sign_manifest(&manifest_json, &k1, "k1"),
                sign_manifest(&manifest_json, &k2, "k2"),
            ],
        };
        let env_bytes = serde_json::to_vec(&envelope).unwrap();
        let payload_vec = payload.to_vec();

        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let mut req = [0u8; 1024];
                let n = s.read(&mut req).await.unwrap_or(0);
                let text = String::from_utf8_lossy(&req[..n]);
                let body = if text.starts_with("GET /artifact.bin") {
                    &payload_vec
                } else {
                    &env_bytes
                };
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(hdr.as_bytes()).await;
                let _ = s.write_all(body).await;
            }
        });

        let verifier = UpdateVerifier::new(
            vec![
                k1.public_key_bytes(),
                k2.public_key_bytes(),
                k3.public_key_bytes(),
            ],
            2,
            10,
        );
        let url = format!("http://{addr}/release-manifest.signed.json");

        // Stealth without SOCKS5 proxy must fail closed
        let stealth_no_proxy = NetworkMode::Stealth(StealthConfig {
            socks5_proxy: None,
            vpn_interface: None,
            prefer_onion_relays: true,
        });
        assert!(matches!(
            check_for_update(&url, &verifier, current_platform_tag(), &stealth_no_proxy).await,
            Err(UpdateError::Network(_))
        ));

        // Everyday mode fetches, verifies 2-of-3 Ed25519 signatures, and downloads verified binary
        let (verified_manifest, _) = check_for_update(
            &url,
            &verifier,
            current_platform_tag(),
            &NetworkMode::Everyday,
        )
        .await
        .unwrap();
        assert_eq!(verified_manifest.version, "0.2.0");

        let tmp = tempfile::tempdir().unwrap();
        let out_file = tmp.path().join("uncentral.bin");
        let verified_art = download_and_verify_artifact(
            &verified_manifest,
            current_platform_tag(),
            &out_file,
            &NetworkMode::Everyday,
        )
        .await
        .unwrap();
        assert_eq!(verified_art.size_bytes, payload.len() as u64);
        assert_eq!(std::fs::read(&out_file).unwrap(), payload);

        server.abort();
    }
}
