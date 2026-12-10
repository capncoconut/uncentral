//! Read-only, Stealth-safe interoperability bridge for **OpenFace** (`openface.co`):
//! - Fail-open repo lookup against `GET https://openface.co/api/v1/repos/{model|dataset}/{org}/{repo}`
//! - Native Rust Ed25519 verification of `manifest.attestations[]` against **pinned** witness
//!   public keys (zero circular trust on dynamic `/api/v1/witnesses`)
//! - Exact Go `pkg/manifest/manifest.go` v1 `CanonicalDigest` parity (field ordering, `omitempty`,
//!   UTC whole-second RFC3339, and Go HTML-escaped JSON `&`/`<`/`>`)
//! - Canonical `.torrent` blob download (`GET /api/v1/torrents/{infohash_v2}.torrent`) with a
//!   32 MiB cap and strict infohash parity check against the manifest
//! - Read-only endangered Tier-0 swarm discovery (`GET /api/v1/swarm/endangered?verified=true`)
//! - **Zero heartbeats / zero telemetry:** strictly read-only, routes over `socks5h://` fail-closed
//!   in Stealth mode.

use std::collections::{BTreeSet, HashSet};
use std::time::Duration;

use chrono::{DateTime, SubsecRound, Utc};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uncentral_core::{HybridInfoHash, InfoHashV1, InfoHashV2, NetworkMode};
use uncentral_license::classify_license_str;
use url::Url;

use crate::{DiscoveryError, sanitize_public_https_url};

/// Default OpenFace API origin.
pub const OPENFACE_API_BASE: &str = "https://openface.co";

/// Domain separation prefix used by OpenFace v2 (`openface.manifest.v2`) attestations.
/// Eliminates Go `encoding/json` HTML-escaping quirks (`\u0026`) and prevents cross-version replay.
pub const OPENFACE_V2_DOMAIN_PREFIX: &[u8] = b"openface.manifest.v2\n";

/// Maximum `.torrent` download size accepted from OpenFace (32 MiB) to prevent OOM.
const MAX_OPENFACE_TORRENT_BYTES: usize = 32 * 1024 * 1024;

/// Pinned OpenFace Ed25519 witness public keys (`(witness_id, lowercase 64-char hex)`).
/// Pinned locally so manifest witness verification never depends circularly on fetching
/// `/api/v1/witnesses` from the same server that served the manifest.
pub const PINNED_OPENFACE_WITNESS_KEYS: &[(&str, &str)] = &[
    (
        "openface-worker-1",
        "1040fc46439a75614f4efeda20008ee3774a859080b1646e64fa0580fd636e71",
    ),
    (
        "openface-witness-1",
        "61c4c7ba48d414f6a3b191271d2e08e8ab2bfb9a7b22bc3e12c047838c0c0837",
    ),
];

/// OpenFace `FileEntry` inside `openface.manifest.v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenFaceFileEntry {
    pub path: String,
    pub size_bytes: i64,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pieces_root: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub format: String,
}

/// OpenFace automated pickle/supply-chain audit block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenFaceSecurityAudit {
    pub status: String,
    pub has_pickle_files: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pickle_files: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub notes: String,
}

/// Ed25519 witness attestation attached to an OpenFace manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenFaceAttestation {
    pub witness_id: String,
    pub public_key_hex: String,
    pub signature_hex: String,
    pub signed_at: String,
}

/// Immutable OpenFace Manifest v1 descriptor (`pkg/manifest/manifest.go`).
///
/// Field order intentionally matches Go's `manifest.Manifest` struct declaration verbatim so
/// `canonical_digest()` produces byte-identical JSON to Go's `json.Marshal`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenFaceManifest {
    pub schema_version: String,
    pub repo_id: String,
    pub repo_type: String,
    pub revision: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub subset: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include_prefixes: Vec<String>,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub part_index: i64,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub part_total: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub upstream_url: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub license: String,
    #[serde(default)]
    pub tier: i64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub summary: String,
    pub total_size_bytes: i64,
    pub piece_length: i64,
    pub infohash_v1: String,
    pub infohash_v2: String,
    pub magnet_uri: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub webseeds: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trackers: Vec<String>,
    pub files: Vec<OpenFaceFileEntry>,
    pub security: OpenFaceSecurityAudit,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attestations: Vec<OpenFaceAttestation>,
    pub created_at: String,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_zero_i64(n: &i64) -> bool {
    *n == 0
}

impl OpenFaceManifest {
    /// Parses the hybrid v1/v2 BitTorrent infohash declared by this manifest.
    pub fn hybrid_infohash(&self) -> Option<HybridInfoHash> {
        let v1 = self.infohash_v1.trim().parse::<InfoHashV1>().ok();
        let v2 = self.infohash_v2.trim().parse::<InfoHashV2>().ok();
        if v1.is_none() && v2.is_none() {
            return None;
        }
        Some(HybridInfoHash { v1, v2 })
    }

    /// Returns only sanitized public HTTPS web-seed URLs (blocks cleartext HTTP, userinfo, and
    /// private/loopback/link-local SSRF targets).
    pub fn safe_web_seeds(&self) -> Vec<String> {
        self.webseeds
            .iter()
            .filter_map(|u| sanitize_public_https_url(u))
            .collect()
    }

    /// Computes the canonical SHA-256 digest signed by OpenFace witness attestations:
    /// - **`openface.manifest.v1`** (exact Go `pkg/manifest/manifest.go::CanonicalDigest` parity):
    ///   clears `attestations = []`, `summary = ""`, `tier = 0`, truncates `created_at` to UTC
    ///   whole seconds RFC3339, serializes compact JSON, applies Go HTML escaping (`&` -> `\u0026`,
    ///   `<` -> `\u003c`, `>` -> `\u003e`), and returns `SHA256(go_json_bytes)`.
    /// - **`openface.manifest.v2`** (language-neutral domain-separated format):
    ///   same normalized fields serialized as clean RFC 8259 compact JSON (no Go HTML escaping),
    ///   prefixed with [`OPENFACE_V2_DOMAIN_PREFIX`] (`"openface.manifest.v2\n"`), and hashed with
    ///   SHA-256 (`SHA256(prefix || json_bytes)`).
    /// - Any unknown `schema_version` fails closed with [`DiscoveryError::InvalidSignature`].
    pub fn canonical_digest(&self) -> Result<[u8; 32], DiscoveryError> {
        let mut clone = self.clone();
        clone.attestations.clear();
        clone.summary.clear();
        clone.tier = 0;

        let parsed_ts: DateTime<Utc> = clone
            .created_at
            .parse::<DateTime<Utc>>()
            .map_err(|_| DiscoveryError::InvalidSignature)?;
        clone.created_at = parsed_ts
            .trunc_subsecs(0)
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

        let raw_json = serde_json::to_string(&clone)?;
        match clone.schema_version.as_str() {
            "openface.manifest.v1" => {
                let go_json = escape_go_json_html(&raw_json);
                Ok(Sha256::digest(go_json.as_bytes()).into())
            }
            "openface.manifest.v2" => {
                let mut hasher = Sha256::new();
                hasher.update(OPENFACE_V2_DOMAIN_PREFIX);
                hasher.update(raw_json.as_bytes());
                Ok(hasher.finalize().into())
            }
            _ => Err(DiscoveryError::InvalidSignature),
        }
    }

    /// Verifies a single Ed25519 witness attestation directly over `canonical_digest()`.
    pub fn verify_attestation(&self, att: &OpenFaceAttestation) -> bool {
        let pk_hex = att.public_key_hex.trim();
        let sig_hex = att.signature_hex.trim();
        if pk_hex.len() != 64 || sig_hex.len() != 128 {
            return false;
        }
        let Ok(pk_bytes) = hex::decode(pk_hex) else {
            return false;
        };
        let Ok(pk_arr): Result<[u8; 32], _> = pk_bytes.try_into() else {
            return false;
        };
        let Ok(vk) = VerifyingKey::from_bytes(&pk_arr) else {
            return false;
        };
        let Ok(sig_bytes) = hex::decode(sig_hex) else {
            return false;
        };
        let Ok(sig_arr): Result<[u8; 64], _> = sig_bytes.try_into() else {
            return false;
        };
        let sig = Signature::from_bytes(&sig_arr);
        let Ok(digest) = self.canonical_digest() else {
            return false;
        };
        vk.verify_strict(&digest, &sig).is_ok()
    }

    /// Counts distinct **pinned** OpenFace witness keys (`PINNED_OPENFACE_WITNESS_KEYS`) with
    /// cryptographically valid Ed25519 signatures on this manifest.
    pub fn verified_pinned_witness_count(&self) -> usize {
        self.verified_witness_count_against(PINNED_OPENFACE_WITNESS_KEYS)
    }

    /// Counts distinct trusted witness keys from `pinned_keys` (`(id, lower_hex_pk)`) that hold
    /// valid Ed25519 signatures on this manifest.
    pub fn verified_witness_count_against(&self, pinned_keys: &[(&str, &str)]) -> usize {
        let mut seen = BTreeSet::new();
        for att in &self.attestations {
            let pk_lc = att.public_key_hex.trim().to_ascii_lowercase();
            let is_pinned = pinned_keys
                .iter()
                .any(|(_, pinned)| pinned.eq_ignore_ascii_case(&pk_lc));
            if is_pinned && !seen.contains(&pk_lc) && self.verify_attestation(att) {
                seen.insert(pk_lc);
            }
        }
        seen.len()
    }
}

/// Escapes `&`, `<`, and `>` identically to Go's `encoding/json.Marshal` default `SetEscapeHTML(true)`.
fn escape_go_json_html(json_str: &str) -> String {
    let mut out = String::with_capacity(json_str.len() + 32);
    for ch in json_str.chars() {
        match ch {
            '&' => out.push_str("\\u0026"),
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            other => out.push(other),
        }
    }
    out
}

/// Repo listing envelope returned by `GET https://openface.co/api/v1/repos/{model|dataset}/{org}/{repo}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenFaceListing {
    pub manifest: OpenFaceManifest,
    #[serde(default)]
    pub seeder_count: u32,
    #[serde(default)]
    pub health: Option<String>,
    #[serde(default)]
    pub verified_witnesses: u32,
    #[serde(default)]
    pub has_torrent_blob: bool,
}

impl OpenFaceListing {
    /// Builds the canonical same-origin `.torrent` URL (`/api/v1/torrents/{infohash_v2}.torrent`),
    /// strictly validating `infohash_v2` as 64 lowercase hex characters.
    pub fn torrent_url(&self, base_url: &str) -> Option<String> {
        if !self.has_torrent_blob {
            return None;
        }
        let v2 = self
            .manifest
            .infohash_v2
            .trim()
            .parse::<InfoHashV2>()
            .ok()?;
        let base = Url::parse(base_url).ok()?;
        if !base.username().is_empty() || base.password().is_some() {
            return None;
        }
        let resolved = base
            .join(&format!("/api/v1/torrents/{}.torrent", v2.to_hex()))
            .ok()?;
        if resolved.origin() != base.origin() {
            return None;
        }
        Some(resolved.to_string())
    }
}

/// Response envelope returned by `GET https://openface.co/api/v1/swarm/endangered?verified=true`.
#[derive(Debug, Clone, Deserialize)]
struct EndangeredResponse {
    #[serde(default)]
    items: Vec<OpenFaceListing>,
}

fn build_http_client(network_mode: &NetworkMode) -> Result<reqwest::Client, DiscoveryError> {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(12))
        .referer(false)
        .user_agent(if network_mode.is_stealth() {
            "Mozilla/5.0"
        } else {
            "Uncentral/0.1"
        });
    if let Some(proxy_url) = network_mode
        .stealth_socks5h_proxy()
        .map_err(|e| DiscoveryError::Transport(e.to_owned()))?
    {
        builder = builder.no_proxy().proxy(reqwest::Proxy::all(&proxy_url)?);
    }
    Ok(builder.build()?)
}

fn is_valid_repo_id(repo_id: &str) -> bool {
    let parts: Vec<&str> = repo_id.split('/').collect();
    parts.len() == 2
        && parts
            .iter()
            .all(|p| !p.is_empty() && *p != "." && *p != "..")
        && repo_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
}

/// Queries OpenFace's public read-only API for a model or dataset manifest.
/// Fail-open: returns `Ok(None)` when the repo is not archived on OpenFace.
/// Strictly Stealth-aware (`socks5h://` fail-closed) and NEVER sends heartbeats.
pub async fn lookup_openface_listing(
    repo_id: &str,
    is_dataset: bool,
    subset: Option<&str>,
    network_mode: &NetworkMode,
) -> Result<Option<OpenFaceListing>, DiscoveryError> {
    lookup_openface_listing_at(OPENFACE_API_BASE, repo_id, is_dataset, subset, network_mode).await
}

/// Same as [`lookup_openface_listing`] with a configurable base URL for mirrors/tests.
pub async fn lookup_openface_listing_at(
    base_url: &str,
    repo_id: &str,
    is_dataset: bool,
    subset: Option<&str>,
    network_mode: &NetworkMode,
) -> Result<Option<OpenFaceListing>, DiscoveryError> {
    let repo_id = repo_id.trim();
    if !is_valid_repo_id(repo_id) {
        return Ok(None);
    }
    let kind = if is_dataset { "dataset" } else { "model" };
    let client = build_http_client(network_mode)?;
    let mut url = Url::parse(&format!(
        "{}/api/v1/repos/{kind}/{repo_id}",
        base_url.trim_end_matches('/')
    ))?;
    if let Some(sub) = subset.map(str::trim).filter(|s| !s.is_empty()) {
        url.query_pairs_mut().append_pair("subset", sub);
    }

    let resp = client.get(url).send().await?;
    let status = resp.status();
    if status.as_u16() == 404 || status.as_u16() == 401 || status.as_u16() == 403 {
        return Ok(None);
    }
    if !status.is_success() {
        return Err(DiscoveryError::Transport(format!(
            "openface API returned HTTP {status}"
        )));
    }
    let listing = resp.json::<OpenFaceListing>().await?;
    Ok(Some(listing))
}

/// Downloads the canonical `.torrent` blob for an [`OpenFaceListing`], enforcing a 32 MiB size cap
/// and strictly verifying that the parsed `.torrent` computes to the EXACT `infohash_v1` /
/// `infohash_v2` declared in `listing.manifest`.
pub async fn fetch_openface_torrent(
    listing: &OpenFaceListing,
    network_mode: &NetworkMode,
) -> Result<Option<Vec<u8>>, DiscoveryError> {
    fetch_openface_torrent_at(OPENFACE_API_BASE, listing, network_mode).await
}

/// Same as [`fetch_openface_torrent`] with a configurable base URL for mirrors/tests.
pub async fn fetch_openface_torrent_at(
    base_url: &str,
    listing: &OpenFaceListing,
    network_mode: &NetworkMode,
) -> Result<Option<Vec<u8>>, DiscoveryError> {
    let Some(url) = listing.torrent_url(base_url) else {
        return Ok(None);
    };
    let expected = listing
        .manifest
        .hybrid_infohash()
        .ok_or(DiscoveryError::InvalidSignature)?;

    let client = build_http_client(network_mode)?;
    let mut resp = client.get(&url).send().await?;
    if !resp.status().is_success() {
        return Ok(None);
    }
    if let Some(cl) = resp.content_length()
        && cl > MAX_OPENFACE_TORRENT_BYTES as u64
    {
        return Err(DiscoveryError::Transport(format!(
            "openface torrent exceeds maximum size ({cl} bytes)"
        )));
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if out.len().saturating_add(chunk.len()) > MAX_OPENFACE_TORRENT_BYTES {
            return Err(DiscoveryError::Transport(String::from(
                "openface torrent stream exceeded 32 MiB safety cap",
            )));
        }
        out.extend_from_slice(&chunk);
    }

    // Cryptographically verify that the downloaded `.torrent` matches the manifest's infohashes.
    let actual = uncentral_hasher::parse_torrent_infohashes(&out)
        .map_err(|_| DiscoveryError::InvalidSignature)?;
    if let Some(exp_v1) = expected.v1
        && actual.v1 != Some(exp_v1)
    {
        return Err(DiscoveryError::InvalidSignature);
    }
    if let Some(exp_v2) = expected.v2
        && actual.v2 != Some(exp_v2)
    {
        return Err(DiscoveryError::InvalidSignature);
    }
    Ok(Some(out))
}

/// Fetches OpenFace's read-only list of endangered Tier-0 verified repositories so archivist
/// nodes can prioritize seeding rare open-weight models and datasets.
pub async fn fetch_openface_endangered(
    network_mode: &NetworkMode,
) -> Result<Vec<OpenFaceListing>, DiscoveryError> {
    fetch_openface_endangered_at(OPENFACE_API_BASE, network_mode).await
}

/// Same as [`fetch_openface_endangered`] with a configurable base URL for mirrors/tests.
pub async fn fetch_openface_endangered_at(
    base_url: &str,
    network_mode: &NetworkMode,
) -> Result<Vec<OpenFaceListing>, DiscoveryError> {
    let client = build_http_client(network_mode)?;
    let url = format!(
        "{}/api/v1/swarm/endangered?verified=true",
        base_url.trim_end_matches('/')
    );
    let resp = client.get(&url).send().await?;
    if !resp.status().is_success() {
        return Err(DiscoveryError::Transport(format!(
            "openface endangered API returned HTTP {}",
            resp.status()
        )));
    }
    let body = resp.json::<EndangeredResponse>().await?;
    Ok(body.items)
}

/// Selects the highest-priority verified, permissive-licensed endangered OpenFace repositories
/// that are not yet installed locally and fit within `max_bytes`.
///
/// Safety invariants:
/// - **Pinned cryptographic verification:** rejects any listing without at least one valid
///   Ed25519 signature from `PINNED_OPENFACE_WITNESS_KEYS`.
/// - **Anti-malware / pickle gate:** skips repositories flagged with pickle files
///   (`manifest.security.has_pickle_files`) or non-empty `pickle_files`.
/// - **SPDX redistributable license gate:** only selects licenses that satisfy
///   `uncentral_license::classify_license_str(...).allows_auto_seed()`.
/// - **Rarity-first greedy packing:** sorts by `(seeder_count, size_bytes, repo_id)` so the
///   rarest zero-seeder / single-seeder models are rescued first while maximizing rescued count
///   within `max_bytes`.
pub fn select_rescue_candidates<S: std::hash::BuildHasher>(
    items: &[OpenFaceListing],
    already_installed_repo_ids: &HashSet<String, S>,
    max_bytes: u64,
) -> Vec<OpenFaceListing> {
    if max_bytes == 0 {
        return Vec::new();
    }
    let installed_lower: HashSet<String> = already_installed_repo_ids
        .iter()
        .map(|r| r.trim().to_ascii_lowercase())
        .collect();

    let mut eligible: Vec<(u32, u64, &OpenFaceListing)> = items
        .iter()
        .filter_map(|item| {
            let size = u64::try_from(item.manifest.total_size_bytes).ok()?;
            if size == 0 || size > max_bytes {
                return None;
            }
            if item.manifest.magnet_uri.trim().is_empty() {
                return None;
            }
            if item.manifest.security.has_pickle_files
                || !item.manifest.security.pickle_files.is_empty()
            {
                return None;
            }
            if !classify_license_str(&item.manifest.license).allows_auto_seed() {
                return None;
            }
            let repo_lc = item.manifest.repo_id.trim().to_ascii_lowercase();
            if repo_lc.is_empty() || installed_lower.contains(&repo_lc) {
                return None;
            }
            if item.manifest.verified_pinned_witness_count() == 0 {
                return None;
            }
            Some((item.seeder_count, size, item))
        })
        .collect();

    eligible.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.manifest.repo_id.cmp(&b.2.manifest.repo_id))
    });

    let mut used = 0u64;
    let mut seen_repos = HashSet::new();
    let mut selected = Vec::new();
    for (_, size, item) in eligible {
        let repo_lc = item.manifest.repo_id.trim().to_ascii_lowercase();
        if !seen_repos.insert(repo_lc) {
            continue;
        }
        if used.saturating_add(size) <= max_bytes {
            used = used.saturating_add(size);
            selected.push(item.clone());
        }
    }
    selected
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Signer as _;
    use uncentral_core::StealthConfig;

    /// Real signed manifest fixture captured verbatim from
    /// `GET https://openface.co/api/v1/repos/model/Qwen/Qwen3-0.6B-FP8`
    /// and verified cryptographically in Rust against pinned `openface-witness-1`!
    const REAL_OPENFACE_QWEN3_RESPONSE: &str = r#"{
        "manifest": {
            "schema_version": "openface.manifest.v1",
            "repo_id": "Qwen/Qwen3-0.6B-FP8",
            "repo_type": "model",
            "revision": "e5be08033360965ceca7b0ffd72d521a51331ce0",
            "upstream_url": "https://huggingface.co/Qwen/Qwen3-0.6B-FP8",
            "license": "apache-2.0",
            "tier": 0,
            "tags": ["transformers","safetensors","qwen3","text-generation","conversational","arxiv:2505.09388","base_model:Qwen/Qwen3-0.6B","base_model:quantized:Qwen/Qwen3-0.6B","license:apache-2.0","text-generation-inference","endpoints_compatible","fp8","region:us"],
            "summary": "Compact 0.6B FP8 Apache-2.0 model with dual thinking/non-thinking modes for on-device & edge AI.",
            "total_size_bytes": 1078885538,
            "piece_length": 4194304,
            "infohash_v1": "8a1119f0a8d10b3985c22ad66bf74b6f2944e9e8",
            "infohash_v2": "395ac0c66a6532ba8a6e2b9c733f8067b4288396aacca9cb6de10d2456754731",
            "magnet_uri": "magnet:?xt=urn:btmh:1220395ac0c66a6532ba8a6e2b9c733f8067b4288396aacca9cb6de10d2456754731&xt=urn:btih:8a1119f0a8d10b3985c22ad66bf74b6f2944e9e8&dn=Qwen--Qwen3-0.6B-FP8%40e5be08033360&tr=udp%3A%2F%2Ftracker.opentrackr.org%3A1337%2Fannounce&tr=udp%3A%2F%2Fopen.stealth.si%3A80%2Fannounce&tr=udp%3A%2F%2Ftracker.torrent.eu.org%3A451%2Fannounce&tr=udp%3A%2F%2Fexodus.desync.com%3A6969%2Fannounce&ws=https%3A%2F%2Fopenface.co%2Fws%2Fmodel%2FQwen%2FQwen3-0.6B-FP8%2Fe5be08033360965ceca7b0ffd72d521a51331ce0%2F&ws=https%3A%2F%2Fhuggingface.co%2FQwen%2FQwen3-0.6B-FP8%2Fresolve%2Fe5be08033360965ceca7b0ffd72d521a51331ce0%2F",
            "webseeds": [
                "https://openface.co/ws/model/Qwen/Qwen3-0.6B-FP8/e5be08033360965ceca7b0ffd72d521a51331ce0/",
                "https://huggingface.co/Qwen/Qwen3-0.6B-FP8/resolve/e5be08033360965ceca7b0ffd72d521a51331ce0/"
            ],
            "trackers": [
                "udp://tracker.opentrackr.org:1337/announce",
                "udp://open.stealth.si:80/announce",
                "udp://tracker.torrent.eu.org:451/announce",
                "udp://exodus.desync.com:6969/announce"
            ],
            "files": [
                {"path":".gitattributes","size_bytes":1570,"sha256":"34448b82c17d60fec9b65b1f093c115ddbaadc04beb1b0140b6bfed2e012a930","pieces_root":"34448b82c17d60fec9b65b1f093c115ddbaadc04beb1b0140b6bfed2e012a930","format":"gitattributes"},
                {"path":"LICENSE","size_bytes":11343,"sha256":"832dd9e00a68dd83b3c3fb9f5588dad7dcf337a0db50f7d9483f310cd292e92e","pieces_root":"832dd9e00a68dd83b3c3fb9f5588dad7dcf337a0db50f7d9483f310cd292e92e","format":"raw"},
                {"path":"README.md","size_bytes":14794,"sha256":"3d104161549f782e12c9da63af44d1d898a090b7c0a1a0bcb53ce69569ee0d4b","pieces_root":"3d104161549f782e12c9da63af44d1d898a090b7c0a1a0bcb53ce69569ee0d4b","format":"md"},
                {"path":"config.json","size_bytes":894,"sha256":"06cfd761f687dc74c366a546949c2896b18854a647dac9ea6e43b849d57dbd47","pieces_root":"06cfd761f687dc74c366a546949c2896b18854a647dac9ea6e43b849d57dbd47","format":"json"},
                {"path":"generation_config.json","size_bytes":121,"sha256":"540b03fee8f853896e3bae7fa06f2d540360eba69b63ce1815d55e539214bd9b","pieces_root":"540b03fee8f853896e3bae7fa06f2d540360eba69b63ce1815d55e539214bd9b","format":"json"},
                {"path":"merges.txt","size_bytes":1671853,"sha256":"8831e4f1a044471340f7c0a83d7bd71306a5b867e95fd870f74d0c5308a904d5","pieces_root":"45381a086043ee0aa8cca575bc98cc12c1decd8bef1e6744c4bd2861e7d612b0","format":"txt"},
                {"path":"model.safetensors","size_bytes":1062975744,"sha256":"0ea0df1b2e16e0039d33f7381a47a157735963ac201e9dc4780be174a2283510","pieces_root":"650566066f181d8b7d4ebf62552a36c90787a72b53e0f98df4b488b04657ce84","format":"safetensors"},
                {"path":"tokenizer.json","size_bytes":11422654,"sha256":"aeb13307a71acd8fe81861d94ad54ab689df773318809eed3cbe794b4492dae4","pieces_root":"34a9f64ac43f1ca06b13d7aa60e48bb27d108a12f56b77766d79797c4fe76907","format":"json"},
                {"path":"tokenizer_config.json","size_bytes":9732,"sha256":"d5d09f07b48c3086c508b30d1c9114bd1189145b74e982a265350c923acd8101","pieces_root":"d5d09f07b48c3086c508b30d1c9114bd1189145b74e982a265350c923acd8101","format":"json"},
                {"path":"vocab.json","size_bytes":2776833,"sha256":"ca10d7e9fb3ed18575dd1e277a2579c16d108e32f27439684afa0e10b1440910","pieces_root":"802efa71898c48ac374d63113632584cb62978440b3f96112cbb6d57ab633e96","format":"json"}
            ],
            "security": {
                "status": "safe",
                "has_pickle_files": false,
                "notes": "No pickle-based executable weight files detected."
            },
            "attestations": [
                {
                    "witness_id": "openface-witness-1",
                    "public_key_hex": "61c4c7ba48d414f6a3b191271d2e08e8ab2bfb9a7b22bc3e12c047838c0c0837",
                    "signature_hex": "ce1daf821828ee34052bdcafe24cc761f2e2b26a4463b3bbb95acdf890aec4fd910ed1927cff669e9b76e2036077eb94b83536f66cf1afaf6f4be677e252dc05",
                    "signed_at": "2026-12-10T14:08:46Z"
                }
            ],
            "created_at": "2026-12-10T14:08:46Z"
        },
        "seeder_count": 1,
        "health": "endangered",
        "verified_witnesses": 1,
        "has_torrent_blob": true
    }"#;

    #[test]
    fn verifies_real_live_openface_ed25519_witness_attestation_and_rejects_tamper() {
        let mut listing: OpenFaceListing =
            serde_json::from_str(REAL_OPENFACE_QWEN3_RESPONSE).expect("parse real openface json");
        assert_eq!(listing.manifest.verified_pinned_witness_count(), 1);
        assert_eq!(
            listing.torrent_url(OPENFACE_API_BASE).as_deref(),
            Some(
                "https://openface.co/api/v1/torrents/395ac0c66a6532ba8a6e2b9c733f8067b4288396aacca9cb6de10d2456754731.torrent"
            )
        );
        assert_eq!(listing.manifest.safe_web_seeds().len(), 2);

        // Editorial fields (`summary`, `tier`) are excluded from CanonicalDigest per manifest.go:
        listing.manifest.summary = String::from("Updated editorial summary");
        listing.manifest.tier = 2;
        assert_eq!(listing.manifest.verified_pinned_witness_count(), 1);

        // Tampering ANY immutable field (e.g. a file SHA-256) MUST fail cryptographic verification!
        listing.manifest.files[0].sha256 = "0".repeat(64);
        assert_eq!(listing.manifest.verified_pinned_witness_count(), 0);
    }

    #[test]
    fn rejects_unpinned_witness_key_and_unsafe_webseeds() {
        let mut listing: OpenFaceListing =
            serde_json::from_str(REAL_OPENFACE_QWEN3_RESPONSE).expect("parse fixture");
        // Valid signature from an UNPINNED key must count as 0 pinned witnesses
        let fake_sk = ed25519_dalek::SigningKey::from_bytes(&[0x42u8; 32]);
        let digest = listing.manifest.canonical_digest().unwrap();
        let sig = fake_sk.sign(&digest);
        listing.manifest.attestations = vec![OpenFaceAttestation {
            witness_id: String::from("rogue-witness"),
            public_key_hex: hex::encode(fake_sk.verifying_key().to_bytes()),
            signature_hex: hex::encode(sig.to_bytes()),
            signed_at: String::from("2026-12-10T14:08:46Z"),
        }];
        assert!(
            listing
                .manifest
                .verify_attestation(&listing.manifest.attestations[0])
        );
        assert_eq!(listing.manifest.verified_pinned_witness_count(), 0);

        // Unsafe webseeds (http://, loopback, IMDS, userinfo) must be stripped
        listing.manifest.webseeds = vec![
            String::from("http://169.254.169.254/latest/meta-data/"),
            String::from("https://user:pass@evil.example/a/"),
            String::from("https://127.0.0.1:7869/"),
            String::from("https://openface.co/ws/model/Qwen/Qwen3-0.6B-FP8/abc/"),
        ];
        assert_eq!(
            listing.manifest.safe_web_seeds(),
            vec![String::from(
                "https://openface.co/ws/model/Qwen/Qwen3-0.6B-FP8/abc/"
            )]
        );
    }

    #[tokio::test]
    async fn stealth_without_proxy_fails_closed() {
        let stealth_no_proxy = NetworkMode::Stealth(StealthConfig {
            socks5_proxy: None,
            vpn_interface: None,
            prefer_onion_relays: true,
        });
        assert!(
            lookup_openface_listing("Qwen/Qwen3-0.6B-FP8", false, None, &stealth_no_proxy)
                .await
                .is_err()
        );
    }

    #[test]
    fn select_rescue_candidates_enforces_pinned_witness_license_pickle_and_budget() {
        let valid: OpenFaceListing =
            serde_json::from_str(REAL_OPENFACE_QWEN3_RESPONSE).expect("parse fixture");

        // Unpinned / forged attestation must be rejected
        let mut unpinned = valid.clone();
        unpinned.manifest.repo_id = String::from("evil/Unverified-Model");
        unpinned.manifest.attestations.clear();
        unpinned.seeder_count = 0;

        // Pickle-flagged repo must be rejected even if attested
        let mut pickled = valid.clone();
        pickled.manifest.security.has_pickle_files = true;

        // Non-permissive license must be rejected
        let mut restricted = valid.clone();
        restricted.manifest.license = String::from("cc-by-nc-4.0");

        let candidates = vec![unpinned, pickled, restricted, valid.clone()];

        // Tight budget smaller than 1.07 GB excludes Qwen3
        let empty = HashSet::new();
        assert_eq!(
            select_rescue_candidates(&candidates, &empty, 500_000_000).len(),
            0
        );

        // 2 GiB budget selects only the verified, permissive, pickle-free Qwen3 listing
        let selected = select_rescue_candidates(&candidates, &empty, 2 * 1024 * 1024 * 1024);
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].manifest.repo_id, "Qwen/Qwen3-0.6B-FP8");

        // Already-installed check is case-insensitive
        let mut installed = HashSet::new();
        installed.insert(String::from("qwen/qwen3-0.6b-fp8"));
        assert_eq!(
            select_rescue_candidates(&candidates, &installed, 10 * 1024 * 1024 * 1024).len(),
            0
        );
    }

    #[test]
    fn openface_v2_domain_separated_attestation_verifies_and_blocks_cross_version_replay() {
        let mut listing: OpenFaceListing =
            serde_json::from_str(REAL_OPENFACE_QWEN3_RESPONSE).expect("parse fixture");
        let v1_digest = listing.manifest.canonical_digest().expect("v1 digest");

        // Switch schema to v2 (language-neutral, domain-separated, no Go \u0026 escaping)
        listing.manifest.schema_version = String::from("openface.manifest.v2");
        let v2_digest = listing.manifest.canonical_digest().expect("v2 digest");
        assert_ne!(
            v1_digest, v2_digest,
            "v1 and v2 digests must be domain-separated"
        );

        // Replaying the existing v1 pinned signature onto v2 MUST fail
        assert_eq!(listing.manifest.verified_pinned_witness_count(), 0);

        // Sign v2 digest with a test witness key and verify against a pinned list
        let witness_sk = ed25519_dalek::SigningKey::from_bytes(&[0x7Au8; 32]);
        let witness_pk_hex = hex::encode(witness_sk.verifying_key().to_bytes());
        let sig = witness_sk.sign(&v2_digest);
        listing.manifest.attestations = vec![OpenFaceAttestation {
            witness_id: String::from("openface-witness-v2"),
            public_key_hex: witness_pk_hex.clone(),
            signature_hex: hex::encode(sig.to_bytes()),
            signed_at: String::from("2026-12-11T00:00:00Z"),
        }];
        let pinned = [("openface-witness-v2", witness_pk_hex.as_str())];
        assert_eq!(listing.manifest.verified_witness_count_against(&pinned), 1);

        // Downgrading schema_version back to v1 with the v2 signature MUST fail (replay blocked)
        let mut downgraded = listing.manifest.clone();
        downgraded.schema_version = String::from("openface.manifest.v1");
        assert_eq!(downgraded.verified_witness_count_against(&pinned), 0);

        // Unknown future schema version MUST fail closed
        let mut unknown = listing.manifest.clone();
        unknown.schema_version = String::from("openface.manifest.v99");
        assert!(unknown.canonical_digest().is_err());
        assert_eq!(unknown.verified_witness_count_against(&pinned), 0);
    }
}
