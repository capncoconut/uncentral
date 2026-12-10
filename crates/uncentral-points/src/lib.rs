//! Rarity-weighted contribution scoring, non-manipulative local gamification (streaks & badges),
//! hash-chained Ed25519-signed contribution proofs, and opt-in retroactive Base claim export.
//!
//! Strictly non-financial in everyday use: no token, no cryptocurrency, no PoW, no wallet required.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uncentral_core::MONOTONIC_BUILD_ID;
use uncentral_crypto::{
    ContributionProofV1, CryptoError, LocalIdentity, PeerMicroReceipt, RetroClaimAttestation,
    SignedContributionProof, blake3_merkle_root, verify_domain_signature,
};

/// Domain separation prefix for optional signed public leaderboard entries.
pub const DOMAIN_LEADERBOARD_ENTRY: &[u8] = b"uncentral:leaderboard-entry:v1";

const GIB_F64: f64 = 1_073_741_824.0;
/// 48-hour grace period for streaks so travel or reboots never feel punishing.
const STREAK_GRACE_SECONDS: i64 = 48 * 3600;

/// Errors emitted during proof signing or claim export.
#[derive(Debug, Error)]
pub enum PointsError {
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("no contribution proofs available to export")]
    NoProofsToExport,
    #[error("invalid EVM target address: must start with 0x and be 42 characters")]
    InvalidEvmAddress,
}

/// Simple, encouraging local badges (no dark patterns, no pop-up spam).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Badge {
    FirstSeed,
    Archivist,
    NightOwl,
    HundredGb,
    TerabyteClub,
    LanHero,
}

impl Badge {
    /// Human-friendly badge title.
    pub const fn title(self) -> &'static str {
        match self {
            Self::FirstSeed => "First Seed",
            Self::Archivist => "Archivist (Kept rare model alive)",
            Self::NightOwl => "Night Owl (50 GB shared overnight)",
            Self::HundredGb => "100 GB Club",
            Self::TerabyteClub => "1 TB Club",
            Self::LanHero => "LAN Hero",
        }
    }
}

/// Per-model contribution recorded over one epoch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelEpochSample {
    pub infohash_canonical: String,
    /// Verified bytes uploaded to external peers (capped per-peer to resist ping-pong gaming).
    pub bytes_uploaded: u64,
    /// Subset uploaded during night boost hours.
    pub night_bytes_uploaded: u64,
    /// Subset served over local LAN (BEP-14 LSD).
    pub lan_bytes_uploaded: u64,
    /// Milliseconds the model was actively available for seeding.
    pub available_ms: u64,
    /// EMA-smoothed estimate of active seeders in the swarm (`>= 1`).
    pub estimated_seeders: u32,
}

/// Persistent local gamification state (stored AEAD-encrypted on device).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalPointsState {
    pub total_points_milli: u64,
    pub total_bytes_uploaded: u64,
    pub month_bytes_uploaded: u64,
    pub current_month_ym: u32,
    pub night_bytes_uploaded: u64,
    pub lan_bytes_uploaded: u64,
    pub rare_model_days: u32,
    #[serde(default)]
    pub last_rare_day_bucket: i64,
    pub streak_days: u32,
    pub last_active_day_unix: i64,
    pub last_epoch_seq: u64,
    pub last_proof_hash_blake3: [u8; 32],
    pub badges: BTreeSet<Badge>,
}

/// Computes the rarity multiplier $W_{\text{rarity}}(S_m) = \min(8.0,\; 1 + 7 / S_m^{0.75})$.
pub fn rarity_multiplier(estimated_seeders: u32) -> f64 {
    let s = f64::from(estimated_seeders.max(1));
    (1.0 + 7.0 / s.powf(0.75)).min(8.0)
}

/// Computes the gentle diversity bonus $M_{\text{diversity}}(U) \in [1.0, 1.5]$.
pub fn diversity_multiplier(unique_models: usize) -> f64 {
    if unique_models == 0 {
        return 1.0;
    }
    let u = unique_models as f64;
    1.0 + (0.05 * (1.0 + u).ln() * 4.0).min(0.5)
}

/// Computes the streak multiplier $M_{\text{streak}}(D) \in [1.0, 1.25]$.
pub fn streak_multiplier(streak_days: u32) -> f64 {
    1.0 + (0.01 * f64::from(streak_days)).min(0.25)
}

/// Processes a completed contribution epoch, updates local points/streaks/badges, and signs a
/// hash-chained compact [`SignedContributionProof`] (kept strictly on-device unless exported).
pub fn finalize_epoch_and_sign(
    state: &mut LocalPointsState,
    identity: &LocalIdentity,
    period_start_unix: i64,
    period_end_unix: i64,
    current_month_ym: u32,
    samples: &[ModelEpochSample],
    peer_receipts: &[PeerMicroReceipt],
) -> Result<SignedContributionProof, PointsError> {
    // Reset monthly counter cleanly on calendar month rollover
    if state.current_month_ym != current_month_ym {
        state.current_month_ym = current_month_ym;
        state.month_bytes_uploaded = 0;
    }

    let mut total_bytes: u64 = 0;
    let mut total_night: u64 = 0;
    let mut total_lan: u64 = 0;
    let mut max_avail_ms: u64 = 0;
    let mut raw_points: f64 = 0.0;
    let mut had_rare = false;
    let mut model_leaves: Vec<[u8; 32]> = Vec::with_capacity(samples.len());

    for s in samples {
        total_bytes = total_bytes.saturating_add(s.bytes_uploaded);
        total_night = total_night.saturating_add(s.night_bytes_uploaded);
        total_lan = total_lan.saturating_add(s.lan_bytes_uploaded);
        max_avail_ms = max_avail_ms.max(s.available_ms);

        let w = rarity_multiplier(s.estimated_seeders);
        if s.estimated_seeders < 5 && s.available_ms >= 3_600_000 {
            had_rare = true;
        }
        let gib = (s.bytes_uploaded as f64) / GIB_F64;
        let hours = (s.available_ms as f64) / 3_600_000.0;
        raw_points += gib * 100.0 * w + hours * 2.0 * w.sqrt();

        let mut epoch_salt = [0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut epoch_salt);
        let mut h = blake3::Hasher::new();
        h.update(b"uncentral:model-leaf:v1:");
        h.update(&epoch_salt);
        h.update(s.infohash_canonical.as_bytes());
        h.update(&s.bytes_uploaded.to_le_bytes());
        h.update(&s.estimated_seeders.to_le_bytes());
        model_leaves.push(*h.finalize().as_bytes());
    }

    // Update streak with 48-hour grace period if user kept models alive >= 1 hour
    if max_avail_ms >= 3_600_000 {
        if state.last_active_day_unix == 0 {
            state.streak_days = 1;
        } else {
            let gap = period_end_unix - state.last_active_day_unix;
            if gap > STREAK_GRACE_SECONDS {
                state.streak_days = 1;
            } else if gap >= 43_200 {
                state.streak_days = state.streak_days.saturating_add(1);
            }
        }
        state.last_active_day_unix = period_end_unix;
    }

    if had_rare {
        let day_bucket = period_end_unix.div_euclid(86_400);
        if state.rare_model_days == 0 || day_bucket > state.last_rare_day_bucket {
            state.rare_model_days = state.rare_model_days.saturating_add(1);
            state.last_rare_day_bucket = day_bucket;
        }
    }

    let unique_model_ids: BTreeSet<&str> = samples
        .iter()
        .map(|s| s.infohash_canonical.as_str())
        .collect();
    let unique_models = unique_model_ids.len();
    let final_points =
        raw_points * diversity_multiplier(unique_models) * streak_multiplier(state.streak_days);
    let points_milli = (final_points * 1000.0).round().max(0.0) as u64;

    state.total_points_milli = state.total_points_milli.saturating_add(points_milli);
    state.total_bytes_uploaded = state.total_bytes_uploaded.saturating_add(total_bytes);
    state.month_bytes_uploaded = state.month_bytes_uploaded.saturating_add(total_bytes);
    state.night_bytes_uploaded = state.night_bytes_uploaded.saturating_add(total_night);
    state.lan_bytes_uploaded = state.lan_bytes_uploaded.saturating_add(total_lan);

    // Evaluate light local badges
    if state.total_bytes_uploaded > 0 || !samples.is_empty() {
        state.badges.insert(Badge::FirstSeed);
    }
    if state.rare_model_days >= 7 {
        state.badges.insert(Badge::Archivist);
    }
    if state.night_bytes_uploaded >= 50 * 1_000_000_000 {
        state.badges.insert(Badge::NightOwl);
    }
    if state.total_bytes_uploaded >= 100 * 1_000_000_000 {
        state.badges.insert(Badge::HundredGb);
    }
    if state.total_bytes_uploaded >= 1_000_000_000_000 {
        state.badges.insert(Badge::TerabyteClub);
    }
    if state.lan_bytes_uploaded > 0 {
        state.badges.insert(Badge::LanHero);
    }

    // Verify and deduplicate optional peer-witnessed micro-receipts
    let mut attested_bytes = 0u64;
    let mut witness_leaves = Vec::new();
    let mut seen_receipts: BTreeSet<[u8; 32]> = BTreeSet::new();
    for receipt in peer_receipts {
        if receipt.verify().is_ok() {
            let mut h = blake3::Hasher::new();
            h.update(&receipt.downloader_pubkey);
            h.update(&receipt.signature_ed25519);
            let leaf = *h.finalize().as_bytes();
            if seen_receipts.insert(leaf) {
                attested_bytes = attested_bytes.saturating_add(receipt.bytes_received);
                witness_leaves.push(leaf);
            }
        }
    }

    let next_seq = state.last_epoch_seq.saturating_add(1);
    let proof = ContributionProofV1 {
        schema_version: 1,
        pubkey_ed25519: identity.public_key_bytes().to_vec(),
        epoch_seq: next_seq,
        period_start_unix,
        period_end_unix,
        prev_proof_blake3: state.last_proof_hash_blake3.to_vec(),
        bytes_uploaded: total_bytes,
        peer_attested_bytes: attested_bytes.min(total_bytes),
        rarity_weighted_points_milli: points_milli,
        hours_available_milli: (max_avail_ms / 3_600) as u32,
        unique_models_kept_alive: unique_models.min(usize::from(u16::MAX)) as u16,
        model_merkle_root: blake3_merkle_root(&model_leaves).to_vec(),
        witness_merkle_root: (!witness_leaves.is_empty())
            .then(|| blake3_merkle_root(&witness_leaves).to_vec()),
        app_build_id: MONOTONIC_BUILD_ID,
    };

    let signed = identity.sign_contribution_proof(&proof)?;
    state.last_epoch_seq = next_seq;
    state.last_proof_hash_blake3 = signed.proof_hash_blake3();
    Ok(signed)
}

/// Complete, self-verifying export bundle for a future one-time opt-in retroactive claim on Base.
/// Never created or transmitted automatically.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetroactiveClaimBundle {
    pub schema_version: u16,
    pub claim_attestation: RetroClaimAttestation,
    pub proofs: Vec<SignedContributionProof>,
    pub total_verified_bytes: u64,
    pub total_rarity_points_milli: u64,
}

/// Base mainnet chain ID (`8453`).
pub const BASE_MAINNET_CHAIN_ID: u64 = 8453;

/// Generates a one-time opt-in claim bundle binding local hash-chained proofs to a fresh Base address.
pub fn export_retroactive_claim_bundle(
    identity: &LocalIdentity,
    target_base_address: &str,
    proofs: Vec<SignedContributionProof>,
) -> Result<RetroactiveClaimBundle, PointsError> {
    let trimmed = target_base_address.trim();
    if trimmed.len() != 42
        || !trimmed.starts_with("0x")
        || !trimmed[2..].bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(PointsError::InvalidEvmAddress);
    }
    if proofs.is_empty() {
        return Err(PointsError::NoProofsToExport);
    }

    // Verify full hash chain integrity before exporting
    let mut expected_prev = [0u8; 32];
    let mut total_bytes = 0u64;
    let mut total_points = 0u64;
    let mut tip = [0u8; 32];

    for signed in &proofs {
        let decoded = signed.verify_and_decode()?;
        if decoded.prev_proof_blake3.as_slice() != expected_prev {
            return Err(PointsError::Crypto(CryptoError::InvalidSignature));
        }
        total_bytes = total_bytes.saturating_add(decoded.bytes_uploaded);
        total_points = total_points.saturating_add(decoded.rarity_weighted_points_milli);
        tip = signed.proof_hash_blake3();
        expected_prev = tip;
    }

    let claim_attestation = identity.sign_retro_claim(BASE_MAINNET_CHAIN_ID, trimmed, tip);
    Ok(RetroactiveClaimBundle {
        schema_version: 1,
        claim_attestation,
        proofs,
        total_verified_bytes: total_bytes,
        total_rarity_points_milli: total_points,
    })
}

/// Optional, self-signed leaderboard submission linking a local anonymous Ed25519 keypair
/// (optionally paired with a GitHub username from Device Flow) to aggregated contribution stats.
/// Anyone can verify and rank submissions with zero central server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaderboardEntry {
    pub schema_version: u16,
    pub node_pubkey_ed25519_hex: String,
    pub github_login: Option<String>,
    pub total_points: u64,
    pub total_bytes_uploaded: u64,
    pub month_bytes_uploaded: u64,
    pub streak_days: u32,
    pub badges_count: u32,
    pub proof_count: u64,
    pub latest_proof_hash_hex: String,
    pub published_at_unix: i64,
    pub signature_ed25519_hex: String,
}

impl LeaderboardEntry {
    fn canonical_signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(160);
        out.extend_from_slice(&self.schema_version.to_le_bytes());
        out.extend_from_slice(self.node_pubkey_ed25519_hex.as_bytes());
        out.push(0);
        if let Some(ref gh) = self.github_login {
            out.extend_from_slice(gh.as_bytes());
        }
        out.push(0);
        out.extend_from_slice(&self.total_points.to_le_bytes());
        out.extend_from_slice(&self.total_bytes_uploaded.to_le_bytes());
        out.extend_from_slice(&self.month_bytes_uploaded.to_le_bytes());
        out.extend_from_slice(&self.streak_days.to_le_bytes());
        out.extend_from_slice(&self.badges_count.to_le_bytes());
        out.extend_from_slice(&self.proof_count.to_le_bytes());
        out.extend_from_slice(self.latest_proof_hash_hex.as_bytes());
        out.push(0);
        out.extend_from_slice(&self.published_at_unix.to_le_bytes());
        out
    }
}

/// Builds and signs a decentralized [`LeaderboardEntry`] from local points state and hash-chained proofs.
pub fn build_signed_leaderboard_entry(
    identity: &LocalIdentity,
    state: &LocalPointsState,
    proofs: &[SignedContributionProof],
    github_login: Option<String>,
    published_at_unix: i64,
) -> LeaderboardEntry {
    let clean_github = github_login
        .map(|s| s.trim().trim_start_matches('@').to_owned())
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 39
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        });

    let latest_hash = proofs.last().map_or_else(
        || hex::encode(state.last_proof_hash_blake3),
        |p| hex::encode(p.proof_hash_blake3()),
    );

    let mut entry = LeaderboardEntry {
        schema_version: 1,
        node_pubkey_ed25519_hex: hex::encode(identity.public_key_bytes()),
        github_login: clean_github,
        total_points: state.total_points_milli / 1000,
        total_bytes_uploaded: state.total_bytes_uploaded,
        month_bytes_uploaded: state.month_bytes_uploaded,
        streak_days: state.streak_days,
        badges_count: state.badges.len() as u32,
        proof_count: proofs.len() as u64,
        latest_proof_hash_hex: latest_hash,
        published_at_unix,
        signature_ed25519_hex: String::new(),
    };
    let sig = identity.sign_domain(DOMAIN_LEADERBOARD_ENTRY, &entry.canonical_signing_bytes());
    entry.signature_ed25519_hex = hex::encode(sig);
    entry
}

/// Verifies an incoming [`LeaderboardEntry`]'s Ed25519 domain signature and schema invariants.
pub fn verify_leaderboard_entry(entry: &LeaderboardEntry) -> bool {
    if entry.schema_version != 1 {
        return false;
    }
    if entry.node_pubkey_ed25519_hex.len() != 64
        || !entry
            .node_pubkey_ed25519_hex
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return false;
    }
    if let Some(ref gh) = entry.github_login {
        if gh.is_empty()
            || gh.len() > 39
            || !gh
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return false;
        }
    }
    let Ok(pk_vec) = hex::decode(&entry.node_pubkey_ed25519_hex) else {
        return false;
    };
    let Ok(pk): Result<[u8; 32], _> = pk_vec.try_into() else {
        return false;
    };
    let Ok(sig_vec) = hex::decode(&entry.signature_ed25519_hex) else {
        return false;
    };
    let Ok(sig): Result<[u8; 64], _> = sig_vec.try_into() else {
        return false;
    };
    verify_domain_signature(
        &pk,
        DOMAIN_LEADERBOARD_ENTRY,
        &entry.canonical_signing_bytes(),
        &sig,
    )
    .is_ok()
}

/// Filters out tampered/unsigned entries, deduplicates by canonical lowercase Ed25519 pubkey
/// (keeping each node's newest submission with deterministic tie-breaking), and ranks descending
/// by `total_points` then `total_bytes_uploaded`.
pub fn aggregate_verified_leaderboard(entries: &[LeaderboardEntry]) -> Vec<LeaderboardEntry> {
    let mut latest_by_node: BTreeMap<String, LeaderboardEntry> = BTreeMap::new();
    for entry in entries {
        if !verify_leaderboard_entry(entry) {
            continue;
        }
        let key = entry.node_pubkey_ed25519_hex.to_ascii_lowercase();
        let replace = latest_by_node.get(&key).is_none_or(|prev| {
            entry.published_at_unix > prev.published_at_unix
                || (entry.published_at_unix == prev.published_at_unix
                    && (entry.total_points, entry.total_bytes_uploaded)
                        > (prev.total_points, prev.total_bytes_uploaded))
        });
        if replace {
            latest_by_node.insert(key, entry.clone());
        }
    }
    let mut ranked: Vec<LeaderboardEntry> = latest_by_node.into_values().collect();
    ranked.sort_by(|a, b| {
        b.total_points
            .cmp(&a.total_points)
            .then_with(|| b.total_bytes_uploaded.cmp(&a.total_bytes_uploaded))
            .then_with(|| a.node_pubkey_ed25519_hex.cmp(&b.node_pubkey_ed25519_hex))
    });
    ranked
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rarity_weighting_rewards_rare_models_strongly() {
        assert!((rarity_multiplier(1) - 8.0).abs() < 1e-6);
        assert!(rarity_multiplier(3) > rarity_multiplier(10));
        assert!(rarity_multiplier(10) > rarity_multiplier(100));
        assert!(rarity_multiplier(10_000) >= 1.0);
    }

    #[test]
    fn hash_chained_proofs_and_retroactive_claim_bundle_verify() {
        let id = LocalIdentity::generate();
        let mut state = LocalPointsState::default();

        let p1 = finalize_epoch_and_sign(
            &mut state,
            &id,
            1_750_000_000,
            1_750_086_400,
            202_612,
            &[ModelEpochSample {
                infohash_canonical: String::from("btmh:1220aaaa"),
                bytes_uploaded: 2_000_000_000,
                night_bytes_uploaded: 1_000_000_000,
                lan_bytes_uploaded: 500_000_000,
                available_ms: 8 * 3_600_000,
                estimated_seeders: 2,
            }],
            &[],
        )
        .unwrap();

        let p2 = finalize_epoch_and_sign(
            &mut state,
            &id,
            1_750_086_400,
            1_750_172_800,
            202_612,
            &[ModelEpochSample {
                infohash_canonical: String::from("btmh:1220bbbb"),
                bytes_uploaded: 1_000_000_000,
                night_bytes_uploaded: 0,
                lan_bytes_uploaded: 0,
                available_ms: 4 * 3_600_000,
                estimated_seeders: 1,
            }],
            &[],
        )
        .unwrap();

        assert_eq!(state.streak_days, 2);
        assert!(state.badges.contains(&Badge::FirstSeed));
        assert!(state.badges.contains(&Badge::LanHero));

        let bundle = export_retroactive_claim_bundle(
            &id,
            "0x1111111111111111111111111111111111111111",
            vec![p1, p2],
        )
        .unwrap();
        assert_eq!(bundle.total_verified_bytes, 3_000_000_000);
        assert_eq!(bundle.claim_attestation.chain_id, BASE_MAINNET_CHAIN_ID);
    }

    #[test]
    fn signed_leaderboard_verifies_deduplicates_ranks_and_rejects_tamper() {
        let alice = LocalIdentity::generate();
        let bob = LocalIdentity::generate();

        let st_alice_old = LocalPointsState {
            total_points_milli: 120_000,
            total_bytes_uploaded: 5_000_000_000,
            month_bytes_uploaded: 2_000_000_000,
            streak_days: 3,
            ..Default::default()
        };
        let st_alice_new = LocalPointsState {
            total_points_milli: 450_000,
            total_bytes_uploaded: 20_000_000_000,
            month_bytes_uploaded: 10_000_000_000,
            streak_days: 7,
            ..Default::default()
        };
        let st_bob = LocalPointsState {
            total_points_milli: 900_000,
            total_bytes_uploaded: 40_000_000_000,
            month_bytes_uploaded: 15_000_000_000,
            streak_days: 14,
            ..Default::default()
        };

        let e_alice_old = build_signed_leaderboard_entry(
            &alice,
            &st_alice_old,
            &[],
            Some(String::from("@alice-dev")),
            1_760_000_000,
        );
        let e_alice_new = build_signed_leaderboard_entry(
            &alice,
            &st_alice_new,
            &[],
            Some(String::from("alice-dev")),
            1_760_010_000,
        );
        let e_bob = build_signed_leaderboard_entry(&bob, &st_bob, &[], None, 1_760_005_000);
        let mut tampered = e_alice_new.clone();
        tampered.total_points = 999_999_999;

        assert!(verify_leaderboard_entry(&e_alice_new));
        assert!(!verify_leaderboard_entry(&tampered));

        let ranked = aggregate_verified_leaderboard(&[e_alice_old, tampered, e_alice_new, e_bob]);
        assert_eq!(ranked.len(), 2);
        assert_eq!(ranked[0].total_points, 900);
        assert_eq!(ranked[0].github_login, None);
        assert_eq!(ranked[1].total_points, 450);
        assert_eq!(ranked[1].github_login.as_deref(), Some("alice-dev"));
    }
}
