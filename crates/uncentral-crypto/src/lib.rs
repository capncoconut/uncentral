//! Cryptographic primitives for Uncentral:
//! - Anonymous-first Ed25519 local identity keypairs
//! - HKDF-SHA256 subkey derivation from OS-vaulted Master Wrapping Key
//! - XChaCha20-Poly1305 AEAD encryption for local state and proofs (with legacy ChaCha20-Poly1305 read compat)
//! - Canonical CBOR Ed25519-signed contribution proofs, retroactive claim bindings,
//!   optional GitHub link attestations, and peer micro-receipts.

use std::fmt;

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

/// 4-byte envelope header identifying 192-bit nonce XChaCha20-Poly1305 ciphertexts.
const XCHACHA_ENVELOPE_MAGIC: &[u8; 4] = b"UXC1";

/// Domain separation prefix for contribution epoch proofs.
pub const DOMAIN_CONTRIBUTION_PROOF: &[u8] = b"uncentral:contribution-proof:v1";
/// Domain separation prefix for one-time opt-in retroactive Base claims.
pub const DOMAIN_RETRO_CLAIM: &[u8] = b"uncentral:retro-claim:v1";
/// Domain separation prefix for optional unlinkable GitHub leaderboard linking.
pub const DOMAIN_GITHUB_LINK: &[u8] = b"uncentral:github-link:v1";
/// Domain separation prefix for peer-witnessed upload micro-receipts.
pub const DOMAIN_PEER_RECEIPT: &[u8] = b"uncentral:peer-receipt:v1";

const HKDF_SALT: &[u8] = b"uncentral-key-hierarchy-v1";
const INFO_DB_ENCRYPTION_KEY: &[u8] = b"uncentral-dek-v1";
const INFO_IDENTITY_WRAP_KEY: &[u8] = b"uncentral-idwrap-v1";
const INFO_NOSTR_SIGNING_SEED: &[u8] = b"uncentral-nostr-v1";

/// Cryptographic operation errors.
#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("aead encryption failed")]
    EncryptionFailed,
    #[error("aead decryption or authentication failed")]
    DecryptionFailed,
    #[error("invalid public key bytes")]
    InvalidPublicKey,
    #[error("invalid signature")]
    InvalidSignature,
    #[error("cbor serialization failed: {0}")]
    CborEncode(String),
    #[error("cbor deserialization failed: {0}")]
    CborDecode(String),
    #[error("hkdf expansion failed")]
    HkdfExpand,
    #[error("invalid ciphertext envelope")]
    InvalidEnvelope,
}

/// 256-bit master key stored in the OS Keychain / Credential Manager / Secret Service.
/// Automatically zeroized from memory when dropped.
#[derive(Clone)]
pub struct MasterKey(Zeroizing<[u8; 32]>);

impl MasterKey {
    /// Generates a cryptographically secure random 256-bit master key.
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        Self(Zeroizing::new(bytes))
    }

    /// Reconstructs a [`MasterKey`] from raw bytes retrieved from the OS KeyVault.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Exposes the raw bytes strictly for persistence into the OS KeyVault.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Derives the database AEAD encryption key via HKDF-SHA256.
    pub fn derive_db_key(&self) -> Result<SymmetricKey, CryptoError> {
        self.derive_subkey(INFO_DB_ENCRYPTION_KEY)
    }

    /// Derives the identity-wrapping AEAD key via HKDF-SHA256.
    pub fn derive_identity_wrap_key(&self) -> Result<SymmetricKey, CryptoError> {
        self.derive_subkey(INFO_IDENTITY_WRAP_KEY)
    }

    /// Derives a separate 32-byte seed for Nostr catalog signing (unlinkable to main Ed25519 key).
    pub fn derive_nostr_seed(&self) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        let key = self.derive_subkey(INFO_NOSTR_SIGNING_SEED)?;
        Ok(key.0)
    }

    fn derive_subkey(&self, info: &[u8]) -> Result<SymmetricKey, CryptoError> {
        let hk = Hkdf::<Sha256>::new(Some(HKDF_SALT), self.0.as_ref());
        let mut okm = [0u8; 32];
        hk.expand(info, &mut okm)
            .map_err(|_| CryptoError::HkdfExpand)?;
        Ok(SymmetricKey(Zeroizing::new(okm)))
    }
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey([REDACTED])")
    }
}

/// 256-bit XChaCha20-Poly1305 symmetric key, zeroized on drop.
#[derive(Clone)]
pub struct SymmetricKey(Zeroizing<[u8; 32]>);

impl SymmetricKey {
    /// Encrypts `plaintext` with an associated-data tag `aad` using 192-bit random nonces
    /// (`XChaCha20-Poly1305`) into `[b"UXC1"(4) || nonce(24) || ciphertext]`.
    pub fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let cipher = XChaCha20Poly1305::new(self.0.as_ref().into());
        let mut nonce_bytes = [0u8; 24];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = XNonce::from_slice(&nonce_bytes);

        let payload = chacha20poly1305::aead::Payload {
            msg: plaintext,
            aad,
        };
        let ciphertext = cipher
            .encrypt(nonce, payload)
            .map_err(|_| CryptoError::EncryptionFailed)?;

        let mut out =
            Vec::with_capacity(XCHACHA_ENVELOPE_MAGIC.len() + nonce_bytes.len() + ciphertext.len());
        out.extend_from_slice(XCHACHA_ENVELOPE_MAGIC);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Decrypts and authenticates an envelope created by [`Self::seal`] (supports both
    /// `UXC1` XChaCha20-Poly1305 and legacy 12-byte nonce ChaCha20-Poly1305 envelopes).
    pub fn open(&self, aad: &[u8], envelope: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if envelope.len() >= 4 + 24 + 16 && &envelope[..4] == XCHACHA_ENVELOPE_MAGIC {
            let cipher = XChaCha20Poly1305::new(self.0.as_ref().into());
            let nonce = XNonce::from_slice(&envelope[4..28]);
            let payload = chacha20poly1305::aead::Payload {
                msg: &envelope[28..],
                aad,
            };
            if let Ok(pt) = cipher.decrypt(nonce, payload) {
                return Ok(pt);
            }
        }
        if envelope.len() < 12 + 16 {
            return Err(CryptoError::InvalidEnvelope);
        }
        let (nonce_bytes, ciphertext) = envelope.split_at(12);
        let cipher = ChaCha20Poly1305::new(self.0.as_ref().into());
        let nonce = Nonce::from_slice(nonce_bytes);
        let payload = chacha20poly1305::aead::Payload {
            msg: ciphertext,
            aad,
        };
        cipher
            .decrypt(nonce, payload)
            .map_err(|_| CryptoError::DecryptionFailed)
    }
}

impl fmt::Debug for SymmetricKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SymmetricKey([REDACTED])")
    }
}

/// Local anonymous-first Ed25519 identity keypair.
pub struct LocalIdentity {
    signing_key: SigningKey,
}

impl LocalIdentity {
    /// Generates a fresh Ed25519 keypair using the OS CSPRNG.
    pub fn generate() -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        Self { signing_key }
    }

    /// Restores an identity from raw 32-byte secret scalar bytes.
    pub fn from_secret_bytes(mut secret: [u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(&secret);
        secret.zeroize();
        Self { signing_key }
    }

    /// Wraps the private key using `wrap_key` for encrypted persistence on disk.
    pub fn wrap(&self, wrap_key: &SymmetricKey) -> Result<Vec<u8>, CryptoError> {
        let secret = Zeroizing::new(self.signing_key.to_bytes());
        wrap_key.seal(b"uncentral-ed25519-identity-v1", secret.as_ref())
    }

    /// Unwraps a persisted identity created by [`Self::wrap`].
    pub fn unwrap(wrap_key: &SymmetricKey, envelope: &[u8]) -> Result<Self, CryptoError> {
        let mut raw = wrap_key.open(b"uncentral-ed25519-identity-v1", envelope)?;
        let secret: [u8; 32] = raw
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidEnvelope)?;
        raw.zeroize();
        Ok(Self::from_secret_bytes(secret))
    }

    /// Returns the 32-byte public key.
    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    /// Returns a short anonymous display fingerprint (first 12 hex chars of BLAKE3(pubkey)).
    pub fn anonymous_fingerprint(&self) -> String {
        let digest = blake3::hash(&self.public_key_bytes());
        hex::encode(&digest.as_bytes()[..6])
    }

    /// Signs a domain-separated message: `Ed25519(domain || msg)`.
    pub fn sign_domain(&self, domain: &[u8], msg: &[u8]) -> [u8; 64] {
        let mut buf = Vec::with_capacity(domain.len() + msg.len());
        buf.extend_from_slice(domain);
        buf.extend_from_slice(msg);
        self.signing_key.sign(&buf).to_bytes()
    }

    /// Signs a [`ContributionProofV1`] into a compact canonical CBOR [`SignedContributionProof`].
    pub fn sign_contribution_proof(
        &self,
        proof: &ContributionProofV1,
    ) -> Result<SignedContributionProof, CryptoError> {
        let payload_cbor = encode_cbor(proof)?;
        let sig = self.sign_domain(DOMAIN_CONTRIBUTION_PROOF, &payload_cbor);
        Ok(SignedContributionProof {
            payload_cbor,
            signature_ed25519: sig.to_vec(),
        })
    }

    /// Produces a one-time opt-in binding signature for a future Base retroactive claim.
    pub fn sign_retro_claim(
        &self,
        chain_id: u64,
        base_address: &str,
        proof_chain_tip_blake3: [u8; 32],
    ) -> RetroClaimAttestation {
        let normalized_addr = base_address.trim().to_ascii_lowercase();
        let mut msg = Vec::new();
        msg.extend_from_slice(&chain_id.to_be_bytes());
        msg.extend_from_slice(normalized_addr.as_bytes());
        msg.extend_from_slice(&proof_chain_tip_blake3);
        let sig = self.sign_domain(DOMAIN_RETRO_CLAIM, &msg);
        RetroClaimAttestation {
            schema_version: 1,
            pubkey_ed25519: hex::encode(self.public_key_bytes()),
            chain_id,
            target_address: normalized_addr,
            proof_chain_tip_blake3: hex::encode(proof_chain_tip_blake3),
            signature_ed25519: hex::encode(sig),
        }
    }

    /// Produces an optional, unlinkable attestation binding this identity to a GitHub username.
    pub fn sign_github_link(&self, github_username: &str, timestamp_unix: i64) -> GitHubLinkProof {
        let normalized = github_username.trim().to_ascii_lowercase();
        let mut msg = Vec::new();
        msg.extend_from_slice(normalized.as_bytes());
        msg.extend_from_slice(&timestamp_unix.to_be_bytes());
        let sig = self.sign_domain(DOMAIN_GITHUB_LINK, &msg);
        GitHubLinkProof {
            schema_version: 1,
            pubkey_ed25519: hex::encode(self.public_key_bytes()),
            github_username: normalized,
            timestamp_unix,
            signature_ed25519: hex::encode(sig),
        }
    }
}

impl fmt::Debug for LocalIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "LocalIdentity(fingerprint={})",
            self.anonymous_fingerprint()
        )
    }
}

/// Verifies a domain-separated Ed25519 signature strictly (rejects malleable / small-order keys).
pub fn verify_domain_signature(
    pubkey_bytes: &[u8; 32],
    domain: &[u8],
    msg: &[u8],
    sig_bytes: &[u8; 64],
) -> Result<(), CryptoError> {
    let vk = VerifyingKey::from_bytes(pubkey_bytes).map_err(|_| CryptoError::InvalidPublicKey)?;
    let sig = Signature::from_bytes(sig_bytes);
    let mut buf = Vec::with_capacity(domain.len() + msg.len());
    buf.extend_from_slice(domain);
    buf.extend_from_slice(msg);
    vk.verify_strict(&buf, &sig)
        .map_err(|_| CryptoError::InvalidSignature)
}

/// Branchless, leaf constant-time comparison for fixed 32-byte secrets and SHA-256/BLAKE3 digests.
#[inline(never)]
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u64;
    let mut i = 0usize;
    while i < 32 {
        let wa = u64::from_ne_bytes([
            a[i],
            a[i + 1],
            a[i + 2],
            a[i + 3],
            a[i + 4],
            a[i + 5],
            a[i + 6],
            a[i + 7],
        ]);
        let wb = u64::from_ne_bytes([
            b[i],
            b[i + 1],
            b[i + 2],
            b[i + 3],
            b[i + 4],
            b[i + 5],
            b[i + 6],
            b[i + 7],
        ]);
        diff |= wa ^ wb;
        i += 8;
    }
    core::hint::black_box(diff) == 0
}

/// Constant-time comparison for IPC authentication tokens and arbitrary-length secret slices.
pub fn ct_eq_token(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    if let (Ok(a32), Ok(b32)) = (<&[u8; 32]>::try_from(a), <&[u8; 32]>::try_from(b)) {
        return ct_eq_32(a32, b32);
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    core::hint::black_box(diff) == 0
}

/// Generates a random 256-bit session token for authenticated local IPC.
pub fn generate_session_token() -> Zeroizing<[u8; 32]> {
    let mut token = [0u8; 32];
    OsRng.fill_bytes(&mut token);
    Zeroizing::new(token)
}

/// Computes a BLAKE3 binary Merkle root over an ordered slice of 32-byte leaf hashes.
pub fn blake3_merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return [0u8; 32];
    }
    let mut level: Vec<[u8; 32]> = leaves.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"node:");
            hasher.update(&pair[0]);
            if pair.len() == 2 {
                hasher.update(&pair[1]);
            } else {
                hasher.update(&pair[0]);
            }
            next.push(*hasher.finalize().as_bytes());
        }
        level = next;
    }
    level[0]
}

/// Compact, locally stored epoch contribution proof payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContributionProofV1 {
    pub schema_version: u16,
    pub pubkey_ed25519: Vec<u8>,
    pub epoch_seq: u64,
    pub period_start_unix: i64,
    pub period_end_unix: i64,
    pub prev_proof_blake3: Vec<u8>,
    pub bytes_uploaded: u64,
    pub peer_attested_bytes: u64,
    pub rarity_weighted_points_milli: u64,
    pub hours_available_milli: u32,
    pub unique_models_kept_alive: u16,
    pub model_merkle_root: Vec<u8>,
    pub witness_merkle_root: Option<Vec<u8>>,
    pub app_build_id: u64,
}

/// Signed, canonical CBOR envelope of a [`ContributionProofV1`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedContributionProof {
    pub payload_cbor: Vec<u8>,
    pub signature_ed25519: Vec<u8>,
}

impl SignedContributionProof {
    /// Computes the BLAKE3 hash of this signed proof for hash-chaining to the next epoch.
    pub fn proof_hash_blake3(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(DOMAIN_CONTRIBUTION_PROOF);
        hasher.update(&self.payload_cbor);
        hasher.update(&self.signature_ed25519);
        *hasher.finalize().as_bytes()
    }

    /// Decodes and cryptographically verifies this signed proof.
    pub fn verify_and_decode(&self) -> Result<ContributionProofV1, CryptoError> {
        let proof: ContributionProofV1 = decode_cbor(&self.payload_cbor)?;
        let pubkey: [u8; 32] = proof
            .pubkey_ed25519
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidPublicKey)?;
        let sig: [u8; 64] = self
            .signature_ed25519
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidSignature)?;
        verify_domain_signature(&pubkey, DOMAIN_CONTRIBUTION_PROOF, &self.payload_cbor, &sig)?;
        Ok(proof)
    }
}

/// One-time opt-in retroactive claim attestation linking local Ed25519 proofs to a fresh EVM address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetroClaimAttestation {
    pub schema_version: u16,
    pub pubkey_ed25519: String,
    pub chain_id: u64,
    pub target_address: String,
    pub proof_chain_tip_blake3: String,
    pub signature_ed25519: String,
}

/// Optional GitHub username binding for public leaderboard opt-in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitHubLinkProof {
    pub schema_version: u16,
    pub pubkey_ed25519: String,
    pub github_username: String,
    pub timestamp_unix: i64,
    pub signature_ed25519: String,
}

/// Optional downloader-signed receipt attesting genuine piece delivery in the swarm.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerMicroReceipt {
    pub infohash_canonical: String,
    pub bytes_received: u64,
    pub uploader_pubkey_commitment: [u8; 32],
    pub day_bucket_unix: i64,
    pub downloader_pubkey: [u8; 32],
    pub signature_ed25519: Vec<u8>,
}

impl PeerMicroReceipt {
    /// Signs a peer receipt using the downloader's local identity.
    pub fn sign(
        downloader: &LocalIdentity,
        infohash_canonical: String,
        bytes_received: u64,
        uploader_pubkey_commitment: [u8; 32],
        day_bucket_unix: i64,
    ) -> Self {
        let mut msg = Vec::new();
        msg.extend_from_slice(infohash_canonical.as_bytes());
        msg.extend_from_slice(&bytes_received.to_be_bytes());
        msg.extend_from_slice(&uploader_pubkey_commitment);
        msg.extend_from_slice(&day_bucket_unix.to_be_bytes());
        let sig = downloader.sign_domain(DOMAIN_PEER_RECEIPT, &msg);
        Self {
            infohash_canonical,
            bytes_received,
            uploader_pubkey_commitment,
            day_bucket_unix,
            downloader_pubkey: downloader.public_key_bytes(),
            signature_ed25519: sig.to_vec(),
        }
    }

    /// Verifies the peer micro-receipt signature.
    pub fn verify(&self) -> Result<(), CryptoError> {
        let mut msg = Vec::new();
        msg.extend_from_slice(self.infohash_canonical.as_bytes());
        msg.extend_from_slice(&self.bytes_received.to_be_bytes());
        msg.extend_from_slice(&self.uploader_pubkey_commitment);
        msg.extend_from_slice(&self.day_bucket_unix.to_be_bytes());
        let sig: [u8; 64] = self
            .signature_ed25519
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidSignature)?;
        verify_domain_signature(&self.downloader_pubkey, DOMAIN_PEER_RECEIPT, &msg, &sig)
    }
}

/// Encodes a serializable value into CBOR bytes.
pub fn encode_cbor<T: Serialize>(value: &T) -> Result<Vec<u8>, CryptoError> {
    let mut out = Vec::new();
    ciborium::into_writer(value, &mut out).map_err(|e| CryptoError::CborEncode(e.to_string()))?;
    Ok(out)
}

/// Decodes a value from CBOR bytes.
pub fn decode_cbor<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T, CryptoError> {
    ciborium::from_reader(bytes).map_err(|e| CryptoError::CborDecode(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn master_key_derivation_and_identity_wrap_roundtrip() {
        let mk = MasterKey::generate();
        let wrap_key = mk.derive_identity_wrap_key().expect("derive wrap key");
        let id = LocalIdentity::generate();
        let wrapped = id.wrap(&wrap_key).expect("wrap identity");
        let restored = LocalIdentity::unwrap(&wrap_key, &wrapped).expect("unwrap identity");
        assert_eq!(id.public_key_bytes(), restored.public_key_bytes());

        // Tampering with ciphertext fails authentication
        let mut bad = wrapped.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0xFF;
        assert!(LocalIdentity::unwrap(&wrap_key, &bad).is_err());
    }

    #[test]
    fn signed_contribution_proof_verifies_and_rejects_tamper() {
        let id = LocalIdentity::generate();
        let proof = ContributionProofV1 {
            schema_version: 1,
            pubkey_ed25519: id.public_key_bytes().to_vec(),
            epoch_seq: 1,
            period_start_unix: 1_700_000_000,
            period_end_unix: 1_700_086_400,
            prev_proof_blake3: vec![0u8; 32],
            bytes_uploaded: 38_000_000_000,
            peer_attested_bytes: 12_000_000_000,
            rarity_weighted_points_milli: 145_500,
            hours_available_milli: 24_000,
            unique_models_kept_alive: 4,
            model_merkle_root: blake3_merkle_root(&[*blake3::hash(b"model-a").as_bytes()]).to_vec(),
            witness_merkle_root: None,
            app_build_id: 1,
        };

        let mut signed = id.sign_contribution_proof(&proof).expect("sign proof");
        let decoded = signed.verify_and_decode().expect("verify proof");
        assert_eq!(decoded, proof);

        signed.payload_cbor[0] ^= 0x01;
        assert!(signed.verify_and_decode().is_err());
    }

    #[test]
    fn peer_micro_receipt_roundtrip() {
        let downloader = LocalIdentity::generate();
        let uploader = LocalIdentity::generate();
        let commit = *blake3::hash(&uploader.public_key_bytes()).as_bytes();
        let receipt = PeerMicroReceipt::sign(
            &downloader,
            String::from("btmh:1220deadbeef"),
            64 * 1024 * 1024,
            commit,
            1_700_000_000,
        );
        receipt.verify().expect("valid receipt");
    }

    #[test]
    fn xchacha_seal_and_legacy_chacha_open_compat() {
        let mk = MasterKey::generate();
        let key = mk.derive_db_key().expect("derive dek");
        let aad = b"compat-aad";
        let plaintext = b"secret contribution history";

        let sealed = key.seal(aad, plaintext).expect("xchacha seal");
        assert_eq!(&sealed[..4], XCHACHA_ENVELOPE_MAGIC);
        assert_eq!(key.open(aad, &sealed).expect("xchacha open"), plaintext);

        // Legacy 12-byte nonce ChaCha20-Poly1305 envelope must still decrypt cleanly
        let legacy_cipher = ChaCha20Poly1305::new(key.0.as_ref().into());
        let nonce_bytes = [0x42u8; 12];
        let ct = legacy_cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                chacha20poly1305::aead::Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .expect("legacy encrypt");
        let mut legacy_env = Vec::with_capacity(12 + ct.len());
        legacy_env.extend_from_slice(&nonce_bytes);
        legacy_env.extend_from_slice(&ct);
        assert_eq!(key.open(aad, &legacy_env).expect("legacy open"), plaintext);
    }

    #[test]
    fn ct_eq_32_and_strict_ed25519_verification() {
        let a = [0xABu8; 32];
        let mut b = a;
        assert!(ct_eq_32(&a, &b));
        assert!(ct_eq_token(&a, &b));
        b[31] ^= 0x01;
        assert!(!ct_eq_32(&a, &b));
        assert!(!ct_eq_token(&a, &b));

        // Small-order Ed25519 identity point must be rejected by verify_strict
        let mut small_order_pk = [0u8; 32];
        small_order_pk[0] = 1;
        let fake_sig = [0u8; 64];
        assert!(verify_domain_signature(&small_order_pk, b"d", b"m", &fake_sig).is_err());
    }
}
