//! Dual decentralized discovery for Uncentral:
//! - Global signed catalog via Nostr NIP-94 (`kind: 1063`) with pure-Rust BIP-340 Schnorr
//!   signatures (routed over SOCKS5/Tor in Stealth mode)
//! - Optional LAN catalog discovery via mDNS (`_uncentral._tcp.local.`, disabled in Stealth mode)
//! - Pirate Face magnet/infohash interop parsing
//! - Optional, unlinkable GitHub OAuth Device Flow leaderboard linking
//! - Optional anonymized network-health counters using throwaway ephemeral keys

pub mod p2p;
pub mod pirateface;

use std::collections::HashMap;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use k256::schnorr::signature::{Signer as _, Verifier as _};
use k256::schnorr::{
    Signature as SchnorrSig, SigningKey as SchnorrSigningKey, VerifyingKey as SchnorrVerifyingKey,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::net::TcpStream;
use tokio_socks::tcp::Socks5Stream;
use tokio_tungstenite::tungstenite::Message;
use tracing::{debug, warn};
use uncentral_core::{DetectedModel, HybridInfoHash, InfoHashV1, InfoHashV2, NetworkMode};
use url::Url;

/// Nostr NIP-94 File Metadata event kind.
pub const KIND_NIP94_FILE_METADATA: u16 = 1063;
/// Nostr NIP-78 Application-Specific Data kind (for optional published contribution proofs / health).
pub const KIND_NIP78_APP_DATA: u16 = 30078;
/// mDNS service type for optional LAN catalog announcements.
pub const MDNS_SERVICE_TYPE: &str = "_uncentral._tcp.local.";

/// Discovery errors.
#[derive(Debug, Error)]
pub enum DiscoveryError {
    #[error("invalid nostr key material")]
    InvalidKey,
    #[error("invalid nostr event id or schnorr signature")]
    InvalidSignature,
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("relay url error: {0}")]
    Url(#[from] url::ParseError),
    #[error("network/websocket error: {0}")]
    Transport(String),
    #[error("mDNS error: {0}")]
    Mdns(String),
    #[error("http error: {0}")]
    Http(#[from] reqwest::Error),
}

/// Standards-compliant Nostr NIP-01 signed event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NostrEvent {
    pub id: String,
    pub pubkey: String,
    pub created_at: i64,
    pub kind: u16,
    pub tags: Vec<Vec<String>>,
    pub content: String,
    pub sig: String,
}

impl NostrEvent {
    /// Computes the canonical NIP-01 SHA-256 event ID (`[0, pubkey, created_at, kind, tags, content]`).
    pub fn compute_id(
        pubkey: &str,
        created_at: i64,
        kind: u16,
        tags: &[Vec<String>],
        content: &str,
    ) -> Result<[u8; 32], DiscoveryError> {
        let canonical = serde_json::to_string(&serde_json::json!([
            0, pubkey, created_at, kind, tags, content
        ]))?;
        Ok(Sha256::digest(canonical.as_bytes()).into())
    }

    /// Creates and BIP-340 Schnorr-signs a Nostr event using a 32-byte secp256k1 secret key.
    pub fn sign_new(
        secret_seed: &[u8; 32],
        created_at: i64,
        kind: u16,
        tags: Vec<Vec<String>>,
        content: String,
    ) -> Result<Self, DiscoveryError> {
        let sk =
            SchnorrSigningKey::from_bytes(secret_seed).map_err(|_| DiscoveryError::InvalidKey)?;
        let pubkey = hex::encode(sk.verifying_key().to_bytes());
        let id_bytes = Self::compute_id(&pubkey, created_at, kind, &tags, &content)?;
        let sig: SchnorrSig = sk.sign(&id_bytes);
        Ok(Self {
            id: hex::encode(id_bytes),
            pubkey,
            created_at,
            kind,
            tags,
            content,
            sig: hex::encode(sig.to_bytes()),
        })
    }

    /// Strictly verifies both the NIP-01 SHA-256 `id` and BIP-340 Schnorr `sig`.
    pub fn verify(&self) -> Result<(), DiscoveryError> {
        let computed = Self::compute_id(
            &self.pubkey,
            self.created_at,
            self.kind,
            &self.tags,
            &self.content,
        )?;
        let expected_id = hex::encode(computed);
        if !expected_id.eq_ignore_ascii_case(&self.id) {
            return Err(DiscoveryError::InvalidSignature);
        }
        let pk_bytes = hex::decode(&self.pubkey).map_err(|_| DiscoveryError::InvalidSignature)?;
        let vk = SchnorrVerifyingKey::from_bytes(&pk_bytes)
            .map_err(|_| DiscoveryError::InvalidSignature)?;
        let sig_bytes = hex::decode(&self.sig).map_err(|_| DiscoveryError::InvalidSignature)?;
        let sig = SchnorrSig::try_from(sig_bytes.as_slice())
            .map_err(|_| DiscoveryError::InvalidSignature)?;
        vk.verify(&computed, &sig)
            .map_err(|_| DiscoveryError::InvalidSignature)
    }

    /// Finds the first tag value matching `tag_name`.
    pub fn tag_value(&self, tag_name: &str) -> Option<&str> {
        self.tags
            .iter()
            .find(|t| t.first().map(String::as_str) == Some(tag_name))
            .and_then(|t| t.get(1))
            .map(String::as_str)
    }
}

/// Validated open-weight model catalog entry discovered from Nostr NIP-94 or LAN mDNS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogListing {
    pub display_name: String,
    pub hf_repo_id: Option<String>,
    pub hf_revision: Option<String>,
    pub license: Option<String>,
    pub total_bytes: u64,
    pub infohash: HybridInfoHash,
    pub magnet_uri: String,
    pub web_seed_url: Option<String>,
    pub publisher_pubkey: String,
    pub published_at: i64,
}

/// Builds an **unlinkable** signed Nostr NIP-94 (`kind: 1063`) event using a fresh ephemeral
/// CSPRNG secp256k1 keypair per announcement (zeroized immediately after signing) so publishing
/// multiple local models never creates a cross-model or cross-session behavioral fingerprint.
pub fn build_anonymous_nip94_model_event(
    model: &DetectedModel,
    magnet_uri: &str,
) -> Result<NostrEvent, DiscoveryError> {
    let mut ephemeral = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut ephemeral);
    let res = build_nip94_model_event(&ephemeral, model, magnet_uri);
    for b in &mut ephemeral {
        // SAFETY: volatile write prevents dead-store elimination of the ephemeral secret seed.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    res
}

/// Builds a signed Nostr NIP-94 (`kind: 1063`) event advertising a verified, permissive local model.
pub fn build_nip94_model_event(
    nostr_secret_seed: &[u8; 32],
    model: &DetectedModel,
    magnet_uri: &str,
) -> Result<NostrEvent, DiscoveryError> {
    let infohash = model.infohash.ok_or(DiscoveryError::InvalidKey)?;
    let tag_topic = if model.is_dataset() {
        "uncentral-dataset"
    } else {
        "uncentral-model"
    };
    let mut tags = vec![
        vec![String::from("t"), String::from(tag_topic)],
        vec![
            String::from("asset"),
            String::from(if model.is_dataset() {
                "dataset"
            } else {
                "model"
            }),
        ],
        vec![String::from("m"), String::from("application/x-bittorrent")],
        vec![String::from("magnet"), magnet_uri.to_owned()],
        vec![String::from("size"), model.total_bytes.to_string()],
        vec![String::from("name"), model.display_name.clone()],
        vec![String::from("license"), model.license.display_badge()],
    ];

    if let Some(ref ws) = model.web_seed_url {
        tags.push(vec![String::from("url"), ws.clone()]);
    }
    if let Some(v1) = infohash.v1 {
        tags.push(vec![String::from("i"), format!("btih:{v1}")]);
    }
    if let Some(v2) = infohash.v2 {
        tags.push(vec![String::from("x"), v2.to_hex()]);
        tags.push(vec![String::from("i"), format!("btmh:1220{v2}")]);
    }
    if let Some(ref repo) = model.hf_repo_id {
        tags.push(vec![String::from("repo"), repo.clone()]);
    }
    if let Some(ref rev) = model.hf_revision {
        tags.push(vec![String::from("rev"), rev.clone()]);
    }
    if model.verification.is_official_verified() {
        tags.push(vec![String::from("verified"), String::from("hf-sha256")]);
    }

    let created_at = chrono::Utc::now().timestamp();
    NostrEvent::sign_new(
        nostr_secret_seed,
        created_at,
        KIND_NIP94_FILE_METADATA,
        tags,
        format!(
            "Open-weight model {} seeded via Uncentral",
            model.display_name
        ),
    )
}

/// Validates and parses an untrusted NIP-94 event into a [`CatalogListing`].
pub fn parse_and_verify_nip94_listing(
    event: &NostrEvent,
) -> Result<CatalogListing, DiscoveryError> {
    if event.kind != KIND_NIP94_FILE_METADATA {
        return Err(DiscoveryError::InvalidSignature);
    }
    event.verify()?;

    let magnet_uri = event
        .tag_value("magnet")
        .ok_or(DiscoveryError::InvalidSignature)?
        .to_owned();
    let mut infohash = parse_magnet_infohashes(&magnet_uri);
    if infohash.v2.is_none() {
        if let Some(x) = event.tag_value("x") {
            if let Ok(v2) = x.parse::<InfoHashV2>() {
                infohash.v2 = Some(v2);
            }
        }
    }
    if infohash.v1.is_none() && infohash.v2.is_none() {
        return Err(DiscoveryError::InvalidSignature);
    }

    let total_bytes = event
        .tag_value("size")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let display_name = event
        .tag_value("name")
        .or_else(|| event.tag_value("repo"))
        .unwrap_or("Unknown model")
        .to_owned();

    Ok(CatalogListing {
        display_name,
        hf_repo_id: event.tag_value("repo").map(str::to_owned),
        hf_revision: event.tag_value("rev").map(str::to_owned),
        license: event.tag_value("license").map(str::to_owned),
        total_bytes,
        infohash,
        magnet_uri,
        web_seed_url: event.tag_value("url").map(str::to_owned),
        publisher_pubkey: event.pubkey.clone(),
        published_at: event.created_at,
    })
}

/// Extracts v1/v2 infohashes from any standard or Pirate Face magnet URI.
pub fn parse_magnet_infohashes(magnet: &str) -> HybridInfoHash {
    let mut v1 = None;
    let mut v2 = None;
    if let Ok(url) = Url::parse(magnet) {
        for (k, v) in url.query_pairs() {
            if k == "xt" {
                if let Some(hex_v1) = v.strip_prefix("urn:btih:") {
                    if let Ok(h) = hex_v1.parse::<InfoHashV1>() {
                        v1 = Some(h);
                    }
                } else if let Some(hex_v2) = v.strip_prefix("urn:btmh:1220") {
                    if let Ok(h) = hex_v2.parse::<InfoHashV2>() {
                        v2 = Some(h);
                    }
                }
            }
        }
    }
    HybridInfoHash { v1, v2 }
}

/// Builds an optional anonymized network-health heartbeat using a **fresh throwaway keypair**
/// so it cannot be linked to the user's persistent Ed25519 or Nostr identity.
pub fn build_anonymized_health_counter(
    infohash: HybridInfoHash,
    upload_tier_bucket: &str,
) -> Result<NostrEvent, DiscoveryError> {
    let mut ephemeral = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut ephemeral);
    let tags = vec![
        vec![
            String::from("d"),
            format!("uncentral-health:{}", infohash.canonical_id()),
        ],
        vec![String::from("t"), String::from("uncentral-health")],
        vec![String::from("tier"), upload_tier_bucket.to_owned()],
    ];
    NostrEvent::sign_new(
        &ephemeral,
        chrono::Utc::now().timestamp(),
        KIND_NIP78_APP_DATA,
        tags,
        String::new(),
    )
}

/// Publishes a signed Nostr event to a single relay (respecting Stealth mode SOCKS5 proxy).
pub async fn publish_to_relay(
    relay_url: &str,
    event: &NostrEvent,
    network_mode: &NetworkMode,
) -> Result<(), DiscoveryError> {
    let ws = connect_relay_ws(relay_url, network_mode).await?;
    let (mut write, mut read) = ws.split();
    let frame = serde_json::to_string(&serde_json::json!(["EVENT", event]))?;
    write
        .send(Message::Text(frame.into()))
        .await
        .map_err(|e| DiscoveryError::Transport(e.to_string()))?;

    let _ = tokio::time::timeout(Duration::from_secs(4), read.next()).await;
    let _ = write.close().await;
    Ok(())
}

/// Queries a Nostr relay for recent verified Uncentral NIP-94 model listings.
pub async fn fetch_catalog_from_relay(
    relay_url: &str,
    limit: usize,
    network_mode: &NetworkMode,
) -> Result<Vec<CatalogListing>, DiscoveryError> {
    let ws = connect_relay_ws(relay_url, network_mode).await?;
    let (mut write, mut read) = ws.split();

    let sub_id = "uncentral-cat";
    let req = serde_json::to_string(&serde_json::json!([
        "REQ",
        sub_id,
        {
            "kinds": [KIND_NIP94_FILE_METADATA],
            "#t": ["uncentral-model"],
            "limit": limit
        }
    ]))?;
    write
        .send(Message::Text(req.into()))
        .await
        .map_err(|e| DiscoveryError::Transport(e.to_string()))?;

    let mut listings = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        let Ok(Some(Ok(msg))) = tokio::time::timeout(Duration::from_secs(2), read.next()).await
        else {
            break;
        };
        let Message::Text(txt) = msg else {
            continue;
        };
        let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(&txt) else {
            continue;
        };
        match arr.first().and_then(serde_json::Value::as_str) {
            Some("EVENT") => {
                if let Some(ev_val) = arr.get(2) {
                    if let Ok(ev) = serde_json::from_value::<NostrEvent>(ev_val.clone()) {
                        match parse_and_verify_nip94_listing(&ev) {
                            Ok(listing) => listings.push(listing),
                            Err(err) => {
                                debug!(error = %err, "dropped invalid NIP-94 catalog event");
                            }
                        }
                    }
                }
            }
            Some("EOSE") => break,
            _ => {}
        }
    }

    let _ = write
        .send(Message::Text(
            serde_json::json!(["CLOSE", sub_id]).to_string().into(),
        ))
        .await;
    let _ = write.close().await;
    Ok(listings)
}

async fn connect_relay_ws(
    relay_url: &str,
    network_mode: &NetworkMode,
) -> Result<
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>,
    DiscoveryError,
> {
    let url = Url::parse(relay_url)?;
    match network_mode {
        NetworkMode::Everyday => {
            let (ws, _) = tokio::time::timeout(
                Duration::from_secs(6),
                tokio_tungstenite::connect_async(relay_url),
            )
            .await
            .map_err(|_| DiscoveryError::Transport(String::from("relay connect timeout")))?
            .map_err(|e| DiscoveryError::Transport(e.to_string()))?;
            Ok(ws)
        }
        NetworkMode::Stealth(cfg) => {
            if !cfg.is_relay_allowed(relay_url) {
                return Err(DiscoveryError::Transport(String::from(
                    "Stealth mode refuses unencrypted non-.onion ws:// Nostr relays",
                )));
            }
            let proxy_addr = cfg
                .socks5_host_port()
                .map_err(|e| DiscoveryError::Transport(e.to_owned()))?;
            let host = url
                .host_str()
                .ok_or_else(|| DiscoveryError::Transport(String::from("relay missing host")))?;
            let port = url.port_or_known_default().unwrap_or(443);

            let socks = tokio::time::timeout(
                Duration::from_secs(10),
                Socks5Stream::connect(proxy_addr.as_str(), (host, port)),
            )
            .await
            .map_err(|_| DiscoveryError::Transport(String::from("stealth SOCKS5 timeout")))?
            .map_err(|e| DiscoveryError::Transport(e.to_string()))?;

            let (ws, _) = tokio_tungstenite::client_async_tls(relay_url, socks.into_inner())
                .await
                .map_err(|e| DiscoveryError::Transport(e.to_string()))?;
            Ok(ws)
        }
    }
}

/// Optional LAN mDNS catalog beacon (strictly disabled in Stealth mode).
pub struct LanCatalogBeacon {
    daemon: mdns_sd::ServiceDaemon,
}

impl std::fmt::Debug for LanCatalogBeacon {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LanCatalogBeacon").finish_non_exhaustive()
    }
}

impl LanCatalogBeacon {
    /// Starts an mDNS responder advertising local infohashes on the LAN.
    pub fn start(
        instance_id: &str,
        listen_port: u16,
        infohash_prefix: &str,
    ) -> Result<Self, DiscoveryError> {
        let daemon =
            mdns_sd::ServiceDaemon::new().map_err(|e| DiscoveryError::Mdns(e.to_string()))?;
        let mut props = HashMap::new();
        props.insert(String::from("v"), String::from("1"));
        props.insert(String::from("ih"), infohash_prefix.to_owned());

        let host_name = format!("uncentral-{instance_id}.local.");
        let info = mdns_sd::ServiceInfo::new(
            MDNS_SERVICE_TYPE,
            instance_id,
            &host_name,
            "",
            listen_port,
            Some(props),
        )
        .map_err(|e| DiscoveryError::Mdns(e.to_string()))?
        .enable_addr_auto();

        daemon
            .register(info)
            .map_err(|e| DiscoveryError::Mdns(e.to_string()))?;
        Ok(Self { daemon })
    }

    /// Gracefully unregisters and shuts down the LAN beacon (called when entering Stealth/Panic).
    pub fn shutdown(self) {
        if let Err(err) = self.daemon.shutdown() {
            warn!(error = %err, "mDNS daemon shutdown warning");
        }
    }
}

/// GitHub OAuth Device Flow start response (optional leaderboard linking only).
#[derive(Debug, Clone, Deserialize)]
pub struct GitHubDeviceCode {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub expires_in: u64,
    pub interval: u64,
}

/// Starts an optional GitHub OAuth Device Flow (no client secret, no tracking).
/// Respects `network_mode` fail-closed (routes over `socks5h://` in Stealth mode).
pub async fn start_github_device_flow(
    client_id: &str,
    network_mode: &NetworkMode,
) -> Result<GitHubDeviceCode, DiscoveryError> {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .referer(false)
        .user_agent(if network_mode.is_stealth() {
            "Mozilla/5.0"
        } else {
            "uncentral/0.1"
        });
    if let Some(proxy_url) = network_mode
        .stealth_socks5h_proxy()
        .map_err(|e| DiscoveryError::Transport(e.to_owned()))?
    {
        builder = builder.no_proxy().proxy(reqwest::Proxy::all(&proxy_url)?);
    }
    let client = builder.build()?;
    let resp = client
        .post("https://github.com/login/device/code")
        .header("Accept", "application/json")
        .form(&[("client_id", client_id), ("scope", "read:user")])
        .send()
        .await?
        .error_for_status()?
        .json::<GitHubDeviceCode>()
        .await?;
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use uncentral_core::{LicensePolicy, ModelEcosystem, VerificationStatus};

    #[test]
    fn signs_and_verifies_nip94_catalog_event_and_rejects_tamper() {
        let mut seed = [0u8; 32];
        seed[0] = 7;
        seed[31] = 42;
        let v1: InfoHashV1 = "11".repeat(20).parse().unwrap();
        let v2: InfoHashV2 = "22".repeat(32).parse().unwrap();
        let ih = HybridInfoHash::hybrid(v1, v2);
        let magnet = format!(
            "magnet:?xt=urn:btih:{v1}&xt=urn:btmh:1220{v2}&dn=Qwen2.5&ws=https%3A%2F%2Fhuggingface.co%2FQwen%2FQwen2.5%2Fresolve%2Fmain%2F"
        );

        let model = DetectedModel {
            id: String::from("hf:Qwen/Qwen2.5@main"),
            display_name: String::from("Qwen/Qwen2.5"),
            hf_repo_id: Some(String::from("Qwen/Qwen2.5")),
            hf_revision: Some(String::from("main")),
            architecture: Some(String::from("qwen2")),
            ecosystem: ModelEcosystem::HuggingFace,
            root_path: PathBuf::from("/tmp/qwen"),
            files: Vec::new(),
            total_bytes: 1_234_567_890,
            license: LicensePolicy::AutoSeedPermissive {
                spdx_id: String::from("Apache-2.0"),
            },
            verification: VerificationStatus::VerifiedOfficial { verified_files: 2 },
            infohash: Some(ih),
            web_seed_url: Some(String::from(
                "https://huggingface.co/Qwen/Qwen2.5/resolve/main/",
            )),
            seeding_enabled: true,
        };

        let mut ev = build_nip94_model_event(&seed, &model, &magnet).unwrap();
        let listing = parse_and_verify_nip94_listing(&ev).unwrap();
        assert_eq!(listing.infohash, ih);
        assert_eq!(listing.hf_repo_id.as_deref(), Some("Qwen/Qwen2.5"));
        assert_eq!(listing.total_bytes, 1_234_567_890);

        // Tamper with content -> verification MUST fail
        ev.content.push('!');
        assert!(parse_and_verify_nip94_listing(&ev).is_err());
    }

    #[test]
    fn anonymized_health_counter_is_valid_and_unlinkable() {
        let v1: InfoHashV1 = "aa".repeat(20).parse().unwrap();
        let e1 = build_anonymized_health_counter(HybridInfoHash::v1_only(v1), "10-50GB").unwrap();
        let e2 = build_anonymized_health_counter(HybridInfoHash::v1_only(v1), "10-50GB").unwrap();
        e1.verify().unwrap();
        e2.verify().unwrap();
        assert_ne!(e1.pubkey, e2.pubkey);
    }

    #[test]
    fn anonymous_nip94_announcements_use_unlinkable_ephemeral_pubkeys() {
        let v1: InfoHashV1 = "11".repeat(20).parse().unwrap();
        let v2: InfoHashV2 = "22".repeat(32).parse().unwrap();
        let ih = HybridInfoHash::hybrid(v1, v2);
        let magnet = format!("magnet:?xt=urn:btih:{v1}&xt=urn:btmh:1220{v2}");
        let model = DetectedModel {
            id: String::from("hf:org/model@main"),
            display_name: String::from("org/model"),
            hf_repo_id: Some(String::from("org/model")),
            hf_revision: Some(String::from("main")),
            architecture: None,
            ecosystem: ModelEcosystem::HuggingFace,
            root_path: PathBuf::from("/tmp/m"),
            files: Vec::new(),
            total_bytes: 1024,
            license: LicensePolicy::AutoSeedPermissive {
                spdx_id: String::from("MIT"),
            },
            verification: VerificationStatus::VerifiedOfficial { verified_files: 1 },
            infohash: Some(ih),
            web_seed_url: None,
            seeding_enabled: true,
        };
        let a = build_anonymous_nip94_model_event(&model, &magnet).unwrap();
        let b = build_anonymous_nip94_model_event(&model, &magnet).unwrap();
        parse_and_verify_nip94_listing(&a).unwrap();
        parse_and_verify_nip94_listing(&b).unwrap();
        assert_ne!(
            a.pubkey, b.pubkey,
            "two NIP-94 announcements must never share a linkable static Nostr pubkey"
        );
    }
}
