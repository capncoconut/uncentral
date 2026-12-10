//! Interoperability bridge for **Pirate Face** (`pirateface.co`):
//! - Fail-open lookup against `GET https://pirateface.co/api/torrents?repo=<org/model>`
//! - Fetching official `.torrent` files and SHA-256 file manifests (including when HF is offline)
//! - Parsing hybrid `btih` + `btmh:1220` magnet links and serverless BEP-44 DHT `keep` records
//! - Full Stealth SOCKS5 proxy routing so privacy mode never leaks direct traffic.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use uncentral_core::{HybridInfoHash, InfoHashV1, InfoHashV2, NetworkMode};
use url::Url;

use crate::DiscoveryError;

/// Default Pirate Face API origin.
pub const PIRATEFACE_API_BASE: &str = "https://pirateface.co";

/// Official file SHA-256 entry returned by Pirate Face's `/api/torrents` endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PirateFaceFileDigest {
    pub path: String,
    pub sha256: String,
}

/// Verified listing returned by `GET https://pirateface.co/api/torrents?repo=<org/model>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PirateFaceListing {
    pub repo_id: String,
    #[serde(default)]
    pub revision: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub seeders: u32,
    #[serde(default)]
    pub leechers: u32,
    #[serde(default)]
    pub hf: bool,
    #[serde(default)]
    pub infohash: Option<String>,
    #[serde(default)]
    pub magnet: Option<String>,
    #[serde(default)]
    pub torrent: Option<String>,
    #[serde(default)]
    pub files: Vec<PirateFaceFileDigest>,
}

impl PirateFaceListing {
    /// Extracts the hybrid v1/v2 infohash from the listing's magnet URI or `infohash` field.
    pub fn hybrid_infohash(&self) -> Option<HybridInfoHash> {
        if let Some(ref magnet) = self.magnet
            && let Some(ih) = parse_hybrid_magnet_infohash(magnet)
        {
            return Some(ih);
        }
        let v1 = self.infohash.as_deref()?.parse::<InfoHashV1>().ok()?;
        Some(HybridInfoHash::v1_only(v1))
    }

    /// Resolves the absolute `.torrent` download URL when published, strictly enforcing
    /// same-origin / safe HTTPS rules to block SSRF and URL authority confusion (`@evil`, `//evil`).
    pub fn torrent_url(&self, base_url: &str) -> Option<String> {
        let rel = self.torrent.as_deref()?.trim();
        if rel.is_empty() || rel.chars().any(char::is_whitespace) {
            return None;
        }
        let base = Url::parse(base_url).ok()?;
        let resolved = if rel.starts_with("https://") || rel.starts_with("http://") {
            Url::parse(rel).ok()?
        } else if rel.starts_with('/') && !rel.starts_with("//") {
            base.join(rel).ok()?
        } else {
            // Reject scheme-relative (`//evil`), authority-confusion (`@evil`), or arbitrary schemes.
            return None;
        };

        if !resolved.username().is_empty() || resolved.password().is_some() {
            return None;
        }
        // Only permit same-origin with `base` OR public HTTPS (never cleartext http:// or internal IPs).
        if resolved.origin() == base.origin() {
            if resolved.scheme() == "https" || base.scheme() == "http" {
                return Some(resolved.to_string());
            }
            return None;
        }
        if resolved.scheme() != "https" {
            return None;
        }
        match resolved.host()? {
            url::Host::Ipv4(ip)
                if ip.is_private()
                    || ip.is_loopback()
                    || ip.is_link_local()
                    || ip.is_unspecified()
                    || ip.is_multicast()
                    || ip.is_broadcast() =>
            {
                return None;
            }
            url::Host::Ipv6(ip) if ip.is_loopback() || ip.is_unspecified() => return None,
            url::Host::Domain(d) if d.eq_ignore_ascii_case("localhost") => return None,
            _ => {}
        }
        Some(resolved.to_string())
    }
}

/// One entry inside Pirate Face's serverless BEP-44 DHT `keep` record (`pirateface/keep/record.py`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PirateFaceKeepEntry {
    #[serde(default)]
    pub ih: Option<String>,
    #[serde(default)]
    pub ih2: Option<String>,
    #[serde(default)]
    pub n: Option<String>,
    #[serde(default)]
    pub sz: u64,
    #[serde(default)]
    pub f: u64,
    #[serde(default)]
    pub at: i64,
}

impl PirateFaceKeepEntry {
    /// Parses v1/v2 infohashes from the DHT keep entry.
    pub fn hybrid_infohash(&self) -> Option<HybridInfoHash> {
        let v1 = self
            .ih
            .as_deref()
            .and_then(|s| s.parse::<InfoHashV1>().ok());
        let v2 = self
            .ih2
            .as_deref()
            .and_then(|s| s.parse::<InfoHashV2>().ok());
        if v1.is_none() && v2.is_none() {
            return None;
        }
        Some(HybridInfoHash { v1, v2 })
    }

    /// Builds a standards-compliant magnet URI matching `pirateface.keep.record.magnet_of`.
    /// Validates infohashes strictly so untrusted DHT records cannot inject query parameters.
    pub fn magnet_uri(&self) -> Option<String> {
        let ih = self.hybrid_infohash()?;
        let mut params = Vec::new();
        if let Some(v1) = ih.v1 {
            params.push(format!("xt=urn:btih:{}", v1.to_hex()));
        }
        if let Some(v2) = ih.v2 {
            params.push(format!("xt=urn:btmh:1220{}", v2.to_hex()));
        }
        if params.is_empty() {
            return None;
        }
        if let Some(ref name) = self.n {
            let encoded: String = url::form_urlencoded::byte_serialize(name.as_bytes()).collect();
            params.push(format!("dn={encoded}"));
        }
        Some(format!("magnet:?{}", params.join("&")))
    }
}

/// Parses both BitTorrent v1 (`urn:btih:`) and v2 (`urn:btmh:1220`) infohashes from a magnet URI.
pub fn parse_hybrid_magnet_infohash(magnet: &str) -> Option<HybridInfoHash> {
    let parsed = Url::parse(magnet).ok()?;
    if parsed.scheme() != "magnet" {
        return None;
    }
    let mut v1 = None;
    let mut v2 = None;
    for (k, v) in parsed.query_pairs() {
        if k != "xt" {
            continue;
        }
        if let Some(hex_v1) = v.strip_prefix("urn:btih:")
            && let Ok(h) = hex_v1.parse::<InfoHashV1>()
        {
            v1 = Some(h);
        } else if let Some(hex_v2) = v.strip_prefix("urn:btmh:1220")
            && let Ok(h) = hex_v2.parse::<InfoHashV2>()
        {
            v2 = Some(h);
        }
    }
    if v1.is_none() && v2.is_none() {
        return None;
    }
    Some(HybridInfoHash { v1, v2 })
}

fn build_http_client(network_mode: &NetworkMode) -> Result<reqwest::Client, DiscoveryError> {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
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

/// Queries Pirate Face's public `/api/torrents?repo=<repo_id>` endpoint (fail-open: returns
/// `Ok(None)` when the model is not listed or requires license gating).
pub async fn lookup_pirateface_listing(
    repo_id: &str,
    network_mode: &NetworkMode,
) -> Result<Option<PirateFaceListing>, DiscoveryError> {
    lookup_pirateface_listing_at(PIRATEFACE_API_BASE, repo_id, network_mode).await
}

/// Same as [`lookup_pirateface_listing`] with a configurable base URL for mirrors/tests.
pub async fn lookup_pirateface_listing_at(
    base_url: &str,
    repo_id: &str,
    network_mode: &NetworkMode,
) -> Result<Option<PirateFaceListing>, DiscoveryError> {
    let client = build_http_client(network_mode)?;
    let mut url = Url::parse(&format!("{}/api/torrents", base_url.trim_end_matches('/')))?;
    url.query_pairs_mut().append_pair("repo", repo_id);

    let resp = client.get(url).send().await?;
    let status = resp.status();
    if status.as_u16() == 404 || status.as_u16() == 401 || status.as_u16() == 403 {
        return Ok(None);
    }
    if !status.is_success() {
        return Err(DiscoveryError::Transport(format!(
            "pirateface API returned HTTP {status}"
        )));
    }
    let listing = resp.json::<PirateFaceListing>().await?;
    Ok(Some(listing))
}

/// Maximum `.torrent` metadata download size from Pirate Face (32 MiB) to prevent OOM.
const MAX_PIRATEFACE_TORRENT_BYTES: usize = 32 * 1024 * 1024;

/// Downloads the official `.torrent` bytes advertised by a [`PirateFaceListing`].
pub async fn fetch_pirateface_torrent(
    listing: &PirateFaceListing,
    network_mode: &NetworkMode,
) -> Result<Option<Vec<u8>>, DiscoveryError> {
    let Some(url) = listing.torrent_url(PIRATEFACE_API_BASE) else {
        return Ok(None);
    };
    let client = build_http_client(network_mode)?;
    let mut resp = client.get(&url).send().await?;
    if !resp.status().is_success() {
        return Ok(None);
    }
    if let Some(cl) = resp.content_length()
        && cl > MAX_PIRATEFACE_TORRENT_BYTES as u64
    {
        return Err(DiscoveryError::Transport(format!(
            "pirateface torrent exceeds maximum size ({cl} bytes)"
        )));
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if out.len().saturating_add(chunk.len()) > MAX_PIRATEFACE_TORRENT_BYTES {
            return Err(DiscoveryError::Transport(String::from(
                "pirateface torrent stream exceeded 32 MiB safety cap",
            )));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(Some(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_real_pirateface_listing_and_hybrid_magnet() {
        let raw = r#"{
            "repoId": "scarletdeath/VWSD-RNGoddess-0.2B",
            "revision": "812cb77ca40eb6223e4d603ef39e588da4e298ed",
            "status": "approved",
            "seeders": 6,
            "leechers": 0,
            "hf": true,
            "infohash": "3dd9dc8f1b2f36548e114a7b6af76d68f7082735",
            "magnet": "magnet:?xt=urn:btih:3dd9dc8f1b2f36548e114a7b6af76d68f7082735&xt=urn:btmh:1220674c5072538cbc0b7d0bf6851590c7ce3bfe531e3a19faf257db0b0f836bdf3e&tr=udp%3A%2F%2Ftracker.pirateface.co%3A6969%2Fannounce",
            "torrent": "/api/torrents/3dd9dc8f1b2f36548e114a7b6af76d68f7082735.torrent",
            "files": [
                { "path": "config.json", "sha256": "409c09ed46db1d8b11b0b8120d19545dc91c0a4b418f75eca34fc68440bd1d8e" }
            ]
        }"#;

        let listing: PirateFaceListing = serde_json::from_str(raw).expect("parse listing");
        let ih = listing.hybrid_infohash().expect("hybrid hash");
        assert_eq!(
            ih.v1.unwrap().to_hex(),
            "3dd9dc8f1b2f36548e114a7b6af76d68f7082735"
        );
        assert_eq!(
            ih.v2.unwrap().to_hex(),
            "674c5072538cbc0b7d0bf6851590c7ce3bfe531e3a19faf257db0b0f836bdf3e"
        );
        assert_eq!(
            listing.torrent_url(PIRATEFACE_API_BASE).as_deref(),
            Some(
                "https://pirateface.co/api/torrents/3dd9dc8f1b2f36548e114a7b6af76d68f7082735.torrent"
            )
        );
    }

    #[test]
    fn keep_entry_reconstructs_hybrid_magnet() {
        let entry = PirateFaceKeepEntry {
            ih: Some("3dd9dc8f1b2f36548e114a7b6af76d68f7082735".to_owned()),
            ih2: Some(
                "674c5072538cbc0b7d0bf6851590c7ce3bfe531e3a19faf257db0b0f836bdf3e".to_owned(),
            ),
            n: Some("org--model".to_owned()),
            sz: 1234,
            f: 4,
            at: 1_765_000_000,
        };
        let magnet = entry.magnet_uri().expect("magnet");
        assert!(magnet.contains("xt=urn:btih:3dd9dc8f1b2f36548e114a7b6af76d68f7082735"));
        assert!(magnet.contains(
            "xt=urn:btmh:1220674c5072538cbc0b7d0bf6851590c7ce3bfe531e3a19faf257db0b0f836bdf3e"
        ));
        assert!(magnet.contains("dn=org--model"));
        assert!(entry.hybrid_infohash().unwrap().v2.is_some());
    }

    #[test]
    fn stealth_mode_without_socks5_proxy_fails_closed() {
        let stealth_no_proxy = NetworkMode::Stealth(uncentral_core::StealthConfig {
            socks5_proxy: None,
            vpn_interface: None,
            prefer_onion_relays: true,
        });
        assert!(build_http_client(&stealth_no_proxy).is_err());
    }

    #[test]
    fn fuzz_hostile_magnets_and_keep_entries_never_panic_or_inject() {
        // Hostile infohash injection in keep record must return None rather than leaking raw params.
        let hostile_keep = PirateFaceKeepEntry {
            ih: Some("deadbeef&tr=http://evil.invalid".to_owned()),
            ih2: Some("not-hex&ws=http://evil.invalid".to_owned()),
            n: Some("model&tr=http://evil.invalid".to_owned()),
            sz: 0,
            f: 0,
            at: 0,
        };
        assert!(hostile_keep.magnet_uri().is_none());

        // 1,000 deterministic pseudo-random magnet strings must never panic.
        let mut x: u64 = 0x1337_C0DE_DEAD_BEEF;
        let chars = b"magnet:?xt=urn:btih:btmh:1220&%0123456789abcdefABCDEF/\\\0";
        for _ in 0..1_000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let len = (x as usize) % 160;
            let mut s = String::with_capacity(len + 8);
            if (x & 1) == 0 {
                s.push_str("magnet:?");
            }
            for _ in 0..len {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                s.push(chars[(x as usize) % chars.len()] as char);
            }
            if let Some(ih) = parse_hybrid_magnet_infohash(&s) {
                assert!(ih.v1.is_some() || ih.v2.is_some());
            }
            let _ = serde_json::from_str::<PirateFaceListing>(&s);
            let _ = serde_json::from_str::<PirateFaceKeepEntry>(&s);
        }
    }
}
