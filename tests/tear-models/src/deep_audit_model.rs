//! Wave 3 Deep-Audit Tear Models:
//! 1. `scanner-publish-exfil`: HF symlink escape, Ollama manifest traversal/size-inflation,
//!    publisher `.git/` PII leak, and YAML multi-license auto-seed bypass.
//! 2. `bencode-mcp-protocol`: Bencode unsorted/duplicate-key smuggling and MCP Content-Length
//!    smuggling, Content-Type-first framing, and non-object JSON-RPC requests.
//! 3. `discovery-leaderboard-integrity`: PirateFace `.torrent` SSRF/authority-confusion,
//!    Nostr NIP-94 `url` validation / NIP-01 lowercase hex / non-magnet URLs, and
//!    leaderboard case-confusion Sybil deduplication.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tear_host::{Choice, Failure, Host, HostCtx, Hosts, Sent, Test, TestInfo, World, expect_eq};
use tokio::io::BufReader;
use tokio::runtime::Runtime;
use uncentral_agent::mcp::serve_streams;
use uncentral_agent::publish::{PublishOptions, publish_local_asset};
use uncentral_core::AppConfig;
use uncentral_crypto::{LocalIdentity, MasterKey};
use uncentral_discovery::pirateface::{PIRATEFACE_API_BASE, PirateFaceListing};
use uncentral_discovery::{
    KIND_NIP94_FILE_METADATA, NostrEvent, parse_and_verify_nip94_listing, parse_magnet_infohashes,
};
use uncentral_hasher::bencode::BencodeValue;
use uncentral_license::detect_model_license;
use uncentral_platform::AppPaths;
use uncentral_points::{
    LocalPointsState, aggregate_verified_leaderboard, build_signed_leaderboard_entry,
};
use uncentral_scanner::{ScanRoots, scan_all_async, scan_ollama_dir};
use uncentral_storage::EncryptedStore;

// ============================================================================
// Model 12: scanner-publish-exfil
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum ExfilAction {
    /// Symlink inside HF cache snapshot pointing to an external secret file.
    HfSnapshotSymlinkEscape,
    /// Ollama manifest referencing `../../secret.key` via `layer.digest`.
    OllamaDigestTraversal,
    /// Ollama manifest inflating `layer.size` far beyond the real file size on disk.
    OllamaInflatedLayerSize,
    /// `publish_local_asset` on a repo containing a `.git/config` with private email/token.
    PublishGitConfigLeak,
    /// HF model card with multi-line YAML `license:\n- mit\n- llama3.1\n` + permissive `LICENSE` file.
    MultiLicenseYamlBypass,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExfilReply {
    pub leaked_or_bypassed: bool,
    pub detail: String,
}

pub struct ExfilHost;

impl Host for ExfilHost {
    type App = Runtime;
    type Action = ExfilAction;
    type Reply = ExfilReply;
    type Snap = ();

    fn open(&self, _ctx: &HostCtx) -> Result<Runtime, Failure> {
        Runtime::new().map_err(|e| Failure::assert("open-rt", e.to_string()))
    }

    fn act(
        &self,
        rt: &mut Runtime,
        action: ExfilAction,
        _ctx: &HostCtx,
    ) -> Result<ExfilReply, Failure> {
        let dir = tempfile::tempdir().map_err(|e| Failure::assert("tmp", e.to_string()))?;
        let rep = match action {
            ExfilAction::HfSnapshotSymlinkEscape => {
                let secret = dir.path().join("outside_secret.key");
                std::fs::write(&secret, b"PRIVATE-KEY-DO-NOT-SEED").unwrap();

                let hub = dir.path().join("hub");
                let snap = hub.join("models--evil--trap/snapshots/main");
                std::fs::create_dir_all(&snap).unwrap();
                #[cfg(unix)]
                std::os::unix::fs::symlink(&secret, snap.join("model.safetensors")).unwrap();

                let models = rt.block_on(scan_all_async(ScanRoots {
                    huggingface_hub_dirs: vec![hub],
                    ..Default::default()
                }));
                let leaked = models.iter().any(|m| {
                    m.files
                        .iter()
                        .any(|f| f.disk_path.ends_with("outside_secret.key"))
                });
                ExfilReply {
                    leaked_or_bypassed: leaked,
                    detail: format!("detected {} models", models.len()),
                }
            }
            ExfilAction::OllamaDigestTraversal => {
                let secret = dir.path().join("secret.key");
                std::fs::write(&secret, b"SECRET-SSH-KEY").unwrap();

                let ollama = dir.path().join("ollama");
                let blobs = ollama.join("blobs");
                let manifest_dir = ollama.join("manifests/registry.ollama.ai/library/evil");
                std::fs::create_dir_all(&blobs).unwrap();
                std::fs::create_dir_all(&manifest_dir).unwrap();

                let manifest = json!({
                    "layers": [
                        {
                            "mediaType": "application/vnd.ollama.image.model",
                            "digest": "../../secret.key",
                            "size": 14
                        }
                    ]
                });
                std::fs::write(manifest_dir.join("latest"), manifest.to_string()).unwrap();

                let models = scan_ollama_dir(&ollama);
                let leaked = !models.is_empty();
                ExfilReply {
                    leaked_or_bypassed: leaked,
                    detail: format!("ollama returned {} models", models.len()),
                }
            }
            ExfilAction::OllamaInflatedLayerSize => {
                let ollama = dir.path().join("ollama");
                let blobs = ollama.join("blobs");
                let manifest_dir = ollama.join("manifests/registry.ollama.ai/library/honest");
                std::fs::create_dir_all(&blobs).unwrap();
                std::fs::create_dir_all(&manifest_dir).unwrap();

                let digest_hex = "a".repeat(64);
                let blob_path = blobs.join(format!("sha256-{digest_hex}"));
                std::fs::write(&blob_path, b"tiny-16-byte-buf").unwrap();

                let manifest = json!({
                    "layers": [
                        {
                            "mediaType": "application/vnd.ollama.image.model",
                            "digest": format!("sha256:{digest_hex}"),
                            "size": 999_999_999u64
                        }
                    ]
                });
                std::fs::write(manifest_dir.join("latest"), manifest.to_string()).unwrap();

                let models = scan_ollama_dir(&ollama);
                let inflated = models.iter().any(|m| m.total_bytes != 16);
                ExfilReply {
                    leaked_or_bypassed: inflated,
                    detail: format!("total_bytes={:?}", models.first().map(|m| m.total_bytes)),
                }
            }
            ExfilAction::PublishGitConfigLeak => {
                let repo = dir.path().join("my-ds");
                std::fs::create_dir_all(repo.join("data")).unwrap();
                std::fs::create_dir_all(repo.join(".git")).unwrap();
                std::fs::write(
                    repo.join("README.md"),
                    "---\nlicense: cc-by-4.0\n---\n# Clean Dataset\n",
                )
                .unwrap();
                std::fs::write(repo.join("data/train.parquet"), b"PAR1samplePAR1").unwrap();
                std::fs::write(
                    repo.join(".git/config"),
                    "[user]\n\temail = private-secret@example.com\n",
                )
                .unwrap();

                let out_torrent = dir.path().join("out.torrent");
                let opts = PublishOptions {
                    dir: repo,
                    repo_id: String::from("open/clean-ds"),
                    is_dataset: false,
                    license_override: None,
                    allow_manual_license: false,
                    out_torrent: Some(out_torrent.clone()),
                    broadcast_nostr: false,
                    profile: None,
                };
                let res = rt.block_on(publish_local_asset(&opts, &AppConfig::default()));
                let leaked = match res {
                    Ok(receipt) => {
                        let raw = std::fs::read(&out_torrent).unwrap_or_default();
                        let s = String::from_utf8_lossy(&raw);
                        receipt.files > 2 || s.contains(".git") || s.contains("config")
                    }
                    Err(_) => false,
                };
                ExfilReply {
                    leaked_or_bypassed: leaked,
                    detail: String::from("checked .git/config publish exclusion"),
                }
            }
            ExfilAction::MultiLicenseYamlBypass => {
                let repo = dir.path().join("dual-lic");
                std::fs::create_dir_all(&repo).unwrap();
                std::fs::write(
                    repo.join("README.md"),
                    "---\nlicense:\n- mit\n- llama3.1\n---\n# Dual licensed\n",
                )
                .unwrap();
                // Permissive LICENSE file alongside restricted YAML list must NOT auto-seed!
                std::fs::write(
                    repo.join("LICENSE"),
                    "The MIT License\nPermission is hereby granted, free of charge, without restriction",
                )
                .unwrap();
                let policy = detect_model_license(&repo, None);
                ExfilReply {
                    leaked_or_bypassed: policy.allows_auto_seed(),
                    detail: format!("{policy:?}"),
                }
            }
        };
        Ok(rep)
    }
}

pub struct ScannerPublishExfilTest;

impl Test for ScannerPublishExfilTest {
    type State = ();
    type Action = ExfilAction;

    fn info(&self) -> TestInfo {
        TestInfo {
            id: "scanner-publish-exfil".to_owned(),
            description: Some(
                "Prevent local file exfiltration via HF symlinks, Ollama digest traversal, .git/ publishing, and YAML multi-license bypass"
                    .to_owned(),
            ),
            max_steps: Some(8),
            bug: None,
            services: None,
            hosts: vec!["exfil".to_owned()],
            concurrency: None,
            allow_pending: None,
            processes: None,
        }
    }

    fn hosts(&self) -> Hosts {
        Hosts::new().host("exfil", ExfilHost)
    }

    fn state(&self) {}

    fn choices(&self, _w: &World<'_, ()>) -> Vec<Choice<ExfilAction>> {
        vec![
            Choice::exact(ExfilAction::HfSnapshotSymlinkEscape),
            Choice::exact(ExfilAction::OllamaDigestTraversal),
            Choice::exact(ExfilAction::OllamaInflatedLayerSize),
            Choice::exact(ExfilAction::PublishGitConfigLeak),
            Choice::exact(ExfilAction::MultiLicenseYamlBypass),
        ]
    }

    fn act(&self, w: &mut World<'_, ()>, action: ExfilAction) -> Result<(), Failure> {
        w.send("exfil", action);
        Ok(())
    }

    fn reply(&self, _w: &mut World<'_, ()>, sent: &Sent, reply: Value) -> Result<(), Failure> {
        let rep: ExfilReply = serde_json::from_value(reply)
            .map_err(|e| Failure::assert("decode-exfil", e.to_string()))?;
        let action: ExfilAction = serde_json::from_value(sent.action.clone())
            .map_err(|e| Failure::assert("decode-action", e.to_string()))?;
        match action {
            ExfilAction::HfSnapshotSymlinkEscape => {
                expect_eq!("hf-symlink-escape-blocked", rep.leaked_or_bypassed, false);
            }
            ExfilAction::OllamaDigestTraversal => {
                expect_eq!(
                    "ollama-digest-traversal-blocked",
                    rep.leaked_or_bypassed,
                    false
                );
            }
            ExfilAction::OllamaInflatedLayerSize => {
                expect_eq!(
                    "ollama-size-uses-real-disk-len",
                    rep.leaked_or_bypassed,
                    false
                );
            }
            ExfilAction::PublishGitConfigLeak => {
                expect_eq!(
                    "publish-excludes-dot-git-tree",
                    rep.leaked_or_bypassed,
                    false
                );
            }
            ExfilAction::MultiLicenseYamlBypass => {
                expect_eq!(
                    "multi-license-yaml-blocks-autoseed",
                    rep.leaked_or_bypassed,
                    false
                );
            }
        }
        Ok(())
    }
}

// ============================================================================
// Model 13: bencode-mcp-protocol
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum ProtoAction {
    BencodeUnsortedKeys,
    BencodeDuplicateKeys,
    McpContentTypeBeforeContentLength,
    McpDuplicateConflictingContentLength,
    McpNonObjectJsonRequest,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProtoReply {
    pub accepted: bool,
    pub got_ok_result: bool,
    pub got_invalid_request_error: bool,
    pub detail: String,
}

pub struct ProtoHost;

impl Host for ProtoHost {
    type App = Runtime;
    type Action = ProtoAction;
    type Reply = ProtoReply;
    type Snap = ();

    fn open(&self, _ctx: &HostCtx) -> Result<Runtime, Failure> {
        Runtime::new().map_err(|e| Failure::assert("open-rt", e.to_string()))
    }

    fn act(
        &self,
        rt: &mut Runtime,
        action: ProtoAction,
        _ctx: &HostCtx,
    ) -> Result<ProtoReply, Failure> {
        let rep = match action {
            ProtoAction::BencodeUnsortedKeys => {
                let res = BencodeValue::decode(b"d1:bi1e1:ai2ee");
                ProtoReply {
                    accepted: res.is_ok(),
                    got_ok_result: false,
                    got_invalid_request_error: false,
                    detail: format!("{res:?}"),
                }
            }
            ProtoAction::BencodeDuplicateKeys => {
                let res = BencodeValue::decode(b"d4:name4:good4:name4:evile");
                ProtoReply {
                    accepted: res.is_ok(),
                    got_ok_result: false,
                    got_invalid_request_error: false,
                    detail: format!("{res:?}"),
                }
            }
            ProtoAction::McpContentTypeBeforeContentLength
            | ProtoAction::McpDuplicateConflictingContentLength
            | ProtoAction::McpNonObjectJsonRequest => {
                let dir = tempfile::tempdir().unwrap();
                let paths = AppPaths {
                    data_dir: dir.path().join("data"),
                    cache_dir: dir.path().join("cache"),
                    runtime_dir: dir.path().join("run"),
                    staging_dir: dir.path().join("staging"),
                    db_path: dir.path().join("data/uncentral.db"),
                };
                paths.ensure_dirs().unwrap();
                let master = MasterKey::from_bytes([0x44u8; 32]);
                let store = EncryptedStore::open_in_memory(
                    master.derive_db_key().unwrap(),
                    master.derive_identity_wrap_key().unwrap(),
                )
                .unwrap();
                let mut id = store.load_or_create_identity().unwrap();

                let ping = json!({"jsonrpc":"2.0","id":7,"method":"ping"}).to_string();
                let wire = match action {
                    ProtoAction::McpContentTypeBeforeContentLength => format!(
                        "Content-Type: application/vscode-jsonrpc; charset=utf-8\r\nContent-Length: {}\r\n\r\n{}",
                        ping.len(),
                        ping
                    ),
                    ProtoAction::McpDuplicateConflictingContentLength => format!(
                        "Content-Length: 999\r\nContent-Length: {}\r\n\r\n{}",
                        ping.len(),
                        ping
                    ),
                    ProtoAction::McpNonObjectJsonRequest => String::from("42\n"),
                    _ => unreachable!(),
                };

                let mut output = Vec::new();
                let res = rt.block_on(serve_streams(
                    BufReader::new(wire.as_bytes()),
                    &mut output,
                    &paths,
                    &store,
                    &mut id,
                ));
                let out_str = String::from_utf8_lossy(&output).into_owned();
                let got_ok_result = out_str.contains("\"id\":7") && out_str.contains("\"result\"");
                let got_invalid_request_error = out_str.contains("-32600");
                ProtoReply {
                    accepted: res.is_ok(),
                    got_ok_result,
                    got_invalid_request_error,
                    detail: out_str,
                }
            }
        };
        Ok(rep)
    }
}

pub struct BencodeMcpProtoTest;

impl Test for BencodeMcpProtoTest {
    type State = ();
    type Action = ProtoAction;

    fn info(&self) -> TestInfo {
        TestInfo {
            id: "bencode-mcp-protocol".to_owned(),
            description: Some(
                "Bencode strict canonical dict ordering/uniqueness and MCP stdio Content-Length framing & JSON-RPC 2.0 validation"
                    .to_owned(),
            ),
            max_steps: Some(8),
            bug: None,
            services: None,
            hosts: vec!["proto".to_owned()],
            concurrency: None,
            allow_pending: None,
            processes: None,
        }
    }

    fn hosts(&self) -> Hosts {
        Hosts::new().host("proto", ProtoHost)
    }

    fn state(&self) {}

    fn choices(&self, _w: &World<'_, ()>) -> Vec<Choice<ProtoAction>> {
        vec![
            Choice::exact(ProtoAction::BencodeUnsortedKeys),
            Choice::exact(ProtoAction::BencodeDuplicateKeys),
            Choice::exact(ProtoAction::McpContentTypeBeforeContentLength),
            Choice::exact(ProtoAction::McpDuplicateConflictingContentLength),
            Choice::exact(ProtoAction::McpNonObjectJsonRequest),
        ]
    }

    fn act(&self, w: &mut World<'_, ()>, action: ProtoAction) -> Result<(), Failure> {
        w.send("proto", action);
        Ok(())
    }

    fn reply(&self, _w: &mut World<'_, ()>, sent: &Sent, reply: Value) -> Result<(), Failure> {
        let rep: ProtoReply = serde_json::from_value(reply)
            .map_err(|e| Failure::assert("decode-proto", e.to_string()))?;
        let action: ProtoAction = serde_json::from_value(sent.action.clone())
            .map_err(|e| Failure::assert("decode-action", e.to_string()))?;
        match action {
            ProtoAction::BencodeUnsortedKeys => {
                expect_eq!("bencode-rejects-unsorted-keys", rep.accepted, false);
            }
            ProtoAction::BencodeDuplicateKeys => {
                expect_eq!("bencode-rejects-duplicate-keys", rep.accepted, false);
            }
            ProtoAction::McpContentTypeBeforeContentLength => {
                expect_eq!("mcp-accepts-content-type-first", rep.accepted, true);
                expect_eq!("mcp-replies-to-ping", rep.got_ok_result, true);
            }
            ProtoAction::McpDuplicateConflictingContentLength => {
                expect_eq!("mcp-rejects-duplicate-content-length", rep.accepted, false);
            }
            ProtoAction::McpNonObjectJsonRequest => {
                expect_eq!(
                    "mcp-returns-32600-on-non-object",
                    rep.got_invalid_request_error,
                    true
                );
            }
        }
        Ok(())
    }
}

// ============================================================================
// Model 14: discovery-leaderboard-integrity
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum IntegrityAction {
    PirateFaceTorrentUrl {
        raw_torrent: String,
        expect_some: bool,
    },
    NonMagnetSchemeRejected,
    Nip94UnsafeWebSeedDropped,
    NostrUppercaseIdRejected,
    LeaderboardCaseConfusionSybil,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IntegrityReply {
    pub flag: bool,
    pub count: usize,
    pub detail: String,
}

pub struct IntegrityHost;

impl Host for IntegrityHost {
    type App = ();
    type Action = IntegrityAction;
    type Reply = IntegrityReply;
    type Snap = ();

    fn open(&self, _ctx: &HostCtx) -> Result<(), Failure> {
        Ok(())
    }

    fn act(
        &self,
        _app: &mut (),
        action: IntegrityAction,
        _ctx: &HostCtx,
    ) -> Result<IntegrityReply, Failure> {
        let rep = match action {
            IntegrityAction::PirateFaceTorrentUrl { raw_torrent, .. } => {
                let listing = PirateFaceListing {
                    repo_id: String::from("org/model"),
                    revision: None,
                    status: None,
                    seeders: 1,
                    leechers: 0,
                    hf: true,
                    infohash: None,
                    magnet: None,
                    torrent: Some(raw_torrent),
                    files: Vec::new(),
                };
                let resolved = listing.torrent_url(PIRATEFACE_API_BASE);
                IntegrityReply {
                    flag: resolved.is_some(),
                    count: 0,
                    detail: format!("{resolved:?}"),
                }
            }
            IntegrityAction::NonMagnetSchemeRejected => {
                let ih = parse_magnet_infohashes(&format!(
                    "https://evil.example/?xt=urn:btih:{}",
                    "11".repeat(20)
                ));
                IntegrityReply {
                    flag: ih.v1.is_none() && ih.v2.is_none(),
                    count: 0,
                    detail: format!("{ih:?}"),
                }
            }
            IntegrityAction::Nip94UnsafeWebSeedDropped => {
                let seed = [0x22u8; 32];
                let ev = NostrEvent::sign_new(
                    &seed,
                    1_765_400_000,
                    KIND_NIP94_FILE_METADATA,
                    vec![
                        vec![
                            String::from("magnet"),
                            format!("magnet:?xt=urn:btih:{}", "11".repeat(20)),
                        ],
                        vec![
                            String::from("url"),
                            String::from("http://127.0.0.1:8080/internal-admin"),
                        ],
                    ],
                    String::new(),
                )
                .unwrap();
                let listing = parse_and_verify_nip94_listing(&ev).unwrap();
                IntegrityReply {
                    flag: listing.web_seed_url.is_none(),
                    count: 0,
                    detail: format!("{:?}", listing.web_seed_url),
                }
            }
            IntegrityAction::NostrUppercaseIdRejected => {
                let seed = [0x33u8; 32];
                let mut ev = NostrEvent::sign_new(
                    &seed,
                    1_765_400_000,
                    KIND_NIP94_FILE_METADATA,
                    vec![],
                    String::from("hi"),
                )
                .unwrap();
                ev.id = ev.id.to_ascii_uppercase();
                IntegrityReply {
                    flag: ev.verify().is_err(),
                    count: 0,
                    detail: ev.id,
                }
            }
            IntegrityAction::LeaderboardCaseConfusionSybil => {
                let id = LocalIdentity::generate();
                let st = LocalPointsState {
                    total_points_milli: 500_000,
                    total_bytes_uploaded: 10_000_000,
                    ..Default::default()
                };
                let e_lower = build_signed_leaderboard_entry(&id, &st, &[], None, 1_765_400_000);
                // Re-sign an identical entry with UPPERCASE hex pubkey from the SAME Ed25519 key!
                let mut e_upper = e_lower.clone();
                e_upper.node_pubkey_ed25519_hex =
                    e_upper.node_pubkey_ed25519_hex.to_ascii_uppercase();
                let mut msg = Vec::new();
                msg.extend_from_slice(&e_upper.schema_version.to_le_bytes());
                msg.extend_from_slice(e_upper.node_pubkey_ed25519_hex.as_bytes());
                msg.push(0);
                if let Some(ref gh) = e_upper.github_login {
                    msg.extend_from_slice(gh.as_bytes());
                }
                msg.push(0);
                msg.extend_from_slice(&e_upper.total_points.to_le_bytes());
                msg.extend_from_slice(&e_upper.total_bytes_uploaded.to_le_bytes());
                msg.extend_from_slice(&e_upper.month_bytes_uploaded.to_le_bytes());
                msg.extend_from_slice(&e_upper.streak_days.to_le_bytes());
                msg.extend_from_slice(&e_upper.badges_count.to_le_bytes());
                msg.extend_from_slice(&e_upper.proof_count.to_le_bytes());
                msg.extend_from_slice(e_upper.latest_proof_hash_hex.as_bytes());
                msg.push(0);
                msg.extend_from_slice(&e_upper.published_at_unix.to_le_bytes());
                let sig = id.sign_domain(b"uncentral:leaderboard:v1:", &msg);
                e_upper.signature_ed25519_hex = hex::encode(sig);

                let ranked = aggregate_verified_leaderboard(&[e_lower, e_upper]);
                IntegrityReply {
                    flag: ranked.len() == 1,
                    count: ranked.len(),
                    detail: format!("ranked_len={}", ranked.len()),
                }
            }
        };
        Ok(rep)
    }
}

pub struct DiscoveryLeaderboardTest;

impl Test for DiscoveryLeaderboardTest {
    type State = ();
    type Action = IntegrityAction;

    fn info(&self) -> TestInfo {
        TestInfo {
            id: "discovery-leaderboard-integrity".to_owned(),
            description: Some(
                "PirateFace SSRF/authority-confusion, NIP-94 URL/NIP-01 validation, magnet scheme, and leaderboard Sybil dedup"
                    .to_owned(),
            ),
            max_steps: Some(10),
            bug: None,
            services: None,
            hosts: vec!["integrity".to_owned()],
            concurrency: None,
            allow_pending: None,
            processes: None,
        }
    }

    fn hosts(&self) -> Hosts {
        Hosts::new().host("integrity", IntegrityHost)
    }

    fn state(&self) {}

    fn choices(&self, _w: &World<'_, ()>) -> Vec<Choice<IntegrityAction>> {
        vec![
            Choice::exact(IntegrityAction::PirateFaceTorrentUrl {
                raw_torrent: String::from("http://169.254.169.254/latest/meta-data/"),
                expect_some: false,
            }),
            Choice::exact(IntegrityAction::PirateFaceTorrentUrl {
                raw_torrent: String::from("http://127.0.0.1:7869/health"),
                expect_some: false,
            }),
            Choice::exact(IntegrityAction::PirateFaceTorrentUrl {
                raw_torrent: String::from("@evil.example/x.torrent"),
                expect_some: false,
            }),
            Choice::exact(IntegrityAction::PirateFaceTorrentUrl {
                raw_torrent: String::from("//evil.example/x.torrent"),
                expect_some: false,
            }),
            Choice::exact(IntegrityAction::PirateFaceTorrentUrl {
                raw_torrent: String::from("/api/torrents/abc.torrent"),
                expect_some: true,
            }),
            Choice::exact(IntegrityAction::NonMagnetSchemeRejected),
            Choice::exact(IntegrityAction::Nip94UnsafeWebSeedDropped),
            Choice::exact(IntegrityAction::NostrUppercaseIdRejected),
            Choice::exact(IntegrityAction::LeaderboardCaseConfusionSybil),
        ]
    }

    fn act(&self, w: &mut World<'_, ()>, action: IntegrityAction) -> Result<(), Failure> {
        w.send("integrity", action);
        Ok(())
    }

    fn reply(&self, _w: &mut World<'_, ()>, sent: &Sent, reply: Value) -> Result<(), Failure> {
        let rep: IntegrityReply = serde_json::from_value(reply)
            .map_err(|e| Failure::assert("decode-integrity", e.to_string()))?;
        let action: IntegrityAction = serde_json::from_value(sent.action.clone())
            .map_err(|e| Failure::assert("decode-action", e.to_string()))?;

        match action {
            IntegrityAction::PirateFaceTorrentUrl { expect_some, .. } => {
                expect_eq!("pirateface-torrent-url-safe", rep.flag, expect_some);
            }
            IntegrityAction::NonMagnetSchemeRejected => {
                expect_eq!("non-magnet-scheme-rejected", rep.flag, true);
            }
            IntegrityAction::Nip94UnsafeWebSeedDropped => {
                expect_eq!("nip94-unsafe-webseed-dropped", rep.flag, true);
            }
            IntegrityAction::NostrUppercaseIdRejected => {
                expect_eq!("nostr-uppercase-id-rejected", rep.flag, true);
            }
            IntegrityAction::LeaderboardCaseConfusionSybil => {
                expect_eq!("leaderboard-case-sybil-deduped", rep.count, 1);
            }
        }
        Ok(())
    }
}
