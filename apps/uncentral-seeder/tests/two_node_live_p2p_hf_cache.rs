//! Live 2-node BitTorrent P2P swarm + native Hugging Face cache integration test.
//!
//! Proves the complete zero-HTTP / HF-offline data path in CI:
//! 1. **Peer A** (`NativeSwarmEngine`) seeds a multi-file, multi-piece hybrid v2+v1 model
//!    (`config.json`, `README.md` with Apache-2.0 frontmatter, and a multi-piece `model.safetensors`).
//! 2. **Peer B** receives ONLY the magnet URI (`btmh`/`btih`, ZERO web seeds, ZERO `.torrent`,
//!    ZERO HTTP endpoints) + Peer A's loopback `SocketAddr`.
//! 3. Peer B fetches `info` via BEP-9 `ut_metadata`, downloads all pieces over BitTorrent wire
//!    protocol, cryptographically verifies SHA-1/SHA-256, and atomically commits the files into a
//!    fresh native Hugging Face Hub cache (`models--uncentral-ci--tiny-qwen/snapshots/<rev>`).
//! 4. Uncentral's zero-config scanner (`uncentral_scanner::scan_all`) automatically detects the
//!    installed model in Peer B's HF cache with `Apache-2.0` permissive auto-seed status and
//!    exact byte-for-byte parity, while Peer A's live swarm metrics report the uploaded bytes.

use std::net::SocketAddr;

use sha2::{Digest, Sha256};
use uncentral_cache_writer::{StagedFile, commit_to_huggingface_cache};
use uncentral_core::{
    DetectedModel, LicensePolicy, ModelEcosystem, ModelFile, NetworkMode, VerificationStatus,
};
use uncentral_discovery::p2p::download_from_peers;
use uncentral_discovery::parse_magnet_infohashes;
use uncentral_hasher::synthesize_hybrid_torrent;
use uncentral_scanner::{ScanRoots, scan_all_async};
use uncentral_seeder::native_swarm::NativeSwarmEngine;
use uncentral_torrent_api::{SeedSpec, TorrentEngine};

#[tokio::test]
async fn two_node_live_p2p_swarm_commits_verified_model_into_native_hf_cache() {
    // --- 1. Peer A prepares a real multi-file, multi-piece open-weight model ---
    let peer_a_dir = tempfile::tempdir().expect("create peer A temp dir");
    let config_bytes =
        br#"{"architectures":["Qwen2ForCausalLM"],"model_type":"qwen2","vocab_size":1024}"#
            .to_vec();
    let readme_bytes = b"---\nlicense: apache-2.0\n---\n# Tiny Qwen CI Fixture\n".to_vec();
    // 700 KiB deterministic tensor payload (>2 full 256 KiB pieces so multi-piece pipeline runs)
    let mut weights_bytes = vec![0u8; 2 * 262_144 + 175_104];
    for (idx, byte) in weights_bytes.iter_mut().enumerate() {
        *byte = ((idx.wrapping_mul(37).wrapping_add(13)) & 0xFF) as u8;
    }

    let config_path = peer_a_dir.path().join("config.json");
    let readme_path = peer_a_dir.path().join("README.md");
    let weights_path = peer_a_dir.path().join("model.safetensors");
    std::fs::write(&config_path, &config_bytes).expect("write config.json");
    std::fs::write(&readme_path, &readme_bytes).expect("write README.md");
    std::fs::write(&weights_path, &weights_bytes).expect("write model.safetensors");

    let expected_weights_sha256 = hex::encode(Sha256::digest(&weights_bytes));
    let expected_config_sha256 = hex::encode(Sha256::digest(&config_bytes));
    let expected_readme_sha256 = hex::encode(Sha256::digest(&readme_bytes));

    let total_bytes = (config_bytes.len() + readme_bytes.len() + weights_bytes.len()) as u64;
    let model_a = DetectedModel {
        id: String::from("hf:uncentral-ci/tiny-qwen@deadbeef1234"),
        display_name: String::from("uncentral-ci/tiny-qwen"),
        hf_repo_id: Some(String::from("uncentral-ci/tiny-qwen")),
        hf_revision: Some(String::from("deadbeef1234")),
        architecture: Some(String::from("qwen2")),
        ecosystem: ModelEcosystem::HuggingFace,
        root_path: peer_a_dir.path().to_path_buf(),
        files: vec![
            ModelFile {
                relative_path: String::from("README.md"),
                disk_path: readme_path.clone(),
                size_bytes: readme_bytes.len() as u64,
                mtime_ns: 1,
                official_sha256: None,
                blake3_hex: None,
                computed_sha256: None,
            },
            ModelFile {
                relative_path: String::from("config.json"),
                disk_path: config_path.clone(),
                size_bytes: config_bytes.len() as u64,
                mtime_ns: 1,
                official_sha256: None,
                blake3_hex: None,
                computed_sha256: None,
            },
            ModelFile {
                relative_path: String::from("model.safetensors"),
                disk_path: weights_path.clone(),
                size_bytes: weights_bytes.len() as u64,
                mtime_ns: 1,
                official_sha256: None,
                blake3_hex: None,
                computed_sha256: None,
            },
        ],
        total_bytes,
        license: LicensePolicy::AutoSeedPermissive {
            spdx_id: String::from("Apache-2.0"),
        },
        verification: VerificationStatus::HashedLocalOnly { hashed_files: 3 },
        infohash: None,
        web_seed_url: None,
        seeding_enabled: true,
    };

    // Synthesize hybrid v2+v1 torrent with ZERO web seeds (100% pure P2P).
    let synth = synthesize_hybrid_torrent(&model_a, None).expect("synthesize hybrid torrent");
    assert!(
        synth.infohash.v1.is_some(),
        "hybrid torrent must have v1 btih"
    );
    assert!(
        synth.infohash.v2.is_some(),
        "hybrid torrent must have v2 btmh"
    );
    assert!(
        !synth.magnet_uri.contains("&ws="),
        "magnet URI must contain zero HTTP web seeds"
    );

    // Boot real Peer A seeder on an ephemeral loopback port.
    let peer_a = NativeSwarmEngine::start(0, false)
        .await
        .expect("start peer A native BitTorrent swarm engine");
    peer_a
        .add_seed(SeedSpec {
            model_id: model_a.id.clone(),
            infohash: synth.infohash,
            torrent_bytes: synth.torrent_bytes.clone(),
            file_paths: vec![
                (String::from("README.md"), readme_path),
                (String::from("config.json"), config_path),
                (String::from("model.safetensors"), weights_path),
            ],
            web_seed_url: None,
            super_seeding: false,
        })
        .expect("register model seed on peer A");

    let peer_a_addr: SocketAddr = format!("127.0.0.1:{}", peer_a.listen_port())
        .parse()
        .expect("parse peer A loopback addr");

    // --- 2. Peer B downloads purely over BitTorrent wire protocol (zero HTTP, zero .torrent) ---
    let parsed_ih = parse_magnet_infohashes(&synth.magnet_uri);
    assert_eq!(parsed_ih, synth.infohash);

    let peer_b_staging = tempfile::tempdir().expect("create peer B staging dir");
    let swarm_dl = download_from_peers(
        parsed_ih,
        &[peer_a_addr],
        None, // No prebuilt .torrent — forces live BEP-9 ut_metadata exchange!
        peer_b_staging.path(),
        false,
        &NetworkMode::Everyday,
    )
    .await
    .expect("peer B live P2P download from peer A must succeed");

    assert_eq!(swarm_dl.peers_used, 1);
    assert_eq!(swarm_dl.files.len(), 3);

    // Verify exact SHA-256 digests computed by Peer B match Peer A's source files.
    let by_name: std::collections::HashMap<&str, &str> = swarm_dl
        .files
        .iter()
        .map(|f| (f.relative_path.as_str(), f.sha256_hex.as_str()))
        .collect();
    assert_eq!(
        by_name.get("model.safetensors").copied(),
        Some(expected_weights_sha256.as_str())
    );
    assert_eq!(
        by_name.get("config.json").copied(),
        Some(expected_config_sha256.as_str())
    );
    assert_eq!(
        by_name.get("README.md").copied(),
        Some(expected_readme_sha256.as_str())
    );

    // --- 3. Peer B commits atomically into native Hugging Face Hub cache layout ---
    let peer_b_hf_hub = tempfile::tempdir().expect("create peer B HF hub cache dir");
    let staged: Vec<StagedFile> = swarm_dl
        .files
        .iter()
        .map(|f| StagedFile {
            relative_path: f.relative_path.clone(),
            staged_path: f.staged_path.clone(),
            expected_sha256: Some(f.sha256_hex.clone()),
            is_lfs: f.relative_path.ends_with(".safetensors"),
        })
        .collect();

    let snapshot_path = commit_to_huggingface_cache(
        peer_b_hf_hub.path(),
        "uncentral-ci/tiny-qwen",
        "deadbeef1234",
        &staged,
    )
    .expect("atomic commit into native HF hub cache");

    assert!(snapshot_path.join("config.json").exists());
    assert!(snapshot_path.join("README.md").exists());
    assert!(snapshot_path.join("model.safetensors").exists());
    assert_eq!(
        std::fs::read(snapshot_path.join("model.safetensors")).expect("read committed weights"),
        weights_bytes
    );

    // Verify standard HF cache metadata files (`refs/main` + `blobs/<sha256>`) exist.
    let repo_cache_root = peer_b_hf_hub.path().join("models--uncentral-ci--tiny-qwen");
    assert_eq!(
        std::fs::read_to_string(repo_cache_root.join("refs").join("main"))
            .expect("read refs/main")
            .trim(),
        "deadbeef1234"
    );
    assert!(
        repo_cache_root
            .join("blobs")
            .join(&expected_weights_sha256)
            .exists(),
        "LFS safetensors blob must be stored by SHA-256 inside blobs/"
    );

    // --- 4. Uncentral's zero-config scanner automatically detects Peer B's installed model ---
    let mut roots = ScanRoots::default();
    roots
        .huggingface_hub_dirs
        .push(peer_b_hf_hub.path().to_path_buf());
    let detected = scan_all_async(roots).await;
    assert_eq!(detected.len(), 1);
    let found = &detected[0];
    assert_eq!(found.hf_repo_id.as_deref(), Some("uncentral-ci/tiny-qwen"));
    assert_eq!(found.hf_revision.as_deref(), Some("deadbeef1234"));
    assert_eq!(found.total_bytes, total_bytes);
    assert!(
        found.license.allows_auto_seed(),
        "Apache-2.0 README frontmatter must auto-classify as permissive"
    );

    // --- 5. Peer A's live swarm metrics accounted for the uploaded model bytes ---
    let metrics = peer_a.metrics();
    assert_eq!(metrics.active_torrents.len(), 1);
    assert_eq!(metrics.active_torrents[0].model_id, model_a.id);
    assert!(
        metrics.total_uploaded_bytes >= total_bytes,
        "peer A must report at least {} uploaded bytes, got {}",
        total_bytes,
        metrics.total_uploaded_bytes
    );
}
