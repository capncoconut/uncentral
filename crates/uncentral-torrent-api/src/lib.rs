//! Engine-agnostic BitTorrent trait boundary allowing `uncentral-seeder` to run either the
//! built-in pure-Rust swarm engine or `libtorrent-rasterbar` 2.0.x (via `uncentral-libtorrent-sys`).

use std::path::PathBuf;

use thiserror::Error;
use uncentral_core::{HybridInfoHash, NetworkMode};
use uncentral_ipc::TorrentSwarmMetric;

/// Torrent engine errors.
#[derive(Debug, Error)]
pub enum TorrentEngineError {
    #[error("invalid torrent specification: {0}")]
    InvalidSpec(String),
    #[error("stealth mode violation or tunnel unavailable: {0}")]
    StealthBlocked(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("download failed: {0}")]
    DownloadFailed(String),
}

/// Specification to seed a verified local model read-only.
#[derive(Debug, Clone)]
pub struct SeedSpec {
    pub model_id: String,
    pub infohash: HybridInfoHash,
    pub torrent_bytes: Vec<u8>,
    pub file_paths: Vec<(String, PathBuf)>,
    pub web_seed_url: Option<String>,
    pub super_seeding: bool,
}

/// Specification to download a model into an authorized staging directory.
#[derive(Debug, Clone)]
pub struct DownloadSpec {
    pub request_id: String,
    pub infohash: HybridInfoHash,
    pub torrent_bytes: Option<Vec<u8>>,
    pub web_seed_url: Option<String>,
    pub file_specs: Vec<(String, u64, Option<String>)>,
    pub staging_dir: PathBuf,
}

/// Live adaptive budget applied to the torrent session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EngineBudget {
    pub paused: bool,
    pub max_upload_bps: u64,
    pub max_connections: u16,
    pub super_seed_rare: bool,
}

/// Snapshot of aggregate and per-torrent session metrics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineMetrics {
    pub total_uploaded_bytes: u64,
    pub current_upload_bps: u64,
    pub active_torrents: Vec<TorrentSwarmMetric>,
    pub stealth_active: bool,
    pub udp_disabled: bool,
}

/// Safe abstraction implemented by both the native Rust swarm engine and the `libtorrent-rasterbar`
/// C++ bridge inside `uncentral-seeder`.
pub trait TorrentEngine: Send + Sync {
    /// Human-readable engine identifier (e.g., `"native-rust-swarm"` or `"libtorrent-2.0"`).
    fn engine_name(&self) -> &'static str;

    /// Switches between Everyday (LSD + DHT + PEX + WebSeeds) and Stealth (zero UDP, forced SOCKS5/VPN).
    fn set_network_mode(&self, mode: NetworkMode) -> Result<(), TorrentEngineError>;

    /// Applies the adaptive controller's upload/connection/super-seeding budget.
    fn apply_budget(&self, budget: EngineBudget) -> Result<(), TorrentEngineError>;

    /// Starts seeding a verified local model read-only.
    fn add_seed(&self, spec: SeedSpec) -> Result<(), TorrentEngineError>;

    /// Stops seeding a model and drops peer state for it.
    fn remove_seed(&self, model_id: &str) -> Result<(), TorrentEngineError>;

    /// Returns a live metrics snapshot.
    fn metrics(&self) -> EngineMetrics;
}
