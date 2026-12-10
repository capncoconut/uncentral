//! Background supervisor managing model scanning, adaptive throttling, authenticated IPC with
//! `uncentral-seeder`, Nostr NIP-94 publishing, signed proofs, Stealth mode, and Panic mode.

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use chrono::{Datelike, Local, Timelike};
use serde::Serialize;
use tokio::process::{Child, Command};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};
use uncentral_adaptive::{AdaptiveState, SeedingBudget, evaluate_budget};
use uncentral_agent::planner::{
    ModelEnsureSpec, ProfileParam, download_magnet_to_hf_cache, ensure_model_for_mirror,
};
use uncentral_core::{
    AppConfig, DetectedModel, ModelEcosystem, NetworkMode, SeedingStrength, StealthConfig,
    VerificationStatus, format_bytes_human,
};
use uncentral_crypto::{LocalIdentity, generate_session_token};
use uncentral_discovery::{LanCatalogBeacon, build_anonymous_nip94_model_event, publish_to_relay};
use uncentral_hasher::{
    SynthesizedTorrent, apply_official_sha256_map, fetch_hf_official_sha256_map_for_kind,
    hash_and_verify_model, synthesize_hybrid_torrent,
};
use uncentral_ipc::{
    IPC_TOKEN_ENV, SeederCommand, SeederEvent, TorrentSwarmMetric, default_socket_path, read_frame,
    verify_auth_command, write_frame,
};
use uncentral_platform::{
    AppPaths, collect_system_snapshot, detect_hash_concurrency_for_path,
    load_or_create_master_key_with_fallback, set_launch_at_login,
};
use uncentral_points::{LocalPointsState, ModelEpochSample, finalize_epoch_and_sign};
use uncentral_scanner::{ModelWatcher, ScanRoots, scan_all_async};
use uncentral_storage::{EncryptedStore, OverrideAction, OverrideEvent};

use crate::icons::TrayVisualState;

/// Actions triggered by the native tray menu or embedded desktop WebView UI.
#[derive(Debug, Clone)]
pub enum UiAction {
    OpenMainWindow,
    ToggleMasterSeeding,
    SetSharing(bool),
    SetStrength(SeedingStrength),
    ToggleModel(String),
    SetModelSeeding(String, bool),
    StartDownload {
        repo_id: String,
        rev: String,
        is_dataset: bool,
        magnet: Option<String>,
    },
    ToggleStealthMode,
    SetStealth(bool),
    ToggleLaunchAtLogin,
    RescanNow,
    PanicStop,
    Quit,
}

/// Live download job tracked in the desktop UI (`Transfers` tab).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActiveDownloadJob {
    pub id: String,
    pub repo_id: String,
    pub is_dataset: bool,
    pub status: String,
    pub source: String,
    pub message: String,
}

/// Immutable snapshot read by the native tray thread & embedded WebView to refresh UI state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayViewModel {
    pub visual_state: TrayVisualState,
    pub headline: String,
    pub adaptive_reason: String,
    pub points_line: String,
    pub identity_fingerprint: String,
    pub points_total: u64,
    pub streak_days: u32,
    pub month_bytes_uploaded: u64,
    pub current_upload_bps: u64,
    pub total_connected_peers: u32,
    pub scanning: bool,
    pub config: AppConfig,
    pub models: Vec<DetectedModel>,
    pub swarm_metrics: HashMap<String, TorrentSwarmMetric>,
    pub active_downloads: Vec<ActiveDownloadJob>,
    pub panic_active: bool,
}

impl Default for TrayViewModel {
    fn default() -> Self {
        Self {
            visual_state: TrayVisualState::Idle,
            headline: String::from("Uncentral · Scanning local models…"),
            adaptive_reason: String::from("Starting up"),
            points_line: String::from("0 pts · Anonymous local mode"),
            identity_fingerprint: String::from("…"),
            points_total: 0,
            streak_days: 0,
            month_bytes_uploaded: 0,
            current_upload_bps: 0,
            total_connected_peers: 0,
            scanning: true,
            config: AppConfig::default(),
            models: Vec::new(),
            swarm_metrics: HashMap::new(),
            active_downloads: Vec::new(),
            panic_active: false,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DesktopModelPayload<'a> {
    id: &'a str,
    name: &'a str,
    repo_id: Option<&'a str>,
    revision: Option<&'a str>,
    ecosystem: &'static str,
    size_bytes: u64,
    license: String,
    auto_seed_eligible: bool,
    verified: bool,
    corrupted: bool,
    quarantine_reason: Option<String>,
    seeding_enabled: bool,
    uploaded_bytes: u64,
    upload_bps: u64,
    connected_peers: u32,
    estimated_seeders: u32,
    infohash_v2: Option<String>,
    magnet_uri: Option<String>,
    web_seed_url: Option<&'a str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DesktopSnapshotPayload<'a> {
    headline: &'a str,
    adaptive_reason: &'a str,
    identity_fingerprint: &'a str,
    points_total: u64,
    streak_days: u32,
    shared_bytes_month: u64,
    current_upload_bps: u64,
    total_connected_peers: u32,
    sharing_enabled: bool,
    strength: &'static str,
    stealth_mode: bool,
    panic_active: bool,
    scanning: bool,
    models: Vec<DesktopModelPayload<'a>>,
    active_downloads: &'a [ActiveDownloadJob],
}

impl TrayViewModel {
    /// Serializes a zero-PII live snapshot for the embedded Svelte 5 desktop UI.
    pub fn to_desktop_snapshot_json(&self) -> String {
        let strength = match self.config.strength {
            SeedingStrength::Gentle => "gentle",
            SeedingStrength::Balanced => "balanced",
            SeedingStrength::Helpful => "helpful",
        };
        let models = self
            .models
            .iter()
            .map(|m| {
                let ecosystem = match m.ecosystem {
                    ModelEcosystem::HuggingFace => "Hugging Face",
                    ModelEcosystem::HuggingFaceDataset => "Hugging Face Dataset",
                    ModelEcosystem::Ollama => "Ollama",
                    ModelEcosystem::LmStudio => "LM Studio",
                    ModelEcosystem::Mlx => "MLX",
                    ModelEcosystem::LooseWeights | _ => "Local Weights",
                };
                let infohash_v2 = m.infohash.and_then(|ih| ih.v2.map(|v2| v2.to_hex()));
                let magnet_uri = m.infohash.map(|ih| {
                    let mut parts = Vec::new();
                    if let Some(v1) = ih.v1 {
                        parts.push(format!("xt=urn:btih:{}", v1.to_hex()));
                    }
                    if let Some(v2) = ih.v2 {
                        parts.push(format!("xt=urn:btmh:1220{}", v2.to_hex()));
                    }
                    format!("magnet:?{}", parts.join("&"))
                });
                let quarantine_reason = match &m.verification {
                    VerificationStatus::Mismatch { file, reason } => {
                        Some(format!("{file}: {reason}"))
                    }
                    _ => None,
                };
                let metric = self.swarm_metrics.get(&m.id);
                DesktopModelPayload {
                    id: &m.id,
                    name: &m.display_name,
                    repo_id: m.hf_repo_id.as_deref(),
                    revision: m.hf_revision.as_deref(),
                    ecosystem,
                    size_bytes: m.total_bytes,
                    license: m.license.display_badge(),
                    auto_seed_eligible: m.license.allows_auto_seed(),
                    verified: m.verification.is_official_verified(),
                    corrupted: m.verification.is_corrupted(),
                    quarantine_reason,
                    seeding_enabled: m.seeding_enabled,
                    uploaded_bytes: metric.map_or(0, |x| x.uploaded_bytes),
                    upload_bps: metric.map_or(0, |x| x.upload_bps),
                    connected_peers: metric.map_or(0, |x| x.connected_peers),
                    estimated_seeders: metric.map_or(1, |x| x.estimated_seeders.max(1)),
                    infohash_v2,
                    magnet_uri,
                    web_seed_url: m.web_seed_url.as_deref(),
                }
            })
            .collect();

        let payload = DesktopSnapshotPayload {
            headline: &self.headline,
            adaptive_reason: &self.adaptive_reason,
            identity_fingerprint: &self.identity_fingerprint,
            points_total: self.points_total,
            streak_days: self.streak_days,
            shared_bytes_month: self.month_bytes_uploaded,
            current_upload_bps: self.current_upload_bps,
            total_connected_peers: self.total_connected_peers,
            sharing_enabled: self.config.master_seeding_enabled && !self.panic_active,
            strength,
            stealth_mode: matches!(self.config.network_mode, NetworkMode::Stealth(_)),
            panic_active: self.panic_active,
            scanning: self.scanning,
            models,
            active_downloads: &self.active_downloads,
        };
        serde_json::to_string(&payload).unwrap_or_else(|_| String::from("{}"))
    }
}

struct ManagedSeeder {
    child: Child,
    #[cfg(unix)]
    stream: tokio::net::UnixStream,
    #[cfg(not(unix))]
    stream: tokio::net::TcpStream,
    socket_path: PathBuf,
}

impl ManagedSeeder {
    async fn send_command(&mut self, cmd: &SeederCommand) -> Result<SeederEvent> {
        write_frame(&mut self.stream, cmd).await?;
        let ev: SeederEvent = read_frame(&mut self.stream).await?;
        Ok(ev)
    }

    async fn kill_immediately(&mut self) {
        let _ = self.child.kill().await;
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

/// Spawns `uncentral-seeder`, performs mutual authenticated IPC handshake, and enforces the
/// persisted `network_mode` from millisecond zero (`--stealth` CLI flag + immediate `SetNetworkMode`).
async fn spawn_isolated_seeder(
    paths: &AppPaths,
    network_mode: &NetworkMode,
) -> Result<ManagedSeeder> {
    let socket_path = default_socket_path(&paths.runtime_dir);
    let token = generate_session_token();
    let token_hex = hex::encode(*token);

    let seeder_bin = locate_seeder_binary()?;

    #[cfg(unix)]
    let mut managed = {
        let listener = uncentral_ipc::unix_transport::bind_secure_socket(&socket_path)?;

        let mut cmd = Command::new(&seeder_bin);
        cmd.arg("--socket")
            .arg(&socket_path)
            .env(IPC_TOKEN_ENV, &token_hex)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit());
        if network_mode.is_stealth() {
            cmd.arg("--stealth");
        }

        let child = cmd
            .spawn()
            .with_context(|| format!("spawning {}", seeder_bin.display()))?;

        let (mut stream, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
            .await
            .context("timed out waiting for uncentral-seeder IPC handshake")??;
        uncentral_ipc::unix_transport::verify_peer_same_uid(&stream)?;

        let auth_cmd: SeederCommand = read_frame(&mut stream).await?;
        verify_auth_command(&auth_cmd, &token)?;
        let ack: SeederEvent = read_frame(&mut stream).await?;
        debug!(?ack, "isolated seeder authenticated over local Unix socket");

        ManagedSeeder {
            child,
            stream,
            socket_path,
        }
    };

    #[cfg(not(unix))]
    let mut managed = {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let mut cmd = Command::new(&seeder_bin);
        cmd.arg("--socket")
            .arg(addr.to_string())
            .env(IPC_TOKEN_ENV, &token_hex)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit());
        if network_mode.is_stealth() {
            cmd.arg("--stealth");
        }
        #[cfg(windows)]
        {
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        let child = cmd.spawn()?;

        let (mut stream, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
            .await
            .context("timed out waiting for uncentral-seeder handshake")??;
        let auth_cmd: SeederCommand = read_frame(&mut stream).await?;
        verify_auth_command(&auth_cmd, &token)?;
        let ack: SeederEvent = read_frame(&mut stream).await?;
        debug!(?ack, "isolated seeder authenticated over loopback IPC");

        ManagedSeeder {
            child,
            stream,
            socket_path,
        }
    };

    // Synchronize the exact NetworkMode (including custom SOCKS5 proxy) immediately on boot.
    let _ = managed
        .send_command(&SeederCommand::SetNetworkMode {
            mode: network_mode.clone(),
        })
        .await;
    Ok(managed)
}

fn locate_seeder_binary() -> Result<PathBuf> {
    let exe = std::env::current_exe()?;
    let bin_name = if cfg!(windows) {
        "uncentral-seeder.exe"
    } else {
        "uncentral-seeder"
    };
    if let Some(dir) = exe.parent() {
        let sibling = dir.join(bin_name);
        if sibling.is_file() {
            return Ok(sibling);
        }
    }
    Ok(PathBuf::from(bin_name))
}

/// Runs the asynchronous control-plane loop until `Quit` is received.
pub async fn run_control_plane(
    mut action_rx: mpsc::Receiver<UiAction>,
    view_state: Arc<Mutex<TrayViewModel>>,
    notify_ui: impl Fn() + Send + Sync + 'static,
) -> Result<()> {
    let paths = AppPaths::resolve();
    paths.ensure_dirs()?;

    let master_key = load_or_create_master_key_with_fallback(&paths)?;
    let dek = master_key.derive_db_key()?;
    let id_wrap = master_key.derive_identity_wrap_key()?;

    let store = EncryptedStore::open(&paths.db_path, dek, id_wrap)?;
    let mut identity = store.load_or_create_identity()?;
    let mut config = store.load_config()?;
    let mut points: LocalPointsState = store
        .get_encrypted_json("local_points_state")?
        .unwrap_or_default();

    let mut panic_active = false;
    let mut models: Vec<DetectedModel> = Vec::new();
    let mut scanning = true;
    let mut live_swarm = LiveSwarmState::default();

    // Publish real identity + config immediately (<20 ms) so the menu bar and desktop window
    // never stall on "Starting up / id …" while scanning or hashing local caches.
    let mut last_budget = evaluate_budget(
        &collect_system_snapshot(&config, panic_active, 0, 0).await,
        &[],
    );
    update_view(
        &view_state,
        &config,
        &models,
        &points,
        &identity,
        &last_budget,
        &live_swarm,
        panic_active,
        scanning,
    );
    notify_ui();

    let mut seeder: Option<ManagedSeeder> =
        match spawn_isolated_seeder(&paths, &config.network_mode).await {
            Ok(s) => Some(s),
            Err(err) => {
                warn!(error = %err, "could not start uncentral-seeder child process yet");
                None
            }
        };
    let mut lan_beacon: Option<LanCatalogBeacon> = None;

    // Non-blocking FS watcher
    let roots = ScanRoots::discover_default(&config.extra_scan_dirs);
    let (fs_tx, mut fs_rx) = mpsc::channel::<()>(4);
    let _watcher = ModelWatcher::start(&roots, fs_tx).ok();

    // Channel for incremental background model discovery & hashing updates
    let (index_tx, mut index_rx) = mpsc::channel::<IndexUpdate>(32);
    let (dl_tx, mut dl_rx) = mpsc::channel::<DownloadUpdate>(16);

    // Kick off non-blocking initial discovery + background hashing immediately
    spawn_background_scan(
        roots.clone(),
        paths.db_path.clone(),
        master_key.clone(),
        config.clone(),
        index_tx.clone(),
    );

    let mut adaptive_tick = tokio::time::interval(Duration::from_secs(20));
    let mut proof_tick = tokio::time::interval(Duration::from_secs(3600));
    let mut last_uploaded_snapshot: u64 = 0;
    let mut last_sent_budget: Option<SeedingBudget> = None;

    loop {
        tokio::select! {
            Some(update) = index_rx.recv() => {
                match update {
                    IndexUpdate::Discovered(mut discovered) => {
                        for m in &mut discovered {
                            if let Ok(Some(override_val)) = store.get_model_seeding_override(&m.id) {
                                m.seeding_enabled = override_val;
                            }
                        }
                        models = discovered;
                    }
                    IndexUpdate::ModelReady(indexed, synth) => {
                        let indexed = *indexed;
                        if let Some(slot) = models.iter_mut().find(|m| m.id == indexed.id) {
                            let user_toggle = slot.seeding_enabled;
                            *slot = indexed;
                            if !slot.verification.is_corrupted() {
                                slot.seeding_enabled = user_toggle;
                            }
                            if let Some(synth) = synth.map(|b| *b) {
                                slot.infohash = Some(synth.infohash);
                                if slot.seeding_enabled && !slot.verification.is_corrupted() {
                                    if let Some(s) = seeder.as_mut() {
                                        let _ = s
                                            .send_command(&SeederCommand::AddSeed {
                                                model_id: slot.id.clone(),
                                                infohash: synth.infohash,
                                                torrent_bytes: synth.torrent_bytes,
                                                file_paths: slot
                                                    .files
                                                    .iter()
                                                    .map(|f| (f.relative_path.clone(), f.disk_path.clone()))
                                                    .collect(),
                                                web_seed_url: slot.web_seed_url.clone(),
                                                super_seeding: true,
                                            })
                                            .await;
                                    }
                                    if config.enable_nostr_catalog && slot.license.allows_auto_seed() {
                                        // Sign each NIP-94 announcement with a fresh ephemeral keypair
                                        // so separate models on this device are never cross-linkable.
                                        // In Stealth mode, suppress clearnet relay auto-broadcasting
                                        // when `prefer_onion_relays` is set.
                                        let allowed_relays: Vec<String> = config
                                            .nostr_relays
                                            .iter()
                                            .filter(|relay| match &config.network_mode {
                                                NetworkMode::Everyday => true,
                                                NetworkMode::Stealth(cfg) => {
                                                    cfg.should_auto_publish_relay(relay)
                                                }
                                            })
                                            .cloned()
                                            .collect();
                                        if !allowed_relays.is_empty()
                                            && let Ok(ev) = build_anonymous_nip94_model_event(
                                                slot,
                                                &synth.magnet_uri,
                                            )
                                        {
                                            for relay in allowed_relays {
                                                let ev_clone = ev.clone();
                                                let mode = config.network_mode.clone();
                                                tokio::spawn(async move {
                                                    let _ = publish_to_relay(&relay, &ev_clone, &mode).await;
                                                });
                                            }
                                        }
                                    }
                                    if config.enable_lan_mdns_catalog
                                        && matches!(config.network_mode, NetworkMode::Everyday)
                                        && lan_beacon.is_none()
                                    {
                                        lan_beacon = LanCatalogBeacon::start(
                                            "node",
                                            6881,
                                            &synth.infohash.canonical_id(),
                                        )
                                        .ok();
                                    }
                                }
                            }
                        }
                    }
                    IndexUpdate::Finished => {
                        scanning = false;
                        info!(count = models.len(), "completed background model indexing");
                    }
                }
                if update_view(
                    &view_state,
                    &config,
                    &models,
                    &points,
                    &identity,
                    &last_budget,
                    &live_swarm,
                    panic_active,
                    scanning,
                ) {
                    notify_ui();
                }
            }
            Some(dl_update) = dl_rx.recv() => {
                let mut should_rescan = false;
                if let Some(job) = live_swarm
                    .active_downloads
                    .iter_mut()
                    .find(|j| j.id == dl_update.id)
                {
                    if dl_update.status == "completed" {
                        should_rescan = true;
                    }
                    job.status = dl_update.status;
                    job.source = dl_update.source;
                    job.message = dl_update.message;
                }
                if should_rescan {
                    scanning = true;
                    let r = ScanRoots::discover_default(&config.extra_scan_dirs);
                    spawn_background_scan(
                        r,
                        paths.db_path.clone(),
                        master_key.clone(),
                        config.clone(),
                        index_tx.clone(),
                    );
                }
                if update_view(
                    &view_state,
                    &config,
                    &models,
                    &points,
                    &identity,
                    &last_budget,
                    &live_swarm,
                    panic_active,
                    scanning,
                ) {
                    notify_ui();
                }
            }
            Some(action) = action_rx.recv() => {
                match action {
                    UiAction::OpenMainWindow => {}
                    UiAction::ToggleMasterSeeding => {
                        config.master_seeding_enabled = !config.master_seeding_enabled;
                        if config.master_seeding_enabled {
                            panic_active = false;
                            if seeder.is_none() {
                                seeder =
                                    spawn_isolated_seeder(&paths, &config.network_mode).await.ok();
                            }
                        }
                        let _ = store.save_config(&config);
                        record_manual_override(
                            &store,
                            if config.master_seeding_enabled {
                                OverrideAction::Resumed
                            } else {
                                OverrideAction::Paused
                            },
                        );
                    }
                    UiAction::SetSharing(enabled) => {
                        config.master_seeding_enabled = enabled;
                        if enabled {
                            panic_active = false;
                            if seeder.is_none() {
                                seeder =
                                    spawn_isolated_seeder(&paths, &config.network_mode).await.ok();
                            }
                        }
                        let _ = store.save_config(&config);
                        record_manual_override(
                            &store,
                            if enabled {
                                OverrideAction::Resumed
                            } else {
                                OverrideAction::Paused
                            },
                        );
                    }
                    UiAction::SetStrength(new_strength) => {
                        let prev = config.strength;
                        config.strength = new_strength;
                        let _ = store.save_config(&config);
                        let dir = match (prev, new_strength) {
                            (SeedingStrength::Helpful, _) | (SeedingStrength::Balanced, SeedingStrength::Gentle) => {
                                OverrideAction::ReducedStrength
                            }
                            _ => OverrideAction::IncreasedStrength,
                        };
                        record_manual_override(&store, dir);
                    }
                    UiAction::ToggleModel(model_id) => {
                        if let Some(m) = models.iter_mut().find(|m| m.id == model_id)
                            && !m.verification.is_corrupted()
                        {
                            let next = !m.seeding_enabled;
                            apply_model_seeding_toggle(m, next, &store, &mut seeder).await;
                        }
                    }
                    UiAction::SetModelSeeding(model_id, enabled) => {
                        if let Some(m) = models.iter_mut().find(|m| m.id == model_id)
                            && !m.verification.is_corrupted()
                        {
                            apply_model_seeding_toggle(m, enabled, &store, &mut seeder).await;
                        }
                    }
                    UiAction::StartDownload {
                        repo_id,
                        rev,
                        is_dataset,
                        magnet,
                    } => {
                        let job_id = format!(
                            "dl-{}-{}",
                            if is_dataset { "ds" } else { "model" },
                            Local::now().timestamp_millis()
                        );
                        let source_label = if magnet.is_some() {
                            String::from("p2p-magnet")
                        } else {
                            String::from("bep19+p2p")
                        };
                        live_swarm.active_downloads.retain(|j| j.status == "downloading");
                        live_swarm.active_downloads.push(ActiveDownloadJob {
                            id: job_id.clone(),
                            repo_id: repo_id.clone(),
                            is_dataset,
                            status: String::from("downloading"),
                            source: source_label,
                            message: if magnet.is_some() {
                                String::from("Fetching verified ut_metadata and pieces from BitTorrent swarm…")
                            } else {
                                String::from("Downloading via BEP-19 web seeds (with automatic P2P fallback)…")
                            },
                        });
                        let cfg_clone = config.clone();
                        let paths_clone = paths.clone();
                        let tx_clone = dl_tx.clone();
                        tokio::spawn(async move {
                            let res = if let Some(ref mag) = magnet {
                                download_magnet_to_hf_cache(
                                    mag,
                                    &repo_id,
                                    &rev,
                                    is_dataset,
                                    &[],
                                    None,
                                    &paths_clone,
                                    &cfg_clone,
                                )
                                .await
                                .map(|_| String::from("p2p-swarm"))
                            } else {
                                let spec = ModelEnsureSpec {
                                    repo_id: repo_id.clone(),
                                    rev: rev.clone(),
                                    verify: true,
                                    online: true,
                                    profile: ProfileParam::Auto,
                                    dataset: is_dataset,
                                    magnet: None,
                                    peers: Vec::new(),
                                    extra_dirs: Vec::new(),
                                };
                                ensure_model_for_mirror(&spec, &paths_clone, &cfg_clone, false)
                                    .await
                                    .map(|v| {
                                        v["source"]
                                            .as_str()
                                            .unwrap_or("local-cache")
                                            .to_owned()
                                    })
                            };
                            let update = match res {
                                Ok(src) => DownloadUpdate {
                                    id: job_id,
                                    status: String::from("completed"),
                                    source: src,
                                    message: String::from(
                                        "Verified and installed into native Hugging Face cache",
                                    ),
                                },
                                Err(err) => DownloadUpdate {
                                    id: job_id,
                                    status: String::from("failed"),
                                    source: String::from("error"),
                                    message: err.to_string(),
                                },
                            };
                            let _ = tx_clone.send(update).await;
                        });
                    }
                    UiAction::ToggleStealthMode => {
                        let entering_stealth = matches!(config.network_mode, NetworkMode::Everyday);
                        apply_stealth_mode(entering_stealth, &mut config, &store, &mut seeder, &mut lan_beacon).await;
                    }
                    UiAction::SetStealth(entering_stealth) => {
                        apply_stealth_mode(entering_stealth, &mut config, &store, &mut seeder, &mut lan_beacon).await;
                    }
                    UiAction::ToggleLaunchAtLogin => {
                        config.launch_at_login = !config.launch_at_login;
                        if let Ok(exe) = std::env::current_exe() {
                            let _ = set_launch_at_login(config.launch_at_login, &exe);
                        }
                        let _ = store.save_config(&config);
                    }
                    UiAction::RescanNow => {
                        scanning = true;
                        let r = ScanRoots::discover_default(&config.extra_scan_dirs);
                        spawn_background_scan(
                            r,
                            paths.db_path.clone(),
                            master_key.clone(),
                            config.clone(),
                            index_tx.clone(),
                        );
                    }
                    UiAction::PanicStop => {
                        warn!("PANIC MODE triggered by user");
                        panic_active = true;
                        config.master_seeding_enabled = false;
                        live_swarm = LiveSwarmState::default();
                        if let Some(mut s) = seeder.take() {
                            s.kill_immediately().await;
                        }
                        if let Some(beacon) = lan_beacon.take() {
                            beacon.shutdown();
                        }
                        let _ = std::fs::remove_dir_all(&paths.staging_dir);
                        let _ = store.wipe_transient_state();
                        if config.rotate_identity_on_panic {
                            identity = LocalIdentity::generate();
                            let _ = store.save_identity(&identity);
                        }
                        let _ = store.save_config(&config);
                        if config.quit_on_panic {
                            break;
                        }
                    }
                    UiAction::Quit => {
                        if let Some(mut s) = seeder.take() {
                            let _ = s.send_command(&SeederCommand::Shutdown).await;
                            s.kill_immediately().await;
                        }
                        if let Some(beacon) = lan_beacon.take() {
                            beacon.shutdown();
                        }
                        break;
                    }
                }

                let since = Local::now().timestamp() - 45 * 86_400;
                let overrides = store.load_override_events(since).unwrap_or_default();
                let snap = collect_system_snapshot(&config, panic_active, 0, 0).await;
                last_budget = evaluate_budget(&snap, &overrides);
                apply_budget_to_seeder(&mut seeder, &last_budget, &mut last_sent_budget).await;
                if update_view(
                    &view_state,
                    &config,
                    &models,
                    &points,
                    &identity,
                    &last_budget,
                    &live_swarm,
                    panic_active,
                    scanning,
                ) {
                    notify_ui();
                }
            }
            Some(()) = fs_rx.recv() => {
                // Coalesce bursty FS events briefly
                tokio::time::sleep(Duration::from_secs(2)).await;
                while fs_rx.try_recv().is_ok() {}
                scanning = true;
                let r = ScanRoots::discover_default(&config.extra_scan_dirs);
                spawn_background_scan(
                    r,
                    paths.db_path.clone(),
                    master_key.clone(),
                    config.clone(),
                    index_tx.clone(),
                );
                if update_view(
                    &view_state,
                    &config,
                    &models,
                    &points,
                    &identity,
                    &last_budget,
                    &live_swarm,
                    panic_active,
                    scanning,
                ) {
                    notify_ui();
                }
            }
            _ = adaptive_tick.tick() => {
                let since = Local::now().timestamp() - 45 * 86_400;
                let overrides = store.load_override_events(since).unwrap_or_default();
                let snap = collect_system_snapshot(&config, panic_active, 0, 0).await;
                last_budget = evaluate_budget(&snap, &overrides);
                apply_budget_to_seeder(&mut seeder, &last_budget, &mut last_sent_budget).await;

                let has_active_seeds = models.iter().any(|m| m.seeding_enabled);
                if !last_budget.is_paused() && has_active_seeds
                    && let Some(ref mut s) = seeder
                    && let Ok(SeederEvent::MetricsSnapshot {
                        total_uploaded_bytes,
                        current_upload_bps,
                        active_torrents,
                        ..
                    }) = s.send_command(&SeederCommand::QueryMetrics).await
                {
                    let delta = total_uploaded_bytes.saturating_sub(last_uploaded_snapshot);
                    last_uploaded_snapshot = total_uploaded_bytes;
                    if delta > 0 {
                        points.month_bytes_uploaded = points.month_bytes_uploaded.saturating_add(delta);
                        points.total_bytes_uploaded = points.total_bytes_uploaded.saturating_add(delta);
                        let _ = store.put_encrypted_json("local_points_state", &points);
                    }
                    live_swarm.current_upload_bps = current_upload_bps;
                    live_swarm.total_connected_peers = active_torrents
                        .iter()
                        .map(|t| t.connected_peers)
                        .sum();
                    live_swarm.swarm_metrics = active_torrents
                        .into_iter()
                        .map(|t| (t.model_id.clone(), t))
                        .collect();
                } else {
                    live_swarm.current_upload_bps = 0;
                    live_swarm.total_connected_peers = 0;
                }

                if update_view(
                    &view_state,
                    &config,
                    &models,
                    &points,
                    &identity,
                    &last_budget,
                    &live_swarm,
                    panic_active,
                    scanning,
                ) {
                    notify_ui();
                }
            }
            _ = proof_tick.tick() => {
                if !panic_active && !last_budget.is_paused() {
                    let samples: Vec<ModelEpochSample> = models
                        .iter()
                        .filter(|m| m.seeding_enabled && m.infohash.is_some())
                        .map(|m| ModelEpochSample {
                            infohash_canonical: m.infohash.map_or_else(String::new, |i| i.canonical_id()),
                            bytes_uploaded: 0,
                            night_bytes_uploaded: 0,
                            lan_bytes_uploaded: 0,
                            available_ms: 3_600_000,
                            estimated_seeders: 1,
                        })
                        .collect();
                    if !samples.is_empty() {
                        let now = Local::now();
                        let ym = (now.year() as u32) * 100 + now.month();
                        let end = now.timestamp();
                        if let Ok(signed) = finalize_epoch_and_sign(
                            &mut points,
                            &identity,
                            end - 3600,
                            end,
                            ym,
                            &samples,
                            &[],
                        ) {
                            let _ = store.append_signed_proof(points.last_epoch_seq, end - 3600, end, &signed);
                            let _ = store.put_encrypted_json("local_points_state", &points);
                        }
                    }
                }
            }
        }
    }

    Ok(())
}

enum IndexUpdate {
    Discovered(Vec<DetectedModel>),
    ModelReady(Box<DetectedModel>, Option<Box<SynthesizedTorrent>>),
    Finished,
}

struct DownloadUpdate {
    id: String,
    status: String,
    source: String,
    message: String,
}

#[derive(Default)]
struct LiveSwarmState {
    current_upload_bps: u64,
    total_connected_peers: u32,
    swarm_metrics: HashMap<String, TorrentSwarmMetric>,
    active_downloads: Vec<ActiveDownloadJob>,
}

async fn apply_model_seeding_toggle(
    m: &mut DetectedModel,
    enabled: bool,
    store: &EncryptedStore,
    seeder: &mut Option<ManagedSeeder>,
) {
    m.seeding_enabled = enabled;
    let _ = store.set_model_seeding_override(&m.id, m.seeding_enabled);
    if let Some(s) = seeder.as_mut() {
        if m.seeding_enabled {
            if let Ok(synth) = synthesize_hybrid_torrent(m, Some(store)) {
                let _ = s
                    .send_command(&SeederCommand::AddSeed {
                        model_id: m.id.clone(),
                        infohash: synth.infohash,
                        torrent_bytes: synth.torrent_bytes,
                        file_paths: m
                            .files
                            .iter()
                            .map(|f| (f.relative_path.clone(), f.disk_path.clone()))
                            .collect(),
                        web_seed_url: m.web_seed_url.clone(),
                        super_seeding: true,
                    })
                    .await;
            }
        } else {
            let _ = s
                .send_command(&SeederCommand::RemoveSeed {
                    model_id: m.id.clone(),
                })
                .await;
        }
    }
}

async fn apply_stealth_mode(
    entering_stealth: bool,
    config: &mut AppConfig,
    store: &EncryptedStore,
    seeder: &mut Option<ManagedSeeder>,
    lan_beacon: &mut Option<LanCatalogBeacon>,
) {
    config.network_mode = if entering_stealth {
        NetworkMode::Stealth(StealthConfig::default())
    } else {
        NetworkMode::Everyday
    };
    let _ = store.save_config(config);
    if entering_stealth && let Some(beacon) = lan_beacon.take() {
        beacon.shutdown();
    }
    if let Some(s) = seeder.as_mut() {
        let _ = s
            .send_command(&SeederCommand::SetNetworkMode {
                mode: config.network_mode.clone(),
            })
            .await;
    }
}

fn spawn_background_scan(
    roots: ScanRoots,
    db_path: PathBuf,
    master_key: uncentral_crypto::MasterKey,
    config: AppConfig,
    tx: mpsc::Sender<IndexUpdate>,
) {
    tokio::spawn(async move {
        let discovered = scan_all_async(roots).await;
        if tx
            .send(IndexUpdate::Discovered(discovered.clone()))
            .await
            .is_err()
        {
            return;
        }

        for mut m in discovered {
            if let (Some(repo), Some(rev)) = (m.hf_repo_id.as_deref(), m.hf_revision.as_deref()) {
                let map = fetch_hf_official_sha256_map_for_kind(
                    repo,
                    rev,
                    m.is_dataset(),
                    &config.network_mode,
                )
                .await;
                apply_official_sha256_map(&mut m, &map);
            }

            let db_p = db_path.clone();
            let mk = master_key.clone();
            let hashed = tokio::task::spawn_blocking(move || {
                let store_opt = mk
                    .derive_db_key()
                    .ok()
                    .zip(mk.derive_identity_wrap_key().ok())
                    .and_then(|(dek, wrap)| EncryptedStore::open(&db_p, dek, wrap).ok());
                let concurrency = detect_hash_concurrency_for_path(&m.root_path);
                if let Err(err) = hash_and_verify_model(&mut m, store_opt.as_ref(), concurrency) {
                    warn!(model = %m.display_name, error = %err, "hashing failed");
                    return (m, None);
                }
                let synth = synthesize_hybrid_torrent(&m, store_opt.as_ref()).ok();
                (m, synth)
            })
            .await;

            if let Ok((ready_model, synth)) = hashed
                && tx
                    .send(IndexUpdate::ModelReady(
                        Box::new(ready_model),
                        synth.map(Box::new),
                    ))
                    .await
                    .is_err()
            {
                return;
            }
        }

        let _ = tx.send(IndexUpdate::Finished).await;
    });
}

async fn apply_budget_to_seeder(
    seeder: &mut Option<ManagedSeeder>,
    budget: &SeedingBudget,
    last_sent: &mut Option<SeedingBudget>,
) {
    let Some(s) = seeder.as_mut() else {
        *last_sent = None;
        return;
    };
    if last_sent.as_ref() == Some(budget) {
        return;
    }
    if s.send_command(&SeederCommand::ApplyBudget {
        paused: budget.is_paused(),
        max_upload_bps: budget.max_upload_bps,
        max_connections: budget.max_connections,
        super_seed_rare: budget.enable_super_seeding_rare,
    })
    .await
    .is_ok()
    {
        *last_sent = Some(budget.clone());
    }
}

fn record_manual_override(store: &EncryptedStore, action: OverrideAction) {
    let now = Local::now();
    let ev = OverrideEvent {
        timestamp_unix: now.timestamp(),
        hour_bucket_2h: ((now.hour() as u8) / 2) % 12,
        is_weekday: now.weekday().num_days_from_monday() < 5,
        on_battery: false,
        action,
    };
    let _ = store.record_override_event(&ev);
}

#[allow(clippy::too_many_arguments)]
fn update_view(
    view_state: &Arc<Mutex<TrayViewModel>>,
    config: &AppConfig,
    models: &[DetectedModel],
    points: &LocalPointsState,
    identity: &LocalIdentity,
    budget: &SeedingBudget,
    live_swarm: &LiveSwarmState,
    panic_active: bool,
    scanning: bool,
) -> bool {
    let active_count = models.iter().filter(|m| m.seeding_enabled).count();
    let visual_state = if panic_active {
        TrayVisualState::Alert
    } else if matches!(config.network_mode, NetworkMode::Stealth(_)) {
        TrayVisualState::Stealth
    } else if budget.is_paused() {
        TrayVisualState::Paused
    } else if active_count > 0
        && matches!(
            budget.state,
            AdaptiveState::Active | AdaptiveState::Boosted | AdaptiveState::Throttled
        )
    {
        TrayVisualState::Seeding
    } else {
        TrayVisualState::Idle
    };

    let shared_str = format_bytes_human(points.month_bytes_uploaded);
    let headline = if panic_active {
        String::from("Uncentral · Stopped (Panic mode)")
    } else if scanning && models.is_empty() {
        String::from("Uncentral · Scanning local models…")
    } else if active_count == 0 {
        format!(
            "Uncentral · {} models found · {shared_str} this month",
            models.len()
        )
    } else {
        format!("Uncentral · Sharing {active_count} models · {shared_str} this month")
    };

    let pts = points.total_points_milli / 1000;
    let points_line = format!(
        "{pts} pts · {}-day streak · {} badges (Anonymous)",
        points.streak_days,
        points.badges.len()
    );

    let next = TrayViewModel {
        visual_state,
        headline,
        adaptive_reason: budget.user_facing_reason.clone(),
        points_line,
        identity_fingerprint: identity.anonymous_fingerprint(),
        points_total: pts,
        streak_days: points.streak_days,
        month_bytes_uploaded: points.month_bytes_uploaded,
        current_upload_bps: live_swarm.current_upload_bps,
        total_connected_peers: live_swarm.total_connected_peers,
        scanning,
        config: config.clone(),
        models: models.to_vec(),
        swarm_metrics: live_swarm.swarm_metrics.clone(),
        active_downloads: live_swarm.active_downloads.clone(),
        panic_active,
    };

    let mut vm = view_state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if *vm == next {
        return false;
    }
    *vm = next;
    true
}
