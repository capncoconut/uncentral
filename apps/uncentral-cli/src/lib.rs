//! `uncentral-ctl`: headless CLI, goal-planner JSON gateway, MCP stdio server, and agent harness
//! installer for Uncentral (Pi, OMP, Hermes, Claude Code, Cursor, Antigravity).

use std::io::Read;
use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use uncentral_agent::install::{
    AgentHarness, InstallOptions, detect_installed_harnesses, install_for_harnesses,
};
use uncentral_agent::mcp::serve_stdio;
use uncentral_agent::planner::{
    AchieveRequest, AgentSession, CatalogQuerySpec, ConfigureSpec, GoalKind, ModelEnsureSpec,
    ProfileParam, ScanSpec, StrengthParam, download_magnet_to_hf_cache,
    download_to_real_hf_cache_for_kind,
};
use uncentral_agent::{AGENT_ONBOARDING_PROMPT, CARDS_COMPACT, redact_home_path};
use uncentral_core::format_bytes_human;
use uncentral_discovery::pirateface::lookup_pirateface_listing;
use uncentral_platform::{
    AppPaths, load_or_create_master_key_with_fallback, verify_self_integrity,
};
use uncentral_points::export_retroactive_claim_bundle;
use uncentral_storage::EncryptedStore;
use uncentral_updater::{SignedReleaseEnvelope, UpdateVerifier};

#[derive(Debug, Parser)]
#[command(
    name = "uncentral-ctl",
    version,
    about = "Uncentral — decentralized P2P open-weight model CLI & MCP server for humans and AI agents"
)]
struct Cli {
    /// Emit machine-readable JSON on stdout (ideal for Pi, OMP, Codex, and shell agents).
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliProfile {
    Auto,
    Compat,
    Fast,
}

impl From<CliProfile> for ProfileParam {
    fn from(value: CliProfile) -> Self {
        match value {
            CliProfile::Auto => Self::Auto,
            CliProfile::Compat => Self::Compat,
            CliProfile::Fast => Self::Fast,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliStrength {
    Gentle,
    Balanced,
    Helpful,
}

impl From<CliStrength> for StrengthParam {
    fn from(value: CliStrength) -> Self {
        match value {
            CliStrength::Gentle => Self::Gentle,
            CliStrength::Balanced => Self::Balanced,
            CliStrength::Helpful => Self::Helpful,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliToggle {
    On,
    Off,
}

impl CliToggle {
    const fn as_bool(self) -> bool {
        matches!(self, Self::On)
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliHarness {
    Universal,
    Pi,
    Omp,
    Hermes,
    Opencode,
    Openclaw,
    Grok,
    Codex,
    Claude,
    Cursor,
    Antigravity,
}

impl From<CliHarness> for AgentHarness {
    fn from(value: CliHarness) -> Self {
        match value {
            CliHarness::Universal => Self::Universal,
            CliHarness::Pi => Self::Pi,
            CliHarness::Omp => Self::Omp,
            CliHarness::Hermes => Self::Hermes,
            CliHarness::Opencode => Self::Opencode,
            CliHarness::Openclaw => Self::Openclaw,
            CliHarness::Grok => Self::Grok,
            CliHarness::Codex => Self::Codex,
            CliHarness::Claude => Self::Claude,
            CliHarness::Cursor => Self::Cursor,
            CliHarness::Antigravity => Self::Antigravity,
        }
    }
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Detect all local open-weight models across HF, Ollama, LM Studio, MLX, and ~/models.
    Scan {
        /// Also hash files incrementally, verify official SHA-256 digests, and compute hybrid v2/v1 infohashes.
        #[arg(long)]
        verify: bool,
        /// Query Hugging Face Hub API for official LFS SHA-256 hashes (no account needed).
        #[arg(long)]
        online: bool,
        /// Torrent layout profile: `auto` (PirateFace-compat for HF, fast for Ollama/MLX/loose), `compat`, or `fast`.
        #[arg(long, value_enum, default_value_t = CliProfile::Auto)]
        profile: CliProfile,
        /// Optional extra directories to scan.
        #[arg(long)]
        extra_dir: Vec<PathBuf>,
        /// Dry-run scan plan without touching files.
        #[arg(long)]
        plan_only: bool,
    },
    /// Show current adaptive status, anonymous local identity fingerprint, points, and badges.
    Status,
    /// Ensure a model or pure-data dataset exists locally (instant cache hit, BEP-19 HF, or P2P fallback).
    Ensure {
        /// Hugging Face repository ID (e.g. `Qwen/Qwen2.5-Coder-7B-Instruct` or dataset repo).
        repo_id: String,
        /// Git revision / branch / commit hash.
        #[arg(long, default_value = "main")]
        rev: String,
        /// Verify BLAKE3 / SHA-256 hashes on local cache hits.
        #[arg(long, default_value_t = true)]
        verify: bool,
        /// Check official HF LFS SHA-256 digests online when verifying local cache hits.
        #[arg(long)]
        online: bool,
        /// Torrent layout profile (`auto`, `compat`, or `fast`).
        #[arg(long, value_enum, default_value_t = CliProfile::Auto)]
        profile: CliProfile,
        /// Treat `repo_id` as a Hugging Face pure-data dataset (enforces Parquet/Arrow/JSONL/WebDataset anti-malware checks).
        #[arg(long)]
        dataset: bool,
        /// Optional magnet URI to fetch directly from BitTorrent swarm peers with zero HF contact.
        #[arg(long)]
        magnet: Option<String>,
        /// Optional explicit swarm peer address (`ip:port`), repeatable.
        #[arg(long)]
        peer: Vec<String>,
        /// Dry-run without downloading or mutating caches.
        #[arg(long)]
        plan_only: bool,
    },
    /// Query Pirate Face (`pirateface.co`) for an existing compatible swarm & SHA-256 manifest.
    Pirateface {
        /// Hugging Face repository ID (e.g. `scarletdeath/VWSD-RNGoddess-0.2B`).
        repo_id: String,
    },
    /// Download a verified model or pure-data dataset directly into the real Hugging Face cache.
    Download {
        /// Hugging Face repository ID (e.g. `Qwen/Qwen2.5-0.5B-Instruct`).
        repo_id: String,
        /// Git revision / branch / commit hash.
        #[arg(long, default_value = "main")]
        rev: String,
        /// Download as a verified pure-data dataset into `datasets--<org>--<repo>`.
        #[arg(long)]
        dataset: bool,
    },
    /// Download a model or pure-data dataset directly from a BitTorrent magnet URI (100% HF-independent).
    DownloadMagnet {
        /// Magnet URI (`magnet:?xt=urn:btih:...` and/or `xt=urn:btmh:1220...`).
        magnet: String,
        /// Target Hugging Face `org/repo` cache slot (e.g. `Qwen/Qwen2.5-7B-Instruct`).
        #[arg(long)]
        repo_id: String,
        /// Target revision directory inside snapshots (defaults to `main`).
        #[arg(long, default_value = "main")]
        rev: String,
        /// Treat torrent as a pure-data dataset (enforces pre-download & magic-byte anti-malware guard).
        #[arg(long)]
        dataset: bool,
        /// Optional explicit peer address (`ip:port`), repeatable (supplements DHT + LAN LSD).
        #[arg(long)]
        peer: Vec<String>,
    },
    /// Query decentralized Nostr relays for signed NIP-94 (kind 1063) open-weight model listings.
    Catalog {
        /// Optional substring filter against model name or SPDX license.
        #[arg(long)]
        query: Option<String>,
        /// Only include listings with a BitTorrent v2 SHA-256 infohash.
        #[arg(long)]
        verified_only: bool,
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Update persistent node configuration (seeding strength, master switch, stealth SOCKS5).
    Config {
        #[arg(long, value_enum)]
        strength: Option<CliStrength>,
        #[arg(long, value_enum)]
        sharing: Option<CliToggle>,
        #[arg(long, value_enum)]
        stealth: Option<CliToggle>,
        #[arg(long)]
        socks5_proxy: Option<String>,
        /// Dry-run without persisting changes.
        #[arg(long)]
        plan_only: bool,
    },
    /// Execute a goal-planner JSON request directly from CLI (same schema as MCP `uncentral_achieve`).
    Achieve {
        /// Inline JSON request, or `-` to read JSON from stdin.
        request: String,
    },
    /// Run the zero-dependency JSON-RPC 2.0 MCP stdio server (`uncentral_achieve`).
    Mcp,
    /// Print the compact zero-spawn command card (<0.1 ms, zero daemon/DB overhead).
    Cards,
    /// Install skills & MCP configs for Pi, OMP, Hermes, Claude Code, Cursor, or print agent prompt.
    Agent {
        #[command(subcommand)]
        action: AgentAction,
    },
    /// Export locally stored Ed25519-signed contribution proofs bound to a fresh Base address (opt-in).
    ExportProofs {
        /// Fresh Base (EVM) target address (`0x...`).
        #[arg(long)]
        base_address: String,
        /// Output JSON file path.
        #[arg(long)]
        out: PathBuf,
    },
    /// One-click Panic cleanup: wipes transient caches and optionally rotates the local identity.
    Panic {
        #[arg(long)]
        rotate_identity: bool,
    },
    /// Verify a 2-of-3 Ed25519 signed release manifest JSON against trusted maintainer keys.
    VerifyUpdate {
        /// Path to signed release envelope JSON file.
        #[arg(long)]
        manifest: PathBuf,
        /// Trusted Ed25519 hex public keys (pass at least 2).
        #[arg(long)]
        pubkey: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
enum AgentAction {
    /// Auto-detect and wire Pi, OMP, Hermes, Claude Code, Cursor, and `~/.agents/skills/uncentral`.
    Install {
        /// Explicit targets to install (omit to auto-detect installed harnesses + universal skill).
        #[arg(long, value_enum)]
        target: Vec<CliHarness>,
        /// Explicit path to `uncentral-ctl` written into MCP configs (defaults to current executable).
        #[arg(long)]
        binary: Option<String>,
        /// Show planned file changes without writing to disk.
        #[arg(long)]
        dry_run: bool,
    },
    /// Print the ready-to-paste onboarding prompt to give to any AI coding agent.
    Prompt,
    /// List detected local agent harnesses and ready-to-use MCP config snippets.
    Status,
}

/// Runs the `uncentral-ctl` CLI & MCP gateway using the current process arguments.
pub fn run_from_env() -> Result<()> {
    run_from_args(std::env::args_os())
}

/// Runs the `uncentral-ctl` CLI & MCP gateway from an explicit argument iterator.
pub fn run_from_args<I, T>(args: I) -> Result<()>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    // Always log to stderr so stdout remains clean for `--json` and `mcp` JSON-RPC streams.
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .with_target(false)
        .try_init();

    verify_self_integrity().context("binary self-integrity check failed")?;
    let cli = Cli::parse_from(args);

    // Zero-spawn fast paths that need no Tokio runtime, keychain, or SQLite access.
    match &cli.command {
        Commands::Cards => {
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({ "cards": CARDS_COMPACT }))?
                );
            } else {
                println!("{CARDS_COMPACT}");
            }
            return Ok(());
        }
        Commands::Agent { action } => {
            return run_agent_command(action, cli.json);
        }
        _ => {}
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .thread_name("uncentral-ctl")
        .build()
        .context("building CLI Tokio runtime")?;
    rt.block_on(run_async_command(cli))
}

async fn run_async_command(cli: Cli) -> Result<()> {
    let paths = AppPaths::resolve();
    paths.ensure_dirs()?;
    let master_key = load_or_create_master_key_with_fallback(&paths)?;
    let store = EncryptedStore::open(
        &paths.db_path,
        master_key.derive_db_key()?,
        master_key.derive_identity_wrap_key()?,
    )?;
    let mut identity = store.load_or_create_identity()?;
    let mut session = AgentSession::new();

    match cli.command {
        Commands::Mcp => {
            serve_stdio(&paths, &store, &mut identity).await?;
        }
        Commands::Achieve { request } => {
            let raw = if request == "-" {
                let mut buf = String::new();
                std::io::stdin().read_to_string(&mut buf)?;
                buf
            } else {
                request
            };
            let req: AchieveRequest =
                serde_json::from_str(&raw).context("parse achieve JSON request")?;
            let receipt = session.execute(&req, &paths, &store, &mut identity).await?;
            println!("{}", serde_json::to_string_pretty(&receipt)?);
        }
        Commands::Scan {
            verify,
            online,
            profile,
            extra_dir,
            plan_only,
        } => {
            let req = AchieveRequest {
                goals: vec![GoalKind::Scan],
                scan: Some(ScanSpec {
                    verify,
                    online,
                    profile: profile.into(),
                    extra_dirs: extra_dir,
                }),
                plan_only,
                ..Default::default()
            };
            let receipt = session.execute(&req, &paths, &store, &mut identity).await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&receipt)?);
            } else if plan_only {
                println!("{}", serde_json::to_string_pretty(&receipt.results)?);
            } else if let Some(scan) = receipt.results.get("scan") {
                let models = scan["models"].as_array().cloned().unwrap_or_default();
                if models.is_empty() {
                    println!("No local open-weight models detected.");
                } else {
                    println!(
                        "Detected {} local model(s) (anonymous node {}):\n",
                        models.len(),
                        identity.anonymous_fingerprint()
                    );
                    for m in models {
                        let seed_flag = if m["seeding_enabled"].as_bool().unwrap_or(false) {
                            "AUTO-SEED"
                        } else {
                            "MANUAL-ONLY"
                        };
                        println!(
                            "  • {} [{}] — {} ({} files)\n    License: {} ({})\n    Verify:  {}",
                            m["name"].as_str().unwrap_or("unknown"),
                            m["ecosystem"].as_str().unwrap_or("unknown"),
                            m["size_human"].as_str().unwrap_or("0 B"),
                            m["files"].as_u64().unwrap_or(0),
                            m["license"].as_str().unwrap_or("unspecified"),
                            seed_flag,
                            m["verification"].as_str().unwrap_or("Unverified")
                        );
                        if let Some(ih) = m["infohash"].as_str() {
                            println!("    InfoHash: {ih}");
                        }
                        if let Some(mag) = m["magnet_uri"].as_str() {
                            println!("    Magnet:   {mag}");
                        }
                    }
                }
            }
        }
        Commands::Status => {
            let req = AchieveRequest {
                goals: vec![GoalKind::Status],
                ..Default::default()
            };
            let receipt = session.execute(&req, &paths, &store, &mut identity).await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&receipt)?);
            } else if let Some(st) = receipt.results.get("status") {
                println!("Uncentral Status");
                println!(
                    "  Anonymous ID:    {}",
                    st["anonymous_id"].as_str().unwrap_or("")
                );
                println!(
                    "  Strength:        {}",
                    st["strength"].as_str().unwrap_or("")
                );
                println!(
                    "  Stealth Mode:    {}",
                    if st["stealth"].as_bool().unwrap_or(false) {
                        "on (Tor / VPN SOCKS5)"
                    } else {
                        "off (Everyday P2P)"
                    }
                );
                println!(
                    "  Adaptive State:  {}",
                    st["adaptive_reason"].as_str().unwrap_or("")
                );
                println!(
                    "  Upload Cap:      {}",
                    st["max_upload_human"].as_str().unwrap_or("0 B/s")
                );
                println!(
                    "  Shared (Month):  {}",
                    st["month_human"].as_str().unwrap_or("0 B")
                );
                println!(
                    "  Points & Streak: {} pts · {}-day streak · {} badges",
                    st["points"].as_u64().unwrap_or(0),
                    st["streak_days"].as_u64().unwrap_or(0),
                    st["badges"].as_u64().unwrap_or(0)
                );
                println!(
                    "  Signed Proofs:   {} local epoch(s)",
                    st["signed_proofs"].as_u64().unwrap_or(0)
                );
            }
        }
        Commands::Ensure {
            repo_id,
            rev,
            verify,
            online,
            profile,
            dataset,
            magnet,
            peer,
            plan_only,
        } => {
            let req = AchieveRequest {
                goals: vec![GoalKind::EnsureModel],
                model: Some(ModelEnsureSpec {
                    repo_id,
                    rev,
                    verify,
                    online,
                    profile: profile.into(),
                    dataset,
                    magnet,
                    peers: peer,
                    extra_dirs: Vec::new(),
                }),
                plan_only,
                ..Default::default()
            };
            let receipt = session.execute(&req, &paths, &store, &mut identity).await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&receipt)?);
            } else if let Some(res) = receipt.results.get("ensure_model") {
                let hit = res["cache_hit"].as_bool().unwrap_or(false);
                println!(
                    "{}: {} ({})",
                    if hit { "Local cache hit" } else { "Installed" },
                    res["repo_id"].as_str().unwrap_or(""),
                    res["snapshot_path"].as_str().unwrap_or("")
                );
            }
        }
        Commands::Pirateface { repo_id } => {
            let config = store.load_config()?;
            let listing = lookup_pirateface_listing(&repo_id, &config.network_mode).await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&listing)?);
            } else if let Some(pf) = listing {
                println!("Pirate Face listing: {}", pf.repo_id);
                if let Some(rev) = pf.revision.as_deref() {
                    println!("  Revision: {rev}");
                }
                println!(
                    "  Swarm:    {} seeders / {} leechers",
                    pf.seeders, pf.leechers
                );
                if let Some(ih) = pf.hybrid_infohash() {
                    println!("  InfoHash: {}", ih.canonical_id());
                }
                if let Some(mag) = pf.magnet.as_deref() {
                    println!("  Magnet:   {mag}");
                }
                println!("  Files:    {} verified SHA-256 entries", pf.files.len());
            } else {
                println!("Not listed on pirateface.co: {repo_id}");
            }
        }
        Commands::Download {
            repo_id,
            rev,
            dataset,
        } => {
            let config = store.load_config()?;
            let snap = download_to_real_hf_cache_for_kind(&repo_id, &rev, dataset, &paths, &config)
                .await?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "repo_id": repo_id,
                        "rev": rev,
                        "dataset": dataset,
                        "snapshot_path": redact_home_path(&snap)
                    }))?
                );
            } else {
                println!(
                    "Verified and installed {repo_id}@{rev} directly into native HF cache: {}",
                    redact_home_path(&snap)
                );
            }
        }
        Commands::DownloadMagnet {
            magnet,
            repo_id,
            rev,
            dataset,
            peer,
        } => {
            let config = store.load_config()?;
            let peers: Vec<std::net::SocketAddr> = peer
                .iter()
                .filter_map(|p| p.parse::<std::net::SocketAddr>().ok())
                .collect();
            let snap = download_magnet_to_hf_cache(
                &magnet, &repo_id, &rev, dataset, &peers, None, &paths, &config,
            )
            .await?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "repo_id": repo_id,
                        "rev": rev,
                        "dataset": dataset,
                        "source": "p2p_bittorrent_swarm",
                        "snapshot_path": redact_home_path(&snap)
                    }))?
                );
            } else {
                println!(
                    "Downloaded & verified {repo_id}@{rev} via pure P2P BitTorrent into native HF cache: {}",
                    redact_home_path(&snap)
                );
            }
        }
        Commands::Catalog {
            query,
            verified_only,
            limit,
        } => {
            let req = AchieveRequest {
                goals: vec![GoalKind::Catalog],
                catalog_query: Some(CatalogQuerySpec {
                    query,
                    verified_only,
                    limit,
                }),
                ..Default::default()
            };
            let receipt = session.execute(&req, &paths, &store, &mut identity).await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&receipt)?);
            } else if let Some(cat) = receipt.results.get("catalog") {
                let items = cat["items"].as_array().cloned().unwrap_or_default();
                if items.is_empty() {
                    println!("No verified Uncentral catalog listings returned yet.");
                } else {
                    for item in items {
                        println!(
                            "  • {} ({}) — {} — {}",
                            item["name"].as_str().unwrap_or(""),
                            item["size_human"].as_str().unwrap_or(""),
                            item["license"].as_str().unwrap_or("unspecified"),
                            item["infohash"].as_str().unwrap_or("")
                        );
                    }
                }
            }
        }
        Commands::Config {
            strength,
            sharing,
            stealth,
            socks5_proxy,
            plan_only,
        } => {
            let req = AchieveRequest {
                goals: vec![GoalKind::Configure],
                configure: Some(ConfigureSpec {
                    strength: strength.map(Into::into),
                    sharing: sharing.map(CliToggle::as_bool),
                    stealth: stealth.map(CliToggle::as_bool),
                    socks5_proxy,
                    ..Default::default()
                }),
                plan_only,
                ..Default::default()
            };
            let receipt = session.execute(&req, &paths, &store, &mut identity).await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&receipt)?);
            } else {
                println!("{}", serde_json::to_string_pretty(&receipt.results)?);
            }
        }
        Commands::ExportProofs { base_address, out } => {
            let proofs = store.load_all_signed_proofs()?;
            let bundle = export_retroactive_claim_bundle(&identity, &base_address, proofs)?;
            let json_str = serde_json::to_string_pretty(&bundle)?;
            std::fs::write(&out, &json_str)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "proofs": bundle.proofs.len(),
                        "total_verified_bytes": bundle.total_verified_bytes,
                        "target_address": bundle.claim_attestation.target_address,
                        "out": redact_home_path(&out)
                    }))?
                );
            } else {
                println!(
                    "Exported {} signed proof(s) ({} verified bytes) bound to {} -> {}",
                    bundle.proofs.len(),
                    format_bytes_human(bundle.total_verified_bytes),
                    bundle.claim_attestation.target_address,
                    redact_home_path(&out)
                );
            }
        }
        Commands::Panic { rotate_identity } => {
            let req = AchieveRequest {
                goals: vec![GoalKind::Panic],
                confirm_panic: true,
                rotate_identity,
                ..Default::default()
            };
            let receipt = session.execute(&req, &paths, &store, &mut identity).await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&receipt)?);
            } else if rotate_identity {
                println!(
                    "Panic cleanup complete; local identity rotated to {}",
                    identity.anonymous_fingerprint()
                );
            } else {
                println!("Panic cleanup complete; transient caches wiped.");
            }
        }
        Commands::VerifyUpdate { manifest, pubkey } => {
            let raw = std::fs::read_to_string(&manifest)?;
            let envelope: SignedReleaseEnvelope = serde_json::from_str(&raw)?;
            let mut trusted = Vec::with_capacity(pubkey.len());
            for pk in pubkey {
                let bytes = hex::decode(pk.trim())?;
                let arr: [u8; 32] = bytes
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("pubkey must be 32 hex bytes"))?;
                trusted.push(arr);
            }
            let checker = UpdateVerifier::new(trusted, 2, uncentral_core::MONOTONIC_BUILD_ID);
            let release = checker.verify_envelope(&envelope)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "version": release.version,
                        "monotonic_build_id": release.monotonic_build_id
                    }))?
                );
            } else {
                println!(
                    "Release v{} (build {}) verified with >=2 maintainer signatures.",
                    release.version, release.monotonic_build_id
                );
            }
        }
        Commands::Cards | Commands::Agent { .. } => unreachable!(),
    }

    Ok(())
}

fn run_agent_command(action: &AgentAction, as_json: bool) -> Result<()> {
    let home = directories::BaseDirs::new()
        .map(|b| b.home_dir().to_path_buf())
        .context("unable to resolve home directory")?;
    // Default to PATH-resolved binary name so generated MCP configs never embed OS user home paths.
    let default_bin = String::from("uncentral-ctl");

    match action {
        AgentAction::Install {
            target,
            binary,
            dry_run,
        } => {
            let report = install_for_harnesses(&InstallOptions {
                home_dir: home,
                binary_path: binary.clone().unwrap_or(default_bin),
                targets: target.iter().copied().map(Into::into).collect(),
                dry_run: *dry_run,
            })?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Uncentral agent integration ({}):",
                    if report.dry_run {
                        "dry-run"
                    } else {
                        "installed"
                    }
                );
                println!("  Binary:   {}", report.binary_path);
                println!("  Detected: {}", report.detected_harnesses.join(", "));
                for act in &report.actions {
                    println!(
                        "  [{}] {} ({}) -> {}",
                        act.status, act.harness, act.kind, act.path
                    );
                }
            }
        }
        AgentAction::Prompt => {
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "prompt": AGENT_ONBOARDING_PROMPT
                    }))?
                );
            } else {
                println!("{AGENT_ONBOARDING_PROMPT}");
            }
        }
        AgentAction::Status => {
            let detected = detect_installed_harnesses(&home);
            let names: Vec<&str> = detected.iter().map(|h| h.as_str()).collect();
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "binary": default_bin,
                        "detected_harnesses": names,
                        "mcp": { "command": default_bin, "args": ["mcp"] }
                    }))?
                );
            } else {
                println!("Detected agent harnesses: {}", names.join(", "));
                println!("MCP stdio command:        {default_bin} mcp");
                println!("Run `uncentral-ctl agent install` to wire all detected harnesses.");
            }
        }
    }
    Ok(())
}
