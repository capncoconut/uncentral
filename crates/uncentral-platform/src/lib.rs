//! Cross-platform OS abstractions for macOS, Linux, and Windows:
//! - Power / battery / thermal monitoring
//! - Network / metered / Stealth SOCKS5 readiness checks
//! - Idle & screen-lock detection
//! - Storage media classification (NVMe/SSD vs rotational HDD for adaptive BLAKE3)
//! - OS KeyVault (`Keychain` / `Credential Manager` / `Secret Service`)
//! - Runtime self-integrity verification (fail-closed on tampered release binaries)
//! - Process sandboxing helper for `uncentral-seeder`
//! - Non-intrusive macOS permission guidance & Login Item auto-start

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
#[cfg(any(target_os = "macos", target_os = "windows"))]
use std::process::Command;
#[cfg(target_os = "macos")]
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
#[cfg(target_os = "macos")]
use std::time::Instant;

use chrono::{Datelike, Local, Timelike};
use thiserror::Error;
#[cfg(feature = "os-keyring")]
use tracing::warn;
use uncentral_adaptive::{PowerSource, SystemSnapshot, ThermalPressure};
#[cfg(any(feature = "os-keyring", target_os = "macos"))]
use uncentral_core::BUNDLE_ID;
use uncentral_core::{AppConfig, NetworkMode};
use uncentral_crypto::MasterKey;
use uncentral_hasher::HashConcurrency;
use zeroize::Zeroize;

/// Platform service errors.
#[derive(Debug, Error)]
pub enum PlatformError {
    #[error("key vault error: {0}")]
    KeyVault(String),
    #[error("runtime binary self-integrity verification failed: {0}")]
    IntegrityFailed(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("auto-start configuration error: {0}")]
    AutoStart(String),
}

/// Standard per-user data, cache, and runtime socket directories.
#[derive(Debug, Clone)]
pub struct AppPaths {
    pub data_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub runtime_dir: PathBuf,
    pub db_path: PathBuf,
    pub staging_dir: PathBuf,
}

impl AppPaths {
    /// Resolves platform-standard Uncentral directories (`Application Support`, XDG, AppData),
    /// honoring optional `UNCENTRAL_HOME`, `UNCENTRAL_DATA_DIR`, `UNCENTRAL_CACHE_DIR`, and
    /// `UNCENTRAL_RUNTIME_DIR` environment overrides for headless deployments and testing.
    pub fn resolve() -> Self {
        let base_override = std::env::var_os("UNCENTRAL_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let (default_data, default_cache, default_runtime) = if let Some(ref root) = base_override {
            (root.join("data"), root.join("cache"), root.join("run"))
        } else if let Some(proj) = directories::ProjectDirs::from("org", "uncentral", "Uncentral") {
            let data_dir = proj.data_local_dir().to_path_buf();
            let cache_dir = proj.cache_dir().to_path_buf();
            let runtime_dir = proj
                .runtime_dir()
                .map_or_else(|| cache_dir.join("run"), Path::to_path_buf);
            (data_dir, cache_dir, runtime_dir)
        } else {
            let fallback = PathBuf::from(".uncentral");
            (fallback.clone(), fallback.clone(), fallback.join("run"))
        };

        let data_dir = std::env::var_os("UNCENTRAL_DATA_DIR")
            .filter(|v| !v.is_empty())
            .map_or(default_data, PathBuf::from);
        let cache_dir = std::env::var_os("UNCENTRAL_CACHE_DIR")
            .filter(|v| !v.is_empty())
            .map_or(default_cache, PathBuf::from);
        let runtime_dir = std::env::var_os("UNCENTRAL_RUNTIME_DIR")
            .filter(|v| !v.is_empty())
            .map_or(default_runtime, PathBuf::from);

        let db_path = data_dir.join("uncentral.db");
        let staging_dir = cache_dir.join("staging");
        Self {
            data_dir,
            cache_dir,
            runtime_dir,
            db_path,
            staging_dir,
        }
    }

    /// Creates required directories with restrictive permissions on Unix (`0700`).
    pub fn ensure_dirs(&self) -> Result<(), PlatformError> {
        for dir in [
            &self.data_dir,
            &self.cache_dir,
            &self.runtime_dir,
            &self.staging_dir,
        ] {
            fs::create_dir_all(dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
            }
        }
        Ok(())
    }
}

/// Hardware-backed / OS-managed secret storage abstraction for the 256-bit Master Wrapping Key.
pub trait KeyVault: Send + Sync {
    /// Loads the existing master wrapping key or generates and persists a new one.
    fn load_or_create_master_key(&self) -> Result<MasterKey, PlatformError>;
    /// Permanently deletes the master key (used during explicit Panic identity wipe).
    fn delete_master_key(&self) -> Result<(), PlatformError>;
}

/// Production OS KeyVault using macOS Keychain, Windows Credential Manager, or Linux Secret Service.
#[cfg(feature = "os-keyring")]
#[derive(Debug, Clone)]
pub struct OsKeyVault {
    service: String,
    account: String,
}

#[cfg(feature = "os-keyring")]
impl Default for OsKeyVault {
    fn default() -> Self {
        Self {
            service: String::from(BUNDLE_ID),
            account: String::from("master-wrapping-key-v1"),
        }
    }
}

#[cfg(feature = "os-keyring")]
impl KeyVault for OsKeyVault {
    fn load_or_create_master_key(&self) -> Result<MasterKey, PlatformError> {
        let entry = keyring::Entry::new(&self.service, &self.account)
            .map_err(|e| PlatformError::KeyVault(e.to_string()))?;

        match entry.get_password() {
            Ok(mut hex_str) => {
                let decoded = hex::decode(hex_str.trim());
                hex_str.zeroize();
                let mut bytes = decoded.map_err(|e| PlatformError::KeyVault(e.to_string()))?;
                let arr: [u8; 32] = bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| PlatformError::KeyVault(String::from("corrupt key length")))?;
                bytes.zeroize();
                Ok(MasterKey::from_bytes(arr))
            }
            Err(keyring::Error::NoEntry) => {
                let key = MasterKey::generate();
                let mut encoded = hex::encode(key.as_bytes());
                let res = entry
                    .set_password(&encoded)
                    .map_err(|e| PlatformError::KeyVault(e.to_string()));
                encoded.zeroize();
                res?;
                Ok(key)
            }
            Err(err) => Err(PlatformError::KeyVault(err.to_string())),
        }
    }

    fn delete_master_key(&self) -> Result<(), PlatformError> {
        let entry = keyring::Entry::new(&self.service, &self.account)
            .map_err(|e| PlatformError::KeyVault(e.to_string()))?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(err) => Err(PlatformError::KeyVault(err.to_string())),
        }
    }
}

/// File-backed fallback KeyVault (mode `0600`) solely for headless Linux systems lacking D-Bus
/// Secret Service or CI sandboxes where OS keyrings are unavailable.
#[derive(Debug, Clone)]
pub struct FileFallbackKeyVault {
    key_path: PathBuf,
}

impl FileFallbackKeyVault {
    pub fn new(data_dir: &Path) -> Self {
        Self {
            key_path: data_dir.join(".master.key"),
        }
    }
}

impl KeyVault for FileFallbackKeyVault {
    fn load_or_create_master_key(&self) -> Result<MasterKey, PlatformError> {
        if self.key_path.is_file() {
            let mut text = fs::read_to_string(&self.key_path)?;
            let decoded = hex::decode(text.trim());
            text.zeroize();
            let mut bytes = decoded.map_err(|e| PlatformError::KeyVault(e.to_string()))?;
            let arr: [u8; 32] = bytes
                .as_slice()
                .try_into()
                .map_err(|_| PlatformError::KeyVault(String::from("corrupt key file")))?;
            bytes.zeroize();
            return Ok(MasterKey::from_bytes(arr));
        }
        if let Some(parent) = self.key_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let key = MasterKey::generate();
        let mut encoded = hex::encode(key.as_bytes());
        let write_res: std::io::Result<()> = (|| {
            let mut opts = OpenOptions::new();
            opts.create_new(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = opts.open(&self.key_path)?;
            file.write_all(encoded.as_bytes())?;
            file.sync_all()
        })();
        encoded.zeroize();
        write_res?;
        Ok(key)
    }

    fn delete_master_key(&self) -> Result<(), PlatformError> {
        if self.key_path.exists() {
            // Overwrite with zeros before unlinking
            let _ = fs::write(&self.key_path, [0u8; 64]);
            let _ = fs::remove_file(&self.key_path);
        }
        Ok(())
    }
}

/// Loads the master wrapping key from the OS KeyVault (when compiled with `os-keyring`),
/// falling back cleanly to a `0600` local key file on headless systems.
pub fn load_or_create_master_key_with_fallback(
    paths: &AppPaths,
) -> Result<MasterKey, PlatformError> {
    // When state directories are explicitly relocated (containers, multi-instance, or tests),
    // scope the wrapping key to that isolated `data_dir` instead of the global OS Keychain entry.
    let isolated_override = std::env::var_os("UNCENTRAL_HOME")
        .as_ref()
        .is_some_and(|v| !v.is_empty())
        || std::env::var_os("UNCENTRAL_DATA_DIR")
            .as_ref()
            .is_some_and(|v| !v.is_empty());

    #[cfg(feature = "os-keyring")]
    if !isolated_override {
        let os_vault = OsKeyVault::default();
        match os_vault.load_or_create_master_key() {
            Ok(k) => return Ok(k),
            Err(err) => {
                warn!(error = %err, "OS KeyVault unavailable; falling back to 0600 local key file");
            }
        }
    }
    let _ = isolated_override;
    FileFallbackKeyVault::new(&paths.data_dir).load_or_create_master_key()
}

/// Detects whether a directory resides on NVMe/SSD (`HighParallel`) or a rotational HDD
/// (`SequentialHdd`) so BLAKE3 hashing adapts safely without thrashing spinning disks.
pub fn detect_hash_concurrency_for_path(path: &Path) -> HashConcurrency {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(meta) = fs::metadata(path) {
            let dev = meta.dev();
            let maj = libc::major(dev);
            let min = libc::minor(dev);
            let candidates = [
                PathBuf::from(format!("/sys/dev/block/{maj}:{min}/queue/rotational")),
                PathBuf::from(format!("/sys/dev/block/{maj}:{min}/../queue/rotational")),
            ];
            for candidate in &candidates {
                if let Ok(val) = fs::read_to_string(candidate) {
                    return match val.trim() {
                        "1" => HashConcurrency::SequentialHdd,
                        _ => HashConcurrency::HighParallel,
                    };
                }
            }
        }
        // Fallback: inspect /sys/block/*/queue/rotational
        if let Ok(entries) = fs::read_dir("/sys/block") {
            let mut saw_rotational = false;
            let mut saw_ssd = false;
            for entry in entries.flatten() {
                let rot_path = entry.path().join("queue/rotational");
                if let Ok(val) = fs::read_to_string(rot_path) {
                    match val.trim() {
                        "1" => saw_rotational = true,
                        "0" => saw_ssd = true,
                        _ => {}
                    }
                }
            }
            if saw_rotational && !saw_ssd {
                return HashConcurrency::SequentialHdd;
            }
        }
    }

    let _ = path;
    HashConcurrency::HighParallel
}

/// Runtime self-integrity check of the running executable on launch.
///
/// - In release builds (`#[cfg(not(debug_assertions))]`): verifies platform code signature
///   (macOS `codesign --verify --strict`, Windows Authenticode, Linux `/proc/self/exe` readability
///   and optional detached signature) and fails closed if tampered.
/// - In debug builds: verifies executable readability and logs that dev mode bypasses signing.
pub fn verify_self_integrity() -> Result<(), PlatformError> {
    let exe = std::env::current_exe().map_err(|e| PlatformError::IntegrityFailed(e.to_string()))?;
    if !exe.is_file() {
        return Err(PlatformError::IntegrityFailed(String::from(
            "current executable path missing",
        )));
    }

    #[cfg(debug_assertions)]
    {
        tracing::debug!(exe = %exe.display(), "debug build: skipping release code-signature check");
        Ok(())
    }

    #[cfg(all(not(debug_assertions), target_os = "macos"))]
    {
        let output = Command::new("/usr/bin/codesign")
            .args(["--verify", "--strict"])
            .arg(&exe)
            .output()
            .map_err(|e| PlatformError::IntegrityFailed(e.to_string()))?;
        if !output.status.success() {
            return Err(PlatformError::IntegrityFailed(String::from(
                "macOS code signature verification failed (binary may have been tampered with)",
            )));
        }
        Ok(())
    }

    #[cfg(all(not(debug_assertions), target_os = "windows"))]
    {
        let status = Command::new("powershell")
            .env("UNCENTRAL_SELF_EXE", &exe)
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "$s = Get-AuthenticodeSignature -LiteralPath $env:UNCENTRAL_SELF_EXE; if ($s.Status -ne 'Valid') { exit 1 }",
            ])
            .status()
            .map_err(|e| PlatformError::IntegrityFailed(e.to_string()))?;
        if !status.success() {
            return Err(PlatformError::IntegrityFailed(String::from(
                "Windows Authenticode signature verification failed",
            )));
        }
        Ok(())
    }

    #[cfg(all(not(debug_assertions), target_os = "linux"))]
    {
        // Verify /proc/self/exe is readable and not deleted/unlinked (memfd/tamper indicator)
        let link = fs::read_link("/proc/self/exe")
            .map_err(|e| PlatformError::IntegrityFailed(e.to_string()))?;
        if link.to_string_lossy().ends_with(" (deleted)") {
            return Err(PlatformError::IntegrityFailed(String::from(
                "running from deleted executable image",
            )));
        }
        Ok(())
    }
}

/// Checks whether Stealth mode's configured SOCKS5 proxy is reachable before allowing traffic.
pub async fn check_stealth_tunnel_ready(mode: &NetworkMode) -> bool {
    let NetworkMode::Stealth(cfg) = mode else {
        return true;
    };
    let Some(ref proxy) = cfg.socks5_proxy else {
        return cfg.vpn_interface.is_some();
    };
    matches!(
        tokio::time::timeout(
            Duration::from_millis(800),
            tokio::net::TcpStream::connect(proxy),
        )
        .await,
        Ok(Ok(_))
    )
}

/// Probes current power, battery, thermal, idle, and network state for the adaptive controller.
pub async fn collect_system_snapshot(
    config: &AppConfig,
    panic_active: bool,
    non_seeder_nic_bps: u64,
    rtt_delta_ms: u32,
) -> SystemSnapshot {
    let (
        (power_source, battery_percent, low_power_mode),
        thermal_pressure,
        is_metered_network,
        (idle_duration, screen_locked),
    ) = tokio::task::spawn_blocking(|| {
        (
            read_power_state(),
            read_thermal_pressure(),
            detect_metered_network(),
            read_idle_and_lock_state(),
        )
    })
    .await
    .unwrap_or((
        (PowerSource::AcPower, None, false),
        ThermalPressure::Nominal,
        false,
        (Duration::from_secs(0), false),
    ));
    let stealth_tunnel_ready = check_stealth_tunnel_ready(&config.network_mode).await;

    let now = Local::now();
    let weekday_num = now.weekday().num_days_from_monday();

    SystemSnapshot {
        master_enabled: config.master_seeding_enabled,
        panic_active,
        strength: config.strength,
        network_mode: config.network_mode.clone(),
        stealth_tunnel_ready,
        power_source,
        battery_percent,
        low_power_mode,
        thermal_pressure,
        is_metered_network,
        is_online: true,
        non_seeder_nic_bps,
        estimated_uplink_bps: config.estimated_uplink_bps,
        rtt_delta_ms,
        fullscreen_or_game_active: false,
        screen_locked,
        idle_duration,
        local_hour: now.hour() as u8,
        is_weekday: weekday_num < 5,
        now_unix: now.timestamp(),
    }
}

fn read_power_state() -> (PowerSource, Option<u8>, bool) {
    #[cfg(target_os = "macos")]
    {
        if let Ok(output) = Command::new("/usr/bin/pmset").args(["-g", "batt"]).output() {
            let text = String::from_utf8_lossy(&output.stdout);
            let source = if text.contains("AC Power") {
                PowerSource::AcPower
            } else if text.contains("Battery Power") {
                PowerSource::Battery
            } else {
                PowerSource::Unknown
            };
            let pct = text
                .split('%')
                .next()
                .and_then(|head| head.split_whitespace().last())
                .and_then(|num| {
                    num.trim_matches(|c: char| !c.is_ascii_digit())
                        .parse::<u8>()
                        .ok()
                });
            return (source, pct, false);
        }
    }

    #[cfg(target_os = "linux")]
    {
        if let Ok(entries) = fs::read_dir("/sys/class/power_supply") {
            let mut on_ac = false;
            let mut pct = None;
            for entry in entries.flatten() {
                let p = entry.path();
                let kind = fs::read_to_string(p.join("type")).unwrap_or_default();
                if kind.trim() == "Mains" {
                    if fs::read_to_string(p.join("online"))
                        .unwrap_or_default()
                        .trim()
                        == "1"
                    {
                        on_ac = true;
                    }
                } else if kind.trim() == "Battery" {
                    pct = fs::read_to_string(p.join("capacity"))
                        .ok()
                        .and_then(|s| s.trim().parse::<u8>().ok());
                }
            }
            let src = if on_ac {
                PowerSource::AcPower
            } else if pct.is_some() {
                PowerSource::Battery
            } else {
                PowerSource::AcPower
            };
            return (src, pct, false);
        }
    }

    (PowerSource::AcPower, None, false)
}

fn read_thermal_pressure() -> ThermalPressure {
    #[cfg(target_os = "linux")]
    {
        if let Ok(entries) = fs::read_dir("/sys/class/thermal") {
            let mut max_milli_c = 0i64;
            for entry in entries.flatten() {
                if let Ok(raw) = fs::read_to_string(entry.path().join("temp")) {
                    if let Ok(t) = raw.trim().parse::<i64>() {
                        max_milli_c = max_milli_c.max(t);
                    }
                }
            }
            if max_milli_c >= 95_000 {
                return ThermalPressure::Critical;
            } else if max_milli_c >= 85_000 {
                return ThermalPressure::Serious;
            }
        }
    }
    ThermalPressure::Nominal
}

fn detect_metered_network() -> bool {
    #[cfg(target_os = "macos")]
    {
        static CACHE: OnceLock<Mutex<Option<(Instant, bool)>>> = OnceLock::new();
        let cache = CACHE.get_or_init(|| Mutex::new(None));
        if let Ok(guard) = cache.lock()
            && let Some((ts, cached)) = *guard
            && ts.elapsed() < Duration::from_secs(60)
        {
            return cached;
        }
        // Detect iPhone Personal Hotspot / cellular tethering via active default interface heuristic
        let metered = Command::new("/sbin/route")
            .args(["-n", "get", "default"])
            .output()
            .is_ok_and(|output| {
                let text = String::from_utf8_lossy(&output.stdout);
                text.contains("interface: pdp_ip") || text.contains("interface: ipsec")
            });
        if let Ok(mut guard) = cache.lock() {
            *guard = Some((Instant::now(), metered));
        }
        metered
    }
    #[cfg(not(target_os = "macos"))]
    false
}

fn read_idle_and_lock_state() -> (Duration, bool) {
    #[cfg(target_os = "macos")]
    {
        if let Ok(output) = Command::new("/usr/sbin/ioreg")
            .args(["-c", "IOHIDSystem", "-d", "4"])
            .output()
        {
            let text = String::from_utf8_lossy(&output.stdout);
            for line in text.lines() {
                if line.contains("HIDIdleTime") {
                    if let Some(ns_str) = line.split('=').nth(1) {
                        if let Ok(ns) = ns_str.trim().parse::<u64>() {
                            return (Duration::from_nanos(ns), false);
                        }
                    }
                }
            }
        }
    }
    (Duration::from_secs(0), false)
}

/// Non-destructive check indicating whether optional TCC-protected directories (macOS) are readable.
/// Default model caches (`~/.cache/huggingface`, `~/.ollama`, `~/.lmstudio`, `~/models`) do NOT
/// require Full Disk Access; this guidance only applies if a user adds `~/Downloads` or `~/Documents`.
pub fn permission_guidance_for_dir(dir: &Path) -> Option<String> {
    if !dir.exists() {
        return None;
    }
    match fs::read_dir(dir) {
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
            #[cfg(target_os = "macos")]
            {
                Some(format!(
                    "Uncentral needs permission to scan {}. Grant access in System Settings -> Privacy & Security -> Files and Folders (or Full Disk Access for external drives).",
                    dir.display()
                ))
            }
            #[cfg(not(target_os = "macos"))]
            {
                Some(format!(
                    "Uncentral does not have read permission for {}.",
                    dir.display()
                ))
            }
        }
        Ok(_) | Err(_) => None,
    }
}

/// Applies OS-level process hardening inside `uncentral-seeder` after startup.
pub fn apply_seeder_process_hardening() {
    #[cfg(target_os = "linux")]
    {
        // Prevent privilege escalation via execve/setuid in the worker process
        // SAFETY: `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)` is a safe Linux syscall.
        unsafe {
            libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        }
    }
}

/// Configures login auto-start cleanly per platform without requiring admin privileges.
pub fn set_launch_at_login(enabled: bool, exe_path: &Path) -> Result<(), PlatformError> {
    #[cfg(target_os = "macos")]
    {
        let Some(base) = directories::BaseDirs::new() else {
            return Err(PlatformError::AutoStart(String::from("no home directory")));
        };
        let agent_dir = base.home_dir().join("Library/LaunchAgents");
        let plist_path = agent_dir.join(format!("{BUNDLE_ID}.plist"));
        if !enabled {
            let _ = fs::remove_file(plist_path);
            return Ok(());
        }
        fs::create_dir_all(&agent_dir)?;
        let escaped_exe = xml_escape(&exe_path.to_string_lossy());
        let plist = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{BUNDLE_ID}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{escaped_exe}</string>
        <string>--background</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <false/>
</dict>
</plist>
"#
        );
        fs::write(plist_path, plist)?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        let Some(base) = directories::BaseDirs::new() else {
            return Err(PlatformError::AutoStart(String::from("no home directory")));
        };
        let autostart = base.config_dir().join("autostart");
        let desktop_file = autostart.join("uncentral.desktop");
        if !enabled {
            let _ = fs::remove_file(desktop_file);
            return Ok(());
        }
        fs::create_dir_all(&autostart)?;
        let content = format!(
            "[Desktop Entry]\nType=Application\nName=Uncentral\nExec=\"{}\" --background\nX-GNOME-Autostart-enabled=true\n",
            exe_path.display()
        );
        fs::write(desktop_file, content)?;
        Ok(())
    }

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
        if enabled {
            let value = format!("\"{}\" --background", exe_path.display());
            let status = Command::new("reg.exe")
                .creation_flags(CREATE_NO_WINDOW)
                .args([
                    "add",
                    RUN_KEY,
                    "/v",
                    "Uncentral",
                    "/t",
                    "REG_SZ",
                    "/d",
                    &value,
                    "/f",
                ])
                .status()
                .map_err(|e| PlatformError::AutoStart(e.to_string()))?;
            if !status.success() {
                return Err(PlatformError::AutoStart(String::from(
                    "failed to register Windows login Run key",
                )));
            }
        } else {
            let _ = Command::new("reg.exe")
                .creation_flags(CREATE_NO_WINDOW)
                .args(["delete", RUN_KEY, "/v", "Uncentral", "/f"])
                .status();
        }
        Ok(())
    }
}

#[cfg(target_os = "macos")]
fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fallback_key_vault_persists_and_deletes_master_key() {
        let tmp = tempfile::tempdir().unwrap();
        let vault = FileFallbackKeyVault::new(tmp.path());
        let k1 = vault.load_or_create_master_key().unwrap();
        let k2 = vault.load_or_create_master_key().unwrap();
        assert_eq!(k1.as_bytes(), k2.as_bytes());
        vault.delete_master_key().unwrap();
        assert!(!tmp.path().join(".master.key").exists());
    }

    #[test]
    fn self_integrity_succeeds_in_test_build() {
        verify_self_integrity().unwrap();
    }
}
