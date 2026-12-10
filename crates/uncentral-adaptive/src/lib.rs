//! Context-aware adaptive seeding controller and 14-day exponential-decay habit learner.
//!
//! Automatically responds to battery level, metered connections, thermal pressure, foreground
//! network congestion / streaming / gaming, screen lock + AC idle windows, night hours, and
//! learned user override patterns — surfacing plain-English status reasons with zero jargon.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use uncentral_core::{NetworkMode, SeedingStrength};
use uncentral_storage::{OverrideAction, OverrideEvent};

const HALF_LIFE_SECONDS: f64 = 14.0 * 86_400.0;
const QUIET_WINDOW_THRESHOLD: f64 = 2.2;
const LOW_BATTERY_PAUSE_PCT: u8 = 20;
const IDLE_BOOST_SECS: u64 = 300;
const RTT_SPIKE_YIELD_MS: u32 = 40;

/// Current device power source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PowerSource {
    AcPower,
    Battery,
    Unknown,
}

/// Device thermal pressure level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThermalPressure {
    Nominal,
    Fair,
    Serious,
    Critical,
}

/// Instantaneous system telemetry snapshot fed into [`evaluate_budget`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemSnapshot {
    pub master_enabled: bool,
    pub panic_active: bool,
    pub strength: SeedingStrength,
    pub network_mode: NetworkMode,
    pub stealth_tunnel_ready: bool,
    pub power_source: PowerSource,
    pub battery_percent: Option<u8>,
    pub low_power_mode: bool,
    pub thermal_pressure: ThermalPressure,
    pub is_metered_network: bool,
    pub is_online: bool,
    pub non_seeder_nic_bps: u64,
    pub estimated_uplink_bps: u64,
    pub rtt_delta_ms: u32,
    pub fullscreen_or_game_active: bool,
    pub screen_locked: bool,
    pub idle_duration: Duration,
    /// Local wall-clock hour `0..24`.
    pub local_hour: u8,
    pub is_weekday: bool,
    pub now_unix: i64,
}

/// Why seeding is currently paused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PauseReason {
    UserDisabled,
    PanicMode,
    Offline,
    MeteredNetwork,
    LowBattery,
    BatteryGentleMode,
    ThermalProtection,
    StealthDisconnected,
}

/// High-level adaptive operating state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AdaptiveState {
    Paused(PauseReason),
    Throttled,
    Active,
    Boosted,
}

/// Disk I/O scheduling hint for background hashing/seeding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IoPriority {
    Idle,
    Low,
    Normal,
}

/// Computed resource budget sent to `uncentral-seeder` and displayed in the tray UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeedingBudget {
    pub state: AdaptiveState,
    pub max_upload_bps: u64,
    pub max_connections: u16,
    pub disk_io_priority: IoPriority,
    pub enable_super_seeding_rare: bool,
    pub user_facing_reason: String,
}

impl SeedingBudget {
    /// Returns true if seeding should be completely paused.
    pub const fn is_paused(&self) -> bool {
        matches!(self.state, AdaptiveState::Paused(_))
    }
}

/// Computes whether the current `(hour_bucket_2h, is_weekday)` slot is a learned quiet window
/// based on historical manual overrides with a 14-day exponential decay half-life.
pub fn is_learned_quiet_window(
    overrides: &[OverrideEvent],
    local_hour: u8,
    is_weekday: bool,
    now_unix: i64,
) -> bool {
    let bucket = (local_hour / 2) % 12;
    let mut score = 0.0_f64;

    for ev in overrides {
        if ev.hour_bucket_2h != bucket || ev.is_weekday != is_weekday {
            continue;
        }
        let age = (now_unix - ev.timestamp_unix).max(0) as f64;
        let decay = 0.5_f64.powf(age / HALF_LIFE_SECONDS);
        match ev.action {
            OverrideAction::Paused | OverrideAction::ReducedStrength => score += decay,
            OverrideAction::Resumed | OverrideAction::IncreasedStrength => score -= decay * 1.2,
        }
    }

    score >= QUIET_WINDOW_THRESHOLD
}

/// Pure, deterministic evaluation of the current [`SeedingBudget`] from system state and learned overrides.
pub fn evaluate_budget(snap: &SystemSnapshot, overrides: &[OverrideEvent]) -> SeedingBudget {
    let pause = |reason: PauseReason, msg: &str| SeedingBudget {
        state: AdaptiveState::Paused(reason),
        max_upload_bps: 0,
        max_connections: 0,
        disk_io_priority: IoPriority::Idle,
        enable_super_seeding_rare: false,
        user_facing_reason: String::from(msg),
    };

    // 1. Hard stops (highest precedence)
    if snap.panic_active {
        return pause(PauseReason::PanicMode, "Stopped (Panic mode)");
    }
    if !snap.master_enabled {
        return pause(PauseReason::UserDisabled, "Paused by you");
    }
    if !snap.is_online {
        return pause(PauseReason::Offline, "Waiting for network");
    }
    if matches!(snap.network_mode, NetworkMode::Stealth(_)) && !snap.stealth_tunnel_ready {
        return pause(
            PauseReason::StealthDisconnected,
            "Paused — waiting for Stealth tunnel",
        );
    }
    if snap.is_metered_network {
        return pause(PauseReason::MeteredNetwork, "Paused on metered connection");
    }
    if snap.thermal_pressure == ThermalPressure::Critical {
        return pause(
            PauseReason::ThermalProtection,
            "Paused while your device cools",
        );
    }
    if snap.low_power_mode
        || (snap.power_source == PowerSource::Battery
            && snap
                .battery_percent
                .is_some_and(|p| p < LOW_BATTERY_PAUSE_PCT))
    {
        return pause(PauseReason::LowBattery, "Paused to save battery");
    }
    if snap.power_source == PowerSource::Battery && snap.strength == SeedingStrength::Gentle {
        return pause(PauseReason::BatteryGentleMode, "Paused on battery");
    }

    let uplink = snap.estimated_uplink_bps.max(256_000);
    let (active_pct, idle_pct, night_pct, base_conns): (u64, u64, u64, u16) = match snap.strength {
        SeedingStrength::Gentle => (15, 30, 45, 24),
        SeedingStrength::Balanced => (35, 75, 90, 60),
        SeedingStrength::Helpful => (65, 95, 100, 120),
    };

    let pct_of = |pct: u64| -> u64 { ((u128::from(uplink) * u128::from(pct)) / 100) as u64 };

    // 2. Soft yielding (foreground gaming/streaming/downloading, battery, thermal, learned quiet window)
    if snap.fullscreen_or_game_active {
        return SeedingBudget {
            state: AdaptiveState::Throttled,
            max_upload_bps: pct_of(5).max(64_000),
            max_connections: 12,
            disk_io_priority: IoPriority::Idle,
            enable_super_seeding_rare: true,
            user_facing_reason: String::from("Yielding while you play or watch"),
        };
    }

    let foreground_busy = snap.non_seeder_nic_bps.saturating_mul(4) > uplink
        || snap.rtt_delta_ms >= RTT_SPIKE_YIELD_MS;
    if foreground_busy {
        return SeedingBudget {
            state: AdaptiveState::Throttled,
            max_upload_bps: pct_of(10).max(128_000),
            max_connections: 20,
            disk_io_priority: IoPriority::Low,
            enable_super_seeding_rare: true,
            user_facing_reason: String::from("Yielding to your active connection"),
        };
    }

    if snap.power_source == PowerSource::Battery {
        let cap = match snap.strength {
            SeedingStrength::Gentle => 0,
            SeedingStrength::Balanced => pct_of(12).min(512 * 1024),
            SeedingStrength::Helpful => pct_of(25).min(2 * 1024 * 1024),
        };
        return SeedingBudget {
            state: AdaptiveState::Throttled,
            max_upload_bps: cap,
            max_connections: 16,
            disk_io_priority: IoPriority::Idle,
            enable_super_seeding_rare: true,
            user_facing_reason: String::from("Running gently on battery"),
        };
    }

    if snap.thermal_pressure == ThermalPressure::Serious {
        return SeedingBudget {
            state: AdaptiveState::Throttled,
            max_upload_bps: pct_of(20).max(128_000),
            max_connections: 24,
            disk_io_priority: IoPriority::Idle,
            enable_super_seeding_rare: true,
            user_facing_reason: String::from("Running gently to keep cool"),
        };
    }

    if is_learned_quiet_window(overrides, snap.local_hour, snap.is_weekday, snap.now_unix) {
        return SeedingBudget {
            state: AdaptiveState::Throttled,
            max_upload_bps: pct_of(10).max(128_000),
            max_connections: 16,
            disk_io_priority: IoPriority::Idle,
            enable_super_seeding_rare: true,
            user_facing_reason: String::from("Quiet hours (learned from your habits)"),
        };
    }

    // 3. Aggressive boost windows (AC power + locked/idle or night hours)
    let is_night = snap.local_hour >= 23 || snap.local_hour < 7;
    let is_idle_away = snap.screen_locked || snap.idle_duration.as_secs() >= IDLE_BOOST_SECS;

    if snap.power_source == PowerSource::AcPower && is_night && is_idle_away {
        return SeedingBudget {
            state: AdaptiveState::Boosted,
            max_upload_bps: pct_of(night_pct),
            max_connections: base_conns.saturating_add(40),
            disk_io_priority: IoPriority::Normal,
            enable_super_seeding_rare: true,
            user_facing_reason: String::from("Full night speed while away"),
        };
    }

    if snap.power_source == PowerSource::AcPower && is_idle_away {
        return SeedingBudget {
            state: AdaptiveState::Boosted,
            max_upload_bps: pct_of(idle_pct),
            max_connections: base_conns.saturating_add(20),
            disk_io_priority: IoPriority::Normal,
            enable_super_seeding_rare: true,
            user_facing_reason: String::from("Full speed while away"),
        };
    }

    // 4. Normal active sharing
    SeedingBudget {
        state: AdaptiveState::Active,
        max_upload_bps: pct_of(active_pct),
        max_connections: base_conns,
        disk_io_priority: IoPriority::Low,
        enable_super_seeding_rare: true,
        user_facing_reason: format!("Sharing ({} mode)", snap.strength),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uncentral_core::StealthConfig;

    fn base_snap() -> SystemSnapshot {
        SystemSnapshot {
            master_enabled: true,
            panic_active: false,
            strength: SeedingStrength::Balanced,
            network_mode: NetworkMode::Everyday,
            stealth_tunnel_ready: false,
            power_source: PowerSource::AcPower,
            battery_percent: Some(100),
            low_power_mode: false,
            thermal_pressure: ThermalPressure::Nominal,
            is_metered_network: false,
            is_online: true,
            non_seeder_nic_bps: 0,
            estimated_uplink_bps: 10_000_000,
            rtt_delta_ms: 5,
            fullscreen_or_game_active: false,
            screen_locked: false,
            idle_duration: Duration::from_secs(10),
            local_hour: 14,
            is_weekday: true,
            now_unix: 1_750_000_000,
        }
    }

    #[test]
    fn pauses_on_metered_low_battery_and_disconnected_stealth() {
        let mut s = base_snap();
        s.is_metered_network = true;
        assert_eq!(
            evaluate_budget(&s, &[]).state,
            AdaptiveState::Paused(PauseReason::MeteredNetwork)
        );

        let mut s2 = base_snap();
        s2.power_source = PowerSource::Battery;
        s2.battery_percent = Some(15);
        assert_eq!(
            evaluate_budget(&s2, &[]).state,
            AdaptiveState::Paused(PauseReason::LowBattery)
        );

        let mut s3 = base_snap();
        s3.network_mode = NetworkMode::Stealth(StealthConfig::default());
        s3.stealth_tunnel_ready = false;
        assert_eq!(
            evaluate_budget(&s3, &[]).state,
            AdaptiveState::Paused(PauseReason::StealthDisconnected)
        );
    }

    #[test]
    fn yields_during_gaming_and_boosts_when_locked_at_night() {
        let mut s = base_snap();
        s.fullscreen_or_game_active = true;
        let b = evaluate_budget(&s, &[]);
        assert_eq!(b.state, AdaptiveState::Throttled);
        assert_eq!(b.max_upload_bps, 500_000);

        let mut night = base_snap();
        night.screen_locked = true;
        night.local_hour = 2;
        let b_night = evaluate_budget(&night, &[]);
        assert_eq!(b_night.state, AdaptiveState::Boosted);
        assert_eq!(b_night.max_upload_bps, 9_000_000);
    }

    #[test]
    fn learns_quiet_window_from_repeated_manual_pauses() {
        let s = base_snap(); // hour 14 => bucket 7, weekday
        let overrides = vec![
            OverrideEvent {
                timestamp_unix: s.now_unix - 3600,
                hour_bucket_2h: 7,
                is_weekday: true,
                on_battery: false,
                action: OverrideAction::Paused,
            },
            OverrideEvent {
                timestamp_unix: s.now_unix - 86_400,
                hour_bucket_2h: 7,
                is_weekday: true,
                on_battery: false,
                action: OverrideAction::Paused,
            },
            OverrideEvent {
                timestamp_unix: s.now_unix - 2 * 86_400,
                hour_bucket_2h: 7,
                is_weekday: true,
                on_battery: false,
                action: OverrideAction::Paused,
            },
        ];

        let b = evaluate_budget(&s, &overrides);
        assert_eq!(b.state, AdaptiveState::Throttled);
        assert!(b.user_facing_reason.contains("learned"));
    }
}
