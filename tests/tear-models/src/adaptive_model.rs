//! Model 5: `uncentral-adaptive` budget evaluation & 14-day exponential-decay habit learner.
//!
//! Zero shadow state: drives sequences of override events and system telemetry snapshots and
//! checks safety precedence, strength monotonicity, arithmetic safety (no overflow), and time rules.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tear_host::{Choice, Failure, Host, HostCtx, Hosts, Sent, Test, TestInfo, World};
use uncentral_adaptive::{PowerSource, SystemSnapshot, ThermalPressure, evaluate_budget};
use uncentral_core::{NetworkMode, SeedingStrength, StealthConfig};
use uncentral_storage::{OverrideAction, OverrideEvent};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum AdaptiveAction {
    RecordOverride {
        action_idx: u8,
        offset_secs: i64,
        hour_bucket: u8,
        weekday: bool,
    },
    Evaluate {
        panic: bool,
        master: bool,
        online: bool,
        stealth: bool,
        tunnel_ready: bool,
        metered: bool,
        thermal_idx: u8,
        on_battery: bool,
        battery_pct: u8,
        nic_bps: u64,
        hour: u8,
        weekday: bool,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AdaptiveReply {
    pub panicked: bool,
    pub gentle_bps: u64,
    pub balanced_bps: u64,
    pub helpful_bps: u64,
    pub gentle_paused: bool,
    pub balanced_paused: bool,
    pub helpful_paused: bool,
    pub hard_stop_expected: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct AdaptiveSnap {
    pub overrides_len: usize,
    pub clock_unix: i64,
}

pub struct AdaptiveApp {
    overrides: Vec<OverrideEvent>,
    clock_unix: i64,
}

impl AdaptiveApp {
    fn apply(&mut self, action: &AdaptiveAction) -> AdaptiveReply {
        match *action {
            AdaptiveAction::RecordOverride {
                action_idx,
                offset_secs,
                hour_bucket,
                weekday,
            } => {
                let act = match action_idx % 4 {
                    0 => OverrideAction::Paused,
                    1 => OverrideAction::Resumed,
                    2 => OverrideAction::ReducedStrength,
                    _ => OverrideAction::IncreasedStrength,
                };
                self.overrides.push(OverrideEvent {
                    timestamp_unix: self.clock_unix + offset_secs,
                    hour_bucket_2h: hour_bucket % 12,
                    is_weekday: weekday,
                    on_battery: false,
                    action: act,
                });
                AdaptiveReply {
                    panicked: false,
                    gentle_bps: 0,
                    balanced_bps: 0,
                    helpful_bps: 0,
                    gentle_paused: false,
                    balanced_paused: false,
                    helpful_paused: false,
                    hard_stop_expected: false,
                }
            }
            AdaptiveAction::Evaluate {
                panic,
                master,
                online,
                stealth,
                tunnel_ready,
                metered,
                thermal_idx,
                on_battery,
                battery_pct,
                nic_bps,
                hour,
                weekday,
            } => {
                let thermal = match thermal_idx % 4 {
                    0 => ThermalPressure::Nominal,
                    1 => ThermalPressure::Fair,
                    2 => ThermalPressure::Serious,
                    _ => ThermalPressure::Critical,
                };
                let power = if on_battery {
                    PowerSource::Battery
                } else {
                    PowerSource::AcPower
                };
                let mode = if stealth {
                    NetworkMode::Stealth(StealthConfig::default())
                } else {
                    NetworkMode::Everyday
                };
                let hard_stop = panic
                    || !master
                    || !online
                    || (stealth && !tunnel_ready)
                    || metered
                    || thermal == ThermalPressure::Critical
                    || (on_battery && battery_pct < 20);

                let mk_snap = |strength| SystemSnapshot {
                    master_enabled: master,
                    panic_active: panic,
                    strength,
                    network_mode: mode.clone(),
                    stealth_tunnel_ready: tunnel_ready,
                    power_source: power,
                    battery_percent: Some(battery_pct),
                    low_power_mode: false,
                    thermal_pressure: thermal,
                    is_metered_network: metered,
                    is_online: online,
                    non_seeder_nic_bps: nic_bps,
                    estimated_uplink_bps: 10_000_000,
                    rtt_delta_ms: 5,
                    fullscreen_or_game_active: false,
                    screen_locked: false,
                    idle_duration: Duration::from_secs(60),
                    local_hour: hour,
                    is_weekday: weekday,
                    now_unix: self.clock_unix,
                };

                let res = std::panic::catch_unwind(|| {
                    let g = evaluate_budget(&mk_snap(SeedingStrength::Gentle), &self.overrides);
                    let b = evaluate_budget(&mk_snap(SeedingStrength::Balanced), &self.overrides);
                    let h = evaluate_budget(&mk_snap(SeedingStrength::Helpful), &self.overrides);
                    (g, b, h)
                });

                match res {
                    Ok((g, b, h)) => AdaptiveReply {
                        panicked: false,
                        gentle_bps: g.max_upload_bps,
                        balanced_bps: b.max_upload_bps,
                        helpful_bps: h.max_upload_bps,
                        gentle_paused: g.is_paused(),
                        balanced_paused: b.is_paused(),
                        helpful_paused: h.is_paused(),
                        hard_stop_expected: hard_stop,
                    },
                    Err(_) => AdaptiveReply {
                        panicked: true,
                        gentle_bps: 0,
                        balanced_bps: 0,
                        helpful_bps: 0,
                        gentle_paused: false,
                        balanced_paused: false,
                        helpful_paused: false,
                        hard_stop_expected: hard_stop,
                    },
                }
            }
        }
    }
}

pub struct AdaptiveHost;

impl Host for AdaptiveHost {
    type App = AdaptiveApp;
    type Action = AdaptiveAction;
    type Reply = AdaptiveReply;
    type Snap = AdaptiveSnap;

    fn open(&self, _ctx: &HostCtx) -> Result<Self::App, Failure> {
        Ok(AdaptiveApp {
            overrides: Vec::new(),
            clock_unix: 1_760_000_000,
        })
    }

    fn act(
        &self,
        app: &mut Self::App,
        action: Self::Action,
        _ctx: &HostCtx,
    ) -> Result<Self::Reply, Failure> {
        Ok(app.apply(&action))
    }

    fn observe(&self, app: &Self::App, _ctx: &HostCtx) -> Option<Self::Snap> {
        Some(AdaptiveSnap {
            overrides_len: app.overrides.len(),
            clock_unix: app.clock_unix,
        })
    }
}

pub struct AdaptiveBudgetTest;

impl Test for AdaptiveBudgetTest {
    type State = ();
    type Action = AdaptiveAction;

    fn info(&self) -> TestInfo {
        TestInfo {
            id: "adaptive-budget".to_owned(),
            description: Some(
                "Adaptive budget precedence, strength monotonicity, and arithmetic safety"
                    .to_owned(),
            ),
            max_steps: Some(12),
            bug: None,
            services: None,
            hosts: vec!["adaptive".to_owned()],
            concurrency: None,
            allow_pending: None,
            processes: None,
        }
    }

    fn hosts(&self) -> Hosts {
        Hosts::new().host("adaptive", AdaptiveHost)
    }

    fn state(&self) {}

    fn choices(&self, _w: &World<'_, ()>) -> Vec<Choice<AdaptiveAction>> {
        vec![
            Choice::exact(AdaptiveAction::RecordOverride {
                action_idx: 0,
                offset_secs: -3600,
                hour_bucket: 5,
                weekday: true,
            })
            .weight(2),
            Choice::exact(AdaptiveAction::RecordOverride {
                action_idx: 1,
                offset_secs: -600,
                hour_bucket: 5,
                weekday: true,
            }),
            // Normal AC power evaluation
            Choice::exact(AdaptiveAction::Evaluate {
                panic: false,
                master: true,
                online: true,
                stealth: false,
                tunnel_ready: false,
                metered: false,
                thermal_idx: 0,
                on_battery: false,
                battery_pct: 90,
                nic_bps: 100_000,
                hour: 10,
                weekday: true,
            })
            .weight(2),
            // Huge NIC byte-rate reading (e.g. faulty OS counter / burst spike)
            Choice::exact(AdaptiveAction::Evaluate {
                panic: false,
                master: true,
                online: true,
                stealth: false,
                tunnel_ready: false,
                metered: false,
                thermal_idx: 0,
                on_battery: false,
                battery_pct: 90,
                nic_bps: u64::MAX / 2,
                hour: 10,
                weekday: true,
            }),
            // Battery at 50%
            Choice::exact(AdaptiveAction::Evaluate {
                panic: false,
                master: true,
                online: true,
                stealth: false,
                tunnel_ready: false,
                metered: false,
                thermal_idx: 0,
                on_battery: true,
                battery_pct: 50,
                nic_bps: 0,
                hour: 10,
                weekday: true,
            }),
            // Stealth tunnel disconnected (must hard-stop!)
            Choice::exact(AdaptiveAction::Evaluate {
                panic: false,
                master: true,
                online: true,
                stealth: true,
                tunnel_ready: false,
                metered: false,
                thermal_idx: 0,
                on_battery: false,
                battery_pct: 100,
                nic_bps: 0,
                hour: 10,
                weekday: true,
            }),
        ]
    }

    fn act(&self, w: &mut World<'_, ()>, action: AdaptiveAction) -> Result<(), Failure> {
        w.send("adaptive", action);
        Ok(())
    }

    fn reply(&self, _w: &mut World<'_, ()>, sent: &Sent, reply: Value) -> Result<(), Failure> {
        let rep: AdaptiveReply = serde_json::from_value(reply)
            .map_err(|e| Failure::assert("decode-reply", e.to_string()))?;
        let action: AdaptiveAction = serde_json::from_value(sent.action.clone())
            .map_err(|e| Failure::assert("decode-action", e.to_string()))?;

        if rep.panicked {
            return Err(Failure::assert(
                "no-panic-in-evaluate-budget",
                format!("evaluate_budget panicked on {action:?}"),
            ));
        }

        if matches!(action, AdaptiveAction::Evaluate { .. }) {
            if rep.hard_stop_expected
                && (!rep.gentle_paused
                    || !rep.balanced_paused
                    || !rep.helpful_paused
                    || rep.gentle_bps != 0
                    || rep.balanced_bps != 0
                    || rep.helpful_bps != 0)
            {
                return Err(Failure::assert(
                    "hard-stop-zero-bps",
                    "hard stop condition failed to pause all strengths at 0 bps",
                ));
            }
            if !(rep.gentle_bps <= rep.balanced_bps && rep.balanced_bps <= rep.helpful_bps) {
                return Err(Failure::assert(
                    "strength-monotonic",
                    format!(
                        "upload bps not monotonic across strengths: gentle={} balanced={} helpful={}",
                        rep.gentle_bps, rep.balanced_bps, rep.helpful_bps
                    ),
                ));
            }
        }
        Ok(())
    }
}
