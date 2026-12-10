//! Thin desktop-tray adapter over [`uncentral_daemon::run_control_plane`].
//!
//! Sharing the exact same control plane and UID-authenticated local IPC socket means
//! `uncentral-ctl status`, `watch`, `models`, `seed`, `pause`, `resume`, and `panic`
//! control a running macOS / Windows / Linux tray app live with zero duplicated logic.

use std::sync::{Arc, Mutex};

use anyhow::Result;
use tokio::sync::mpsc;
use uncentral_core::SeedingStrength;
use uncentral_daemon::{ActionEnvelope, ControlAction, DaemonOptions, DaemonViewModel};
use uncentral_ipc::DaemonState;

use crate::icons::TrayVisualState;

/// Re-exported live view model shared with the headless daemon and embedded desktop WebView.
pub type TrayViewModel = DaemonViewModel;

/// Maps the shared [`DaemonState`] onto the native menu-bar / system-tray icon state.
pub const fn tray_visual_state(state: DaemonState) -> TrayVisualState {
    match state {
        DaemonState::Seeding => TrayVisualState::Seeding,
        DaemonState::Idle => TrayVisualState::Idle,
        DaemonState::Paused => TrayVisualState::Paused,
        DaemonState::Stealth => TrayVisualState::Stealth,
        DaemonState::Alert => TrayVisualState::Alert,
    }
}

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

impl UiAction {
    fn into_control_action(self) -> Option<ControlAction> {
        match self {
            Self::OpenMainWindow => None,
            Self::ToggleMasterSeeding => Some(ControlAction::ToggleMasterSeeding),
            Self::SetSharing(enabled) => Some(ControlAction::SetSharing(enabled)),
            Self::SetStrength(s) => Some(ControlAction::SetStrength(s)),
            Self::ToggleModel(id) => Some(ControlAction::ToggleModel(id)),
            Self::SetModelSeeding(id, enabled) => Some(ControlAction::SetModelSeeding {
                model_query: id,
                enabled,
            }),
            Self::StartDownload {
                repo_id,
                rev,
                is_dataset,
                magnet,
            } => Some(ControlAction::StartDownload {
                repo_id,
                rev,
                is_dataset,
                magnet,
            }),
            Self::ToggleStealthMode => Some(ControlAction::ToggleStealthMode),
            Self::SetStealth(enabled) => Some(ControlAction::SetStealth {
                enabled,
                socks5_proxy: None,
            }),
            Self::ToggleLaunchAtLogin => Some(ControlAction::ToggleLaunchAtLogin),
            Self::RescanNow => Some(ControlAction::RescanNow),
            Self::PanicStop => Some(ControlAction::PanicStop {
                rotate_identity: None,
            }),
            Self::Quit => Some(ControlAction::Shutdown),
        }
    }
}

/// Runs the shared Uncentral daemon control plane for the native tray application.
pub async fn run_control_plane(
    mut ui_rx: mpsc::Receiver<UiAction>,
    view_state: Arc<Mutex<TrayViewModel>>,
    notify_ui: impl Fn() + Send + Sync + 'static,
) -> Result<()> {
    let (daemon_tx, daemon_rx) = mpsc::channel::<ActionEnvelope>(64);
    let forward_tx = daemon_tx.clone();

    tokio::spawn(async move {
        while let Some(action) = ui_rx.recv().await {
            if let Some(ctrl) = action.into_control_action()
                && forward_tx
                    .send(ActionEnvelope::fire_and_forget(ctrl))
                    .await
                    .is_err()
            {
                break;
            }
        }
    });

    uncentral_daemon::run_control_plane(
        DaemonOptions {
            enable_control_ipc: true,
            ..Default::default()
        },
        daemon_tx,
        daemon_rx,
        view_state,
        notify_ui,
    )
    .await
}
