#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! `uncentral`: setup-free, pure-native cross-platform system tray / menu bar application.
//!
//! Launches in <300 ms with zero configuration, zero accounts, and zero technical jargon.

mod controller;
mod icons;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use controller::{TrayViewModel, UiAction, run_control_plane};
use icons::build_tray_icon;
use tokio::sync::mpsc;
use tracing::{error, info};
use tray_icon::menu::{
    CheckMenuItem, Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem, Submenu,
};
use tray_icon::{TrayIcon, TrayIconBuilder};
use uncentral_core::{NetworkMode, SeedingStrength, format_bytes_human};
use uncentral_platform::verify_self_integrity;
use winit::application::ApplicationHandler;
use winit::event::WindowEvent;
use winit::event_loop::{ActiveEventLoop, ControlFlow, EventLoop};
use winit::window::WindowId;

#[derive(Debug, Clone)]
enum UserEvent {
    RefreshTray,
    MenuTriggered(MenuId),
}

struct TrayApp {
    tray_icon: Option<TrayIcon>,
    view_state: Arc<Mutex<TrayViewModel>>,
    action_tx: mpsc::Sender<UiAction>,
    id_map: HashMap<MenuId, UiAction>,
}

impl TrayApp {
    fn rebuild_menu_and_icon(&mut self) {
        let vm = self
            .view_state
            .lock()
            .expect("view_state lock poisoned")
            .clone();

        let (menu, id_map) = build_native_menu(&vm);
        self.id_map = id_map;

        if let Some(ref tray) = self.tray_icon {
            let _ = tray.set_icon(Some(build_tray_icon(vm.visual_state)));
            let _ = tray.set_tooltip(Some(&vm.headline));
            tray.set_menu(Some(Box::new(menu)));
        } else {
            match TrayIconBuilder::new()
                .with_menu(Box::new(menu))
                .with_tooltip(&vm.headline)
                .with_icon(build_tray_icon(vm.visual_state))
                .build()
            {
                Ok(t) => self.tray_icon = Some(t),
                Err(err) => error!(error = %err, "failed to create native system tray icon"),
            }
        }
    }
}

impl ApplicationHandler<UserEvent> for TrayApp {
    fn resumed(&mut self, _event_loop: &ActiveEventLoop) {
        if self.tray_icon.is_none() {
            self.rebuild_menu_and_icon();
        }
    }

    fn user_event(&mut self, event_loop: &ActiveEventLoop, event: UserEvent) {
        match event {
            UserEvent::RefreshTray => {
                self.rebuild_menu_and_icon();
            }
            UserEvent::MenuTriggered(id) => {
                if let Some(action) = self.id_map.get(&id).cloned() {
                    let is_quit = matches!(action, UiAction::Quit);
                    let _ = self.action_tx.try_send(action);
                    if is_quit {
                        event_loop.exit();
                    }
                }
            }
        }
    }

    fn window_event(
        &mut self,
        _event_loop: &ActiveEventLoop,
        _window_id: WindowId,
        _event: WindowEvent,
    ) {
    }
}

fn build_native_menu(vm: &TrayViewModel) -> (Menu, HashMap<MenuId, UiAction>) {
    let menu = Menu::new();
    let mut map = HashMap::new();

    // Non-clickable status summary header
    let header = MenuItem::new(&vm.headline, false, None);
    let reason = MenuItem::new(&vm.adaptive_reason, false, None);
    let stats = MenuItem::new(
        format!("{} · id {}", vm.points_line, vm.identity_fingerprint),
        false,
        None,
    );
    let _ = menu.append(&header);
    let _ = menu.append(&reason);
    let _ = menu.append(&stats);
    let _ = menu.append(&PredefinedMenuItem::separator());

    // Master switch
    let master = CheckMenuItem::new(
        "Sharing Enabled",
        true,
        vm.config.master_seeding_enabled && !vm.panic_active,
        None,
    );
    map.insert(master.id().clone(), UiAction::ToggleMasterSeeding);
    let _ = menu.append(&master);

    // Single Seeding Strength control: Gentle / Balanced / Helpful
    let strength_menu = Submenu::new(format!("Seeding Strength ({})", vm.config.strength), true);
    for (label, s) in [
        (
            "Gentle — lowest impact, pauses on battery",
            SeedingStrength::Gentle,
        ),
        (
            "Balanced — adapts automatically (Recommended)",
            SeedingStrength::Balanced,
        ),
        (
            "Helpful — faster sharing while away & overnight",
            SeedingStrength::Helpful,
        ),
    ] {
        let item = CheckMenuItem::new(label, true, vm.config.strength == s, None);
        map.insert(item.id().clone(), UiAction::SetStrength(s));
        let _ = strength_menu.append(&item);
    }
    let _ = menu.append(&strength_menu);

    // Detected models submenu with per-model toggles + Verified / License badges
    let models_menu = Submenu::new(format!("Local Models ({})", vm.models.len()), true);
    if vm.models.is_empty() {
        let empty = MenuItem::new("No local open-weight models detected yet", false, None);
        let _ = models_menu.append(&empty);
    } else {
        for m in &vm.models {
            let verified_tag = if m.verification.is_official_verified() {
                "Verified ✓"
            } else if m.verification.is_corrupted() {
                "Hash mismatch!"
            } else {
                "Hashed"
            };
            let label = format!(
                "{} ({}) · {} · {}",
                m.display_name,
                format_bytes_human(m.total_bytes),
                verified_tag,
                m.license.display_badge()
            );
            let item = CheckMenuItem::new(
                label,
                !m.verification.is_corrupted(),
                m.seeding_enabled,
                None,
            );
            map.insert(item.id().clone(), UiAction::ToggleModel(m.id.clone()));
            let _ = models_menu.append(&item);
        }
    }
    let _ = menu.append(&models_menu);
    let _ = menu.append(&PredefinedMenuItem::separator());

    // Privacy & security controls
    let stealth = CheckMenuItem::new(
        "Stealth Mode (Tor / VPN only)",
        true,
        matches!(vm.config.network_mode, NetworkMode::Stealth(_)),
        None,
    );
    map.insert(stealth.id().clone(), UiAction::ToggleStealthMode);
    let _ = menu.append(&stealth);

    let rescan = MenuItem::new("Rescan Local Models", true, None);
    map.insert(rescan.id().clone(), UiAction::RescanNow);
    let _ = menu.append(&rescan);

    let login = CheckMenuItem::new("Start at Login", true, vm.config.launch_at_login, None);
    map.insert(login.id().clone(), UiAction::ToggleLaunchAtLogin);
    let _ = menu.append(&login);

    let _ = menu.append(&PredefinedMenuItem::separator());

    let panic = MenuItem::new("Panic Stop (Kill Seeder & Wipe Transient Data)", true, None);
    map.insert(panic.id().clone(), UiAction::PanicStop);
    let _ = menu.append(&panic);

    let quit = MenuItem::new("Quit Uncentral", true, None);
    map.insert(quit.id().clone(), UiAction::Quit);
    let _ = menu.append(&quit);

    (menu, map)
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    // Fail-closed runtime binary self-integrity verification before unlocking KeyVault
    verify_self_integrity().context("Uncentral integrity check failed — exiting fail-closed")?;

    info!("starting Uncentral native menu bar / system tray app");

    let mut builder = EventLoop::<UserEvent>::with_user_event();
    #[cfg(target_os = "macos")]
    {
        use winit::platform::macos::{ActivationPolicy, EventLoopBuilderExtMacOS};
        builder.with_activation_policy(ActivationPolicy::Accessory);
    }
    let event_loop = builder.build()?;
    event_loop.set_control_flow(ControlFlow::Wait);

    let proxy_ui = event_loop.create_proxy();
    let proxy_menu = event_loop.create_proxy();

    // Forward native menu click events directly onto the winit event loop
    MenuEvent::set_event_handler(Some(move |event: MenuEvent| {
        let _ = proxy_menu.send_event(UserEvent::MenuTriggered(event.id));
    }));

    let view_state = Arc::new(Mutex::new(TrayViewModel::default()));
    let (action_tx, action_rx) = mpsc::channel::<UiAction>(32);

    // Run async control plane on dedicated Tokio runtime thread
    let bg_view = Arc::clone(&view_state);
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_name("uncentral-core")
            .build()
            .expect("failed to build Tokio runtime");
        if let Err(err) = rt.block_on(run_control_plane(action_rx, bg_view, move || {
            let _ = proxy_ui.send_event(UserEvent::RefreshTray);
        })) {
            error!(error = %err, "control plane exited with error");
        }
    });

    let mut app = TrayApp {
        tray_icon: None,
        view_state,
        action_tx,
        id_map: HashMap::new(),
    };
    event_loop.run_app(&mut app)?;
    Ok(())
}
