#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! `uncentral`: setup-free, pure-native cross-platform system tray / menu bar application
//! with an embedded native OS WebView (`wry`) hosting the Svelte 5 + OpenMono desktop UI.

mod controller;
mod icons;
mod webview;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use controller::{TrayViewModel, UiAction, run_control_plane, tray_visual_state};
use icons::build_tray_icon;
use tokio::sync::mpsc;
use tracing::{error, info};
use tray_icon::menu::{
    CheckMenuItem, Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem, Submenu,
};
use tray_icon::{TrayIcon, TrayIconBuilder};
use uncentral_core::{NetworkMode, SeedingStrength, format_bytes_human};
use uncentral_platform::verify_self_integrity;
use webview::{DesktopWindow, pump_gtk_events};
use winit::application::ApplicationHandler;
use winit::event::WindowEvent;
use winit::event_loop::{ActiveEventLoop, ControlFlow, EventLoop, EventLoopProxy};
use winit::window::WindowId;

#[derive(Debug, Clone)]
pub(crate) enum UserEvent {
    RefreshTray,
    MenuTriggered(MenuId),
    WebViewReady,
    WebAction(UiAction),
}

struct TrayApp {
    tray_icon: Option<TrayIcon>,
    window: Option<DesktopWindow>,
    open_window_on_start: bool,
    proxy: EventLoopProxy<UserEvent>,
    view_state: Arc<Mutex<TrayViewModel>>,
    last_rendered_vm: Option<TrayViewModel>,
    last_icon_state: Option<icons::TrayVisualState>,
    action_tx: mpsc::Sender<UiAction>,
    id_map: HashMap<MenuId, UiAction>,
}

impl TrayApp {
    fn snapshot_view_model(&self) -> TrayViewModel {
        self.view_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn push_state_to_webview(&self, vm: &TrayViewModel) {
        if let Some(ref win) = self.window {
            let json = vm.to_desktop_snapshot_json();
            win.push_snapshot_json(&json);
        }
    }

    fn open_or_focus_window(&mut self, event_loop: &ActiveEventLoop) {
        if let Some(ref win) = self.window {
            win.show_and_focus();
            let vm = self.snapshot_view_model();
            self.push_state_to_webview(&vm);
            return;
        }
        match DesktopWindow::create(event_loop, &self.proxy, true) {
            Ok(win) => {
                let vm = self.snapshot_view_model();
                win.push_snapshot_json(&vm.to_desktop_snapshot_json());
                self.window = Some(win);
            }
            Err(err) => {
                error!(error = %err, "failed to open native Uncentral window");
            }
        }
    }

    fn rebuild_menu_and_icon(&mut self) {
        let vm = self.snapshot_view_model();
        if self.tray_icon.is_some() && self.last_rendered_vm.as_ref() == Some(&vm) {
            return;
        }

        let (menu, id_map) = build_native_menu(&vm);
        self.id_map = id_map;

        let visual_state = tray_visual_state(vm.state);
        if let Some(ref tray) = self.tray_icon {
            if self.last_icon_state != Some(visual_state) {
                let _ = tray.set_icon(Some(build_tray_icon(visual_state)));
                self.last_icon_state = Some(visual_state);
            }
            let _ = tray.set_tooltip(Some(&vm.headline));
            tray.set_menu(Some(Box::new(menu)));
        } else {
            match TrayIconBuilder::new()
                .with_menu(Box::new(menu))
                .with_tooltip(&vm.headline)
                .with_icon(build_tray_icon(visual_state))
                .build()
            {
                Ok(t) => {
                    self.tray_icon = Some(t);
                    self.last_icon_state = Some(visual_state);
                }
                Err(err) => error!(error = %err, "failed to create native system tray icon"),
            }
        }

        self.push_state_to_webview(&vm);
        self.last_rendered_vm = Some(vm);
    }
}

impl ApplicationHandler<UserEvent> for TrayApp {
    fn resumed(&mut self, event_loop: &ActiveEventLoop) {
        if self.tray_icon.is_none() {
            self.rebuild_menu_and_icon();
        }
        if self.open_window_on_start && self.window.is_none() {
            self.open_window_on_start = false;
            self.open_or_focus_window(event_loop);
        }
    }

    fn about_to_wait(&mut self, _event_loop: &ActiveEventLoop) {
        pump_gtk_events();
    }

    fn user_event(&mut self, event_loop: &ActiveEventLoop, event: UserEvent) {
        match event {
            UserEvent::RefreshTray => {
                self.rebuild_menu_and_icon();
            }
            UserEvent::WebViewReady => {
                let vm = self.snapshot_view_model();
                self.push_state_to_webview(&vm);
            }
            UserEvent::WebAction(action) => {
                let is_quit = matches!(action, UiAction::Quit);
                let is_panic = matches!(action, UiAction::PanicStop);
                let _ = self.action_tx.try_send(action);
                if is_panic {
                    // Drop the WebView immediately on Panic to purge in-memory DOM state & helpers.
                    self.window = None;
                }
                if is_quit {
                    event_loop.exit();
                }
            }
            UserEvent::MenuTriggered(id) => {
                if let Some(action) = self.id_map.get(&id).cloned() {
                    match action {
                        UiAction::OpenMainWindow => {
                            self.open_or_focus_window(event_loop);
                        }
                        other => {
                            let is_quit = matches!(other, UiAction::Quit);
                            let is_panic = matches!(other, UiAction::PanicStop);
                            let _ = self.action_tx.try_send(other);
                            if is_panic {
                                self.window = None;
                            }
                            if is_quit {
                                event_loop.exit();
                            }
                        }
                    }
                }
            }
        }
    }

    fn window_event(
        &mut self,
        _event_loop: &ActiveEventLoop,
        window_id: WindowId,
        event: WindowEvent,
    ) {
        let mut should_destroy_window = false;
        if let Some(ref win) = self.window
            && win.id() == window_id
        {
            match event {
                WindowEvent::CloseRequested => {
                    // Destroy the native WebView on close so WebContent/GPU helper processes release
                    // ~150-250 MB RAM and 0% GPU while Uncentral stays alive in the menu bar / tray.
                    should_destroy_window = true;
                }
                WindowEvent::Resized(size) => {
                    win.handle_resize(size);
                }
                _ => {}
            }
        }
        if should_destroy_window {
            self.window = None;
        }
    }
}

fn build_native_menu(vm: &TrayViewModel) -> (Menu, HashMap<MenuId, UiAction>) {
    let menu = Menu::new();
    let mut map = HashMap::new();

    // Primary window opener (opens / focuses the embedded Svelte + OpenMono desktop window)
    let open_ui = MenuItem::new("Open Uncentral", true, None);
    map.insert(open_ui.id().clone(), UiAction::OpenMainWindow);
    let _ = menu.append(&open_ui);
    let _ = menu.append(&PredefinedMenuItem::separator());

    // Non-clickable live status summary header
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
            "Helpful — faster sharing while away and overnight",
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
        let empty = MenuItem::new(
            if vm.scanning {
                "Scanning local model caches…"
            } else {
                "No local open-weight models detected yet"
            },
            false,
            None,
        );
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

    // Avoid `&` in menu labels because muda interprets `&` as a keyboard mnemonic accelerator.
    let panic = MenuItem::new(
        "Panic Stop (Kill Seeder and Wipe Transient Data)",
        true,
        None,
    );
    map.insert(panic.id().clone(), UiAction::PanicStop);
    let _ = menu.append(&panic);

    let quit = MenuItem::new("Quit Uncentral", true, None);
    map.insert(quit.id().clone(), UiAction::Quit);
    let _ = menu.append(&quit);

    (menu, map)
}

fn main() -> Result<()> {
    // Unix multicall dispatch: invoking via `uncentral-ctl` symlink (or `uncentral ctl ...`)
    // executes the CLI/MCP gateway directly with zero GUI/WebView/AppKit initialization,
    // eliminating the duplicate 6 MB binary from macOS .app and Linux packages.
    #[cfg(unix)]
    {
        let mut raw_args: Vec<std::ffi::OsString> = std::env::args_os().collect();
        let invoked_as_ctl = raw_args
            .first()
            .and_then(|p| std::path::Path::new(p).file_name())
            .and_then(|n| n.to_str())
            .is_some_and(|name| name == "uncentral-ctl" || name.starts_with("uncentral-ctl."));
        if invoked_as_ctl {
            return uncentral_cli::run_from_args(raw_args);
        }
        if raw_args.get(1).and_then(|a| a.to_str()) == Some("ctl") {
            raw_args.remove(1);
            if let Some(first) = raw_args.first_mut() {
                *first = std::ffi::OsString::from("uncentral-ctl");
            }
            return uncentral_cli::run_from_args(raw_args);
        }
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    let start_in_background = std::env::args().any(|a| a == "--background" || a == "--tray-only");

    // Fail-closed runtime binary self-integrity verification before unlocking KeyVault
    verify_self_integrity().context("Uncentral integrity check failed — exiting fail-closed")?;

    info!(
        background = start_in_background,
        "starting Uncentral native menu bar / system tray app"
    );

    // On Wayland Linux desktops with XWayland available, steer winit + WebKitGTK onto X11
    // unless the user explicitly chose a backend so `wry` mounts cleanly without crashes.
    #[cfg(target_os = "linux")]
    {
        let has_wayland = std::env::var_os("WAYLAND_DISPLAY").is_some();
        let has_x11 = std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty());
        if has_wayland && has_x11 {
            if std::env::var_os("GDK_BACKEND").is_none() {
                // SAFETY: called on single-threaded startup before spawning any worker threads.
                unsafe { std::env::set_var("GDK_BACKEND", "x11") };
            }
            if std::env::var_os("WINIT_UNIX_BACKEND").is_none() {
                // SAFETY: called on single-threaded startup before spawning any worker threads.
                unsafe { std::env::set_var("WINIT_UNIX_BACKEND", "x11") };
            }
        }
    }

    let mut builder = EventLoop::<UserEvent>::with_user_event();
    #[cfg(target_os = "macos")]
    {
        use winit::platform::macos::{ActivationPolicy, EventLoopBuilderExtMacOS};
        builder.with_activation_policy(ActivationPolicy::Accessory);
    }
    let event_loop = builder.build()?;
    event_loop.set_control_flow(ControlFlow::Wait);

    let proxy_ui = event_loop.create_proxy();
    let proxy_err = event_loop.create_proxy();
    let proxy_menu = event_loop.create_proxy();
    let proxy_window = event_loop.create_proxy();

    // Forward native menu click events directly onto the winit event loop
    MenuEvent::set_event_handler(Some(move |event: MenuEvent| {
        let _ = proxy_menu.send_event(UserEvent::MenuTriggered(event.id));
    }));

    let view_state = Arc::new(Mutex::new(TrayViewModel::default()));
    let (action_tx, action_rx) = mpsc::channel::<UiAction>(32);

    // Run async control plane on dedicated capped-thread Tokio runtime (2 workers keeps RSS & wakeups minimal)
    let bg_view = Arc::clone(&view_state);
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .thread_name("uncentral-core")
            .build()
            .expect("failed to build Tokio runtime");
        if let Err(err) = rt.block_on(run_control_plane(
            action_rx,
            Arc::clone(&bg_view),
            move || {
                let _ = proxy_ui.send_event(UserEvent::RefreshTray);
            },
        )) {
            error!(error = %err, "control plane exited with error");
            let mut vm = bg_view
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            vm.headline = String::from("Uncentral · Startup error");
            vm.adaptive_reason = err.to_string();
            vm.scanning = false;
            drop(vm);
            let _ = proxy_err.send_event(UserEvent::RefreshTray);
        }
    });

    let mut app = TrayApp {
        tray_icon: None,
        window: None,
        open_window_on_start: !start_in_background,
        proxy: proxy_window,
        view_state,
        last_rendered_vm: None,
        last_icon_state: None,
        action_tx,
        id_map: HashMap::new(),
    };
    event_loop.run_app(&mut app)?;
    Ok(())
}
