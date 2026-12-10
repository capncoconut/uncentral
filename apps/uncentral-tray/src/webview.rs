//! Embedded native OS WebView window (`wry` — WKWebView on macOS, WebView2 on Windows,
//! WebKitGTK on Linux) serving the compiled Svelte 5 + OpenMono UI directly from memory with
//! zero localhost HTTP server and a live bidirectional JSON IPC bridge to the Rust control plane.

use std::borrow::Cow;

use anyhow::{Context, Result};
use serde::Deserialize;
use tracing::{debug, warn};
use uncentral_core::SeedingStrength;
use winit::dpi::{LogicalSize, PhysicalSize};
use winit::event_loop::{ActiveEventLoop, EventLoopProxy};
use winit::window::{Window, WindowAttributes, WindowId};
use wry::http::Response;
use wry::{WebView, WebViewBuilder};

use crate::UserEvent;
use crate::controller::UiAction;

include!(concat!(env!("OUT_DIR"), "/embedded_web.rs"));

/// Inbound JSON action posted from the embedded Svelte UI via `window.ipc.postMessage(...)`.
#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum InboundWebMessage {
    Ready,
    SetSharing {
        enabled: bool,
    },
    SetStrength {
        strength: String,
    },
    SetStealth {
        enabled: bool,
    },
    SetModelSeeding {
        id: String,
        enabled: bool,
    },
    Download {
        repo_id: String,
        #[serde(default)]
        rev: Option<String>,
        #[serde(default)]
        is_dataset: bool,
        #[serde(default)]
        magnet: Option<String>,
    },
    Rescan,
    Panic,
}

/// Native desktop window hosting the embedded Uncentral WebView.
///
/// Field drop order matters on macOS: `webview` must drop before `window` so `WKWebView`
/// detaches from its superview and removes its script message handler before `NSWindow` closes.
pub struct DesktopWindow {
    webview: WebView,
    window: Window,
}

impl DesktopWindow {
    /// Creates the native desktop window and mounts the embedded Svelte UI over the
    /// custom `uncentral://localhost/` memory protocol.
    pub fn create(
        event_loop: &ActiveEventLoop,
        proxy: &EventLoopProxy<UserEvent>,
        visible: bool,
    ) -> Result<Self> {
        #[cfg(target_os = "linux")]
        {
            let _ = gtk::init();
        }

        let attrs = WindowAttributes::default()
            .with_title("Uncentral")
            .with_inner_size(LogicalSize::new(1080.0_f64, 760.0_f64))
            .with_min_inner_size(LogicalSize::new(420.0_f64, 580.0_f64))
            .with_visible(visible);

        let window = event_loop
            .create_window(attrs)
            .context("creating native Uncentral window")?;

        let ipc_proxy = proxy.clone();
        let builder = WebViewBuilder::new()
            .with_background_color((11, 13, 17, 255))
            .with_custom_protocol(String::from("uncentral"), |_id, req| {
                let path = req.uri().path();
                if let Some((bytes, mime)) = embedded_web_asset(path) {
                    Response::builder()
                        .status(200)
                        .header("Content-Type", mime)
                        .header("Cache-Control", "no-cache")
                        .body(Cow::Borrowed(bytes))
                        .unwrap_or_else(|_| Response::new(Cow::Borrowed(b"")))
                } else if let Some((bytes, mime)) = embedded_web_asset("index.html") {
                    Response::builder()
                        .status(200)
                        .header("Content-Type", mime)
                        .header("Cache-Control", "no-cache")
                        .body(Cow::Borrowed(bytes))
                        .unwrap_or_else(|_| Response::new(Cow::Borrowed(b"")))
                } else {
                    Response::builder()
                        .status(404)
                        .header("Content-Type", "text/plain; charset=utf-8")
                        .body(Cow::Borrowed(b"Not Found".as_slice()))
                        .unwrap_or_else(|_| Response::new(Cow::Borrowed(b"")))
                }
            })
            .with_navigation_handler(|url| {
                // Keep the WebView sandboxed to its embedded bundle origin so untrusted web pages
                // never share the native `window.ipc` privilege boundary.
                url.starts_with("uncentral://localhost")
                    || url.starts_with("http://uncentral.localhost")
                    || url.starts_with("https://uncentral.localhost")
                    || url == "about:blank"
            })
            .with_ipc_handler(move |req| {
                let body = req.body();
                match serde_json::from_str::<InboundWebMessage>(body) {
                    Ok(InboundWebMessage::Ready) => {
                        let _ = ipc_proxy.send_event(UserEvent::WebViewReady);
                    }
                    Ok(InboundWebMessage::SetSharing { enabled }) => {
                        let _ = ipc_proxy
                            .send_event(UserEvent::WebAction(UiAction::SetSharing(enabled)));
                    }
                    Ok(InboundWebMessage::SetStrength { strength }) => {
                        let parsed = match strength.as_str() {
                            "gentle" => Some(SeedingStrength::Gentle),
                            "balanced" => Some(SeedingStrength::Balanced),
                            "helpful" => Some(SeedingStrength::Helpful),
                            _ => None,
                        };
                        if let Some(s) = parsed {
                            let _ = ipc_proxy
                                .send_event(UserEvent::WebAction(UiAction::SetStrength(s)));
                        }
                    }
                    Ok(InboundWebMessage::SetStealth { enabled }) => {
                        let _ = ipc_proxy
                            .send_event(UserEvent::WebAction(UiAction::SetStealth(enabled)));
                    }
                    Ok(InboundWebMessage::SetModelSeeding { id, enabled }) => {
                        let _ = ipc_proxy.send_event(UserEvent::WebAction(
                            UiAction::SetModelSeeding(id, enabled),
                        ));
                    }
                    Ok(InboundWebMessage::Download {
                        repo_id,
                        rev,
                        is_dataset,
                        magnet,
                    }) => {
                        let clean_repo = repo_id.trim().to_owned();
                        if !clean_repo.is_empty() {
                            let _ = ipc_proxy.send_event(UserEvent::WebAction(
                                UiAction::StartDownload {
                                    repo_id: clean_repo,
                                    rev: rev
                                        .filter(|r| !r.trim().is_empty())
                                        .unwrap_or_else(|| String::from("main")),
                                    is_dataset,
                                    magnet: magnet.filter(|m| !m.trim().is_empty()),
                                },
                            ));
                        }
                    }
                    Ok(InboundWebMessage::Rescan) => {
                        let _ = ipc_proxy.send_event(UserEvent::WebAction(UiAction::RescanNow));
                    }
                    Ok(InboundWebMessage::Panic) => {
                        let _ = ipc_proxy.send_event(UserEvent::WebAction(UiAction::PanicStop));
                    }
                    Err(err) => {
                        debug!(error = %err, "ignored unrecognized webview IPC payload");
                    }
                }
            })
            .with_url("uncentral://localhost/");

        // On macOS, `wry::WebViewBuilder::build` replaces `NSWindow.contentView` with
        // `WryWebViewParent`, breaking `winit 0.30`'s unchecked cast of `contentView` to
        // `WinitView` (crashing with SIGSEGV/SIGBUS on `windowDidResignKey:`). Mounting as a
        // child subview keeps `WinitView` intact as the window's content view.
        #[cfg(target_os = "macos")]
        let webview = {
            use wry::Rect;
            use wry::dpi::{PhysicalPosition, Size};
            builder
                .with_bounds(Rect {
                    position: PhysicalPosition::new(0, 0).into(),
                    size: Size::Physical(window.inner_size()),
                })
                .build_as_child(&window)
                .context("mounting native macOS child WebView")?
        };
        #[cfg(not(target_os = "macos"))]
        let webview = builder
            .build(&window)
            .context("mounting native OS WebView")?;

        if visible {
            window.focus_window();
            #[cfg(target_os = "macos")]
            let _ = webview.focus();
        }

        Ok(Self { webview, window })
    }

    pub fn id(&self) -> WindowId {
        self.window.id()
    }

    pub fn show_and_focus(&self) {
        self.window.set_visible(true);
        self.window.set_minimized(false);
        self.window.focus_window();
        #[cfg(target_os = "macos")]
        let _ = self.webview.focus();
    }

    #[cfg_attr(
        not(any(target_os = "macos", target_os = "linux")),
        allow(clippy::unused_self)
    )]
    pub fn handle_resize(&self, size: PhysicalSize<u32>) {
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            use wry::Rect;
            use wry::dpi::{PhysicalPosition, Size};
            let _ = self.webview.set_bounds(Rect {
                position: PhysicalPosition::new(0, 0).into(),
                size: Size::Physical(size),
            });
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            let _ = size;
        }
    }

    /// Pushes the latest serialized [`DesktopSnapshot`] JSON directly into the Svelte 5 runtime.
    pub fn push_snapshot_json(&self, snapshot_json: &str) {
        let script = format!(
            "if (window.__uncentralApplySnapshot) {{ window.__uncentralApplySnapshot({snapshot_json}); }} else {{ window.__uncentralLatestSnapshot = {snapshot_json}; }}"
        );
        if let Err(err) = self.webview.evaluate_script(&script) {
            warn!(error = %err, "failed to push snapshot into desktop webview");
        }
    }
}

#[cfg(target_os = "linux")]
pub fn pump_gtk_events() {
    while gtk::events_pending() {
        gtk::main_iteration_do(false);
    }
}

#[cfg(not(target_os = "linux"))]
pub fn pump_gtk_events() {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embeds_index_html_for_desktop_webview() {
        let (bytes, mime) = embedded_web_asset("index.html").expect("index.html embedded");
        assert_eq!(mime, "text/html; charset=utf-8");
        assert!(bytes.len() > 64);
    }
}
