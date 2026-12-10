//! Native system tray / menu bar icons rasterized directly from the authoritative
//! Uncentral SVG icon family (`assets/icons/uncentral-*-24.svg`).

use resvg::tiny_skia::{Pixmap, Transform};
use resvg::usvg::{Options, Tree};
use tray_icon::Icon;

const SVG_SEED: &str = include_str!("../../../assets/icons/uncentral-seed-24.svg");
const SVG_IDLE: &str = include_str!("../../../assets/icons/uncentral-idle-24.svg");
const SVG_PAUSED: &str = include_str!("../../../assets/icons/uncentral-paused-24.svg");
const SVG_STEALTH: &str = include_str!("../../../assets/icons/uncentral-stealth-24.svg");
const SVG_PANIC: &str = include_str!("../../../assets/icons/uncentral-panic-24.svg");

/// High-level visual state of the menu bar / system tray icon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayVisualState {
    /// Active seeding (emerald green).
    Seeding,
    /// Ready / idle (clean neutral slate).
    Idle,
    /// Paused due to battery, metered network, or user pause (warm amber).
    Paused,
    /// Stealth mode over Tor / VPN (indigo).
    Stealth,
    /// Panic stopped or attention needed (crimson).
    Alert,
}

/// Rasterizes the canonical Uncentral SVG master for `state` at 32×32 HiDPI RGBA.
pub fn build_tray_icon(state: TrayVisualState) -> Icon {
    let (rgba, size) = rasterize_tray_rgba(state, 32);
    Icon::from_rgba(rgba, size, size).expect("rasterized SVG tray icon dimensions are valid")
}

/// Rasterizes a `TrayVisualState` SVG master to unpremultiplied RGBA bytes of `size × size`.
pub fn rasterize_tray_rgba(state: TrayVisualState, size: u32) -> (Vec<u8>, u32) {
    let (raw_svg, color_hex) = match state {
        TrayVisualState::Seeding => (SVG_SEED, "#7fd88f"),
        TrayVisualState::Idle => (SVG_IDLE, "#aeaeae"),
        TrayVisualState::Paused => (SVG_PAUSED, "#ffb000"),
        TrayVisualState::Stealth => (SVG_STEALTH, "#6b8fff"),
        TrayVisualState::Alert => (SVG_PANIC, "#ff6b6b"),
    };

    let tinted = raw_svg.replace("currentColor", color_hex);
    let tree = Tree::from_str(&tinted, &Options::default())
        .expect("embedded Uncentral SVG master must parse cleanly");

    let mut pixmap = Pixmap::new(size, size).expect("tray pixmap size must be non-zero");
    let svg_size = tree.size();
    let scale_x = (size as f32) / svg_size.width();
    let scale_y = (size as f32) / svg_size.height();
    resvg::render(
        &tree,
        Transform::from_scale(scale_x, scale_y),
        &mut pixmap.as_mut(),
    );

    // Convert premultiplied RGBA from tiny_skia into straight RGBA for tray_icon::Icon
    let mut straight = Vec::with_capacity((size * size * 4) as usize);
    for px in pixmap.pixels() {
        let c = px.demultiply();
        straight.push(c.red());
        straight.push(c.green());
        straight.push(c.blue());
        straight.push(c.alpha());
    }
    (straight, size)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_tray_states_rasterize_from_canonical_svg_masters() {
        for state in [
            TrayVisualState::Seeding,
            TrayVisualState::Idle,
            TrayVisualState::Paused,
            TrayVisualState::Stealth,
            TrayVisualState::Alert,
        ] {
            let (rgba, size) = rasterize_tray_rgba(state, 32);
            assert_eq!(rgba.len(), (size * size * 4) as usize);
            let visible_pixels = rgba.chunks_exact(4).filter(|p| p[3] > 0).count();
            assert!(
                visible_pixels > 40,
                "state {state:?} rasterized too few visible pixels ({visible_pixels})"
            );
        }
    }
}
