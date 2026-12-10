//! Native system tray / menu bar icons pre-rasterized at compile time from the authoritative
//! Uncentral SVG icon family (`assets/icons/uncentral-*-24.svg`), tinted and cached in memory
//! with zero runtime SVG parsing or vector rasterizer overhead.

use std::cell::RefCell;

use tray_icon::Icon;

include!(concat!(env!("OUT_DIR"), "/tray_icons.rs"));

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

/// Returns a cached native 32×32 HiDPI tray [`Icon`] for `state` on the UI thread.
/// Uses `thread_local!` so non-`Send` Win32 `HICON` handles work cleanly across all platforms.
pub fn build_tray_icon(state: TrayVisualState) -> Icon {
    thread_local! {
        static CACHE: RefCell<[Option<Icon>; 5]> = const { RefCell::new([None, None, None, None, None]) };
    }
    let idx = match state {
        TrayVisualState::Seeding => 0,
        TrayVisualState::Idle => 1,
        TrayVisualState::Paused => 2,
        TrayVisualState::Stealth => 3,
        TrayVisualState::Alert => 4,
    };
    CACHE.with(|cell| {
        let mut slots = cell.borrow_mut();
        slots[idx]
            .get_or_insert_with(|| {
                let (rgba, size) = rasterize_tray_rgba(state);
                Icon::from_rgba(rgba, size, size)
                    .expect("pre-rasterized tray icon dimensions are valid")
            })
            .clone()
    })
}

/// Expands the compile-time pre-rasterized alpha mask for `state` into straight 32×32 RGBA bytes.
pub fn rasterize_tray_rgba(state: TrayVisualState) -> (Vec<u8>, u32) {
    let (mask, (r, g, b)) = match state {
        TrayVisualState::Seeding => (&MASK_SEED, (0x7f, 0xd8, 0x8f)),
        TrayVisualState::Idle => (&MASK_IDLE, (0xae, 0xae, 0xae)),
        TrayVisualState::Paused => (&MASK_PAUSED, (0xff, 0xb0, 0x00)),
        TrayVisualState::Stealth => (&MASK_STEALTH, (0x6b, 0x8f, 0xff)),
        TrayVisualState::Alert => (&MASK_PANIC, (0xff, 0x6b, 0x6b)),
    };

    let mut rgba = Vec::with_capacity(mask.len() * 4);
    for &a in mask {
        if a == 0 {
            rgba.extend_from_slice(&[0, 0, 0, 0]);
        } else {
            rgba.extend_from_slice(&[r, g, b, a]);
        }
    }
    (rgba, TRAY_ICON_SIZE)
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
            let (rgba, size) = rasterize_tray_rgba(state);
            assert_eq!(rgba.len(), (size * size * 4) as usize);
            let visible_pixels = rgba.chunks_exact(4).filter(|p| p[3] > 0).count();
            assert!(
                visible_pixels > 40,
                "state {state:?} rasterized too few visible pixels ({visible_pixels})"
            );
        }
    }
}
