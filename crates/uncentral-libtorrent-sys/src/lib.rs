//! Safe Rust wrapper over the optional `cxx` bridge to `libtorrent-rasterbar` 2.0.x.
//!
//! Enable with `--features libtorrent` when `libtorrent-rasterbar >= 2.0` is installed via
//! `pkg-config` / Homebrew / Linux packages. When disabled, reports availability as `false` so
//! `uncentral-seeder` uses its built-in pure-Rust BitTorrent engine with zero C++ dependencies.

#[cfg(feature = "libtorrent")]
pub mod bridge;

/// Returns whether this build includes compiled `libtorrent-rasterbar` 2.0.x C++ support.
pub const fn is_libtorrent_compiled() -> bool {
    cfg!(feature = "libtorrent")
}
