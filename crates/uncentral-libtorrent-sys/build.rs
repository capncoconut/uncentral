//! Optional `cxx` build script linking `libtorrent-rasterbar` 2.0.x when `--features libtorrent`
//! is enabled.

fn main() {
    #[cfg(feature = "libtorrent")]
    {
        let lib = pkg_config::Config::new()
            .atleast_version("2.0.0")
            .probe("libtorrent-rasterbar")
            .expect("libtorrent-rasterbar >= 2.0.0 must be installed when --features libtorrent is enabled");

        let mut build = cxx_build::bridge("src/bridge.rs");
        build
            .file("cpp/session_bridge.cpp")
            .flag_if_supported("-std=c++17")
            .include("cpp");

        for inc in &lib.include_paths {
            build.include(inc);
        }
        build.compile("uncentral_libtorrent_bridge");

        println!("cargo:rerun-if-changed=src/bridge.rs");
        println!("cargo:rerun-if-changed=cpp/session_bridge.hpp");
        println!("cargo:rerun-if-changed=cpp/session_bridge.cpp");
    }
}
