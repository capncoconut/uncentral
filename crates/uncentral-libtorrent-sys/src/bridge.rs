//! `cxx` FFI bridge declaration for `libtorrent-rasterbar` 2.0.x.

#[cxx::bridge(namespace = "uncentral")]
pub mod ffi {
    struct SessionMetricsCxx {
        total_uploaded_bytes: u64,
        current_upload_bps: u64,
        stealth_active: bool,
        udp_disabled: bool,
    }

    unsafe extern "C++" {
        include!("session_bridge.hpp");

        type LibtorrentSession;

        fn new_session() -> UniquePtr<LibtorrentSession>;
        fn apply_network_policy(
            self: Pin<&mut LibtorrentSession>,
            stealth: bool,
            socks5_host: &str,
            socks5_port: u16,
        );
        fn apply_budget(
            self: Pin<&mut LibtorrentSession>,
            paused: bool,
            max_upload_bps: u64,
            max_connections: u16,
        );
        fn add_hybrid_seed(
            self: Pin<&mut LibtorrentSession>,
            torrent_bytes: &[u8],
            save_path: &str,
            web_seed_url: &str,
            super_seeding: bool,
        );
        fn remove_seed(self: Pin<&mut LibtorrentSession>, infohash_hex: &str);
        fn metrics(self: &LibtorrentSession) -> SessionMetricsCxx;
    }
}
