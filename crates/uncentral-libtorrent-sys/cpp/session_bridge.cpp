#include "session_bridge.hpp"
#include <libtorrent/add_torrent_params.hpp>
#include <libtorrent/bdecode.hpp>
#include <libtorrent/session.hpp>
#include <libtorrent/settings_pack.hpp>
#include <libtorrent/torrent_info.hpp>
#include <libtorrent/torrent_status.hpp>

namespace uncentral {

struct LibtorrentSession::Impl {
    lt::session session;
    bool stealth_active = false;
    bool udp_disabled = false;

    Impl() {
        lt::settings_pack pack;
        pack.set_str(lt::settings_pack::user_agent, "Uncentral/0.1");
        pack.set_bool(lt::settings_pack::enable_dht, true);
        pack.set_bool(lt::settings_pack::enable_lsd, true);
        pack.set_bool(lt::settings_pack::enable_upnp, true);
        pack.set_bool(lt::settings_pack::enable_natpmp, true);
        pack.set_int(lt::settings_pack::cache_size, 1024); // ~16 MiB cap
        session.apply_settings(pack);
    }
};

LibtorrentSession::LibtorrentSession() : impl_(std::make_unique<Impl>()) {}
LibtorrentSession::~LibtorrentSession() = default;

void LibtorrentSession::apply_network_policy(
    bool stealth,
    rust::Str socks5_host,
    uint16_t socks5_port
) {
    lt::settings_pack pack;
    if (stealth) {
        // Strict Stealth invariant: disable all UDP/LAN/port-mapping leaks, force SOCKS5 proxy
        pack.set_bool(lt::settings_pack::anonymous_mode, true);
        pack.set_bool(lt::settings_pack::enable_dht, false);
        pack.set_bool(lt::settings_pack::enable_lsd, false);
        pack.set_bool(lt::settings_pack::enable_upnp, false);
        pack.set_bool(lt::settings_pack::enable_natpmp, false);
        pack.set_bool(lt::settings_pack::enable_incoming_utp, false);
        pack.set_bool(lt::settings_pack::enable_outgoing_utp, false);
        pack.set_bool(lt::settings_pack::proxy_hostnames, true);
        pack.set_bool(lt::settings_pack::proxy_peer_connections, true);
        pack.set_bool(lt::settings_pack::proxy_tracker_connections, true);
        pack.set_int(lt::settings_pack::proxy_type, lt::settings_pack::socks5);
        pack.set_str(lt::settings_pack::proxy_hostname, std::string(socks5_host));
        pack.set_int(lt::settings_pack::proxy_port, static_cast<int>(socks5_port));
        impl_->stealth_active = true;
        impl_->udp_disabled = true;
    } else {
        pack.set_bool(lt::settings_pack::anonymous_mode, false);
        pack.set_bool(lt::settings_pack::enable_dht, true);
        pack.set_bool(lt::settings_pack::enable_lsd, true);
        pack.set_bool(lt::settings_pack::enable_incoming_utp, true);
        pack.set_bool(lt::settings_pack::enable_outgoing_utp, true);
        pack.set_int(lt::settings_pack::proxy_type, lt::settings_pack::none);
        impl_->stealth_active = false;
        impl_->udp_disabled = false;
    }
    impl_->session.apply_settings(pack);
}

void LibtorrentSession::apply_budget(bool paused, uint64_t max_upload_bps, uint16_t max_connections) {
    if (paused) {
        impl_->session.pause();
        return;
    }
    impl_->session.resume();
    lt::settings_pack pack;
    pack.set_int(lt::settings_pack::upload_rate_limit, static_cast<int>(max_upload_bps));
    pack.set_int(lt::settings_pack::connections_limit, static_cast<int>(max_connections));
    impl_->session.apply_settings(pack);
}

void LibtorrentSession::add_hybrid_seed(
    rust::Slice<const uint8_t> torrent_bytes,
    rust::Str save_path,
    rust::Str web_seed_url,
    bool super_seeding
) {
    lt::error_code ec;
    lt::bdecode_node node = lt::bdecode(
        lt::span<const char>(reinterpret_cast<const char*>(torrent_bytes.data()), torrent_bytes.size()),
        ec
    );
    if (ec) return;

    auto ti = std::make_shared<lt::torrent_info>(node, ec);
    if (ec) return;

    lt::add_torrent_params params;
    params.ti = ti;
    params.save_path = std::string(save_path);
    params.flags |= lt::torrent_flags::seed_mode;
    if (super_seeding) {
        params.flags |= lt::torrent_flags::super_seeding;
    }
    if (!web_seed_url.empty()) {
        params.url_seeds.push_back(std::string(web_seed_url));
    }
    impl_->session.async_add_torrent(std::move(params));
}

void LibtorrentSession::remove_seed(rust::Str /*infohash_hex*/) {
    // Handle removal via session torrent list lookup in full integration
}

SessionMetricsCxx LibtorrentSession::metrics() const {
    uint64_t total_up = 0;
    uint64_t up_rate = 0;
    for (const auto& h : impl_->session.get_torrents()) {
        auto st = h.status();
        total_up += static_cast<uint64_t>(st.total_upload);
        up_rate += static_cast<uint64_t>(st.upload_payload_rate);
    }
    return SessionMetricsCxx{total_up, up_rate, impl_->stealth_active, impl_->udp_disabled};
}

std::unique_ptr<LibtorrentSession> new_session() {
    return std::make_unique<LibtorrentSession>();
}

} // namespace uncentral
