#pragma once
#include <cstdint>
#include <memory>
#include <string>
#include "rust/cxx.h"

namespace uncentral {

struct SessionMetricsCxx {
    uint64_t total_uploaded_bytes;
    uint64_t current_upload_bps;
    bool stealth_active;
    bool udp_disabled;
};

class LibtorrentSession {
public:
    LibtorrentSession();
    ~LibtorrentSession();

    void apply_network_policy(bool stealth, rust::Str socks5_host, uint16_t socks5_port);
    void apply_budget(bool paused, uint64_t max_upload_bps, uint16_t max_connections);
    void add_hybrid_seed(
        rust::Slice<const uint8_t> torrent_bytes,
        rust::Str save_path,
        rust::Str web_seed_url,
        bool super_seeding
    );
    void remove_seed(rust::Str infohash_hex);
    SessionMetricsCxx metrics() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

std::unique_ptr<LibtorrentSession> new_session();

} // namespace uncentral
