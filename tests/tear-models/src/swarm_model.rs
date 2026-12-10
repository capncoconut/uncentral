//! Wave 2 Model 11: Stateful `NativeSwarmEngine` BitTorrent peer-wire, Stealth, pause,
//! seed replacement/removal, and boundary-checked block serving.
//!
//! Tracks only the minimal active seed versions + stealth/paused flags needed to verify that:
//! - Replacing a `model_id` with a new infohash never leaks the old wire infohash.
//! - Removing a seed or pausing immediately stops serving blocks (including on already-open peers).
//! - Stealth mode rejects invalid StealthConfig (empty/non-SOCKS5 proxy) and drops inbound peers.
//! - Cross-piece-boundary BEP-3 `Request` frames (`begin + len > piece_length`) are rejected.

use std::collections::BTreeMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tear_host::{Choice, Failure, Host, HostCtx, Hosts, Sent, Test, TestInfo, World, expect_eq};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::runtime::Runtime;
use uncentral_core::{HybridInfoHash, NetworkMode, StealthConfig};
use uncentral_hasher::bencode::BencodeValue;
use uncentral_seeder::native_swarm::NativeSwarmEngine;
use uncentral_torrent_api::{EngineBudget, SeedSpec, TorrentEngine};

const BT_HEADER: &[u8] = b"\x13BitTorrent protocol";
const PIECE_LEN: u64 = 16 * 1024; // 16 KiB pieces (2 pieces = 32 KiB file)

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum SwarmAction {
    /// Add or replace `model-a` with version 1 or 2 (different content => different infohash).
    AddSeedA { version: u8 },
    /// Remove `model-a`.
    RemoveSeedA,
    /// Toggle pause / connection limit budget.
    SetBudget { paused: bool, max_connections: u16 },
    /// Switch Everyday vs Stealth (including invalid empty/http stealth configs).
    SetMode { kind: u8 },
    /// Connect a real TCP peer to `NativeSwarmEngine` and request a block for `version` (1 or 2).
    PeerFetchBlock {
        version: u8,
        piece: u32,
        begin: u32,
        len: u32,
    },
    /// Connect a peer while `model-a` is active, then remove `model-a`, then send a `Request` on the open socket.
    OpenPeerThenRemoveSeed,
    /// Connect a peer while active, then pause engine, then request `ut_metadata` on the open socket.
    OpenPeerThenPauseUtMetadata,
    /// Query `engine.metrics()`.
    CheckMetrics,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SwarmReply {
    pub ok: bool,
    pub got_piece: bool,
    pub got_metadata_data: bool,
    pub bytes_match: bool,
    pub active_torrents: usize,
    pub stealth_active: bool,
    pub udp_disabled: bool,
    pub total_uploaded: u64,
}

struct SeedFixture {
    spec: SeedSpec,
    wire_ih: [u8; 20],
    payload: Vec<u8>,
}

fn make_fixture(dir: &std::path::Path, tag: &str, fill: u8) -> SeedFixture {
    let model_dir = dir.join(tag);
    std::fs::create_dir_all(&model_dir).expect("mkdir fixture");
    // 32 KiB file = 2 pieces of 16 KiB
    let mut payload = vec![fill; (PIECE_LEN as usize) * 2];
    for (i, b) in payload.iter_mut().enumerate() {
        *b = fill.wrapping_add((i % 251) as u8);
    }
    let fpath = model_dir.join("weights.bin");
    std::fs::write(&fpath, &payload).expect("write fixture");

    // 16 KiB piece length single-file torrent so cross-piece-boundary requests are deterministic.
    let info_bytes = build_two_piece_info(tag, &payload);
    let mut root = BTreeMap::new();
    let info_val = BencodeValue::decode(&info_bytes).expect("decode info");
    root.insert(b"info".to_vec(), info_val);
    let torrent_bytes = BencodeValue::Dict(root).encode();

    use sha1::{Digest as _, Sha1};
    let sha1_digest: [u8; 20] = Sha1::digest(&info_bytes).into();
    let infohash = HybridInfoHash {
        v1: Some(uncentral_core::InfoHashV1::from_bytes(sha1_digest)),
        v2: None,
    };

    SeedFixture {
        spec: SeedSpec {
            model_id: String::from("model-a"),
            infohash,
            torrent_bytes,
            file_paths: vec![(tag.to_owned(), fpath)],
            web_seed_url: None,
            super_seeding: false,
        },
        wire_ih: sha1_digest,
        payload,
    }
}

fn build_two_piece_info(name: &str, payload: &[u8]) -> Vec<u8> {
    use sha1::{Digest as _, Sha1};
    let mut pieces = Vec::new();
    for chunk in payload.chunks(PIECE_LEN as usize) {
        let d: [u8; 20] = Sha1::digest(chunk).into();
        pieces.extend_from_slice(&d);
    }
    let mut info = BTreeMap::new();
    info.insert(b"length".to_vec(), BencodeValue::Int(payload.len() as i64));
    info.insert(
        b"name".to_vec(),
        BencodeValue::Bytes(name.as_bytes().to_vec()),
    );
    info.insert(
        b"piece length".to_vec(),
        BencodeValue::Int(PIECE_LEN as i64),
    );
    info.insert(b"pieces".to_vec(), BencodeValue::Bytes(pieces));
    BencodeValue::Dict(info).encode()
}

pub struct SwarmApp {
    _dir: TempDir,
    rt: Runtime,
    engine: NativeSwarmEngine,
    v1_fix: SeedFixture,
    v2_fix: SeedFixture,
}

impl SwarmApp {
    fn fixture(&self, version: u8) -> &SeedFixture {
        if version == 1 {
            &self.v1_fix
        } else {
            &self.v2_fix
        }
    }

    async fn peer_handshake(port: u16, wire_ih: [u8; 20], bep10: bool) -> Option<TcpStream> {
        let mut stream = tokio::time::timeout(
            Duration::from_millis(500),
            TcpStream::connect(("127.0.0.1", port)),
        )
        .await
        .ok()?
        .ok()?;
        let mut hs = [0u8; 68];
        hs[..20].copy_from_slice(BT_HEADER);
        if bep10 {
            hs[25] |= 0x10;
        }
        hs[28..48].copy_from_slice(&wire_ih);
        hs[48..68].copy_from_slice(b"-TEAR01-0123456789ab");
        stream.write_all(&hs).await.ok()?;

        let mut reply_hs = [0u8; 68];
        tokio::time::timeout(Duration::from_millis(400), stream.read_exact(&mut reply_hs))
            .await
            .ok()?
            .ok()?;
        if &reply_hs[..20] != BT_HEADER || reply_hs[28..48] != wire_ih {
            return None;
        }
        Some(stream)
    }

    async fn read_frame(stream: &mut TcpStream) -> Option<Vec<u8>> {
        let mut len_buf = [0u8; 4];
        tokio::time::timeout(Duration::from_millis(300), stream.read_exact(&mut len_buf))
            .await
            .ok()?
            .ok()?;
        let n = u32::from_be_bytes(len_buf) as usize;
        if n == 0 || n > 128 * 1024 {
            return None;
        }
        let mut payload = vec![0u8; n];
        tokio::time::timeout(Duration::from_millis(300), stream.read_exact(&mut payload))
            .await
            .ok()?
            .ok()?;
        Some(payload)
    }

    async fn fetch_block_from_stream(
        stream: &mut TcpStream,
        piece: u32,
        begin: u32,
        len: u32,
    ) -> Option<Vec<u8>> {
        // Send Interested
        stream.write_all(&[0, 0, 0, 1, 2]).await.ok()?;
        // Send Request
        let mut req = [0u8; 17];
        req[..4].copy_from_slice(&13u32.to_be_bytes());
        req[4] = 6;
        req[5..9].copy_from_slice(&piece.to_be_bytes());
        req[9..13].copy_from_slice(&begin.to_be_bytes());
        req[13..17].copy_from_slice(&len.to_be_bytes());
        stream.write_all(&req).await.ok()?;

        for _ in 0..8 {
            let msg = Self::read_frame(stream).await?;
            if msg.len() >= 9 && msg[0] == 7 {
                return Some(msg[9..].to_vec());
            }
        }
        None
    }
}

pub struct SwarmHost;

impl Host for SwarmHost {
    type App = SwarmApp;
    type Action = SwarmAction;
    type Reply = SwarmReply;
    type Snap = ();

    fn open(&self, _ctx: &HostCtx) -> Result<Self::App, Failure> {
        let dir = tempfile::tempdir().map_err(|e| Failure::assert("open-tmp", e.to_string()))?;
        let v1_fix = make_fixture(dir.path(), "model-v1", 0x11);
        let v2_fix = make_fixture(dir.path(), "model-v2", 0x77);
        let rt = Runtime::new().map_err(|e| Failure::assert("open-rt", e.to_string()))?;
        let engine = rt
            .block_on(NativeSwarmEngine::start(0, false))
            .map_err(|e| Failure::assert("start-engine", e.to_string()))?;
        Ok(SwarmApp {
            _dir: dir,
            rt,
            engine,
            v1_fix,
            v2_fix,
        })
    }

    fn act(
        &self,
        app: &mut Self::App,
        action: Self::Action,
        _ctx: &HostCtx,
    ) -> Result<Self::Reply, Failure> {
        let port = app.engine.listen_port();
        let mut ok = true;
        let mut got_piece = false;
        let mut got_metadata_data = false;
        let mut bytes_match = true;

        match action {
            SwarmAction::AddSeedA { version } => {
                let spec = app.fixture(version).spec.clone();
                ok = app.engine.add_seed(spec).is_ok();
            }
            SwarmAction::RemoveSeedA => {
                ok = app.engine.remove_seed("model-a").is_ok();
            }
            SwarmAction::SetBudget {
                paused,
                max_connections,
            } => {
                ok = app
                    .engine
                    .apply_budget(EngineBudget {
                        paused,
                        max_upload_bps: 0,
                        max_connections,
                        super_seed_rare: false,
                    })
                    .is_ok();
            }
            SwarmAction::SetMode { kind } => {
                let mode = match kind {
                    0 => NetworkMode::Everyday,
                    1 => NetworkMode::Stealth(StealthConfig {
                        socks5_proxy: Some(String::from("socks5h://127.0.0.1:9050")),
                        vpn_interface: None,
                        prefer_onion_relays: true,
                    }),
                    2 => NetworkMode::Stealth(StealthConfig {
                        socks5_proxy: Some(String::from("   ")),
                        vpn_interface: None,
                        prefer_onion_relays: true,
                    }),
                    _ => NetworkMode::Stealth(StealthConfig {
                        socks5_proxy: Some(String::from("http://127.0.0.1:8080")),
                        vpn_interface: None,
                        prefer_onion_relays: true,
                    }),
                };
                ok = app.engine.set_network_mode(mode).is_ok();
            }
            SwarmAction::PeerFetchBlock {
                version,
                piece,
                begin,
                len,
            } => {
                let fix = app.fixture(version);
                let wire_ih = fix.wire_ih;
                let expected = {
                    let start = (piece as usize)
                        .saturating_mul(PIECE_LEN as usize)
                        .saturating_add(begin as usize);
                    let end = start.saturating_add(len as usize);
                    if end <= fix.payload.len() {
                        Some(fix.payload[start..end].to_vec())
                    } else {
                        None
                    }
                };
                let fetched = app.rt.block_on(async move {
                    let mut stream = SwarmApp::peer_handshake(port, wire_ih, false).await?;
                    SwarmApp::fetch_block_from_stream(&mut stream, piece, begin, len).await
                });
                if let Some(bytes) = fetched {
                    got_piece = true;
                    bytes_match = expected.as_deref() == Some(bytes.as_slice());
                }
            }
            SwarmAction::OpenPeerThenRemoveSeed => {
                let wire_ih = app.v1_fix.wire_ih;
                let spec = app.v1_fix.spec.clone();
                let _ = app.engine.add_seed(spec);
                let stream_opt = app
                    .rt
                    .block_on(SwarmApp::peer_handshake(port, wire_ih, false));
                let _ = app.engine.remove_seed("model-a");
                if let Some(mut stream) = stream_opt {
                    let fetched =
                        app.rt
                            .block_on(SwarmApp::fetch_block_from_stream(&mut stream, 0, 0, 64));
                    got_piece = fetched.is_some();
                }
            }
            SwarmAction::OpenPeerThenPauseUtMetadata => {
                let wire_ih = app.v1_fix.wire_ih;
                let spec = app.v1_fix.spec.clone();
                let _ = app.engine.add_seed(spec);
                let stream_opt = app
                    .rt
                    .block_on(SwarmApp::peer_handshake(port, wire_ih, true));
                let _ = app.engine.apply_budget(EngineBudget {
                    paused: true,
                    max_upload_bps: 0,
                    max_connections: 16,
                    super_seed_rare: false,
                });
                if let Some(mut stream) = stream_opt {
                    // Send BEP-9 ut_metadata piece 0 request while engine is paused
                    let got_meta = app.rt.block_on(async move {
                        let mut d = BTreeMap::new();
                        d.insert(b"msg_type".to_vec(), BencodeValue::Int(0));
                        d.insert(b"piece".to_vec(), BencodeValue::Int(0));
                        let body = BencodeValue::Dict(d).encode();
                        let flen = (2 + body.len()) as u32;
                        stream.write_all(&flen.to_be_bytes()).await.ok()?;
                        stream.write_all(&[20u8, 1u8]).await.ok()?;
                        stream.write_all(&body).await.ok()?;
                        for _ in 0..6 {
                            let msg = SwarmApp::read_frame(&mut stream).await?;
                            // Extended message with msg_type == 1 (metadata data)
                            if msg.len() > 2 && msg[0] == 20 && msg[1] == 1 {
                                let text = String::from_utf8_lossy(&msg[2..]);
                                if text.contains("8:msg_typei1e") {
                                    return Some(true);
                                }
                            }
                        }
                        None
                    });
                    got_metadata_data = got_meta.unwrap_or(false);
                }
            }
            SwarmAction::CheckMetrics => {}
        }

        let m = app.engine.metrics();
        Ok(SwarmReply {
            ok,
            got_piece,
            got_metadata_data,
            bytes_match,
            active_torrents: m.active_torrents.len(),
            stealth_active: m.stealth_active,
            udp_disabled: m.udp_disabled,
            total_uploaded: m.total_uploaded_bytes,
        })
    }
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct SwarmState {
    pub active_version: Option<u8>,
    pub stealth: bool,
    pub paused: bool,
}

pub struct NativeSwarmTest;

impl Test for NativeSwarmTest {
    type State = SwarmState;
    type Action = SwarmAction;

    fn info(&self) -> TestInfo {
        TestInfo {
            id: "native-swarm-engine".to_owned(),
            description: Some(
                "NativeSwarmEngine peer-wire serving, seed replacement/removal, Stealth/pause enforcement, and piece bounds"
                    .to_owned(),
            ),
            max_steps: Some(12),
            bug: None,
            services: None,
            hosts: vec!["swarm".to_owned()],
            concurrency: None,
            allow_pending: None,
            processes: None,
        }
    }

    fn hosts(&self) -> Hosts {
        Hosts::new().host("swarm", SwarmHost)
    }

    fn state(&self) -> SwarmState {
        SwarmState::default()
    }

    fn choices(&self, w: &World<'_, SwarmState>) -> Vec<Choice<SwarmAction>> {
        let mut out = vec![
            Choice::exact(SwarmAction::AddSeedA { version: 1 }).weight(2),
            Choice::exact(SwarmAction::AddSeedA { version: 2 }).weight(2),
            Choice::exact(SwarmAction::RemoveSeedA),
            Choice::exact(SwarmAction::SetBudget {
                paused: false,
                max_connections: 16,
            }),
            Choice::exact(SwarmAction::SetBudget {
                paused: true,
                max_connections: 16,
            }),
            Choice::exact(SwarmAction::SetMode { kind: 0 }),
            Choice::exact(SwarmAction::SetMode { kind: 1 }),
            Choice::exact(SwarmAction::SetMode { kind: 2 }),
            Choice::exact(SwarmAction::SetMode { kind: 3 }),
            Choice::exact(SwarmAction::PeerFetchBlock {
                version: 1,
                piece: 0,
                begin: 0,
                len: 64,
            })
            .weight(2),
            Choice::exact(SwarmAction::PeerFetchBlock {
                version: 2,
                piece: 1,
                begin: 0,
                len: 64,
            }),
            // Cross-piece-boundary BEP-3 request: piece 0, begin = 16 KiB (inside piece 1!)
            Choice::exact(SwarmAction::PeerFetchBlock {
                version: 1,
                piece: 0,
                begin: PIECE_LEN as u32,
                len: 64,
            })
            .weight(2),
            Choice::exact(SwarmAction::CheckMetrics),
        ];
        if !w.state.stealth && !w.state.paused {
            out.push(Choice::exact(SwarmAction::OpenPeerThenRemoveSeed).weight(2));
            out.push(Choice::exact(SwarmAction::OpenPeerThenPauseUtMetadata).weight(2));
        }
        out
    }

    fn act(&self, w: &mut World<'_, SwarmState>, action: SwarmAction) -> Result<(), Failure> {
        w.send("swarm", action);
        Ok(())
    }

    fn reply(
        &self,
        w: &mut World<'_, SwarmState>,
        sent: &Sent,
        reply: Value,
    ) -> Result<(), Failure> {
        let rep: SwarmReply = serde_json::from_value(reply)
            .map_err(|e| Failure::assert("decode-swarm", e.to_string()))?;
        let action: SwarmAction = serde_json::from_value(sent.action.clone())
            .map_err(|e| Failure::assert("decode-action", e.to_string()))?;

        match action {
            SwarmAction::AddSeedA { version } => {
                expect_eq!("add-seed-ok", rep.ok, true);
                w.state.active_version = Some(version);
            }
            SwarmAction::RemoveSeedA => {
                expect_eq!("remove-seed-ok", rep.ok, true);
                w.state.active_version = None;
            }
            SwarmAction::SetBudget { paused, .. } => {
                expect_eq!("set-budget-ok", rep.ok, true);
                w.state.paused = paused;
            }
            SwarmAction::SetMode { kind } => match kind {
                0 => {
                    expect_eq!("everyday-mode-ok", rep.ok, true);
                    w.state.stealth = false;
                }
                1 => {
                    expect_eq!("valid-stealth-mode-ok", rep.ok, true);
                    w.state.stealth = true;
                }
                _ => {
                    // Empty whitespace proxy or http:// proxy MUST be rejected by set_network_mode!
                    expect_eq!("invalid-stealth-config-rejected", rep.ok, false);
                }
            },
            SwarmAction::PeerFetchBlock {
                version,
                piece: _,
                begin,
                len,
            } => {
                let crosses_piece = u64::from(begin).saturating_add(u64::from(len)) > PIECE_LEN;
                let should_serve = !w.state.stealth
                    && !w.state.paused
                    && w.state.active_version == Some(version)
                    && !crosses_piece;

                if !should_serve {
                    if crosses_piece {
                        expect_eq!("cross-piece-request-rejected", rep.got_piece, false);
                    } else if w.state.active_version != Some(version) {
                        expect_eq!("stale-or-removed-infohash-not-served", rep.got_piece, false);
                    } else {
                        expect_eq!("stealth-or-paused-blocks-peer", rep.got_piece, false);
                    }
                } else {
                    expect_eq!("active-seed-serves-valid-block", rep.got_piece, true);
                    expect_eq!("served-block-exact-bytes", rep.bytes_match, true);
                }
            }
            SwarmAction::OpenPeerThenRemoveSeed => {
                w.state.active_version = None;
                // Already-open peer MUST NOT keep fetching blocks after remove_seed!
                expect_eq!("removed-seed-stops-open-peer", rep.got_piece, false);
            }
            SwarmAction::OpenPeerThenPauseUtMetadata => {
                w.state.active_version = Some(1);
                w.state.paused = true;
                // Paused engine MUST NOT serve ut_metadata over open peer connections!
                expect_eq!(
                    "paused-engine-stops-ut-metadata",
                    rep.got_metadata_data,
                    false
                );
            }
            SwarmAction::CheckMetrics => {
                let expected_count = usize::from(w.state.active_version.is_some());
                expect_eq!(
                    "metrics-active-torrents",
                    rep.active_torrents,
                    expected_count
                );
                expect_eq!("metrics-stealth-flag", rep.stealth_active, w.state.stealth);
                expect_eq!("metrics-udp-disabled", rep.udp_disabled, w.state.stealth);
            }
        }
        Ok(())
    }
}
