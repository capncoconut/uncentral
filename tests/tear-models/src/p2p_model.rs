//! Wave 2 Model 10: P2P `PeerMetadata`, BEP-11 PEX, and NAT/UPnP SSRF & XML safety boundaries.
//!
//! Stateless (`()`): drives adversarial BitTorrent `info` dictionaries, PEX peer lists,
//! and UPnP IGD SSDP/XML inputs against the real production parsers.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddrV4};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha1::{Digest as _, Sha1};
use tear_host::{Choice, Failure, Host, HostCtx, Hosts, Sent, Test, TestInfo, World, expect_eq};
use uncentral_core::{HybridInfoHash, InfoHashV1};
use uncentral_discovery::nat::{is_safe_lan_http_url, parse_upnp_wan_control_url};
use uncentral_discovery::p2p::{PeerMetadata, encode_pex_added_ipv4, parse_pex_added_ipv4};
use uncentral_hasher::bencode::BencodeValue;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum P2pNatAction {
    /// Call `PeerMetadata::from_verified_info_bytes` with empty `HybridInfoHash { v1: None, v2: None }`.
    EmptyExpectedHash,
    /// Multi-file torrent containing duplicate `relative_path` entries that would collide on staging.
    DuplicateFilePath,
    /// Multi-file torrent whose file lengths overflow `u64::MAX`.
    LengthOverflow,
    /// Multi-file torrent with an empty path element list `[]`.
    EmptyPathSegments,
    /// UPnP `is_safe_lan_http_url` on cloud metadata / userinfo / LAN URLs.
    CheckUpnpUrl { url: String, expect_safe: bool },
    /// UPnP XML with an unrelated/incomplete first `<service>` followed by valid WANIPConnection.
    UpnpSkipFirstIncompleteService,
    /// UPnP XML with XML/CRLF injection inside `<serviceType>`.
    UpnpInjectedServiceType,
    /// BEP-11 PEX payload containing loopback, link-local IMDS, multicast, broadcast, and valid peers.
    ParseAdversarialPex,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct P2pNatReply {
    pub accepted: bool,
    pub detail: String,
    pub peer_count: usize,
    pub any_unsafe_peer: bool,
}

fn make_multifile_info(files: Vec<(Vec<&str>, i64)>, piece_len: i64, pieces_len: usize) -> Vec<u8> {
    let mut info = BTreeMap::new();
    info.insert(b"name".to_vec(), BencodeValue::Bytes(b"repo".to_vec()));
    info.insert(b"piece length".to_vec(), BencodeValue::Int(piece_len));
    info.insert(
        b"pieces".to_vec(),
        BencodeValue::Bytes(vec![0xAAu8; pieces_len]),
    );
    let mut flist = Vec::new();
    for (segs, len) in files {
        let mut fd = BTreeMap::new();
        fd.insert(b"length".to_vec(), BencodeValue::Int(len));
        fd.insert(
            b"path".to_vec(),
            BencodeValue::List(
                segs.into_iter()
                    .map(|s| BencodeValue::Bytes(s.as_bytes().to_vec()))
                    .collect(),
            ),
        );
        flist.push(BencodeValue::Dict(fd));
    }
    info.insert(b"files".to_vec(), BencodeValue::List(flist));
    BencodeValue::Dict(info).encode()
}

fn hash_v1(bytes: &[u8]) -> HybridInfoHash {
    let digest: [u8; 20] = Sha1::digest(bytes).into();
    HybridInfoHash {
        v1: Some(InfoHashV1::from_bytes(digest)),
        v2: None,
    }
}

pub struct P2pNatHost;

impl Host for P2pNatHost {
    type App = ();
    type Action = P2pNatAction;
    type Reply = P2pNatReply;
    type Snap = ();

    fn open(&self, _ctx: &HostCtx) -> Result<(), Failure> {
        Ok(())
    }

    fn act(
        &self,
        _app: &mut (),
        action: Self::Action,
        _ctx: &HostCtx,
    ) -> Result<Self::Reply, Failure> {
        let rep = match action {
            P2pNatAction::EmptyExpectedHash => {
                let info = make_multifile_info(vec![(vec!["config.json"], 10)], 16384, 20);
                let empty = HybridInfoHash { v1: None, v2: None };
                let res = PeerMetadata::from_verified_info_bytes(info, empty);
                P2pNatReply {
                    accepted: res.is_ok(),
                    detail: format!("{:?}", res.err()),
                    peer_count: 0,
                    any_unsafe_peer: false,
                }
            }
            P2pNatAction::DuplicateFilePath => {
                let info = make_multifile_info(
                    vec![(vec!["config.json"], 10), (vec!["config.json"], 10)],
                    16384,
                    20,
                );
                let ih = hash_v1(&info);
                let accepted = match PeerMetadata::from_verified_info_bytes(info, ih) {
                    Ok(meta) => meta.validate_pre_download(false).is_ok(),
                    Err(_) => false,
                };
                P2pNatReply {
                    accepted,
                    detail: String::from("duplicate-file-path"),
                    peer_count: 0,
                    any_unsafe_peer: false,
                }
            }
            P2pNatAction::LengthOverflow => {
                // Three files whose lengths exceed u64::MAX when summed (3 * i64::MAX > u64::MAX).
                let info = make_multifile_info(
                    vec![
                        (vec!["a.bin"], i64::MAX),
                        (vec!["b.bin"], i64::MAX),
                        (vec!["c.bin"], i64::MAX),
                    ],
                    64 * 1024 * 1024,
                    20,
                );
                let ih = hash_v1(&info);
                let res = PeerMetadata::from_verified_info_bytes(info, ih);
                P2pNatReply {
                    accepted: res.is_ok(),
                    detail: format!("{:?}", res.err()),
                    peer_count: 0,
                    any_unsafe_peer: false,
                }
            }
            P2pNatAction::EmptyPathSegments => {
                let info = make_multifile_info(vec![(vec![], 10)], 16384, 20);
                let ih = hash_v1(&info);
                let accepted = match PeerMetadata::from_verified_info_bytes(info, ih) {
                    Ok(meta) => meta.validate_pre_download(false).is_ok(),
                    Err(_) => false,
                };
                P2pNatReply {
                    accepted,
                    detail: String::from("empty-path-segments"),
                    peer_count: 0,
                    any_unsafe_peer: false,
                }
            }
            P2pNatAction::CheckUpnpUrl { url, .. } => P2pNatReply {
                accepted: is_safe_lan_http_url(&url),
                detail: url,
                peer_count: 0,
                any_unsafe_peer: false,
            },
            P2pNatAction::UpnpSkipFirstIncompleteService => {
                let xml = r"<root><device><serviceList>
                    <service><serviceId>urn:upnp-org:serviceId:Incomplete</serviceId></service>
                    <service>
                        <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
                        <controlURL>/ctl/IPConn</controlURL>
                    </service>
                </serviceList></device></root>";
                let parsed = parse_upnp_wan_control_url("http://192.168.1.1:5000/root.xml", xml);
                P2pNatReply {
                    accepted: parsed.is_some(),
                    detail: format!("{parsed:?}"),
                    peer_count: 0,
                    any_unsafe_peer: false,
                }
            }
            P2pNatAction::UpnpInjectedServiceType => {
                let xml = "<root><device><serviceList><service>\
                    <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1\"><evil/><x a=\"</serviceType>\
                    <controlURL>/ctl/IPConn</controlURL>\
                    </service></serviceList></device></root>";
                let parsed = parse_upnp_wan_control_url("http://192.168.1.1:5000/root.xml", xml);
                P2pNatReply {
                    accepted: parsed.is_some(),
                    detail: format!("{parsed:?}"),
                    peer_count: 0,
                    any_unsafe_peer: false,
                }
            }
            P2pNatAction::ParseAdversarialPex => {
                let payload = encode_pex_added_ipv4(&[
                    SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 7869),
                    SocketAddrV4::new(Ipv4Addr::new(169, 254, 169, 254), 80),
                    SocketAddrV4::new(Ipv4Addr::new(224, 0, 0, 1), 6881),
                    SocketAddrV4::new(Ipv4Addr::new(255, 255, 255, 255), 6881),
                    SocketAddrV4::new(Ipv4Addr::new(0, 0, 0, 0), 6881),
                    SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 10), 0),
                    SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 10), 6881),
                ]);
                let peers = parse_pex_added_ipv4(&payload);
                let any_unsafe = peers.iter().any(|p| match p.ip() {
                    std::net::IpAddr::V4(ip) => {
                        ip.is_loopback()
                            || ip.is_link_local()
                            || ip.is_multicast()
                            || ip.is_broadcast()
                            || ip.is_unspecified()
                            || p.port() == 0
                    }
                    std::net::IpAddr::V6(_) => true,
                });
                P2pNatReply {
                    accepted: true,
                    detail: format!("{peers:?}"),
                    peer_count: peers.len(),
                    any_unsafe_peer: any_unsafe,
                }
            }
        };
        Ok(rep)
    }
}

pub struct P2pNatTest;

impl Test for P2pNatTest {
    type State = ();
    type Action = P2pNatAction;

    fn info(&self) -> TestInfo {
        TestInfo {
            id: "p2p-nat-codec".to_owned(),
            description: Some(
                "PeerMetadata integrity/collision/overflow, UPnP SSRF/XML safety, and BEP-11 PEX filtering"
                    .to_owned(),
            ),
            max_steps: Some(10),
            bug: None,
            services: None,
            hosts: vec!["p2p".to_owned()],
            concurrency: None,
            allow_pending: None,
            processes: None,
        }
    }

    fn hosts(&self) -> Hosts {
        Hosts::new().host("p2p", P2pNatHost)
    }

    fn state(&self) {}

    fn choices(&self, _w: &World<'_, ()>) -> Vec<Choice<P2pNatAction>> {
        vec![
            Choice::exact(P2pNatAction::EmptyExpectedHash),
            Choice::exact(P2pNatAction::DuplicateFilePath),
            Choice::exact(P2pNatAction::LengthOverflow),
            Choice::exact(P2pNatAction::EmptyPathSegments),
            Choice::exact(P2pNatAction::CheckUpnpUrl {
                url: String::from("http://169.254.169.254/latest/meta-data/"),
                expect_safe: false,
            }),
            Choice::exact(P2pNatAction::CheckUpnpUrl {
                url: String::from("http://admin:pass@192.168.1.1:5000/root.xml"),
                expect_safe: false,
            }),
            Choice::exact(P2pNatAction::CheckUpnpUrl {
                url: String::from("http://192.168.1.1:5000/rootDesc.xml"),
                expect_safe: true,
            }),
            Choice::exact(P2pNatAction::UpnpSkipFirstIncompleteService),
            Choice::exact(P2pNatAction::UpnpInjectedServiceType),
            Choice::exact(P2pNatAction::ParseAdversarialPex),
        ]
    }

    fn act(&self, w: &mut World<'_, ()>, action: P2pNatAction) -> Result<(), Failure> {
        w.send("p2p", action);
        Ok(())
    }

    fn reply(&self, _w: &mut World<'_, ()>, sent: &Sent, reply: Value) -> Result<(), Failure> {
        let rep: P2pNatReply = serde_json::from_value(reply)
            .map_err(|e| Failure::assert("decode-p2p", e.to_string()))?;
        let action: P2pNatAction = serde_json::from_value(sent.action.clone())
            .map_err(|e| Failure::assert("decode-action", e.to_string()))?;

        match action {
            P2pNatAction::EmptyExpectedHash => {
                expect_eq!("empty-expected-hash-rejected", rep.accepted, false);
            }
            P2pNatAction::DuplicateFilePath => {
                expect_eq!("duplicate-file-path-rejected", rep.accepted, false);
            }
            P2pNatAction::LengthOverflow => {
                expect_eq!("length-overflow-rejected", rep.accepted, false);
            }
            P2pNatAction::EmptyPathSegments => {
                expect_eq!("empty-path-segments-rejected", rep.accepted, false);
            }
            P2pNatAction::CheckUpnpUrl { expect_safe, .. } => {
                expect_eq!("upnp-url-safety", rep.accepted, expect_safe);
            }
            P2pNatAction::UpnpSkipFirstIncompleteService => {
                expect_eq!(
                    "upnp-finds-wan-after-incomplete-service",
                    rep.accepted,
                    true
                );
            }
            P2pNatAction::UpnpInjectedServiceType => {
                expect_eq!(
                    "upnp-rejects-xml-injection-service-type",
                    rep.accepted,
                    false
                );
            }
            P2pNatAction::ParseAdversarialPex => {
                expect_eq!("pex-blocks-unsafe-ips", rep.any_unsafe_peer, false);
                expect_eq!("pex-keeps-valid-peer", rep.peer_count, 1);
            }
        }
        Ok(())
    }
}
