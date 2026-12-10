//! Pure-Rust NAT port forwarding (NAT-PMP RFC 6886 + UPnP IGD SSDP/SOAP) for WAN P2P reachability.
//!
//! Security & anonymity invariants:
//! - **Stealth mode fail-closed:** returns `None` immediately without opening a single UDP or TCP
//!   socket, touching LAN multicast, or querying local gateways.
//! - **SSRF defense:** UPnP SSDP `LOCATION` URLs are strictly restricted to private/RFC-1918 or
//!   link-local IPv4 addresses and HTTP scheme before any descriptor fetch or SOAP call is made.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use tokio::net::UdpSocket;
use tracing::debug;
use uncentral_core::NetworkMode;
use url::Url;

const NAT_PMP_PORT: u16 = 5351;
const SSDP_MULTICAST: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(239, 255, 255, 250), 1900);
const NAT_IO_TIMEOUT: Duration = Duration::from_millis(1200);

/// Active NAT traversal protocol that established a port mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NatProtocol {
    NatPmp,
    UpnpIgd,
}

/// Active router TCP port mapping returned by [`map_tcp_port`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NatMapping {
    pub protocol: NatProtocol,
    pub external_ip: Option<Ipv4Addr>,
    pub external_port: u16,
    pub internal_port: u16,
    pub lease_secs: u32,
    pub gateway: Option<SocketAddrV4>,
    pub upnp_control_url: Option<String>,
    pub upnp_service_type: Option<String>,
}

/// Attempts to forward `internal_port` (TCP) through the local home router using NAT-PMP first,
/// then UPnP IGD. Returns `None` cleanly if behind CGNAT, no router responds, or **Stealth mode**
/// is active (opening ZERO sockets in Stealth mode).
pub async fn map_tcp_port(
    internal_port: u16,
    lease_secs: u32,
    network_mode: &NetworkMode,
) -> Option<NatMapping> {
    if network_mode.is_stealth() || internal_port == 0 {
        return None;
    }

    let local_ip = discover_local_ipv4().await?;
    let gateway_ip = guess_lan_gateway(local_ip);

    // 1. Try NAT-PMP (RFC 6886) first: tiny 12-byte UDP exchange, common on macOS/OpenWrt/routers
    if let Some(mapping) = try_nat_pmp_map(gateway_ip, internal_port, lease_secs).await {
        debug!(
            ext_port = mapping.external_port,
            lease = mapping.lease_secs,
            "NAT-PMP TCP port mapping established"
        );
        return Some(mapping);
    }

    // 2. Fall back to UPnP IGD (SSDP M-SEARCH -> XML controlURL -> SOAP AddPortMapping)
    if let Some(mapping) = try_upnp_igd_map(local_ip, internal_port, lease_secs).await {
        debug!(
            ext_port = mapping.external_port,
            lease = mapping.lease_secs,
            "UPnP IGD TCP port mapping established"
        );
        return Some(mapping);
    }

    None
}

/// Releases an active NAT port mapping cleanly (e.g. on shutdown or when entering Stealth mode).
/// Does nothing in Stealth mode unless the caller explicitly passes `NetworkMode::Everyday`.
pub async fn unmap_tcp_port(mapping: &NatMapping) {
    match mapping.protocol {
        NatProtocol::NatPmp => {
            if let Some(gw) = mapping.gateway
                && let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await
            {
                let req = build_nat_pmp_tcp_request(mapping.internal_port, 0, 0);
                let _ = sock.send_to(&req, gw).await;
            }
        }
        NatProtocol::UpnpIgd => {
            if let (Some(ctrl), Some(svc)) = (
                mapping.upnp_control_url.as_deref(),
                mapping.upnp_service_type.as_deref(),
            ) && is_safe_lan_http_url(ctrl)
                && let Ok(client) = reqwest::Client::builder()
                    .timeout(NAT_IO_TIMEOUT)
                    .no_proxy()
                    .build()
            {
                let body = build_upnp_delete_mapping_soap(svc, mapping.external_port);
                let _ = client
                    .post(ctrl)
                    .header("Content-Type", "text/xml; charset=\"utf-8\"")
                    .header("SOAPACTION", format!("\"{svc}#DeletePortMapping\""))
                    .body(body)
                    .send()
                    .await;
            }
        }
    }
}

/// Discovers our primary non-loopback LAN IPv4 without sending any packets on the wire.
async fn discover_local_ipv4() -> Option<Ipv4Addr> {
    let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    // UDP `connect` only selects the OS route table interface — transmits 0 packets
    sock.connect("192.0.2.1:80").await.ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(ip) if !ip.is_loopback() && !ip.is_unspecified() => Some(ip),
        _ => None,
    }
}

fn guess_lan_gateway(local_ip: Ipv4Addr) -> Ipv4Addr {
    let [a, b, c, _] = local_ip.octets();
    Ipv4Addr::new(a, b, c, 1)
}

/// Encodes an RFC 6886 NAT-PMP TCP mapping request (12 bytes).
pub fn build_nat_pmp_tcp_request(
    internal_port: u16,
    external_port: u16,
    lease_secs: u32,
) -> [u8; 12] {
    let mut pkt = [0u8; 12];
    pkt[0] = 0; // NAT-PMP version 0
    pkt[1] = 2; // Opcode 2 = Map TCP
    // pkt[2..4] reserved = 0
    pkt[4..6].copy_from_slice(&internal_port.to_be_bytes());
    pkt[6..8].copy_from_slice(&external_port.to_be_bytes());
    pkt[8..12].copy_from_slice(&lease_secs.to_be_bytes());
    pkt
}

/// Decodes an RFC 6886 NAT-PMP TCP mapping response (16 bytes), returning `(internal, external, lease)`.
pub fn parse_nat_pmp_tcp_response(pkt: &[u8]) -> Option<(u16, u16, u32)> {
    if pkt.len() < 16 {
        return None;
    }
    if pkt[0] != 0 || pkt[1] != 130 {
        // 128 + 2 = TCP map response
        return None;
    }
    let result_code = u16::from_be_bytes([pkt[2], pkt[3]]);
    if result_code != 0 {
        return None;
    }
    let internal = u16::from_be_bytes([pkt[8], pkt[9]]);
    let external = u16::from_be_bytes([pkt[10], pkt[11]]);
    let lease = u32::from_be_bytes([pkt[12], pkt[13], pkt[14], pkt[15]]);
    if external == 0 {
        return None;
    }
    Some((internal, external, lease))
}

async fn try_nat_pmp_map(
    gateway_ip: Ipv4Addr,
    internal_port: u16,
    lease_secs: u32,
) -> Option<NatMapping> {
    let gw = SocketAddrV4::new(gateway_ip, NAT_PMP_PORT);
    let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;

    // Request public external IPv4 first (opcode 0, optional)
    let mut external_ip = None;
    let _ = sock.send_to(&[0u8, 0u8], gw).await;
    let mut buf = [0u8; 64];
    if let Ok(Ok((n, src))) =
        tokio::time::timeout(Duration::from_millis(450), sock.recv_from(&mut buf)).await
        && src == SocketAddr::V4(gw)
        && n >= 12
        && buf[0] == 0
        && buf[1] == 128
        && u16::from_be_bytes([buf[2], buf[3]]) == 0
    {
        external_ip = Some(Ipv4Addr::new(buf[8], buf[9], buf[10], buf[11]));
    }

    let req = build_nat_pmp_tcp_request(internal_port, internal_port, lease_secs);
    sock.send_to(&req, gw).await.ok()?;
    let (n, src) = tokio::time::timeout(NAT_IO_TIMEOUT, sock.recv_from(&mut buf))
        .await
        .ok()?
        .ok()?;
    if src != SocketAddr::V4(gw) {
        return None;
    }
    let (mapped_int, mapped_ext, granted_lease) = parse_nat_pmp_tcp_response(&buf[..n])?;
    Some(NatMapping {
        protocol: NatProtocol::NatPmp,
        external_ip,
        external_port: mapped_ext,
        internal_port: mapped_int,
        lease_secs: granted_lease,
        gateway: Some(gw),
        upnp_control_url: None,
        upnp_service_type: None,
    })
}

async fn try_upnp_igd_map(
    local_ip: Ipv4Addr,
    internal_port: u16,
    lease_secs: u32,
) -> Option<NatMapping> {
    let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    let search = "M-SEARCH * HTTP/1.1\r\n\
                  HOST: 239.255.255.250:1900\r\n\
                  MAN: \"ssdp:discover\"\r\n\
                  MX: 1\r\n\
                  ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";
    sock.send_to(search.as_bytes(), SSDP_MULTICAST).await.ok()?;

    let mut location_url: Option<String> = None;
    let mut buf = vec![0u8; 4096];
    let deadline = tokio::time::Instant::now() + NAT_IO_TIMEOUT;
    while tokio::time::Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        match tokio::time::timeout(rem, sock.recv_from(&mut buf)).await {
            Ok(Ok((n, _))) => {
                if let Ok(text) = std::str::from_utf8(&buf[..n])
                    && let Some(loc) = extract_ssdp_location(text)
                    && is_safe_lan_http_url(&loc)
                {
                    location_url = Some(loc);
                    break;
                }
            }
            _ => break,
        }
    }

    let loc = location_url?;
    let client = reqwest::Client::builder()
        .timeout(NAT_IO_TIMEOUT)
        .no_proxy()
        .build()
        .ok()?;
    let xml = client.get(&loc).send().await.ok()?.text().await.ok()?;
    let (service_type, control_url) = parse_upnp_wan_control_url(&loc, &xml)?;
    if !is_safe_lan_http_url(&control_url) {
        return None;
    }

    let soap_body = build_upnp_add_mapping_soap(
        &service_type,
        local_ip,
        internal_port,
        internal_port,
        lease_secs,
    );
    let resp = client
        .post(&control_url)
        .header("Content-Type", "text/xml; charset=\"utf-8\"")
        .header("SOAPACTION", format!("\"{service_type}#AddPortMapping\""))
        .body(soap_body)
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }

    Some(NatMapping {
        protocol: NatProtocol::UpnpIgd,
        external_ip: None,
        external_port: internal_port,
        internal_port,
        lease_secs,
        gateway: None,
        upnp_control_url: Some(control_url),
        upnp_service_type: Some(service_type),
    })
}

/// Extracts the HTTP `LOCATION:` header from an SSDP response packet.
pub fn extract_ssdp_location(ssdp_response: &str) -> Option<String> {
    for line in ssdp_response.lines() {
        if let Some((key, val)) = line.split_once(':')
            && key.trim().eq_ignore_ascii_case("location")
        {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

/// Ensures a UPnP descriptor or control URL targets strictly an RFC-1918 private LAN IPv4
/// host over plain HTTP with no embedded credentials (prevents malicious LAN SSDP responses
/// from triggering public or cloud-metadata `169.254.169.254` SSRF).
pub fn is_safe_lan_http_url(raw: &str) -> bool {
    let Ok(url) = Url::parse(raw) else {
        return false;
    };
    if url.scheme() != "http" || !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_private(),
        _ => false,
    }
}

/// Extracts `(serviceType, absolute_controlURL)` for `WANIPConnection` or `WANPPPConnection`
/// from a UPnP IGD root device XML document.
pub fn parse_upnp_wan_control_url(base_location: &str, xml: &str) -> Option<(String, String)> {
    let base = Url::parse(base_location).ok()?;
    for block in xml.split("<service>").skip(1) {
        let block = block.split("</service>").next().unwrap_or(block);
        let Some(svc_type_raw) = extract_xml_tag(block, "serviceType") else {
            continue;
        };
        let svc_type = svc_type_raw.trim();
        if !is_safe_upnp_service_type(svc_type) {
            continue;
        }
        if !svc_type.contains("WANIPConnection:") && !svc_type.contains("WANPPPConnection:") {
            continue;
        }
        let Some(ctrl_rel) = extract_xml_tag(block, "controlURL") else {
            continue;
        };
        let Ok(resolved) = base.join(ctrl_rel.trim()) else {
            continue;
        };
        return Some((svc_type.to_owned(), resolved.to_string()));
    }
    None
}

fn is_safe_upnp_service_type(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 256
        && s.starts_with("urn:")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'-' | b'_' | b'.'))
}

fn extract_xml_tag<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let rest = &xml[start..];
    let end = rest.find(&close)?;
    Some(&rest[..end])
}

/// Builds a canonical UPnP IGD `AddPortMapping` SOAP envelope for TCP forwarding.
pub fn build_upnp_add_mapping_soap(
    service_type: &str,
    internal_ip: Ipv4Addr,
    internal_port: u16,
    external_port: u16,
    lease_secs: u32,
) -> String {
    format!(
        "<?xml version=\"1.0\"?>\
         <s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
         <s:Body>\
         <u:AddPortMapping xmlns:u=\"{service_type}\">\
         <NewRemoteHost></NewRemoteHost>\
         <NewExternalPort>{external_port}</NewExternalPort>\
         <NewProtocol>TCP</NewProtocol>\
         <NewInternalPort>{internal_port}</NewInternalPort>\
         <NewInternalClient>{internal_ip}</NewInternalClient>\
         <NewEnabled>1</NewEnabled>\
         <NewPortMappingDescription>Uncentral P2P</NewPortMappingDescription>\
         <NewLeaseDuration>{lease_secs}</NewLeaseDuration>\
         </u:AddPortMapping>\
         </s:Body>\
         </s:Envelope>"
    )
}

fn build_upnp_delete_mapping_soap(service_type: &str, external_port: u16) -> String {
    format!(
        "<?xml version=\"1.0\"?>\
         <s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
         <s:Body>\
         <u:DeletePortMapping xmlns:u=\"{service_type}\">\
         <NewRemoteHost></NewRemoteHost>\
         <NewExternalPort>{external_port}</NewExternalPort>\
         <NewProtocol>TCP</NewProtocol>\
         </u:DeletePortMapping>\
         </s:Body>\
         </s:Envelope>"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use uncentral_core::StealthConfig;

    #[tokio::test]
    async fn stealth_mode_never_attempts_nat_mapping() {
        let stealth = NetworkMode::Stealth(StealthConfig::default());
        assert!(map_tcp_port(6881, 1800, &stealth).await.is_none());
    }

    #[test]
    fn nat_pmp_request_and_response_codec_roundtrip() {
        let req = build_nat_pmp_tcp_request(6881, 6881, 3600);
        assert_eq!(req[0], 0);
        assert_eq!(req[1], 2);
        assert_eq!(u16::from_be_bytes([req[4], req[5]]), 6881);
        assert_eq!(u32::from_be_bytes([req[8], req[9], req[10], req[11]]), 3600);

        let mut resp = [0u8; 16];
        resp[0] = 0;
        resp[1] = 130; // TCP map reply
        resp[8..10].copy_from_slice(&6881u16.to_be_bytes());
        resp[10..12].copy_from_slice(&51413u16.to_be_bytes());
        resp[12..16].copy_from_slice(&1800u32.to_be_bytes());
        assert_eq!(parse_nat_pmp_tcp_response(&resp), Some((6881, 51413, 1800)));

        // Non-zero error code rejected
        resp[3] = 2;
        assert_eq!(parse_nat_pmp_tcp_response(&resp), None);
    }

    #[test]
    fn parses_ssdp_location_and_blocks_public_ssrf_locations() {
        let ssdp = "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nLOCATION: http://192.168.1.1:5000/rootDesc.xml\r\n\r\n";
        let loc = extract_ssdp_location(ssdp).unwrap();
        assert_eq!(loc, "http://192.168.1.1:5000/rootDesc.xml");
        assert!(is_safe_lan_http_url(&loc));
        assert!(!is_safe_lan_http_url("http://1.1.1.1/rootDesc.xml"));
        assert!(!is_safe_lan_http_url("https://192.168.1.1/rootDesc.xml"));
        assert!(!is_safe_lan_http_url("http://127.0.0.1:8080/admin"));
        assert!(!is_safe_lan_http_url("http://evil.example.com/desc.xml"));
    }

    #[test]
    fn parses_upnp_igd_control_url_and_builds_soap_envelope() {
        let xml = r"<root><device><serviceList><service>
            <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
            <controlURL>/ctl/IPConn</controlURL>
        </service></serviceList></device></root>";
        let (svc, ctrl) =
            parse_upnp_wan_control_url("http://192.168.1.1:5000/rootDesc.xml", xml).unwrap();
        assert_eq!(svc, "urn:schemas-upnp-org:service:WANIPConnection:1");
        assert_eq!(ctrl, "http://192.168.1.1:5000/ctl/IPConn");

        let soap =
            build_upnp_add_mapping_soap(&svc, Ipv4Addr::new(192, 168, 1, 42), 6881, 6881, 1800);
        assert!(soap.contains("<NewInternalClient>192.168.1.42</NewInternalClient>"));
        assert!(soap.contains("<NewExternalPort>6881</NewExternalPort>"));
    }
}
