//! Complete, directly observed transport headers for flow and DNS inspection.
use crate::{inspect_frame_layers, ProtocolKind, ProtocolLayer};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum TransportProtocol {
    Tcp,
    Udp,
}

impl TransportProtocol {
    pub fn label(self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct TransportFlowKey {
    pub section: u32,
    pub interface: u32,
    pub protocol: TransportProtocol,
    pub a: SocketAddr,
    pub b: SocketAddr,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportData<'a> {
    Tcp { flags: u8 },
    Udp { payload: &'a [u8] },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObservedTransport<'a> {
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub data: TransportData<'a>,
}

impl ObservedTransport<'_> {
    pub fn flow_key(self, section: u32, interface: u32) -> TransportFlowKey {
        let (a, b) = if self.source <= self.destination {
            (self.source, self.destination)
        } else {
            (self.destination, self.source)
        };
        let protocol = match self.data {
            TransportData::Tcp { .. } => TransportProtocol::Tcp,
            TransportData::Udp { .. } => TransportProtocol::Udp,
        };
        TransportFlowKey {
            section,
            interface,
            protocol,
            a,
            b,
        }
    }
}

fn read_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes([bytes[offset], bytes[offset + 1]])
}

/// Inspect the first network header. Require a complete IP packet and direct,
/// unfragmented TCP or UDP. IPv6 extension headers and jumbograms are outside
/// this evidence path. Capture padding after the declared IP end is ignored.
pub fn inspect_transport(linktype: u32, raw: &[u8]) -> Option<ObservedTransport<'_>> {
    inspect_transport_layers(raw, &inspect_frame_layers(linktype, raw, &[]))
}

/// Reuse layers already obtained with `inspect_frame_layers` for these bytes.
pub fn inspect_transport_layers<'a>(
    raw: &'a [u8],
    layers: &[ProtocolLayer],
) -> Option<ObservedTransport<'a>> {
    let ip = layers
        .iter()
        .find(|layer| matches!(layer.protocol, ProtocolKind::Ipv4 | ProtocolKind::Ipv6))?;
    let bytes = raw.get(ip.offset..)?;
    let (source, destination, protocol, header_len, total_len) =
        if ip.protocol == ProtocolKind::Ipv4 {
            if bytes.len() < 20 || bytes[0] >> 4 != 4 || read_u16(bytes, 6) & 0x3fff != 0 {
                return None;
            }
            let header_len = usize::from(bytes[0] & 15) * 4;
            if header_len < 20 {
                return None;
            }
            (
                IpAddr::from(Ipv4Addr::from(<[u8; 4]>::try_from(&bytes[12..16]).ok()?)),
                IpAddr::from(Ipv4Addr::from(<[u8; 4]>::try_from(&bytes[16..20]).ok()?)),
                bytes[9],
                header_len,
                usize::from(read_u16(bytes, 2)),
            )
        } else {
            if bytes.len() < 40 || bytes[0] >> 4 != 6 {
                return None;
            }
            (
                IpAddr::from(Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[8..24]).ok()?)),
                IpAddr::from(Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[24..40]).ok()?)),
                bytes[6],
                40,
                40 + usize::from(read_u16(bytes, 4)),
            )
        };
    let transport = bytes.get(header_len..total_len)?;
    let data = match protocol {
        6 if transport.len() >= 20 => {
            let header_len = usize::from(transport[12] >> 4) * 4;
            if !(20..=transport.len()).contains(&header_len) {
                return None;
            }
            TransportData::Tcp {
                flags: transport[13],
            }
        }
        17 if transport.len() >= 8 => TransportData::Udp {
            payload: transport.get(8..usize::from(read_u16(transport, 4)))?,
        },
        _ => return None,
    };
    Some(ObservedTransport {
        source: SocketAddr::new(source, read_u16(transport, 0)),
        destination: SocketAddr::new(destination, read_u16(transport, 2)),
        data,
    })
}
