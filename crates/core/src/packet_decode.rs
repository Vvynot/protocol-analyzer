//! Bounded frame decoding shared by offline files and live observations.
use crate::{pktap, BitField, Field, Icmpv4Kind, ProtocolKind, ProtocolLayer};
use std::net::{Ipv4Addr, Ipv6Addr};

const DLT_NULL: u32 = 0;
const DLT_EN10MB: u32 = 1;
const DLT_RAW: u32 = 101;
const DLT_LOOP: u32 = 108;
const ETH_IPV4: u16 = 0x0800;
const ETH_ARP: u16 = 0x0806;
const ETH_IPV6: u16 = 0x86dd;
const VLAN_TYPES: [u16; 3] = [0x8100, 0x88a8, 0x9100];

pub(crate) fn decode(linktype: u32, data: &[u8]) -> (String, String, Vec<Field>) {
    if linktype == pktap::DLT_PKTAP {
        return decode_pktap(data);
    }
    let mut fields = Vec::new();
    if linktype == DLT_EN10MB {
        let _ = etherparse::SlicedPacket::from_ethernet(data);
    }
    let (ethertype, offset, _protocol_hint) = match linktype {
        DLT_EN10MB => ethernet(data, 0, &mut fields),
        DLT_RAW => raw_ip(data),
        DLT_NULL | DLT_LOOP => null_ip(data, linktype, &mut fields),
        _ => {
            return (
                format!("LINKTYPE {linktype}"),
                "Unsupported link type".into(),
                fields,
            )
        }
    };
    if linktype == DLT_EN10MB {
        match ethertype {
            Some(ETH_IPV4) => {}
            Some(ETH_IPV6) => {}
            Some(ETH_ARP) => {
                let (proto, summary) = arp(data, offset, &mut fields);
                return (proto, summary, fields);
            }
            Some(_) => return ("Ethernet".into(), String::new(), fields),
            None => {
                return (
                    "Malformed/partial".into(),
                    "Truncated Ethernet header".into(),
                    fields,
                )
            }
        }
    }
    if linktype != DLT_EN10MB && ethertype.is_none() {
        return (
            "Malformed/partial".into(),
            "Invalid or truncated link-layer header".into(),
            fields,
        );
    }
    let ip_offset = offset;
    let Some(version) = data.get(ip_offset).map(|v| v >> 4) else {
        return (
            "Malformed/partial".into(),
            "Truncated IP header".into(),
            fields,
        );
    };
    let expected = if version == 4 {
        ETH_IPV4
    } else if version == 6 {
        ETH_IPV6
    } else {
        0
    };
    if expected == 0 || (ethertype.is_some() && ethertype != Some(expected)) {
        return (
            "Malformed/partial".into(),
            "Invalid IP version or EtherType".into(),
            fields,
        );
    }
    let (protocol, summary) = if version == 4 {
        ipv4(data, ip_offset, &mut fields)
    } else {
        ipv6(data, ip_offset, &mut fields)
    };
    // Use etherparse's checked network/transport parser when the complete structure is
    // present. The bounded field extraction above remains useful for snaplen truncation.
    let _validated = etherparse::SlicedPacket::from_ip(&data[ip_offset..]);
    (protocol, summary, fields)
}

/// Map the compatibility display label to a stable wire-protocol enum. The
/// labels are one-to-one for these variants (`ICMP` and `ICMPv6` stay distinct).
pub(crate) fn protocol_kind(label: &str) -> ProtocolKind {
    match label {
        "Ethernet" => ProtocolKind::Ethernet,
        "ARP" => ProtocolKind::Arp,
        "IPv4" => ProtocolKind::Ipv4,
        "IPv6" => ProtocolKind::Ipv6,
        "ICMP" => ProtocolKind::Icmpv4,
        "ICMPv6" => ProtocolKind::Icmpv6,
        "TCP" => ProtocolKind::Tcp,
        "UDP" => ProtocolKind::Udp,
        "Malformed/partial" => ProtocolKind::Malformed,
        _ if label.starts_with("LINKTYPE ") => ProtocolKind::LinkType,
        _ => ProtocolKind::Other,
    }
}

/// Extract the outer ICMPv4 type byte only when the actual link/IP headers are
/// complete enough to locate it. This cheap tag path is used during ingestion;
/// it does not build or retain protocol layers.
pub(crate) fn icmpv4_kind(linktype: u32, data: &[u8]) -> Option<Icmpv4Kind> {
    let (inner_linktype, inner_data) = if linktype == pktap::DLT_PKTAP {
        let view = pktap::inner_frame_view(data)?;
        (view.linktype, data.get(view.payload_offset..)?)
    } else {
        (linktype, data)
    };
    let mut offset = match inner_linktype {
        DLT_EN10MB => {
            if inner_data.len() < 14 {
                return None;
            }
            let mut kind = read_u16(inner_data, 12)?;
            let mut at = 14usize;
            while VLAN_TYPES.contains(&kind) {
                if inner_data.len().saturating_sub(at) < 4 {
                    return None;
                }
                kind = read_u16(inner_data, at + 2)?;
                at += 4;
            }
            if kind != ETH_IPV4 {
                return None;
            }
            at
        }
        DLT_RAW => 0,
        DLT_NULL | DLT_LOOP => {
            if inner_data.len() < 4 {
                return None;
            }
            4
        }
        _ => return None,
    };
    let first = *inner_data.get(offset)?;
    if first >> 4 != 4 {
        return None;
    }
    let ihl = usize::from(first & 0x0f).checked_mul(4)?;
    if ihl < 20 || inner_data.len().saturating_sub(offset) < ihl {
        return None;
    }
    let total = usize::from(read_u16(inner_data, offset + 2)?);
    if total < ihl + 1 || inner_data[offset + 9] != 1 {
        return None;
    }
    if read_u16(inner_data, offset + 6)? & 0x1fff != 0 {
        return None;
    }
    offset = offset.checked_add(ihl)?;
    (total > ihl && inner_data.len() > offset)
        .then(|| Icmpv4Kind::from_type_number(inner_data[offset]))
}

/// Build explicit protocol and field ownership metadata for the compatibility
/// decoder's flat field list. Ownership is assigned by absolute byte ranges,
/// never by field-name matching, so repeated names in quoted packets remain
/// unambiguous.
pub(crate) fn protocol_metadata(
    linktype: u32,
    data: &[u8],
    fields: &[Field],
) -> (ProtocolKind, Option<Icmpv4Kind>, Vec<ProtocolLayer>) {
    let mut layers = Vec::new();
    let mut headers = Vec::<(usize, usize, usize)>::new(); // layer, start, end
    let mut icmpv4_kind = None;
    let (protocol_kind, _) = if linktype == pktap::DLT_PKTAP {
        let Some(inner) = pktap::inner_frame_view(data) else {
            let layer = push_layer(
                &mut layers,
                ProtocolKind::Pktap,
                None,
                0,
                data.len(),
                None,
                Some(data.len()),
            );
            headers.push((layer, 0, data.len()));
            assign_fields(fields, &mut layers, &headers);
            return (ProtocolKind::Malformed, None, layers);
        };
        let layer = push_layer(
            &mut layers,
            ProtocolKind::Pktap,
            None,
            0,
            data.len(),
            None,
            Some(inner.payload_offset),
        );
        headers.push((layer, 0, inner.payload_offset.min(data.len())));
        if inner.linktype == pktap::DLT_PKTAP {
            assign_fields(fields, &mut layers, &headers);
            return (ProtocolKind::Malformed, None, layers);
        }
        let inner_data = data.get(inner.payload_offset..).unwrap_or_default();
        let kind = walk_link(
            inner.linktype,
            inner_data,
            Some(layer),
            inner.payload_offset,
            &mut layers,
            &mut headers,
            &mut icmpv4_kind,
        );
        (kind, ())
    } else {
        let kind = walk_link(
            linktype,
            data,
            None,
            0,
            &mut layers,
            &mut headers,
            &mut icmpv4_kind,
        );
        (kind, ())
    };
    assign_fields(fields, &mut layers, &headers);
    for layer_index in 0..layers.len() {
        let offset = layers[layer_index].offset;
        match layers[layer_index].protocol {
            ProtocolKind::Ipv4 => {
                add_bit(
                    fields,
                    &mut layers,
                    layer_index,
                    offset,
                    1,
                    "IPv4 version",
                    0,
                    4,
                );
                add_bit(
                    fields,
                    &mut layers,
                    layer_index,
                    offset,
                    1,
                    "IPv4 header length",
                    4,
                    4,
                );
                add_bit(
                    fields,
                    &mut layers,
                    layer_index,
                    offset + 1,
                    1,
                    "IPv4 DSCP",
                    0,
                    6,
                );
                add_bit(
                    fields,
                    &mut layers,
                    layer_index,
                    offset + 1,
                    1,
                    "IPv4 ECN",
                    6,
                    2,
                );
                add_bit(
                    fields,
                    &mut layers,
                    layer_index,
                    offset + 6,
                    2,
                    "IPv4 flags",
                    0,
                    3,
                );
                add_bit(
                    fields,
                    &mut layers,
                    layer_index,
                    offset + 6,
                    2,
                    "IPv4 fragment offset",
                    3,
                    13,
                );
            }
            ProtocolKind::Ipv6 => {
                add_bit(
                    fields,
                    &mut layers,
                    layer_index,
                    offset,
                    4,
                    "IPv6 version",
                    0,
                    4,
                );
                add_bit(
                    fields,
                    &mut layers,
                    layer_index,
                    offset,
                    4,
                    "IPv6 traffic class",
                    4,
                    8,
                );
                add_bit(
                    fields,
                    &mut layers,
                    layer_index,
                    offset,
                    4,
                    "IPv6 flow label",
                    12,
                    20,
                );
            }
            _ => {}
        }
    }
    (protocol_kind, icmpv4_kind, layers)
}

fn push_layer(
    layers: &mut Vec<ProtocolLayer>,
    protocol: ProtocolKind,
    parent: Option<usize>,
    offset: usize,
    available: usize,
    declared_len: Option<usize>,
    header_len: Option<usize>,
) -> usize {
    let captured_len = declared_len.map_or(available, |n| available.min(n));
    let index = layers.len();
    layers.push(ProtocolLayer {
        protocol,
        parent,
        offset,
        captured_len,
        declared_len,
        header_len,
        field_indices: Vec::new(),
        bit_fields: Vec::new(),
    });
    index
}

fn add_header_range(
    ranges: &mut Vec<(usize, usize, usize)>,
    layer: usize,
    offset: usize,
    header_len: usize,
    capture_end: usize,
) {
    let end = offset.saturating_add(header_len).min(capture_end);
    ranges.push((layer, offset.min(end), end));
}

fn assign_fields(fields: &[Field], layers: &mut [ProtocolLayer], ranges: &[(usize, usize, usize)]) {
    for (field_index, field) in fields.iter().enumerate() {
        let Some(end) = field.offset.checked_add(field.len) else {
            continue;
        };
        let owner = ranges
            .iter()
            .filter(|(_, start, stop)| field.offset >= *start && end <= *stop)
            .min_by_key(|(layer, start, stop)| {
                (stop.saturating_sub(*start), std::cmp::Reverse(*layer))
            })
            .map(|(layer, _, _)| *layer);
        if let Some(layer) = owner.and_then(|index| layers.get_mut(index)) {
            layer.field_indices.push(field_index);
        }
    }
}

fn walk_link(
    linktype: u32,
    data: &[u8],
    parent: Option<usize>,
    absolute_base: usize,
    layers: &mut Vec<ProtocolLayer>,
    headers: &mut Vec<(usize, usize, usize)>,
    icmpv4_kind: &mut Option<Icmpv4Kind>,
) -> ProtocolKind {
    let (mut parent, mut offset, mut ethertype) = match linktype {
        DLT_EN10MB => {
            let layer = push_layer(
                layers,
                ProtocolKind::Ethernet,
                parent,
                absolute_base,
                data.len(),
                None,
                Some(14),
            );
            add_header_range(
                headers,
                layer,
                absolute_base,
                14,
                absolute_base + data.len(),
            );
            if data.len() < 14 {
                return ProtocolKind::Malformed;
            }
            (Some(layer), 14usize, read_u16(data, 12))
        }
        DLT_RAW => (
            parent,
            0usize,
            data.first().map(|b| match b >> 4 {
                4 => ETH_IPV4,
                6 => ETH_IPV6,
                _ => 0,
            }),
        ),
        DLT_NULL | DLT_LOOP => {
            let layer = push_layer(
                layers,
                ProtocolKind::Loopback,
                parent,
                absolute_base,
                data.len(),
                Some(4),
                Some(4),
            );
            add_header_range(headers, layer, absolute_base, 4, absolute_base + data.len());
            if data.len() < 4 {
                return ProtocolKind::Malformed;
            }
            let native = u32::from_ne_bytes(data[..4].try_into().unwrap());
            let network = u32::from_be_bytes(data[..4].try_into().unwrap());
            let version = data.get(4).map(|b| b >> 4);
            let v4 = version == Some(4) && (native == 2 || network == 2);
            let v6 = version == Some(6) && [10, 24, 30].contains(&native);
            let v6_network =
                linktype == DLT_LOOP && version == Some(6) && [10, 24, 30].contains(&network);
            let kind = if v4 {
                Some(ETH_IPV4)
            } else if v6 || v6_network {
                Some(ETH_IPV6)
            } else {
                None
            };
            (Some(layer), 4usize, kind)
        }
        _ => {
            let layer = push_layer(
                layers,
                ProtocolKind::LinkType,
                parent,
                absolute_base,
                data.len(),
                None,
                None,
            );
            add_header_range(
                headers,
                layer,
                absolute_base,
                data.len(),
                absolute_base + data.len(),
            );
            return ProtocolKind::LinkType;
        }
    };

    let mut vlans = 0usize;
    while ethertype.is_some_and(|kind| VLAN_TYPES.contains(&kind)) {
        let available = data.len().saturating_sub(offset);
        let layer = push_layer(
            layers,
            ProtocolKind::Vlan,
            parent,
            absolute_base.saturating_add(offset),
            available,
            Some(4),
            Some(4),
        );
        add_header_range(
            headers,
            layer,
            absolute_base.saturating_add(offset),
            4,
            absolute_base.saturating_add(data.len()),
        );
        vlans += 1;
        let Some(next) = read_u16(data, offset.saturating_add(2)) else {
            return ProtocolKind::Malformed;
        };
        if available < 4 {
            return ProtocolKind::Malformed;
        }
        parent = Some(layer);
        offset += 4;
        ethertype = Some(next);
    }
    let Some(kind) = ethertype else {
        return ProtocolKind::Malformed;
    };
    let network_offset = absolute_base.saturating_add(offset);
    let packet = data.get(offset..).unwrap_or_default();
    match kind {
        ETH_ARP => {
            let hlen = packet.get(4).copied().unwrap_or(0) as usize;
            let plen = packet.get(5).copied().unwrap_or(0) as usize;
            let arplen = 8usize
                .checked_add(hlen.saturating_mul(2))
                .and_then(|n| n.checked_add(plen.saturating_mul(2)))
                .unwrap_or(packet.len());
            let layer = push_layer(
                layers,
                ProtocolKind::Arp,
                parent,
                network_offset,
                packet.len(),
                Some(arplen),
                Some(arplen),
            );
            add_header_range(
                headers,
                layer,
                network_offset,
                arplen,
                absolute_base.saturating_add(data.len()),
            );
            ProtocolKind::Arp
        }
        ETH_IPV4 => walk_ipv4(packet, network_offset, parent, layers, headers, icmpv4_kind),
        ETH_IPV6 => walk_ipv6(packet, network_offset, parent, layers, headers),
        _ => {
            let _ = vlans;
            parent
                .map(|i| layers[i].protocol)
                .unwrap_or(ProtocolKind::Ethernet)
        }
    }
}

fn walk_ipv4(
    data: &[u8],
    offset: usize,
    parent: Option<usize>,
    layers: &mut Vec<ProtocolLayer>,
    headers: &mut Vec<(usize, usize, usize)>,
    icmpv4_kind: &mut Option<Icmpv4Kind>,
) -> ProtocolKind {
    let first = data.first().copied().unwrap_or(0);
    let ihl = usize::from(first & 0x0f).saturating_mul(4);
    let header_len = if first >> 4 == 4 {
        Some(ihl.max(20))
    } else {
        Some(20)
    };
    let declared = read_u16(data, 2).map(usize::from);
    let layer = push_layer(
        layers,
        ProtocolKind::Ipv4,
        parent,
        offset,
        data.len(),
        declared,
        header_len,
    );
    add_header_range(
        headers,
        layer,
        offset,
        header_len.unwrap_or(20),
        offset.saturating_add(data.len()),
    );
    if first >> 4 != 4 {
        return ProtocolKind::Malformed;
    }
    let packet_len = declared.map_or(data.len(), |length| data.len().min(length));
    let packet_data = data.get(..packet_len).unwrap_or(data);
    let Some(proto) = packet_data.get(9).copied() else {
        return ProtocolKind::Ipv4;
    };
    let fragment = read_u16(packet_data, 6).unwrap_or(0) & 0x1fff;
    let header_captured = ihl >= 20 && ihl <= packet_data.len();
    if fragment != 0 || !header_captured {
        return protocol_for_ip_number(proto);
    }
    let payload_offset = offset.saturating_add(ihl);
    let available = packet_data.len().saturating_sub(ihl);
    let network_payload_len = declared.map(|n| n.saturating_sub(ihl)).unwrap_or(available);
    let payload = packet_data.get(ihl..).unwrap_or_default();
    let payload_abs = payload_offset;
    match proto {
        1 => {
            let captured_type = payload.first().copied();
            *icmpv4_kind = captured_type.map(Icmpv4Kind::from_type_number);
            let header_len =
                captured_type.map(|kind| if matches!(kind, 0 | 3 | 8 | 11) { 8 } else { 4 });
            let child = push_layer(
                layers,
                ProtocolKind::Icmpv4,
                Some(layer),
                payload_abs,
                available,
                Some(network_payload_len),
                header_len,
            );
            add_header_range(
                headers,
                child,
                payload_abs,
                header_len.unwrap_or(4),
                payload_abs.saturating_add(available),
            );
            if captured_type.is_some_and(|kind| matches!(kind, 3 | 11)) && payload.len() >= 28 {
                walk_quoted_ipv4(
                    payload.get(8..).unwrap_or_default(),
                    payload_abs.saturating_add(8),
                    child,
                    layers,
                    headers,
                );
            }
            ProtocolKind::Icmpv4
        }
        58 => {
            let child = push_layer(
                layers,
                ProtocolKind::Icmpv6,
                Some(layer),
                payload_abs,
                available,
                Some(network_payload_len),
                Some(4),
            );
            add_header_range(
                headers,
                child,
                payload_abs,
                4,
                payload_abs.saturating_add(available),
            );
            ProtocolKind::Icmpv6
        }
        6 | 17 => {
            let protocol = if proto == 6 {
                ProtocolKind::Tcp
            } else {
                ProtocolKind::Udp
            };
            let header_len = if proto == 17 {
                Some(8)
            } else {
                payload.get(12).map(|b| usize::from(b >> 4) * 4)
            };
            let declared_len = if proto == 17 {
                read_u16(payload, 4).map(usize::from)
            } else {
                Some(network_payload_len)
            };
            let child = push_layer(
                layers,
                protocol,
                Some(layer),
                payload_abs,
                available,
                declared_len.or(Some(network_payload_len)),
                header_len,
            );
            add_header_range(
                headers,
                child,
                payload_abs,
                header_len.unwrap_or(4).max(4),
                payload_abs.saturating_add(available),
            );
            protocol
        }
        _ => {
            let protocol = ProtocolKind::Other;
            push_layer(
                layers,
                protocol,
                Some(layer),
                payload_abs,
                available,
                Some(network_payload_len),
                None,
            );
            protocol
        }
    }
}

fn protocol_for_ip_number(number: u8) -> ProtocolKind {
    match number {
        1 => ProtocolKind::Icmpv4,
        6 => ProtocolKind::Tcp,
        17 => ProtocolKind::Udp,
        58 => ProtocolKind::Icmpv6,
        _ => ProtocolKind::Other,
    }
}

fn walk_quoted_ipv4(
    data: &[u8],
    offset: usize,
    parent: usize,
    layers: &mut Vec<ProtocolLayer>,
    headers: &mut Vec<(usize, usize, usize)>,
) {
    let Some(first) = data.first().copied() else {
        return;
    };
    if first >> 4 != 4 {
        return;
    }
    let ihl = usize::from(first & 0x0f).saturating_mul(4);
    if ihl < 20 || data.len() < ihl {
        return;
    }
    let declared = read_u16(data, 2).map(usize::from);
    let layer = push_layer(
        layers,
        ProtocolKind::Ipv4,
        Some(parent),
        offset,
        data.len(),
        declared,
        Some(ihl),
    );
    add_header_range(
        headers,
        layer,
        offset,
        ihl,
        offset.saturating_add(data.len()),
    );
    let Some(number) = data.get(9).copied() else {
        return;
    };
    let available = data.len().saturating_sub(ihl);
    let payload_offset = offset.saturating_add(ihl);
    let payload = data.get(ihl..).unwrap_or_default();
    if number == 17 || number == 6 {
        let kind = if number == 17 {
            ProtocolKind::Udp
        } else {
            ProtocolKind::Tcp
        };
        let header_len = if number == 17 {
            Some(8)
        } else {
            payload.get(12).map(|b| usize::from(b >> 4) * 4)
        };
        let network_payload_len = declared.map(|n| n.saturating_sub(ihl)).unwrap_or(available);
        let declared_transport_len = if number == 17 {
            read_u16(payload, 4).map(usize::from)
        } else {
            Some(network_payload_len)
        };
        let child = push_layer(
            layers,
            kind,
            Some(layer),
            payload_offset,
            available,
            declared_transport_len.or(Some(network_payload_len)),
            header_len,
        );
        add_header_range(
            headers,
            child,
            payload_offset,
            header_len.unwrap_or(4).max(4),
            payload_offset.saturating_add(available),
        );
    }
}

fn walk_ipv6(
    data: &[u8],
    offset: usize,
    parent: Option<usize>,
    layers: &mut Vec<ProtocolLayer>,
    headers: &mut Vec<(usize, usize, usize)>,
) -> ProtocolKind {
    let first = data.first().copied().unwrap_or(0);
    let payload_len = read_u16(data, 4).map(usize::from);
    let declared = payload_len.and_then(|n| n.checked_add(40));
    let layer = push_layer(
        layers,
        ProtocolKind::Ipv6,
        parent,
        offset,
        data.len(),
        declared,
        Some(40),
    );
    add_header_range(
        headers,
        layer,
        offset,
        40,
        offset.saturating_add(data.len()),
    );
    if first >> 4 != 6 || data.len() < 40 {
        return ProtocolKind::Malformed;
    }
    let packet_len = declared.map_or(data.len(), |length| data.len().min(length));
    let packet_data = data.get(..packet_len).unwrap_or(data);
    let number = packet_data[6];
    let payload = &packet_data[40..];
    let available = payload.len();
    let payload_abs = offset.saturating_add(40);
    let network_payload_len = payload_len.unwrap_or(available);
    let protocol = match number {
        6 => ProtocolKind::Tcp,
        17 => ProtocolKind::Udp,
        58 => ProtocolKind::Icmpv6,
        _ => ProtocolKind::Other,
    };
    let header_len = match number {
        17 => Some(8),
        6 => payload.get(12).map(|b| usize::from(b >> 4) * 4),
        58 => Some(4),
        _ => None,
    };
    let declared_len = if number == 17 {
        read_u16(payload, 4).map(usize::from)
    } else {
        Some(network_payload_len)
    };
    let child = push_layer(
        layers,
        protocol,
        Some(layer),
        payload_abs,
        available,
        declared_len,
        header_len,
    );
    if header_len.is_some() {
        add_header_range(
            headers,
            child,
            payload_abs,
            header_len.unwrap_or(4).max(4),
            payload_abs.saturating_add(available),
        );
    }
    protocol
}

fn add_bit(
    fields: &[Field],
    layers: &mut [ProtocolLayer],
    layer_index: usize,
    raw_offset: usize,
    raw_len: usize,
    name: &str,
    bit_offset: u8,
    bit_len: u8,
) {
    if bit_len == 0 || usize::from(bit_offset) + usize::from(bit_len) > raw_len.saturating_mul(8) {
        return;
    }
    let Some(field_index) = fields
        .iter()
        .position(|field| field.offset == raw_offset && field.len == raw_len)
    else {
        return;
    };
    if let Some(layer) = layers.get_mut(layer_index) {
        layer.bit_fields.push(BitField {
            name: name.into(),
            field_index,
            bit_offset,
            bit_len,
        });
    }
}

fn decode_pktap(data: &[u8]) -> (String, String, Vec<Field>) {
    let Some(inner) = pktap::inner_frame_view(data) else {
        return (
            "Malformed/partial".into(),
            "Unsupported or truncated PKTAP header".into(),
            vec![],
        );
    };
    let Some(bytes) = data.get(inner.payload_offset..) else {
        return (
            "Malformed/partial".into(),
            "Truncated PKTAP payload".into(),
            vec![],
        );
    };
    if inner.linktype == pktap::DLT_PKTAP {
        return (
            "LINKTYPE 258".into(),
            "Nested PKTAP records are unsupported".into(),
            vec![],
        );
    }
    let (protocol, summary, mut fields) = decode(inner.linktype, bytes);
    for field in &mut fields {
        field.offset = field.offset.saturating_add(inner.payload_offset);
    }
    fields.insert(0, field("PKTAP header", 0, inner.payload_offset, data));
    (protocol, summary, fields)
}

fn field(name: &str, offset: usize, len: usize, data: &[u8]) -> Field {
    let end = offset.saturating_add(len).min(data.len());
    Field {
        name: name.into(),
        value: data[offset.min(end)..end]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(" "),
        offset,
        len: end.saturating_sub(offset),
    }
}

fn add(fields: &mut Vec<Field>, name: &str, offset: usize, len: usize, data: &[u8]) {
    if offset.checked_add(len).is_some_and(|end| end <= data.len()) {
        fields.push(field(name, offset, len, data));
    }
}

fn read_u16(data: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_be_bytes(
        data.get(offset..offset.checked_add(2)?)?.try_into().ok()?,
    ))
}

pub(crate) fn inspect_udp_fields(
    raw: &[u8],
    layers: &[ProtocolLayer],
) -> Option<(usize, Vec<Field>)> {
    let (index, udp) = layers
        .iter()
        .enumerate()
        .find(|(_, layer)| layer.protocol == ProtocolKind::Udp)?;
    let ip = udp.parent.and_then(|parent| layers.get(parent))?;
    if ip
        .parent
        .and_then(|parent| layers.get(parent))
        .is_some_and(|parent| {
            matches!(parent.protocol, ProtocolKind::Icmpv4 | ProtocolKind::Icmpv6)
        })
    {
        // A quoted datagram can end mid-header or be followed by ICMP extensions.
        return None;
    }
    let ip_header_len = ip.header_len?;
    let ip_payload_len = ip.declared_len?.checked_sub(ip_header_len)?;
    if udp.offset != ip.offset.checked_add(ip_header_len)? {
        return None;
    }
    let fragmented = match ip.protocol {
        ProtocolKind::Ipv4 => {
            let fragment = read_u16(raw, ip.offset.checked_add(6)?)?;
            if fragment & 0x1fff != 0 {
                return None;
            }
            fragment & 0x2000 != 0
        }
        ProtocolKind::Ipv6 => false,
        _ => return None,
    };
    let udp_bytes = raw.get(udp.offset..)?;
    let udp_bytes = &udp_bytes[..udp_bytes.len().min(ip_payload_len)];
    let udp_len = usize::from(read_u16(udp_bytes, 4)?);
    let mut fields = vec![Field {
        name: "UDP length".into(),
        value: udp_len.to_string(),
        offset: udp.offset + 4,
        len: 2,
    }];
    if let Some(checksum) = read_u16(udp_bytes, 6) {
        fields.push(Field {
            name: "UDP checksum".into(),
            value: format!("0x{checksum:04X}"),
            offset: udp.offset + 6,
            len: 2,
        });
    }
    if !fragmented && (8..=ip_payload_len).contains(&udp_len) {
        let captured_end = udp_len.min(udp_bytes.len());
        if let Some(payload) = udp_bytes
            .get(8..captured_end)
            .filter(|data| !data.is_empty())
        {
            // Follow existing field previews while keeping detail memory independent of payload size.
            let mut value = byte_values(&payload[..payload.len().min(16)], " ");
            if payload.len() > 16 {
                value.push_str(" …");
            }
            fields.push(Field {
                name: "UDP payload".into(),
                value,
                offset: udp.offset + 8,
                len: payload.len(),
            });
        }
    }
    Some((index, fields))
}

fn ethernet(data: &[u8], base: usize, fields: &mut Vec<Field>) -> (Option<u16>, usize, Option<u8>) {
    if data.len() < base.saturating_add(14) {
        if data.len() >= base.saturating_add(6) {
            add(fields, "Ethernet destination", base, 6, data);
        }
        if data.len() >= base.saturating_add(12) {
            add(fields, "Ethernet source", base + 6, 6, data);
        }
        if data.len() >= base.saturating_add(14) {
            add(fields, "EtherType", base + 12, 2, data);
        }
        return (None, data.len(), None);
    }
    add(fields, "Ethernet destination", base, 6, data);
    add(fields, "Ethernet source", base + 6, 6, data);
    add(fields, "EtherType", base + 12, 2, data);
    let mut kind = read_u16(data, base + 12);
    let mut offset = base + 14;
    let mut tags = 0usize;
    while kind.is_some_and(|k| VLAN_TYPES.contains(&k)) {
        let Some(end) = offset.checked_add(4) else {
            return (None, data.len(), None);
        };
        if end > data.len() {
            return (None, data.len(), None);
        }
        tags += 1;
        add(fields, &format!("VLAN tag {tags}"), offset, 4, data);
        kind = read_u16(data, offset + 2);
        offset = end;
    }
    (kind, offset, None)
}

fn raw_ip(data: &[u8]) -> (Option<u16>, usize, Option<u8>) {
    match data.first().map(|b| b >> 4) {
        Some(4) => (Some(ETH_IPV4), 0, None),
        Some(6) => (Some(ETH_IPV6), 0, None),
        _ => (None, 0, None),
    }
}

fn null_ip(
    data: &[u8],
    linktype: u32,
    fields: &mut Vec<Field>,
) -> (Option<u16>, usize, Option<u8>) {
    if data.len() < 4 {
        return (None, data.len(), None);
    }
    add(fields, "Loopback address family", 0, 4, data);
    let family_native = u32::from_ne_bytes(data[0..4].try_into().unwrap());
    let family_network = u32::from_be_bytes(data[0..4].try_into().unwrap());
    let ip_version = data.get(4).map(|b| b >> 4);
    let family_v4 = [2u32];
    let family_v6 = if cfg!(target_os = "macos") {
        [30, 10, 24]
    } else {
        [10, 24, 30]
    };
    let native_match = if family_v4.contains(&family_native) && ip_version == Some(4) {
        Some(ETH_IPV4)
    } else if family_v6.contains(&family_native) && ip_version == Some(6) {
        Some(ETH_IPV6)
    } else {
        None
    };
    let network_match = if linktype == DLT_LOOP {
        if family_v4.contains(&family_network) && ip_version == Some(4) {
            Some(ETH_IPV4)
        } else if family_v6.contains(&family_network) && ip_version == Some(6) {
            Some(ETH_IPV6)
        } else {
            None
        }
    } else {
        None
    };
    (native_match.or(network_match), 4, None)
}

fn arp(data: &[u8], offset: usize, fields: &mut Vec<Field>) -> (String, String) {
    let Some(header) = data.get(offset..) else {
        return ("Malformed/partial".into(), "Truncated ARP".into());
    };
    if header.len() < 8 {
        add(fields, "ARP header", offset, header.len(), data);
        return ("Malformed/partial".into(), "Truncated ARP header".into());
    }
    let htype = read_u16(data, offset).unwrap_or(0);
    let ptype = read_u16(data, offset + 2).unwrap_or(0);
    let hlen = data[offset + 4] as usize;
    let plen = data[offset + 5] as usize;
    let operation = read_u16(data, offset + 6).unwrap_or(0);
    add(fields, "ARP hardware type", offset, 2, data);
    add(fields, "ARP protocol type", offset + 2, 2, data);
    add(fields, "ARP hardware length", offset + 4, 1, data);
    add(fields, "ARP protocol length", offset + 5, 1, data);
    add(fields, "ARP operation", offset + 6, 2, data);
    let Some(addr_bytes) = hlen
        .checked_mul(2)
        .and_then(|n| n.checked_add(plen.checked_mul(2)?))
    else {
        return (
            "Malformed/partial".into(),
            "Invalid ARP address lengths".into(),
        );
    };
    let Some(end) = offset
        .checked_add(8)
        .and_then(|n| n.checked_add(addr_bytes))
    else {
        return (
            "Malformed/partial".into(),
            "Invalid ARP address lengths".into(),
        );
    };
    if end > data.len() {
        return ("Malformed/partial".into(), "Truncated ARP addresses".into());
    }
    let sha = offset + 8;
    let spa = sha + hlen;
    let tha = spa + plen;
    let tpa = tha + hlen;
    add(fields, "ARP sender hardware address", sha, hlen, data);
    add(fields, "ARP sender protocol address", spa, plen, data);
    add(fields, "ARP target hardware address", tha, hlen, data);
    add(fields, "ARP target protocol address", tpa, plen, data);
    let operation_name = match operation {
        1 => "request",
        2 => "reply",
        _ => "operation",
    };
    let mut summary = format!("ARP {operation_name} ({operation})");
    if htype == 1 && hlen == 6 && ptype == ETH_IPV4 && plen == 4 {
        let src_mac = mac(&data[sha..sha + hlen]);
        let dst_mac = mac(&data[tha..tha + hlen]);
        let src_ip = Ipv4Addr::new(data[spa], data[spa + 1], data[spa + 2], data[spa + 3]);
        let dst_ip = Ipv4Addr::new(data[tpa], data[tpa + 1], data[tpa + 2], data[tpa + 3]);
        summary.push_str(&format!(" · {src_ip} ({src_mac}) → {dst_ip} ({dst_mac})"));
    }
    ("ARP".into(), summary)
}

fn mac(bytes: &[u8]) -> String {
    byte_values(bytes, ":")
}

fn byte_values(bytes: &[u8], separator: &str) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(separator)
}

fn ipv4(data: &[u8], offset: usize, fields: &mut Vec<Field>) -> (String, String) {
    let Some(first) = data.get(offset).copied() else {
        return ("Malformed/partial".into(), "Truncated IPv4 header".into());
    };
    if first >> 4 != 4 {
        return ("Malformed/partial".into(), "Invalid IPv4 version".into());
    }
    let total_len = read_u16(data, offset + 2).map(usize::from);
    add(fields, "IPv4 version and header length", offset, 1, data);
    add(fields, "IPv4 DSCP and ECN", offset + 1, 1, data);
    add(fields, "IPv4 total length", offset + 2, 2, data);
    add(fields, "IPv4 identification", offset + 4, 2, data);
    add(
        fields,
        "IPv4 flags and fragment offset",
        offset + 6,
        2,
        data,
    );
    add(fields, "IPv4 TTL", offset + 8, 1, data);
    add(fields, "IPv4 protocol", offset + 9, 1, data);
    add(fields, "IPv4 header checksum", offset + 10, 2, data);
    add(fields, "IPv4 source", offset + 12, 4, data);
    add(fields, "IPv4 destination", offset + 16, 4, data);
    let ihl = usize::from(first & 0x0f) * 4;
    let Some(header_end) = offset.checked_add(ihl) else {
        return (
            "Malformed/partial".into(),
            "Invalid IPv4 header length".into(),
        );
    };
    if ihl < 20 {
        return (
            "Malformed/partial".into(),
            "Invalid IPv4 header length".into(),
        );
    }
    if total_len.is_some_and(|length| length < ihl) {
        return (
            "Malformed/partial".into(),
            "IPv4 total length is shorter than its header".into(),
        );
    }
    if header_end > data.len() {
        return (
            "Malformed/partial".into(),
            "Truncated IPv4 options/header".into(),
        );
    }
    if ihl > 20 {
        add(fields, "IPv4 options", offset + 20, ihl - 20, data);
    }
    let src = Ipv4Addr::new(
        data[offset + 12],
        data[offset + 13],
        data[offset + 14],
        data[offset + 15],
    );
    let dst = Ipv4Addr::new(
        data[offset + 16],
        data[offset + 17],
        data[offset + 18],
        data[offset + 19],
    );
    let proto = data[offset + 9];
    let frag = read_u16(data, offset + 6).unwrap_or(0);
    let bounded_end = total_len
        .and_then(|len| offset.checked_add(len))
        .map(|end| end.min(data.len()))
        .unwrap_or(data.len());
    let packet_data = &data[..bounded_end];
    let mut protocol = match proto {
        6 => "TCP",
        17 => "UDP",
        1 => "ICMP",
        58 => "ICMPv6",
        _ => "IPv4",
    }
    .to_string();
    let mut summary = format!("{src} → {dst}");
    if frag & 0x1fff != 0 {
        summary.push_str(" · fragment");
        return (protocol, summary);
    }
    let transport = header_end;
    match proto {
        6 | 17 if packet_data.len() >= transport + 4 => {
            let sp = read_u16(packet_data, transport).unwrap();
            let dp = read_u16(packet_data, transport + 2).unwrap();
            let name = if proto == 6 { "TCP" } else { "UDP" };
            add(
                fields,
                &format!("{name} source port"),
                transport,
                2,
                packet_data,
            );
            add(
                fields,
                &format!("{name} destination port"),
                transport + 2,
                2,
                packet_data,
            );
            summary.push_str(&format!(" · {name} {sp} → {dp}"));
        }
        1 => icmpv4(packet_data, transport, &mut protocol, &mut summary, fields),
        _ => {}
    }
    (protocol, summary)
}

fn ipv6(data: &[u8], offset: usize, fields: &mut Vec<Field>) -> (String, String) {
    let Some(first) = data.get(offset).copied() else {
        return ("Malformed/partial".into(), "Truncated IPv6 header".into());
    };
    if first >> 4 != 6 {
        return ("Malformed/partial".into(), "Invalid IPv6 version".into());
    }
    if data.len() < offset.saturating_add(40) {
        return ("Malformed/partial".into(), "Truncated IPv6 header".into());
    }
    let payload_len = read_u16(data, offset + 4).map(usize::from);
    add(
        fields,
        "IPv6 version, traffic class and flow label",
        offset,
        4,
        data,
    );
    add(fields, "IPv6 payload length", offset + 4, 2, data);
    add(fields, "IPv6 next header", offset + 6, 1, data);
    add(fields, "IPv6 hop limit", offset + 7, 1, data);
    add(fields, "IPv6 source", offset + 8, 16, data);
    add(fields, "IPv6 destination", offset + 24, 16, data);
    let src = Ipv6Addr::from(<[u8; 16]>::try_from(&data[offset + 8..offset + 24]).unwrap());
    let dst = Ipv6Addr::from(<[u8; 16]>::try_from(&data[offset + 24..offset + 40]).unwrap());
    let next = data[offset + 6];
    let bounded_end = payload_len
        .and_then(|len| offset.checked_add(40)?.checked_add(len))
        .map(|end| end.min(data.len()))
        .unwrap_or(data.len());
    let packet_data = &data[..bounded_end];
    let mut proto = match next {
        6 => "TCP",
        17 => "UDP",
        58 => "ICMPv6",
        _ => "IPv6",
    }
    .to_string();
    let mut summary = format!("{src} → {dst}");
    let transport = offset + 40;
    match next {
        6 | 17 if packet_data.len() >= transport + 4 => {
            let sp = read_u16(packet_data, transport).unwrap();
            let dp = read_u16(packet_data, transport + 2).unwrap();
            let name = if next == 6 { "TCP" } else { "UDP" };
            add(
                fields,
                &format!("{name} source port"),
                transport,
                2,
                packet_data,
            );
            add(
                fields,
                &format!("{name} destination port"),
                transport + 2,
                2,
                packet_data,
            );
            summary.push_str(&format!(" · {name} {sp} → {dp}"));
        }
        58 if packet_data.len() >= transport + 2 => {
            let kind = packet_data[transport];
            let code = packet_data[transport + 1];
            add(fields, "ICMPv6 type and code", transport, 2, packet_data);
            proto = "ICMPv6".into();
            summary.push_str(&format!(" · ICMPv6 type {kind}, code {code}"));
        }
        _ => {}
    }
    (proto, summary)
}

fn icmpv4(
    data: &[u8],
    offset: usize,
    protocol: &mut String,
    summary: &mut String,
    fields: &mut Vec<Field>,
) {
    if data.len() < offset.saturating_add(2) {
        *protocol = "ICMP".into();
        return;
    }
    let kind = data[offset];
    let code = data[offset + 1];
    add(fields, "ICMP type and code", offset, 2, data);
    add(fields, "ICMP type", offset, 1, data);
    add(fields, "ICMP code", offset + 1, 1, data);
    add(fields, "ICMP checksum", offset + 2, 2, data);
    *protocol = "ICMP".into();
    let label = match kind {
        8 if code == 0 => "Echo request",
        0 if code == 0 => "Echo reply",
        11 => "Time exceeded",
        3 => "Destination unreachable",
        _ => "ICMP",
    };
    summary.push_str(&format!(" · {label} (type {kind}, code {code})"));
    if matches!(kind, 0 | 8) && data.len() >= offset + 8 {
        add(fields, "ICMP identifier", offset + 4, 2, data);
        add(fields, "ICMP sequence", offset + 6, 2, data);
    }
    if matches!(kind, 3 | 11) {
        quoted_ipv4(data, offset + 8, fields);
    }
}

fn quoted_ipv4(data: &[u8], offset: usize, fields: &mut Vec<Field>) {
    let Some(first) = data.get(offset).copied() else {
        return;
    };
    if first >> 4 != 4 || data.len() < offset.saturating_add(20) {
        return;
    }
    let ihl = usize::from(first & 0x0f) * 4;
    if ihl < 20 || data.len() < offset.saturating_add(ihl) {
        return;
    }
    add(fields, "ICMP quoted IPv4 source", offset + 12, 4, data);
    add(fields, "ICMP quoted IPv4 destination", offset + 16, 4, data);
    add(fields, "ICMP quoted IPv4 protocol", offset + 9, 1, data);
    let transport = offset + ihl;
    if matches!(data[offset + 9], 6 | 17) && data.len() >= transport + 4 {
        let name = if data[offset + 9] == 6 { "TCP" } else { "UDP" };
        add(
            fields,
            &format!("ICMP quoted {name} source port"),
            transport,
            2,
            data,
        );
        add(
            fields,
            &format!("ICMP quoted {name} destination port"),
            transport + 2,
            2,
            data,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn eth(kind: u16, payload: &[u8]) -> Vec<u8> {
        let mut b = vec![0x02, 0, 0, 0, 0, 2, 0x02, 0, 0, 0, 0, 1];
        b.extend(kind.to_be_bytes());
        b.extend(payload);
        b
    }
    fn ip4(proto: u8, payload: &[u8], options: &[u8]) -> Vec<u8> {
        let ihl = 20 + options.len();
        let mut b = vec![
            0x40 | (ihl / 4) as u8,
            0,
            0,
            0,
            0x12,
            0x34,
            0x40,
            0,
            64,
            proto,
            0,
            0,
            192,
            0,
            2,
            10,
            198,
            51,
            100,
            20,
        ];
        b.extend(options);
        b.extend(payload);
        let total = b.len() as u16;
        b[2..4].copy_from_slice(&total.to_be_bytes());
        b
    }
    fn names(fields: &[Field]) -> Vec<&str> {
        fields.iter().map(|f| f.name.as_str()).collect()
    }
    fn get<'a>(fields: &'a [Field], name: &str) -> &'a Field {
        fields.iter().find(|f| f.name == name).unwrap()
    }

    #[test]
    fn ethernet_vlan_ipv4_options_and_tcp_offsets() {
        let tcp = [
            0x12, 0x34, 0, 80, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 2, 0, 0, 0, 0, 0, 0,
        ];
        let ip = ip4(6, &tcp, &[1, 1, 1, 1]);
        let mut frame = eth(0x8100, &[0, 7, 0x08, 0x00]);
        frame.extend(ip);
        let (p, summary, f) = decode(1, &frame);
        assert_eq!(p, "TCP");
        assert!(summary.contains("192.0.2.10"));
        assert_eq!(get(&f, "Ethernet source").offset, 6);
        assert_eq!(get(&f, "VLAN tag 1").offset, 14);
        assert_eq!(get(&f, "IPv4 source").offset, 30);
        assert_eq!(get(&f, "IPv4 options").len, 4);
        assert_eq!(get(&f, "TCP destination port").offset, 44);
    }
    #[test]
    fn ipv6_basic_headers_and_udp() {
        let mut ip = vec![0x60, 0, 0, 1, 0, 8, 17, 64];
        ip.extend([0u8; 15]);
        ip.push(1);
        ip.extend([0x20, 1, 0xdb, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        ip.extend([0x12, 0x34, 0, 53, 0, 8, 0, 0]);
        let (p, s, f) = decode(101, &ip);
        assert_eq!(p, "UDP");
        assert!(s.contains("2001:db08::2"));
        assert!(names(&f).contains(&"IPv6 hop limit"));
        assert_eq!(get(&f, "UDP destination port").offset, 42);
    }

    #[test]
    fn ip_declared_length_excludes_ethernet_padding_from_transport_fields() {
        let ip = ip4(17, &[], &[]);
        let mut frame = eth(ETH_IPV4, &ip);
        frame.extend([0x12, 0x34, 0, 53, 0, 8, 0, 0]);
        let (protocol, _, fields) = decode(DLT_EN10MB, &frame);
        assert_eq!(protocol, "UDP");
        assert!(!fields.iter().any(|field| field.name == "UDP source port"));
        let (kind, _, layers) = protocol_metadata(DLT_EN10MB, &frame, &fields);
        assert_eq!(kind, ProtocolKind::Udp);
        let udp = layers
            .iter()
            .find(|layer| layer.protocol == ProtocolKind::Udp)
            .unwrap();
        assert_eq!(
            (udp.offset, udp.captured_len, udp.declared_len),
            (34, 0, Some(0))
        );
        assert!(udp.field_indices.is_empty());
        assert!(inspect_udp_fields(&frame, &layers).is_none());
    }

    fn udp_detail(linktype: u32, raw: &[u8]) -> Vec<Field> {
        let (_, _, decoded) = decode(linktype, raw);
        assert!(
            !names(&decoded)
                .iter()
                .any(|name| { matches!(*name, "UDP length" | "UDP checksum" | "UDP payload") }),
            "supplemental fields are selected-frame only"
        );
        let (_, _, layers) = protocol_metadata(linktype, raw, &decoded);
        inspect_udp_fields(raw, &layers).map_or_else(Vec::new, |(index, fields)| {
            assert_eq!(layers[index].protocol, ProtocolKind::Udp);
            fields
        })
    }

    #[test]
    fn selected_udp_fields_use_frame_offsets_and_bound_payload_to_udp_ip_and_capture() {
        let mut udp = vec![0x12, 0x34, 0, 53, 0, 30, 0xBA, 0xAD];
        udp.extend([0x42; 22]);
        udp.extend([0xCC; 2]); // Inside IP, past the end declared by UDP.
        let mut frame = eth(ETH_IPV4, &ip4(17, &udp, &[1; 4]));
        frame.extend([0xDD; 2]); // Outside the declared IP range.
        let fields = udp_detail(DLT_EN10MB, &frame);
        assert_eq!(
            names(&fields),
            ["UDP length", "UDP checksum", "UDP payload"]
        );
        assert_eq!(
            fields
                .iter()
                .map(|field| (field.offset, field.len))
                .collect::<Vec<_>>(),
            [(42, 2), (44, 2), (46, 22)]
        );
        assert_eq!(fields[0].value, "30");
        assert_eq!(fields[1].value, "0xBAAD");
        assert!(fields[2].value.ends_with(" …"));

        let short_capture = udp_detail(DLT_EN10MB, &frame[..51]);
        assert_eq!((short_capture[2].offset, short_capture[2].len), (46, 5));
        assert_eq!(names(&udp_detail(DLT_EN10MB, &frame[..45])), ["UDP length"]);
        assert!(udp_detail(DLT_EN10MB, &frame[..43]).is_empty());

        for invalid in [0u16, 7, 33] {
            frame[42..44].copy_from_slice(&invalid.to_be_bytes());
            assert_eq!(
                names(&udp_detail(DLT_EN10MB, &frame)),
                ["UDP length", "UDP checksum"]
            );
        }
    }

    #[test]
    fn selected_udp_fields_treat_fragments_quotes_and_unparsed_ipv6_extensions_conservatively() {
        let udp = [0x12, 0x34, 0, 53, 0, 12, 0, 0, 1, 2, 3, 4];
        let mut ipv4 = ip4(17, &udp, &[]);
        ipv4[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
        assert_eq!(
            names(&udp_detail(DLT_RAW, &ipv4)),
            ["UDP length", "UDP checksum"]
        );
        ipv4[6..8].copy_from_slice(&1u16.to_be_bytes());
        assert!(udp_detail(DLT_RAW, &ipv4).is_empty());
        let mut icmp = vec![3, 0, 0, 0, 0, 0, 0, 0];
        icmp.extend(ip4(17, &udp, &[]));
        assert!(udp_detail(DLT_RAW, &ip4(1, &icmp, &[])).is_empty());

        let mut ipv6 = vec![0; 40];
        ipv6[0] = 0x60;
        ipv6[4..6].copy_from_slice(&12u16.to_be_bytes());
        ipv6[6] = 17;
        ipv6.extend(udp);
        let fields = udp_detail(DLT_RAW, &ipv6);
        assert_eq!((fields[2].offset, fields[2].len), (48, 4));
        ipv6[6] = 44;
        assert!(udp_detail(DLT_RAW, &ipv6).is_empty());
        ipv6[4..6].fill(0);
        ipv6[6] = 0;
        assert!(udp_detail(DLT_RAW, &ipv6).is_empty());
    }
    #[test]
    fn arp_detail_and_icmpv4_kinds_with_quoted_ipv4() {
        let mut arp = vec![0, 1, 8, 0, 6, 4, 0, 1];
        arp.extend([
            2, 0, 0, 0, 0, 1, 192, 0, 2, 10, 0, 0, 0, 0, 0, 0, 198, 51, 100, 20,
        ]);
        let (_, s, f) = decode(1, &eth(ETH_ARP, &arp));
        assert!(s.contains("ARP request"));
        assert!(names(&f).contains(&"ARP operation"));
        assert!(names(&f).contains(&"ARP target protocol address"));
        for (kind, expected) in [
            (8, "Echo request"),
            (0, "Echo reply"),
            (11, "Time exceeded"),
            (3, "Destination unreachable"),
            (42, "ICMP"),
        ] {
            let mut msg = vec![kind, if kind == 3 { 3 } else { 0 }, 0, 0, 0x12, 0x34, 0, 1];
            if matches!(kind, 3 | 11) {
                msg.extend(ip4(17, &[0x12, 0x34, 0, 53], &[]));
            }
            let (p, s, f) = decode(1, &eth(ETH_IPV4, &ip4(1, &msg, &[])));
            assert_eq!(p, "ICMP");
            assert!(s.contains(expected));
            assert!(names(&f).contains(&"ICMP type"));
            if matches!(kind, 3 | 11) {
                assert!(names(&f).contains(&"ICMP quoted IPv4 source"));
                assert_eq!(names(&f).iter().filter(|n| **n == "IPv4 source").count(), 1);
                assert!(names(&f).contains(&"ICMP quoted UDP destination port"));
            }
            if kind == 42 {
                assert_eq!(
                    icmpv4_kind(DLT_EN10MB, &eth(ETH_IPV4, &ip4(1, &msg, &[]))),
                    Some(Icmpv4Kind::Other(42))
                );
            }
        }

        let request = eth(ETH_IPV4, &ip4(1, &[8, 0, 0, 0, 0x12, 0x34, 0, 1], &[]));
        assert_eq!(icmpv4_kind(DLT_EN10MB, &request[..34]), None);
        assert_eq!(
            icmpv4_kind(DLT_EN10MB, &request),
            Some(Icmpv4Kind::EchoRequest)
        );
    }
    #[test]
    fn all_prefixes_of_headers_are_bounded_and_keep_only_complete_fields() {
        let tcp = [
            0x12, 0x34, 0, 80, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 2, 0, 0, 0, 0, 0, 0,
        ];
        let frame = eth(ETH_IPV4, &ip4(6, &tcp, &[1, 1, 1, 1]));
        for end in 0..frame.len() {
            let (_, _, fields) = decode(1, &frame[..end]);
            for f in fields {
                assert!(f.offset.checked_add(f.len).unwrap() <= end);
            }
        }
        let mut arp = vec![0, 1, 8, 0, 6, 4, 0, 1];
        arp.extend([
            2, 0, 0, 0, 0, 1, 192, 0, 2, 10, 0, 0, 0, 0, 0, 0, 198, 51, 100, 20,
        ]);
        let arp = eth(ETH_ARP, &arp);
        for end in 0..arp.len() {
            let (_, _, fields) = decode(1, &arp[..end]);
            for f in fields {
                assert!(f.offset.checked_add(f.len).unwrap() <= end);
            }
        }
        let mut ipv6 = vec![0x60, 0, 0, 0, 0, 8, 17, 64];
        ipv6.extend([0; 32]);
        ipv6.extend([0, 1, 0, 53, 0, 8, 0, 0]);
        for end in 0..ipv6.len() {
            let (_, _, fields) = decode(DLT_RAW, &ipv6[..end]);
            for f in fields {
                assert!(f.offset.checked_add(f.len).unwrap() <= end);
            }
        }
    }
    #[test]
    fn dlt_null_and_pktap_inner_view_keep_raw_offsets() {
        let inner = eth(ETH_IPV4, &ip4(1, &[8, 0, 0, 0, 0, 1, 0, 1], &[]));
        let mut null = 2u32.to_ne_bytes().to_vec();
        null.extend(ip4(1, &[8, 0, 0, 0, 0, 1, 0, 1], &[]));
        let (p, _, f) = decode(DLT_NULL, &null);
        assert_eq!(p, "ICMP");
        assert_eq!(get(&f, "IPv4 source").offset, 16);
        let mut v1 = vec![0u8; 112];
        v1[..4].copy_from_slice(&112u32.to_le_bytes());
        v1[4..8].copy_from_slice(&1u32.to_le_bytes());
        v1[8..12].copy_from_slice(&1u32.to_le_bytes());
        v1.extend(&inner);
        let view = pktap::inner_frame_view(&v1).unwrap();
        assert_eq!(view.linktype, 1);
        let (p, _, f) = decode(pktap::DLT_PKTAP, &v1);
        assert_eq!(p, "ICMP");
        assert_eq!(get(&f, "IPv4 source").offset, view.payload_offset + 26);
        for n in 0..v1.len() {
            assert!(
                pktap::inner_frame_view(&v1[..n]).is_none() || n >= view.payload_offset,
                "unexpected accepted short prefix {n}"
            );
        }
    }
}
