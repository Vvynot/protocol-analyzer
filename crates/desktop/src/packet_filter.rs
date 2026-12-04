//! Typed, read-only packet predicates over decoded capture facts.
use super::{
    cidr_bounds, Address, AddressDirection, AddressMatcher, AppKey, PacketDisplay, Session,
};
use protocol_analyzer_core::{Icmpv4Kind, PacketDirection, ProtocolKind, TransportFlowKey};
use std::{ops::RangeInclusive, sync::Arc};

#[path = "packet_filter/codec.rs"]
pub mod codec;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FilterMode {
    #[default]
    All,
    Any,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FilterRelation {
    #[default]
    Is,
    IsNot,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressKind {
    Ip,
    Mac,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnknownField {
    Protocol,
    Icmpv4,
    Address {
        direction: AddressDirection,
        kind: AddressKind,
    },
    Port(AddressDirection),
    ProcessName,
    ProcessId,
    Direction,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FilterPredicate {
    /// Exact, bidirectional directly observed transport flow.
    TransportFlow(TransportFlowKey),
    /// Exact recorded process attribution, including effective attribution.
    Application(Option<AppKey>),
    Interface {
        section: u32,
        interface: u32,
    },
    LinkType(u32),
    Truncated(bool),
    Protocol(String),
    Icmpv4(Icmpv4Kind),
    Address {
        direction: AddressDirection,
        matcher: AddressMatcher,
    },
    Port {
        direction: AddressDirection,
        range: RangeInclusive<u16>,
    },
    CapturedLength(RangeInclusive<u32>),
    ProcessName(String),
    ProcessId(i32),
    Direction(PacketDirection),
    TextContains(String),
    Unknown(UnknownField),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilterCondition {
    pub relation: FilterRelation,
    pub predicate: FilterPredicate,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PacketFilterSet {
    primary: FilterRows,
    additional: Arc<[FilterRows]>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct FilterRows {
    mode: FilterMode,
    conditions: Arc<[FilterCondition]>,
    ends: Arc<[usize]>,
}

impl PacketFilterSet {
    /// One exact bidirectional connection predicate, with canonical endpoints.
    pub fn for_transport_flow(mut key: TransportFlowKey) -> Self {
        if key.a > key.b {
            std::mem::swap(&mut key.a, &mut key.b);
        }
        Self {
            primary: FilterRows {
                mode: FilterMode::All,
                conditions: vec![FilterCondition {
                    relation: FilterRelation::Is,
                    predicate: FilterPredicate::TransportFlow(key),
                }]
                .into(),
                ends: vec![1].into(),
            },
            additional: Arc::default(),
        }
    }

    /// A positive flow in an AND-only row is necessary for every match.
    /// OR alternatives and negated conditions cannot seed a restricted scan.
    pub(super) fn required_transport_flow(&self) -> Option<&TransportFlowKey> {
        std::iter::once(&self.primary)
            .chain(self.additional.iter())
            .find_map(|rows| {
                if rows.ends.len() != 1 {
                    return None;
                }
                rows.conditions.iter().find_map(|condition| {
                    match (&condition.relation, &condition.predicate) {
                        (FilterRelation::Is, FilterPredicate::TransportFlow(key)) => Some(key),
                        _ => None,
                    }
                })
            })
    }

    pub(super) fn requires_transport_bytes(&self) -> bool {
        std::iter::once(&self.primary)
            .chain(self.additional.iter())
            .any(|rows| {
                rows.conditions.iter().any(|condition| {
                    matches!(condition.predicate, FilterPredicate::TransportFlow(_))
                })
            })
    }

    pub fn new(mode: FilterMode, conditions: Vec<FilterCondition>) -> Result<Self, String> {
        let ends = match mode {
            FilterMode::All if conditions.is_empty() => Vec::new(),
            FilterMode::All => vec![conditions.len()],
            FilterMode::Any => (1..=conditions.len()).collect(),
        };
        Self::from_parts(mode, conditions, ends)
    }

    /// Nonempty rows are OR alternatives. Chips within one row are ANDed.
    pub fn from_rows(rows: Vec<Vec<FilterCondition>>) -> Result<Self, String> {
        let mut conditions = Vec::new();
        let mut ends = Vec::new();
        for row in rows.into_iter().filter(|row| !row.is_empty()) {
            conditions.extend(row);
            ends.push(conditions.len());
        }
        let mode = if ends.len() > 1 {
            FilterMode::Any
        } else {
            FilterMode::All
        };
        Self::from_parts(mode, conditions, ends)
    }

    fn from_parts(
        mode: FilterMode,
        mut conditions: Vec<FilterCondition>,
        ends: Vec<usize>,
    ) -> Result<Self, String> {
        for condition in &mut conditions {
            match &mut condition.predicate {
                FilterPredicate::TransportFlow(key) if key.a > key.b => {
                    std::mem::swap(&mut key.a, &mut key.b);
                }
                FilterPredicate::Port { range, .. } if RangeInclusive::is_empty(range) => {
                    return Err("Port range is reversed".into());
                }
                FilterPredicate::CapturedLength(range) if range.is_empty() => {
                    return Err("Captured length range is reversed".into());
                }
                FilterPredicate::Address {
                    matcher: AddressMatcher::Cidr { network, prefix },
                    ..
                } => {
                    let (low, _) = cidr_bounds(*network, *prefix)
                        .ok_or("CIDR prefix exceeds address width")?;
                    *network = low;
                }
                FilterPredicate::Protocol(label) | FilterPredicate::ProcessName(label)
                    if label.trim().is_empty() =>
                {
                    return Err("Filter value is empty".into());
                }
                FilterPredicate::TextContains(text) => {
                    *text = text.trim().to_lowercase();
                    if text.is_empty() {
                        return Err("Filter text is empty".into());
                    }
                }
                _ => {}
            }
        }
        Ok(Self {
            primary: FilterRows {
                mode,
                conditions: conditions.into(),
                ends: ends.into(),
            },
            additional: Arc::default(),
        })
    }

    pub fn is_empty(&self) -> bool {
        self.primary.conditions.is_empty()
    }

    pub fn mode(&self) -> FilterMode {
        self.primary.mode
    }

    pub fn conditions(&self) -> &[FilterCondition] {
        &self.primary.conditions
    }

    pub fn rows(&self) -> impl ExactSizeIterator<Item = &[FilterCondition]> + '_ {
        self.primary.rows()
    }

    /// Each returned group is an independent intersection of OR rows.
    pub fn groups(&self) -> impl Iterator<Item = Vec<Vec<FilterCondition>>> + '_ {
        std::iter::once(&self.primary)
            .chain(self.additional.iter())
            .map(|group| group.rows().map(|row| row.to_vec()).collect())
    }

    /// Combine independent rule sets without distributing their OR rows.
    pub fn intersect(&self, other: &Self) -> Self {
        if self.is_empty() {
            return other.clone();
        }
        if other.is_empty() || self == other {
            return self.clone();
        }
        let additional = self
            .additional
            .iter()
            .chain(std::iter::once(&other.primary))
            .chain(other.additional.iter())
            .cloned()
            .collect();
        Self {
            primary: self.primary.clone(),
            additional,
        }
    }

    pub(super) fn matches(&self, session: &Session, id: usize, text: &mut TextMatchMemo) -> bool {
        if self.is_empty() {
            return true;
        }
        let mut matches = |condition: &FilterCondition| {
            condition.predicate.evaluate(session, id, text)
                == Some(condition.relation == FilterRelation::Is)
        };
        std::iter::once(&self.primary)
            .chain(self.additional.iter())
            .all(|rows| rows.rows().any(|row| row.iter().all(&mut matches)))
    }
}

impl FilterRows {
    fn rows(&self) -> impl ExactSizeIterator<Item = &[FilterCondition]> + '_ {
        self.ends.iter().enumerate().map(|(index, &end)| {
            let start = if index == 0 { 0 } else { self.ends[index - 1] };
            &self.conditions[start..end]
        })
    }
}

fn by_endpoint(
    direction: AddressDirection,
    mut side: impl FnMut(AddressDirection) -> Option<bool>,
) -> Option<bool> {
    match direction {
        AddressDirection::Source | AddressDirection::Destination => side(direction),
        AddressDirection::Either => match (
            side(AddressDirection::Source),
            side(AddressDirection::Destination),
        ) {
            (Some(true), _) | (_, Some(true)) => Some(true),
            (Some(false), Some(false)) => Some(false),
            _ => None,
        },
    }
}

fn address_fact(
    session: &Session,
    packet: &PacketDisplay,
    direction: AddressDirection,
    kind: AddressKind,
    mut matches: impl FnMut(&Address) -> bool,
) -> Option<bool> {
    by_endpoint(direction, |side| {
        let side = packet.endpoints.side(side);
        let mut known = false;
        for id in side.ids() {
            let address = &session.endpoint_addresses[id];
            if matches!(
                (kind, address),
                (AddressKind::Ip, Address::Ip(_)) | (AddressKind::Mac, Address::Mac(_))
            ) {
                known = true;
                if matches(address) {
                    return Some(true);
                }
            }
        }
        known.then_some(false)
    })
}

fn port_fact(
    packet: &PacketDisplay,
    direction: AddressDirection,
    matches: impl Fn(u16) -> bool,
) -> Option<bool> {
    by_endpoint(direction, |side| packet.ports.get(side).map(&matches))
}

fn recognized_protocol(session: &Session, id: usize) -> bool {
    session.metadata.get(id).is_some_and(|metadata| {
        !matches!(
            metadata.protocol_kind,
            ProtocolKind::Malformed | ProtocolKind::LinkType
        )
    })
}

impl FilterPredicate {
    fn evaluate(&self, session: &Session, id: usize, text: &mut TextMatchMemo) -> Option<bool> {
        let packet = session.packets.get(id)?;
        match self {
            Self::TransportFlow(key) => session.matches_transport_flow(id, key),
            Self::Application(expected) => {
                let attribution = session.attribution_ref(id);
                let identity = attribution.and_then(|a| match expected {
                    Some(key) if key.effective => a.effective_process.as_ref(),
                    _ => a.process.as_ref(),
                });
                Some(match (expected, identity) {
                    (None, None) => true,
                    (Some(key), Some(process)) => {
                        key.pid == process.pid && key.name == process.name
                    }
                    _ => false,
                })
            }
            Self::Interface { section, interface } => session
                .packet_interface(id)
                .map(|found| packet.section == *section && found == *interface),
            Self::LinkType(expected) => session.packet_linktype(id).map(|found| found == *expected),
            Self::Truncated(expected) => session
                .captured_len(id)
                .map(|captured| (captured < packet.original_len as usize) == *expected),
            Self::Protocol(label) => {
                recognized_protocol(session, id).then(|| &packet.protocol == label)
            }
            Self::Icmpv4(kind) => session.packet_icmpv4_kind(id).map(|found| found == *kind),
            Self::Address { direction, matcher } => match matcher {
                AddressMatcher::Exact(expected) => {
                    let kind = if matches!(expected, Address::Ip(_)) {
                        AddressKind::Ip
                    } else {
                        AddressKind::Mac
                    };
                    address_fact(session, packet, *direction, kind, |value| value == expected)
                }
                AddressMatcher::Cidr { network, prefix } => {
                    let (low, high) = cidr_bounds(*network, *prefix)?;
                    let (low, high) = (Address::Ip(low), Address::Ip(high));
                    address_fact(session, packet, *direction, AddressKind::Ip, |value| {
                        &low <= value && value <= &high
                    })
                }
            },
            Self::Port { direction, range } => {
                port_fact(packet, *direction, |port| range.contains(&port))
            }
            Self::CapturedLength(range) => session
                .captured_len(id)
                .and_then(|len| u32::try_from(len).ok())
                .map(|len| range.contains(&len)),
            Self::ProcessName(expected) => session
                .attribution_ref(id)?
                .process
                .as_ref()?
                .name
                .as_ref()
                .map(|name| name == expected),
            Self::ProcessId(expected) => session
                .attribution_ref(id)?
                .process
                .as_ref()?
                .pid
                .map(|pid| pid == *expected),
            Self::Direction(expected) => session
                .packet_direction(id)
                .map(|direction| direction == *expected),
            Self::TextContains(query) => Some(text.matches(packet, query)),
            Self::Unknown(field) => Some(match field {
                UnknownField::Protocol => !recognized_protocol(session, id),
                UnknownField::Icmpv4 => session.packet_icmpv4_kind(id).is_none(),
                UnknownField::Address { direction, kind } => by_endpoint(*direction, |side| {
                    Some(address_fact(session, packet, side, *kind, |_| true).is_none())
                })
                .unwrap_or(false),
                UnknownField::Port(direction) => {
                    by_endpoint(*direction, |side| Some(packet.ports.get(side).is_none()))
                        .unwrap_or(false)
                }
                UnknownField::ProcessName => session
                    .attribution_ref(id)
                    .and_then(|attr| attr.process.as_ref())
                    .and_then(|process| process.name.as_ref())
                    .is_none(),
                UnknownField::ProcessId => session
                    .attribution_ref(id)
                    .and_then(|attr| attr.process.as_ref())
                    .and_then(|process| process.pid)
                    .is_none(),
                UnknownField::Direction => session.packet_direction(id).is_none(),
            }),
        }
    }
}

// All addresses in the memo are borrowed from the same immutable session and
// query for the duration of one scan slice. Nothing points into a raw frame.
pub(super) struct TextMatchMemo {
    scratch: String,
    slots: [Option<(usize, usize, usize, bool)>; 256],
}
impl Default for TextMatchMemo {
    fn default() -> Self {
        Self {
            scratch: String::new(),
            slots: [None; 256],
        }
    }
}
impl TextMatchMemo {
    pub(super) fn matches(&mut self, packet: &super::Packet, query: &str) -> bool {
        if query.is_empty() {
            return true;
        }
        let display = Arc::as_ptr(&packet.display) as usize;
        let needle = query.as_ptr() as usize;
        let len = query.len();
        let slot = &mut self.slots[((display >> 4) ^ (needle >> 3)) % 256];
        if let Some((known_display, known_needle, known_len, matches)) = *slot {
            if (known_display, known_needle, known_len) == (display, needle, len) {
                return matches;
            }
        }
        let matches = packet.matches_text(query, &mut self.scratch);
        *slot = Some((display, needle, len, matches));
        matches
    }
}

#[cfg(test)]
mod tests {
    use super::super::{
        sample,
        session_worker::{FrameQuery, PageScope, ProtocolQuery},
        RAW_MEMORY_LIMIT,
    };
    use super::*;
    use protocol_analyzer_core::{
        pktap::{ProcessAttribution, ProcessIdentity},
        Observation, ObservedFrame, SourceMetadata,
    };

    fn set(
        mode: FilterMode,
        predicates: Vec<(FilterRelation, FilterPredicate)>,
    ) -> PacketFilterSet {
        PacketFilterSet::new(
            mode,
            predicates
                .into_iter()
                .map(|(relation, predicate)| FilterCondition {
                    relation,
                    predicate,
                })
                .collect(),
        )
        .unwrap()
    }

    fn frame(data: Vec<u8>, tick: Option<u64>) -> ObservedFrame {
        ObservedFrame {
            observation: Observation {
                timestamp_ticks: tick,
                ticks_per_second: Some(1),
                timestamp_offset_seconds: Some(0),
                interface_id: 0,
                section: 0,
                linktype: 1,
                original_len: data.len() as u32,
                data,
            },
            attribution: None,
            direction: None,
        }
    }

    fn session() -> Session {
        Session::new_live(SourceMetadata {
            backend: "typed packet filter proof".into(),
            interface: None,
            clock: None,
        })
        .unwrap()
    }

    fn relevant_frames() -> Vec<ObservedFrame> {
        let mut udp = sample().raw(0).unwrap();
        udp[26..30].copy_from_slice(&[10, 99, 1, 2]);
        let mut tcp = udp.clone();
        tcp[26..30].copy_from_slice(&[198, 51, 100, 8]);
        tcp[30..34].copy_from_slice(&[10, 99, 2, 3]);
        tcp[23] = 6;
        tcp[34..36].copy_from_slice(&443u16.to_be_bytes());
        tcp[36..38].copy_from_slice(&49152u16.to_be_bytes());
        let mut truncated = udp.clone();
        truncated.truncate(34);
        let mut v6 = vec![0; 48];
        v6[0] = 0x60;
        v6[5] = 8;
        v6[6] = 17;
        v6[8..24].copy_from_slice(
            &"::ffff:10.99.1.2"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        );
        v6[24..40].copy_from_slice(
            &"2001:db8::1"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        );
        v6[42..44].copy_from_slice(&u16::MAX.to_be_bytes());
        v6[45] = 8;

        let mut frames = vec![
            frame(udp.clone(), Some(100)),
            frame(tcp, Some(101)),
            frame(v6, Some(102)),
            frame(truncated, Some(103)),
            frame(vec![0; 10], Some(104)),
            frame(udp.clone(), None),
            frame(udp, Some(105)),
        ];
        frames[0].attribution = Some(ProcessAttribution {
            process: Some(ProcessIdentity {
                name: Some("Alpha".into()),
                pid: Some(71),
            }),
            effective_process: Some(ProcessIdentity {
                name: Some("beta".into()),
                pid: Some(72),
            }),
        });
        frames[0].direction = Some(PacketDirection::Inbound);
        frames[1].attribution = Some(ProcessAttribution {
            process: Some(ProcessIdentity {
                name: Some("beta".into()),
                pid: Some(72),
            }),
            effective_process: None,
        });
        frames[1].direction = Some(PacketDirection::Outbound);
        frames[2].observation.linktype = 101;
        frames[3].observation.original_len = 42;
        frames[4].observation.linktype = 147;
        frames[6].observation.section = 1;
        frames
    }

    #[test]
    fn transport_flow_is_bidirectional_exact_and_preserves_frame_identity() {
        let forward = sample().raw(0).unwrap();
        let mut reverse = forward.clone();
        reverse[26..30].copy_from_slice(&forward[30..34]);
        reverse[30..34].copy_from_slice(&forward[26..30]);
        reverse[34..36].copy_from_slice(&forward[36..38]);
        reverse[36..38].copy_from_slice(&forward[34..36]);
        let mut peer = forward.clone();
        peer[36..38].copy_from_slice(&54u16.to_be_bytes());
        let mut tcp = forward.clone();
        tcp.resize(54, 0);
        tcp[16..18].copy_from_slice(&40u16.to_be_bytes());
        tcp[23] = 6;
        tcp[46] = 0x50;
        let mut truncated = forward.clone();
        truncated.truncate(38);
        let mut frames = vec![
            frame(forward.clone(), Some(100)),
            frame(reverse.clone(), Some(101)),
            frame(forward.clone(), Some(102)),
            frame(peer, Some(103)),
            frame(forward.clone(), Some(104)),
            frame(forward.clone(), Some(105)),
            frame(tcp, Some(106)),
            frame(truncated, Some(107)),
        ];
        frames[4].observation.interface_id = 1;
        frames[5].observation.section = 1;
        frames[7].observation.original_len = forward.len() as u32;
        let transport = protocol_analyzer_core::inspect_transport(1, &forward).unwrap();
        let key = transport.flow_key(0, 0);
        let mut reversed_key = key;
        std::mem::swap(&mut reversed_key.a, &mut reversed_key.b);
        let filter = PacketFilterSet::for_transport_flow(reversed_key);
        assert_eq!(filter, PacketFilterSet::for_transport_flow(key));
        assert!(filter.requires_transport_bytes());
        let mut session = session();
        session.append_live_evidenced(frames).unwrap();
        let query = FrameQuery {
            section: 0,
            scope: PageScope::Overall,
            protocol: ProtocolQuery::All,
            filter: filter.clone(),
            text: String::new(),
        };
        session.with_frame_range(&query, -1.0, 20.0, |range| {
            assert_eq!(range.ids().collect::<Vec<_>>(), [0, 1, 2]);
        });
        assert_eq!(session.raw(0).unwrap(), forward);
        assert_eq!(session.raw(1).unwrap(), reverse);
        assert_eq!(session.raw(2).unwrap(), session.raw(0).unwrap());
        assert_ne!(
            session.packet_timestamp_ns(0),
            session.packet_timestamp_ns(2)
        );
        session.set_custom_track(42, filter);
        while !session
            .prepare_custom_tracks(std::time::Instant::now() + std::time::Duration::from_millis(10))
        {
        }
        let custom = FrameQuery {
            scope: PageScope::Custom(42),
            filter: PacketFilterSet::default(),
            ..query
        };
        session.with_frame_range(&custom, -1.0, 20.0, |range| {
            assert_eq!(range.ids().collect::<Vec<_>>(), [0, 1, 2]);
        });
    }

    #[test]
    fn recorded_application_interface_linktype_and_truncation_are_exact() {
        use FilterPredicate::{Application, Interface, LinkType, Truncated};
        let mut session = session();
        session.append_live_evidenced(relevant_frames()).unwrap();
        let mut memo = TextMatchMemo::default();
        let mut evaluate =
            |predicate: FilterPredicate, id| predicate.evaluate(&session, id, &mut memo);
        let effective = Application(Some(AppKey {
            effective: true,
            pid: Some(72),
            name: Some("beta".into()),
        }));
        assert_eq!(evaluate(effective.clone(), 0), Some(true));
        assert_eq!(evaluate(effective, 1), Some(false));
        assert_eq!(evaluate(Application(None), 4), Some(true));
        assert_eq!(
            evaluate(
                Interface {
                    section: 0,
                    interface: 0
                },
                6
            ),
            Some(false)
        );
        assert_eq!(evaluate(LinkType(101), 2), Some(true));
        assert_eq!(evaluate(Truncated(true), 3), Some(true));
        assert_eq!(evaluate(Truncated(true), 0), Some(false));
    }

    #[test]
    fn typed_conditions_use_wire_facts_with_distinct_unknown_and_negation() {
        use FilterPredicate::*;
        use FilterRelation::*;
        let mut session = session();
        session.append_live_evidenced(relevant_frames()).unwrap();
        let query = |filter| FrameQuery {
            section: 0,
            scope: PageScope::Overall,
            protocol: ProtocolQuery::All,
            filter,
            text: String::new(),
        };
        let ids = |conditions| {
            session.with_frame_range(&query(conditions), -1.0, 10.0, |range| {
                range.ids().collect::<Vec<_>>()
            })
        };
        let only = |relation, predicate| ids(set(FilterMode::All, vec![(relation, predicate)]));
        let address = |direction| Address {
            direction,
            matcher: "10.99".parse().unwrap(),
        };
        let port = |direction, range| Port { direction, range };

        assert_eq!(only(Is, address(AddressDirection::Source)), vec![0, 3]);
        assert_eq!(only(Is, address(AddressDirection::Destination)), vec![1]);
        assert_eq!(only(Is, address(AddressDirection::Either)), vec![0, 1, 3]);
        assert_eq!(only(IsNot, address(AddressDirection::Either)), vec![2]);
        assert_eq!(
            only(
                Is,
                Unknown(UnknownField::Address {
                    direction: AddressDirection::Source,
                    kind: AddressKind::Ip
                })
            ),
            vec![4]
        );
        assert_eq!(
            only(
                Is,
                Address {
                    direction: AddressDirection::Destination,
                    matcher: "ff:ff:ff:ff:ff:ff".parse().unwrap()
                }
            ),
            vec![0, 1, 3]
        );
        assert_eq!(only(Is, port(AddressDirection::Either, 50..=55)), vec![0]);
        assert_eq!(
            only(IsNot, port(AddressDirection::Either, 50..=55)),
            vec![1, 2]
        );
        assert_eq!(only(Is, port(AddressDirection::Source, 0..=0)), vec![2]);
        assert_eq!(
            only(Is, port(AddressDirection::Destination, 65535..=65535)),
            vec![2]
        );
        assert_eq!(
            only(Is, Unknown(UnknownField::Port(AddressDirection::Either))),
            vec![3, 4]
        );
        assert_eq!(only(Is, CapturedLength(33..=34)), vec![3]);
        assert_eq!(only(Is, ProcessName("beta".into())), vec![1]);
        assert_eq!(only(IsNot, ProcessId(71)), vec![1]);
        assert_eq!(only(Is, Unknown(UnknownField::ProcessId)), vec![2, 3, 4]);
        assert_eq!(only(Is, Direction(PacketDirection::Inbound)), vec![0]);
        assert_eq!(only(IsNot, Direction(PacketDirection::Inbound)), vec![1]);
        assert_eq!(only(IsNot, Protocol("UDP".into())), vec![1]);
        assert_eq!(only(Is, Unknown(UnknownField::Protocol)), vec![4]);
        assert_eq!(
            ids(set(
                FilterMode::Any,
                vec![
                    (Is, TextContains("  UDP  ".into())),
                    (Is, ProcessName("beta".into()))
                ]
            )),
            vec![0, 1, 2, 3]
        );
        assert_eq!(
            ids(set(
                FilterMode::All,
                vec![
                    (Is, Protocol("UDP".into())),
                    (IsNot, TextContains("4000".into())),
                    (Is, port(AddressDirection::Destination, 53..=53))
                ]
            )),
            vec![0]
        );

        let mut scoped = query(set(FilterMode::Any, vec![(Is, CapturedLength(0..=100))]));
        scoped.scope =
            PageScope::Address("10.99.2.3".parse().unwrap(), AddressDirection::Destination);
        scoped.protocol = ProtocolQuery::Exact("TCP");
        session.with_frame_range(&scoped, 0.0, 2.0, |range| {
            assert_eq!(range.latest(5), vec![1]);
            assert_eq!(range.step(0.0, None, true, |_| true), Some((1.0, 1)));
        });
    }

    #[test]
    fn typed_mac_source_and_destination_filters_use_separate_wire_endpoints() {
        use AddressDirection::{Destination, Source};
        use FilterPredicate::Address;
        use FilterRelation::Is;

        let mut source_match = relevant_frames()[0].clone();
        source_match.observation.data[0..6].copy_from_slice(&[2, 0, 0, 0, 0, 2]);
        source_match.observation.data[6..12].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
        source_match.observation.timestamp_ticks = Some(100);
        let mut destination_match = source_match.clone();
        destination_match.observation.data[0..6].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
        destination_match.observation.data[6..12].copy_from_slice(&[2, 0, 0, 0, 0, 3]);
        destination_match.observation.timestamp_ticks = Some(101);

        let mut session = session();
        session
            .append_live_evidenced(vec![source_match, destination_match])
            .unwrap();
        let run = |direction| {
            let filter = set(
                FilterMode::All,
                vec![(
                    Is,
                    Address {
                        direction,
                        matcher: "02:00:00:00:00:01".parse().unwrap(),
                    },
                )],
            );
            let query = FrameQuery {
                section: 0,
                scope: PageScope::Overall,
                protocol: ProtocolQuery::All,
                filter,
                text: String::new(),
            };
            session.with_frame_range(&query, -1.0, 10.0, |range| range.ids().collect::<Vec<_>>())
        };
        assert_eq!(run(Source), [0]);
        assert_eq!(run(Destination), [1]);
    }

    #[test]
    fn grouped_rows_require_both_endpoints_deduplicate_and_keep_unknown_distinct() {
        let mut session = session();
        let mut both = relevant_frames()[0].clone();
        both.observation.data[30..34].copy_from_slice(&[203, 0, 113, 8]);
        let mut only_source = both.clone();
        only_source.observation.data[30..34].copy_from_slice(&[203, 0, 113, 9]);
        let mut only_destination = both.clone();
        only_destination.observation.data[26..30].copy_from_slice(&[10, 100, 1, 2]);
        let mut unknown = relevant_frames()[4].clone();
        for (offset, frame) in [
            &mut both,
            &mut only_source,
            &mut only_destination,
            &mut unknown,
        ]
        .into_iter()
        .enumerate()
        {
            frame.observation.timestamp_ticks = Some(100 + offset as u64);
        }
        session
            .append_live_evidenced(vec![both, only_source, only_destination, unknown])
            .unwrap();
        let address = |direction, input: &str| FilterPredicate::Address {
            direction,
            matcher: input.parse().unwrap(),
        };
        let chip = |predicate| FilterCondition {
            relation: FilterRelation::Is,
            predicate,
        };
        let source = address(AddressDirection::Source, "10.99.1.2");
        let destination = address(AddressDirection::Destination, "203.0.113.8");
        let query = |filter| FrameQuery {
            section: 0,
            scope: PageScope::Overall,
            protocol: ProtocolQuery::All,
            filter,
            text: String::new(),
        };
        let ids = |filter| {
            session.with_frame_range(&query(filter), 0.0, 5.0, |range| {
                range.ids().collect::<Vec<_>>()
            })
        };
        let row = vec![chip(source.clone()), chip(destination.clone())];
        let overlap = vec![
            chip(source.clone()),
            chip(destination),
            chip(FilterPredicate::Protocol("UDP".into())),
        ];
        let grouped = PacketFilterSet::from_rows(vec![row, Vec::new(), overlap]).unwrap();
        assert_eq!(
            grouped.rows().map(|row| row.len()).collect::<Vec<_>>(),
            [2, 3]
        );
        assert_eq!(ids(grouped.clone()), [0]);
        let unknown = chip(FilterPredicate::Unknown(UnknownField::Address {
            direction: AddressDirection::Source,
            kind: AddressKind::Ip,
        }));
        let inverted = FilterCondition {
            relation: FilterRelation::IsNot,
            predicate: source,
        };
        assert_eq!(
            ids(PacketFilterSet::from_rows(vec![vec![inverted.clone()]]).unwrap()),
            [2]
        );
        let right = PacketFilterSet::from_rows(vec![vec![inverted], vec![unknown]]).unwrap();
        assert_eq!(ids(right.clone()), [2, 3]);
        assert!(ids(grouped.intersect(&right)).is_empty());
    }

    #[test]
    fn right_filter_and_custom_track_share_grouped_directional_rules() {
        use std::time::{Duration, Instant};
        use AddressDirection::{Destination, Source};
        use FilterPredicate::{Address, Port, Protocol};
        use FilterRelation::{Is, IsNot};

        let mut session = session();
        let udp = sample().raw(0).unwrap();
        let a = [192, 0, 2, 2];
        let b = [198, 51, 100, 2];
        let c = [203, 0, 113, 8];
        let frames = [
            (a, b, Some(443u16)),
            (b, c, Some(53)),
            (c, b, Some(53)),
            (b, a, Some(53)),
            (b, c, Some(443)),
            (b, c, None),
        ];
        session
            .append_live_evidenced(
                frames
                    .into_iter()
                    .enumerate()
                    .map(|(id, (src, dst, port))| {
                        let mut data = udp.clone();
                        data[26..30].copy_from_slice(&src);
                        data[30..34].copy_from_slice(&dst);
                        if let Some(port) = port {
                            data[36..38].copy_from_slice(&port.to_be_bytes());
                        } else {
                            data.truncate(34);
                        }
                        frame(data, Some(100 + id as u64))
                    })
                    .collect(),
            )
            .unwrap();

        let chip = |relation, predicate| FilterCondition {
            relation,
            predicate,
        };
        let address = |direction, input: &str| {
            chip(
                Is,
                Address {
                    direction,
                    matcher: input.parse().unwrap(),
                },
            )
        };
        let rules = PacketFilterSet::from_rows(vec![
            vec![address(Source, "192.0.2.2")],
            vec![
                address(Source, "198.51.100.2"),
                address(Destination, "203.0.113.8"),
                chip(Is, Protocol("UDP".into())),
                chip(
                    IsNot,
                    Port {
                        direction: Destination,
                        range: 443..=443,
                    },
                ),
            ],
        ])
        .unwrap();
        session.set_custom_track(17, rules.clone());
        assert!(session.prepare_custom_tracks(Instant::now() + Duration::from_secs(1)));

        let ids = |scope, filter| {
            let query = FrameQuery {
                section: 0,
                scope,
                protocol: ProtocolQuery::All,
                filter,
                text: String::new(),
            };
            session.with_frame_range(&query, -1.0, 10.0, |range| range.ids().collect::<Vec<_>>())
        };
        assert_eq!(ids(PageScope::Overall, rules), [0, 1]);
        assert_eq!(
            ids(PageScope::Custom(17), PacketFilterSet::default()),
            [0, 1]
        );
        let right =
            PacketFilterSet::from_rows(vec![vec![address(Destination, "203.0.113.8")]]).unwrap();
        assert_eq!(ids(PageScope::Custom(17), right), [1]);
    }

    #[test]
    fn custom_tracks_keep_independent_slices_and_live_late_matches() {
        use std::time::Instant;
        let mut session = session();
        let frames = relevant_frames();
        let make = |packet: usize, time| {
            let mut frame = frames[packet].clone();
            frame.observation.timestamp_ticks = time;
            frame
        };
        session
            .append_live_evidenced(
                (0..2500)
                    .map(|id| make(id % 2, Some(100 + id as u64)))
                    .collect(),
            )
            .unwrap();
        let named = |protocol: &str| {
            set(
                FilterMode::All,
                vec![(
                    FilterRelation::Is,
                    FilterPredicate::Protocol(protocol.into()),
                )],
            )
        };
        session.set_custom_track(1, named("UDP"));
        session.set_custom_track(2, named("TCP"));
        session.set_custom_track(
            3,
            PacketFilterSet::from_rows(vec![
                vec![FilterCondition {
                    relation: FilterRelation::Is,
                    predicate: FilterPredicate::Protocol("UDP".into()),
                }],
                vec![FilterCondition {
                    relation: FilterRelation::Is,
                    predicate: FilterPredicate::Protocol("TCP".into()),
                }],
            ])
            .unwrap(),
        );
        let mut view = session.track_view(0, &PageScope::Custom(1), -3.0, 2.0, 5, 10);
        assert_eq!(view.total, 0);
        assert!(!session.prepare_custom_tracks(Instant::now()));
        session
            .append_live_evidenced(vec![make(1, Some(99)), make(0, Some(98)), make(0, None)])
            .unwrap();
        // Every expired call admits one small block, so completion proves
        // each track kept its cursor across visits to the other tracks.
        assert!((0..15).any(|_| session.prepare_custom_tracks(Instant::now())));
        assert!((1..=3).all(|id| session.custom_track_ready(id)));
        view.refresh(&session, (-3.0, 2.0), 5);
        assert_eq!(
            view.points
                .as_ref()
                .unwrap()
                .iter()
                .map(|point| point.id)
                .collect::<Vec<_>>(),
            [2501, 0]
        );
        assert_eq!(&*view.protocol_totals, &[("UDP".into(), 1252)]);
        let mixed = session.track_view(0, &PageScope::Custom(3), -3.0, 2.0, 5, 10);
        assert_eq!(
            &*mixed.protocol_bins,
            &[
                ("TCP".into(), vec![0, 0, 1, 0, 1]),
                ("UDP".into(), vec![0, 1, 0, 1, 0])
            ]
        );
        session.set_custom_track_demand([2, 3]);
        assert!(!session.custom_track_ready(1));
        assert!(session.custom_track_ready(2));
        assert!(session.prepare_custom_tracks(Instant::now()));
        session.set_custom_track_demand([1, 2, 3]);
        assert!((0..10).any(|_| session.prepare_custom_tracks(Instant::now())));
        assert!(session.custom_track_ready(1));
    }

    #[test]
    fn custom_scope_intersects_right_rows_for_exact_subset_export() {
        use protocol_analyzer_core::Capture;
        use std::time::{Duration, Instant};
        let input = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/demo_traffic.pcap");
        let reference = Capture::open(&input).unwrap();
        let mut session = super::super::open(&input).unwrap();
        let chip = |predicate| FilterCondition {
            relation: FilterRelation::Is,
            predicate,
        };
        let address = |direction, input: &str| FilterPredicate::Address {
            direction,
            matcher: input.parse().unwrap(),
        };
        let lane = PacketFilterSet::from_rows(vec![vec![
            chip(address(AddressDirection::Source, "192.0.2")),
            chip(FilterPredicate::Protocol("UDP".into())),
        ]])
        .unwrap();
        let right = PacketFilterSet::from_rows(vec![
            vec![chip(FilterPredicate::Port {
                direction: AddressDirection::Destination,
                range: 53..=53,
            })],
            vec![chip(FilterPredicate::ProcessId(99))],
        ])
        .unwrap();
        session.set_custom_track(7, lane.clone());
        assert!(session.prepare_custom_tracks(Instant::now() + Duration::from_secs(1)));
        let mut query = FrameQuery {
            section: 0,
            scope: PageScope::Custom(7),
            protocol: ProtocolQuery::All,
            filter: right.clone(),
            text: String::new(),
        };
        let ids = |query: &FrameQuery| {
            session.with_frame_range(query, -1.0, 1000.0, |range| range.ids().collect::<Vec<_>>())
        };
        let mut selected = ids(&query);
        assert!(!selected.is_empty());
        query.scope = PageScope::Overall;
        query.filter = lane.intersect(&right);
        assert_eq!(selected, ids(&query));
        selected.sort_unstable();
        let output = std::env::temp_dir().join(format!(
            "pa-v21-custom-selection-{}.pcap",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&output);
        session
            .selection_export_source(selected.clone())
            .unwrap()
            .write_new(&output)
            .unwrap();
        let export = Capture::open(&output).unwrap();
        std::fs::remove_file(output).unwrap();
        assert_eq!(export.packets.len(), selected.len());
        for (selected, saved) in selected.into_iter().zip(&export.packets) {
            let original = &reference.packets[selected];
            assert_eq!(saved.data, original.data);
            assert_eq!(saved.timestamp_ticks, original.timestamp_ticks);
            assert_eq!(saved.ticks_per_second, original.ticks_per_second);
            assert_eq!(saved.original_len, original.original_len);
            assert_eq!(saved.linktype, original.linktype);
        }
    }

    #[test]
    fn expired_repaint_slices_survive_late_appends_without_restarting() {
        let mut session = session();
        let template = relevant_frames().remove(0);
        session
            .append_live_evidenced(
                (0..2500)
                    .map(|id| {
                        let mut packet = template.clone();
                        packet.observation.timestamp_ticks = Some(100 + id);
                        packet
                    })
                    .collect(),
            )
            .unwrap();
        let query = FrameQuery {
            section: 0,
            scope: PageScope::Overall,
            protocol: ProtocolQuery::All,
            filter: set(
                FilterMode::All,
                vec![(
                    FilterRelation::Is,
                    FilterPredicate::Port {
                        direction: AddressDirection::Destination,
                        range: 53..=53,
                    },
                )],
            ),
            text: String::new(),
        };
        for late in 0..3 {
            assert!(!session.prepare_frame_query(&query, std::time::Instant::now()));
            let mut packet = template.clone();
            packet.observation.timestamp_ticks = Some(99 - late);
            session.append_live_evidenced(vec![packet]).unwrap();
        }
        assert!(session.prepare_frame_query(&query, std::time::Instant::now()));
        session.with_frame_range(&query, -5.0, 3000.0, |range| {
            assert_eq!(range.count(), 2503);
            assert_eq!(
                range.ids().take(4).collect::<Vec<_>>(),
                vec![2502, 2501, 2500, 0]
            );
        });
    }

    #[test]
    fn disk_spooled_and_imported_frames_retain_the_same_typed_display_facts() {
        use protocol_analyzer_core::{Capture, Knowledge, StopReason};
        let frames = relevant_frames();
        let mut large = frames[0].clone();
        large.observation.data.resize(RAW_MEMORY_LIMIT, 0);
        large.observation.original_len = RAW_MEMORY_LIMIT as u32 + 100;
        large.observation.timestamp_ticks = Some(106);
        let mut session = session();
        session.append_live_evidenced(frames.clone()).unwrap();
        session.append_live_evidenced(vec![large]).unwrap();
        assert!(session.has_spooled_raw());
        let query = FrameQuery {
            section: 0,
            scope: PageScope::Overall,
            protocol: ProtocolQuery::All,
            filter: set(
                FilterMode::All,
                vec![
                    (
                        FilterRelation::Is,
                        FilterPredicate::Address {
                            direction: AddressDirection::Source,
                            matcher: "10.99".parse().unwrap(),
                        },
                    ),
                    (
                        FilterRelation::Is,
                        FilterPredicate::Port {
                            direction: AddressDirection::Destination,
                            range: 53..=53,
                        },
                    ),
                ],
            ),
            text: String::new(),
        };
        assert_eq!(
            session.with_frame_range(&query, -1.0, 10.0, |range| range.latest(3)),
            vec![7, 0]
        );

        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/demo_traffic.pcap");
        // Exercise the immutable import path separately from the live preparation worker.
        let imported = super::super::open(&fixture).unwrap();
        let reference = Capture::open(&fixture).unwrap();
        let mut direct = super::super::from_capture(
            Capture::from_observations(
                reference
                    .packets
                    .iter()
                    .map(|p| Observation {
                        timestamp_ticks: p.timestamp_ticks,
                        ticks_per_second: p.ticks_per_second,
                        timestamp_offset_seconds: p.timestamp_offset_seconds,
                        interface_id: p.interface_id,
                        section: p.section,
                        linktype: p.linktype,
                        original_len: p.original_len,
                        data: p.data.clone(),
                    })
                    .collect(),
                SourceMetadata {
                    backend: "comparison".into(),
                    interface: None,
                    clock: None,
                },
                StopReason::Completed,
                Knowledge::Unknown,
                Knowledge::Unknown,
            )
            .unwrap(),
        );
        direct.select_section(0);
        let mut query = query;
        query.filter = set(
            FilterMode::All,
            vec![
                (
                    FilterRelation::Is,
                    FilterPredicate::Address {
                        direction: AddressDirection::Source,
                        matcher: "192.0.2".parse().unwrap(),
                    },
                ),
                (
                    FilterRelation::Is,
                    FilterPredicate::Port {
                        direction: AddressDirection::Destination,
                        range: 53..=53,
                    },
                ),
            ],
        );
        let matching = |session: &Session| {
            session.with_frame_range(&query, -1.0, 1000.0, |range| {
                range.ids().collect::<Vec<_>>()
            })
        };
        let selected = matching(&imported);
        assert!(!selected.is_empty());
        assert_eq!(selected, matching(&direct));
    }

    #[test]
    fn validates_inverted_ranges_and_ignores_empty_group_mode() {
        let empty = PacketFilterSet::new(FilterMode::Any, Vec::new()).unwrap();
        assert!(empty.is_empty());
        assert!(PacketFilterSet::new(
            FilterMode::All,
            vec![FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::Port {
                    direction: AddressDirection::Either,
                    range: 99..=40
                }
            }]
        )
        .is_err());
        assert_eq!(
            by_endpoint(AddressDirection::Either, |side| (side
                == AddressDirection::Source)
                .then_some(false)),
            None
        );
    }
}
