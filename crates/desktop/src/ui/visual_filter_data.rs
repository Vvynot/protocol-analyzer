//! Incremental, exact metadata facets for a fixed frame-query snapshot.
//!
//! A job keeps only per-value aggregates, never a copy of packet bytes or a
//! list of every matching frame. `step` can be called with a small work budget;
//! no partial result is published as a completed snapshot. A live append does
//! not invalidate the frozen revision: newly appended arrival IDs are skipped.
use super::packet_filter::{
    FilterCondition, FilterMode, FilterPredicate, FilterRelation, PacketFilterSet, TextMatchMemo,
};
use super::session_worker::FrameQuery;
use super::{Address, AddressDirection, AddressMatcher, DataRevision, Session, TrackRange};
use protocol_analyzer_core::{PacketDirection, ProtocolKind};
use std::collections::{BTreeMap, BTreeSet};

/// Bounds retained distinct values per field; selected values are always kept.
const MAX_VALUES_PER_FIELD: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum FacetField {
    SourceIp,
    DestinationIp,
    SourceMac,
    DestinationMac,
    SourcePort,
    DestinationPort,
    Protocol,
    Direction,
    CapturedLength,
    ProcessName,
    ProcessId,
    Interface,
    LinkType,
    Truncated,
}

pub const FIELDS: [FacetField; 14] = [
    FacetField::SourceIp,
    FacetField::DestinationIp,
    FacetField::SourceMac,
    FacetField::DestinationMac,
    FacetField::SourcePort,
    FacetField::DestinationPort,
    FacetField::Protocol,
    FacetField::Direction,
    FacetField::CapturedLength,
    FacetField::ProcessName,
    FacetField::ProcessId,
    FacetField::Interface,
    FacetField::LinkType,
    FacetField::Truncated,
];

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum FacetValue {
    Address(Address),
    Port(u16),
    Text(String),
    Direction(bool),
    Length(u32, u32),
    ProcessId(i32),
    Interface(u32, u32),
    LinkType(u32),
    Truncated(bool),
}

impl FacetValue {
    /// Convert a row into the same typed predicate used by the packet list.
    pub fn predicate(&self, field: FacetField) -> Option<FilterPredicate> {
        let side = match field {
            FacetField::SourceIp | FacetField::SourceMac | FacetField::SourcePort => {
                AddressDirection::Source
            }
            FacetField::DestinationIp
            | FacetField::DestinationMac
            | FacetField::DestinationPort => AddressDirection::Destination,
            _ => AddressDirection::Either,
        };
        Some(match (field, self) {
            (
                FacetField::SourceIp | FacetField::DestinationIp,
                Self::Address(address @ Address::Ip(_)),
            )
            | (
                FacetField::SourceMac | FacetField::DestinationMac,
                Self::Address(address @ Address::Mac(_)),
            ) => FilterPredicate::Address {
                direction: side,
                matcher: AddressMatcher::Exact(address.clone()),
            },
            (FacetField::SourcePort | FacetField::DestinationPort, Self::Port(port)) => {
                FilterPredicate::Port {
                    direction: side,
                    range: *port..=*port,
                }
            }
            (FacetField::Protocol, Self::Text(s)) => FilterPredicate::Protocol(s.clone()),
            (FacetField::ProcessName, Self::Text(s)) => FilterPredicate::ProcessName(s.clone()),
            (FacetField::ProcessId, Self::ProcessId(id)) => FilterPredicate::ProcessId(*id),
            (FacetField::Direction, Self::Direction(inbound)) => {
                FilterPredicate::Direction(if *inbound {
                    PacketDirection::Inbound
                } else {
                    PacketDirection::Outbound
                })
            }
            (FacetField::CapturedLength, Self::Length(low, high)) => {
                FilterPredicate::CapturedLength(*low..=*high)
            }
            (FacetField::Interface, Self::Interface(section, interface)) => {
                FilterPredicate::Interface {
                    section: *section,
                    interface: *interface,
                }
            }
            (FacetField::LinkType, Self::LinkType(kind)) => FilterPredicate::LinkType(*kind),
            (FacetField::Truncated, Self::Truncated(value)) => FilterPredicate::Truncated(*value),
            _ => return None,
        })
    }
}

#[derive(Clone, Debug, Default)]
pub struct FacetCount {
    pub captured_bytes: u64,
    pub conditional_frames: u64,
}
#[derive(Clone, Debug)]
pub struct FacetRow {
    pub value: FacetValue,
    pub count: FacetCount,
}
#[derive(Clone, Debug)]
pub struct FacetSnapshot {
    pub revision: DataRevision,
    pub total_frames: u64,
    pub rows: BTreeMap<FacetField, Vec<FacetRow>>,
    /// Fields whose rows are a subset, not a global top-values ranking.
    pub partial_fields: BTreeSet<FacetField>,
    /// A nonzero value means byte totals and byte ranking are incomplete.
    pub missing_length_frames: u64,
}

/// A field's selected values are ORed; different fields are ANDed. The base
/// query is independent of these selections and defines the ranking universe.
pub struct FacetJob {
    revision: DataRevision,
    query: FrameQuery,
    start: f64,
    end: f64,
    replay: Option<(f64, Option<(f64, usize)>)>,
    cursor: Option<(f64, usize)>,
    groups: BTreeMap<FacetField, PacketFilterSet>,
    advanced: PacketFilterSet,
    rows: BTreeMap<FacetField, BTreeMap<FacetValue, FacetCount>>,
    total_frames: u64,
    partial_fields: BTreeSet<FacetField>,
    missing_length_frames: u64,
    done: bool,
}
impl FacetJob {
    pub fn new(
        session: &Session,
        query: FrameQuery,
        start: f64,
        end: f64,
        selected: BTreeMap<FacetField, Vec<FacetValue>>,
    ) -> Result<Self, String> {
        Self::new_with_advanced(
            session,
            query,
            start,
            end,
            selected,
            PacketFilterSet::default(),
        )
    }

    /// The independent advanced filter affects counts, but not base byte rankings.
    pub fn new_with_advanced(
        session: &Session,
        query: FrameQuery,
        start: f64,
        end: f64,
        selected: BTreeMap<FacetField, Vec<FacetValue>>,
        advanced: PacketFilterSet,
    ) -> Result<Self, String> {
        let mut rows: BTreeMap<_, BTreeMap<_, _>> =
            FIELDS.into_iter().map(|f| (f, BTreeMap::new())).collect();
        let mut groups = BTreeMap::new();
        for (field, values) in selected {
            let mut conditions = Vec::new();
            for value in values {
                let predicate = value
                    .predicate(field)
                    .ok_or("Facet value does not match its field")?;
                rows.get_mut(&field)
                    .expect("known field")
                    .entry(value)
                    .or_default();
                conditions.push(FilterCondition {
                    relation: FilterRelation::Is,
                    predicate,
                });
            }
            if !conditions.is_empty() {
                groups.insert(field, PacketFilterSet::new(FilterMode::Any, conditions)?);
            }
        }
        Ok(Self {
            revision: session.data_revision(),
            query,
            start,
            end,
            replay: None,
            cursor: None,
            groups,
            advanced,
            rows,
            total_frames: 0,
            partial_fields: BTreeSet::new(),
            missing_length_frames: 0,
            done: false,
        })
    }
    pub fn revision(&self) -> DataRevision {
        self.revision
    }
    /// Restrict this frozen job to the same replay prefix as the packet list.
    pub fn with_replay(mut self, replay: Option<(f64, Option<(f64, usize)>)>) -> Self {
        self.replay = replay;
        self
    }
    pub fn is_done(&self) -> bool {
        self.done
    }
    /// Returns false when the session changed rather than merely appended.
    /// At most `budget` indexed candidates are examined per call.
    pub fn step(&mut self, session: &Session, budget: usize) -> bool {
        if self.done {
            return true;
        }
        if !self.revision.is_prefix_of(session.data_revision()) {
            return false;
        }
        let (series, residual) = session.query_series(&self.query);
        let range = TrackRange::between(series, self.start, self.end);
        let range = if let Some((playhead, cursor)) = self.replay {
            range.through(playhead, cursor)
        } else {
            range
        };
        let offset = self.cursor.map_or(0, |(time, id)| {
            range
                .entries
                .partition_point(|entry| entry.0.total_cmp(&time).then(entry.1.cmp(&id)).is_le())
        });
        let mut text = TextMatchMemo::default();
        let mut consumed = 0;
        for id in range.page_ids(offset, budget) {
            consumed += 1;
            self.cursor = Some((session.packets[id].time, id));
            if !self.revision.includes(id)
                || !session.frame_query_matches(&self.query, residual, id, &mut text)
            {
                continue;
            }
            let failures: Vec<_> = self
                .groups
                .iter()
                .filter_map(|(&field, group)| {
                    (!group.matches(session, id, &mut text)).then_some(field)
                })
                .collect();
            let advanced_matches = self.advanced.matches(session, id, &mut text);
            if advanced_matches && failures.is_empty() {
                self.total_frames += 1;
            }
            let bytes = match session.captured_len(id) {
                Some(bytes) => bytes as u64,
                None => {
                    self.missing_length_frames += 1;
                    0
                }
            };
            for (field, value) in facts(session, id) {
                let values = self.rows.get_mut(&field).expect("known field");
                if !values.contains_key(&value) && values.len() >= MAX_VALUES_PER_FIELD {
                    self.partial_fields.insert(field);
                    continue;
                }
                let count = values.entry(value).or_default();
                count.captured_bytes += bytes;
                if advanced_matches
                    && (failures.is_empty() || (failures.len() == 1 && failures[0] == field))
                {
                    count.conditional_frames += 1;
                }
            }
        }
        self.done = consumed < budget || offset.saturating_add(consumed) >= range.count();
        true
    }
    /// Consumes only a completed job. Ranking is based on the unfiltered base
    /// bytes, with a deterministic value tie-breaker; conditional counts do not reorder rows.
    pub fn finish(self) -> Option<FacetSnapshot> {
        if !self.done {
            return None;
        }
        let rows = self
            .rows
            .into_iter()
            .map(|(field, values)| {
                let mut rows: Vec<_> = values
                    .into_iter()
                    .map(|(value, count)| FacetRow { value, count })
                    .collect();
                rows.sort_by(|a, b| {
                    b.count
                        .captured_bytes
                        .cmp(&a.count.captured_bytes)
                        .then(a.value.cmp(&b.value))
                });
                (field, rows)
            })
            .collect();
        Some(FacetSnapshot {
            revision: self.revision,
            total_frames: self.total_frames,
            rows,
            partial_fields: self.partial_fields,
            missing_length_frames: self.missing_length_frames,
        })
    }
}

fn facts(session: &Session, id: usize) -> Vec<(FacetField, FacetValue)> {
    let p = &session.packets[id];
    let mut out = Vec::new();
    for (side, source) in [
        (&p.endpoints.source, true),
        (&p.endpoints.destination, false),
    ] {
        for address in side.ids().map(|id| &session.endpoint_addresses[id]) {
            let field = match (source, address) {
                (true, Address::Ip(_)) => FacetField::SourceIp,
                (false, Address::Ip(_)) => FacetField::DestinationIp,
                (true, Address::Mac(_)) => FacetField::SourceMac,
                (false, Address::Mac(_)) => FacetField::DestinationMac,
            };
            out.push((field, FacetValue::Address(address.clone())));
        }
    }
    for (field, port) in [
        (FacetField::SourcePort, p.ports.source),
        (FacetField::DestinationPort, p.ports.destination),
    ] {
        if let Some(port) = port {
            out.push((field, FacetValue::Port(port)));
        }
    }
    if !matches!(
        session.metadata[id].protocol_kind,
        ProtocolKind::Malformed | ProtocolKind::LinkType
    ) {
        out.push((FacetField::Protocol, FacetValue::Text(p.protocol.clone())));
    }
    if let Some(direction) = session.packet_direction(id) {
        out.push((
            FacetField::Direction,
            FacetValue::Direction(direction == PacketDirection::Inbound),
        ));
    }
    if let Some(len) = session.captured_len(id).and_then(|n| u32::try_from(n).ok()) {
        let (low, high) = match len {
            0..=63 => (0, 63),
            64..=127 => (64, 127),
            128..=255 => (128, 255),
            256..=511 => (256, 511),
            512..=1023 => (512, 1023),
            1024..=1517 => (1024, 1517),
            _ => (1518, u32::MAX),
        };
        out.push((FacetField::CapturedLength, FacetValue::Length(low, high)));
        out.push((
            FacetField::Truncated,
            FacetValue::Truncated(len < p.original_len),
        ));
    }
    if let Some(process) = session.attribution_ref(id).and_then(|a| a.process.as_ref()) {
        if let Some(name) = &process.name {
            if !name.trim().is_empty() {
                out.push((FacetField::ProcessName, FacetValue::Text(name.clone())));
            }
        }
        if let Some(pid) = process.pid {
            out.push((FacetField::ProcessId, FacetValue::ProcessId(pid)));
        }
    }
    if let Some(interface) = session.packet_interface(id) {
        out.push((
            FacetField::Interface,
            FacetValue::Interface(p.section, interface),
        ));
    }
    if let Some(linktype) = session.packet_linktype(id) {
        out.push((FacetField::LinkType, FacetValue::LinkType(linktype)));
    }
    // A decoded endpoint may contain duplicates; one frame contributes only once per value.
    out.sort_unstable();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::super::session_worker::{PageScope, ProtocolQuery};
    use super::*;
    use protocol_analyzer_core::{Observation, SourceMetadata};

    fn query() -> FrameQuery {
        FrameQuery {
            section: 0,
            scope: PageScope::Overall,
            protocol: ProtocolQuery::All,
            filter: PacketFilterSet::default(),
            text: String::new(),
        }
    }
    fn live() -> (Session, Vec<u8>) {
        let bytes = super::super::sample().raw(0).unwrap();
        let session = Session::new_live(SourceMetadata {
            backend: "facet test".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        (session, bytes)
    }
    fn observation(bytes: &[u8], time: u64, interface: u32) -> Observation {
        Observation {
            timestamp_ticks: Some(time),
            ticks_per_second: Some(1),
            timestamp_offset_seconds: Some(0),
            interface_id: interface,
            section: 0,
            linktype: 1,
            original_len: bytes.len() as u32,
            data: bytes.to_vec(),
        }
    }
    fn run(mut job: FacetJob, session: &Session) -> FacetSnapshot {
        while !job.is_done() {
            assert!(job.step(session, 17));
        }
        job.finish().unwrap()
    }
    #[test]
    fn large_range_or_and_conditional_counts_and_half_open() {
        let (mut session, bytes) = live();
        session
            .append_live(
                (0..700)
                    .map(|i| observation(&bytes, i, (i % 3) as u32))
                    .collect(),
            )
            .unwrap();
        let mut selected = BTreeMap::new();
        selected.insert(
            FacetField::Interface,
            vec![FacetValue::Interface(0, 0), FacetValue::Interface(0, 1)],
        );
        selected.insert(FacetField::LinkType, vec![FacetValue::LinkType(1)]);
        let snapshot = run(
            FacetJob::new(&session, query(), 100.0, 699.0, selected).unwrap(),
            &session,
        );
        assert_eq!(
            snapshot.total_frames,
            (100..699).filter(|i| i % 3 != 2).count() as u64
        );
        for row in &snapshot.rows[&FacetField::Interface] {
            if let FacetValue::Interface(_, iface) = row.value {
                assert_eq!(
                    row.count.conditional_frames,
                    (100..699).filter(|i| i % 3 == iface).count() as u64
                );
                assert_eq!(
                    row.count.captured_bytes,
                    row.count.conditional_frames * bytes.len() as u64
                );
            }
        }
        assert!(!snapshot.partial_fields.contains(&FacetField::Interface));
    }
    #[test]
    fn impossible_selection_keeps_zero_rows_and_live_snapshot() {
        let (mut session, bytes) = live();
        session
            .append_live((0..600).map(|i| observation(&bytes, i, 0)).collect())
            .unwrap();
        let mut selected = BTreeMap::new();
        selected.insert(FacetField::Interface, vec![FacetValue::Interface(0, 9)]);
        let mut job = FacetJob::new(&session, query(), 0.0, 600.0, selected).unwrap();
        assert!(job.step(&session, 40));
        session
            .append_live(vec![
                observation(&bytes, 10, 9),
                observation(&bytes, 500, 9),
            ])
            .unwrap();
        let snapshot = run(job, &session);
        assert_eq!(snapshot.total_frames, 0);
        let rows = &snapshot.rows[&FacetField::Interface];
        assert_eq!(
            rows.iter()
                .find(|r| r.value == FacetValue::Interface(0, 0))
                .unwrap()
                .count
                .conditional_frames,
            600
        );
        assert_eq!(
            rows.iter()
                .find(|r| r.value == FacetValue::Interface(0, 9))
                .unwrap()
                .count
                .conditional_frames,
            0
        );
        assert!(snapshot.rows[&FacetField::Protocol]
            .iter()
            .all(|r| r.count.conditional_frames == 0));
    }
    #[test]
    fn high_cardinality_reports_partial_and_preserves_selected_value() {
        let (mut session, bytes) = live();
        session
            .append_live(
                (0..4200)
                    .map(|i| observation(&bytes, i, i as u32))
                    .collect(),
            )
            .unwrap();
        let mut selected = BTreeMap::new();
        selected.insert(FacetField::Interface, vec![FacetValue::Interface(0, 4199)]);
        let snapshot = run(
            FacetJob::new(&session, query(), 0.0, 4200.0, selected).unwrap(),
            &session,
        );
        assert_eq!(snapshot.total_frames, 1);
        assert!(snapshot.partial_fields.contains(&FacetField::Interface));
        let row = snapshot.rows[&FacetField::Interface]
            .iter()
            .find(|r| r.value == FacetValue::Interface(0, 4199))
            .unwrap();
        assert_eq!(row.count.conditional_frames, 1);
        assert_eq!(row.count.captured_bytes, bytes.len() as u64);
    }

    #[test]
    fn advanced_does_not_change_base_ranking_and_replay_respects_tied_cursor() {
        let (mut session, bytes) = live();
        session
            .append_live(vec![
                observation(&bytes, 0, 0),
                observation(&bytes, 1, 1),
                observation(&bytes, 1, 1),
                observation(&bytes, 1, 1),
            ])
            .unwrap();
        let advanced = PacketFilterSet::new(
            FilterMode::All,
            vec![FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::Interface {
                    section: 0,
                    interface: 0,
                },
            }],
        )
        .unwrap();
        let job =
            FacetJob::new_with_advanced(&session, query(), 0.0, 2.0, BTreeMap::new(), advanced)
                .unwrap()
                .with_replay(Some((1.0, Some((1.0, 2)))));
        let snapshot = run(job, &session);
        assert_eq!(snapshot.total_frames, 1);
        let rows = &snapshot.rows[&FacetField::Interface];
        assert_eq!(rows[0].value, FacetValue::Interface(0, 1));
        assert_eq!(rows[0].count.captured_bytes, 2 * bytes.len() as u64);
        assert_eq!(rows[0].count.conditional_frames, 0);
        assert_eq!(rows[1].count.conditional_frames, 1);
    }
}
