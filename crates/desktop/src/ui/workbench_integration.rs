//! State for the native facet pane. The packet query remains owned by Analyzer.
use super::visual_filter::{self, Action, Field, Model, OptionRow};
use crate::source::{
    self,
    packet_filter::{FilterCondition, FilterMode, FilterRelation, PacketFilterSet},
    session_worker::FrameQuery,
};
use eframe::egui;
use source::visual_filter_data::{FacetField as F, FacetJob, FacetSnapshot, FacetValue as V};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

#[derive(Clone, PartialEq)]
struct Request {
    query: FrameQuery,
    range: (f64, f64),
    revision: source::DataRevision,
    selected: BTreeMap<F, Vec<V>>,
    advanced: PacketFilterSet,
    replay: Option<(f64, Option<(f64, usize)>)>,
}
impl Request {
    // Range, replay and append changes are coalesced behind a running snapshot.
    fn same_conditions(&self, other: &Self) -> bool {
        self.query == other.query
            && self.selected == other.selected
            && self.advanced == other.advanced
    }
}
#[derive(Default)]
struct State {
    generation: Option<u64>,
    ui: visual_filter::State,
    selected: BTreeMap<F, Vec<V>>,
    advanced: PacketFilterSet,
    last_combined: PacketFilterSet,
    running: Option<Request>,
    published: Option<Request>,
    job: Option<FacetJob>,
    model: Model,
    values: HashMap<String, (F, V)>,
    partial: bool,
    missing_lengths: u64,
    last_started: Option<std::time::Instant>,
    packets: bool,
    rank_pending: bool,
}

fn shared_state(ctx: &egui::Context, generation: u64) -> Arc<Mutex<State>> {
    // Two source lanes retain their own state; a new generation replaces only its lane.
    let id = egui::Id::new(("native-facet-pane", generation & 1));
    let shared = ctx.data_mut(|d| {
        d.get_temp_mut_or_insert_with(id, || Arc::new(Mutex::new(State::default())))
            .clone()
    });
    {
        let mut state = shared.lock().expect("facet pane lock");
        if state.generation != Some(generation) {
            *state = State {
                generation: Some(generation),
                ..State::default()
            };
        }
    }
    shared
}

#[test]
fn facet_state_survives_source_switch_and_replaces_only_its_own_generation() {
    let ctx = egui::Context::default();
    let local = shared_state(&ctx, 4);
    local.lock().unwrap().packets = true;
    let remote = shared_state(&ctx, 7);
    remote.lock().unwrap().selected.insert(F::Protocol, vec![V::Text("UDP".into())]);
    assert!(shared_state(&ctx, 4).lock().unwrap().packets);
    assert!(!shared_state(&ctx, 7).lock().unwrap().selected.is_empty());
    assert!(!shared_state(&ctx, 6).lock().unwrap().packets);
    assert!(!shared_state(&ctx, 7).lock().unwrap().selected.is_empty());
}

fn ui_field(f: F) -> Field {
    match f {
        F::SourceIp => Field::SourceAddress,
        F::SourceMac => Field::SourceMac,
        F::DestinationIp => Field::DestinationAddress,
        F::DestinationMac => Field::DestinationMac,
        F::SourcePort => Field::SourcePort,
        F::DestinationPort => Field::DestinationPort,
        F::Protocol => Field::Protocol,
        F::Direction => Field::Direction,
        F::CapturedLength => Field::Length,
        F::ProcessName => Field::ProcessName,
        F::ProcessId => Field::ProcessId,
        F::Interface => Field::Interface,
        F::LinkType => Field::LinkType,
        F::Truncated => Field::Feature,
    }
}
fn label(v: &V) -> String {
    match v {
        V::Address(source::Address::Ip(ip)) => ip.to_string(),
        V::Address(source::Address::Mac(mac)) => mac
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(":"),
        V::Port(v) => v.to_string(),
        V::Text(v) => v.clone(),
        V::Direction(true) => "入站".into(),
        V::Direction(false) => "出站".into(),
        V::Length(a, b) if *b == u32::MAX => format!("{a} 字节及以上"),
        V::Length(a, b) => format!("{a}–{b} 字节"),
        V::ProcessId(v) => format!("PID {v}"),
        V::Interface(section, id) => format!("段 {section} · 接口 {id}"),
        V::LinkType(1) => "以太网（链路类型 1）".into(),
        V::LinkType(v) => format!("链路类型 {v}"),
        V::Truncated(true) => "已截断".into(),
        V::Truncated(false) => "未截断".into(),
    }
}
fn combined(state: &State) -> PacketFilterSet {
    let mut result = state.advanced.clone();
    for (&field, values) in &state.selected {
        let conditions: Vec<_> = values
            .iter()
            .filter_map(|v| v.predicate(field))
            .map(|predicate| FilterCondition {
                relation: FilterRelation::Is,
                predicate,
            })
            .collect();
        if !conditions.is_empty() {
            if let Ok(group) = PacketFilterSet::new(FilterMode::Any, conditions) {
                result = result.intersect(&group);
            }
        }
    }
    result
}

fn active_fields(state: &State) -> std::collections::HashSet<Field> {
    let mut active = std::collections::HashSet::new();
    for (&field, values) in &state.selected {
        if !values.is_empty() {
            active.insert(ui_field(field));
        }
    }
    add_filter_fields(&mut active, &state.advanced);
    active
}

fn add_filter_fields(active: &mut std::collections::HashSet<Field>, filter: &PacketFilterSet) {
    use crate::source::{
        packet_filter::{AddressKind, FilterPredicate, UnknownField},
        AddressDirection, AddressMatcher,
    };
    for condition in filter.groups().flatten().flatten() {
        use FilterPredicate as P;
        match condition.predicate {
            P::TransportFlow(_) => {
                active.extend([Field::SourcePort, Field::DestinationPort, Field::Protocol])
            }
            P::Application(_) => active.extend([Field::ProcessName, Field::ProcessId]),
            P::Interface { .. } => {
                active.insert(Field::Interface);
            }
            P::LinkType(_) => {
                active.insert(Field::LinkType);
            }
            P::Truncated(_) => {
                active.insert(Field::Feature);
            }
            P::Protocol(_) | P::Icmpv4(_) => {
                active.insert(Field::Protocol);
            }
            P::Address { direction, matcher } => {
                let is_mac = matches!(matcher, AddressMatcher::Exact(source::Address::Mac(_)));
                match (direction, is_mac) {
                    (AddressDirection::Source, false) => active.insert(Field::SourceAddress),
                    (AddressDirection::Destination, false) => {
                        active.insert(Field::DestinationAddress)
                    }
                    (AddressDirection::Source, true) => active.insert(Field::SourceMac),
                    (AddressDirection::Destination, true) => active.insert(Field::DestinationMac),
                    (AddressDirection::Either, false) => {
                        active.extend([Field::SourceAddress, Field::DestinationAddress]);
                        true
                    }
                    (AddressDirection::Either, true) => {
                        active.extend([Field::SourceMac, Field::DestinationMac]);
                        true
                    }
                };
            }
            P::Port { direction, .. } => match direction {
                AddressDirection::Source => {
                    active.insert(Field::SourcePort);
                }
                AddressDirection::Destination => {
                    active.insert(Field::DestinationPort);
                }
                AddressDirection::Either => {
                    active.extend([Field::SourcePort, Field::DestinationPort]);
                }
            },
            P::CapturedLength(_) => {
                active.insert(Field::Length);
            }
            P::ProcessName(_) => {
                active.insert(Field::ProcessName);
            }
            P::ProcessId(_) => {
                active.insert(Field::ProcessId);
            }
            P::Direction(_) => {
                active.insert(Field::Direction);
            }
            P::TextContains(_) => {}
            P::Unknown(field) => match field {
                UnknownField::Protocol | UnknownField::Icmpv4 => {
                    active.insert(Field::Protocol);
                }
                UnknownField::Address { direction, kind } => match (direction, kind) {
                    (AddressDirection::Source, AddressKind::Ip) => {
                        active.insert(Field::SourceAddress);
                    }
                    (AddressDirection::Destination, AddressKind::Ip) => {
                        active.insert(Field::DestinationAddress);
                    }
                    (AddressDirection::Source, AddressKind::Mac) => {
                        active.insert(Field::SourceMac);
                    }
                    (AddressDirection::Destination, AddressKind::Mac) => {
                        active.insert(Field::DestinationMac);
                    }
                    (AddressDirection::Either, AddressKind::Ip) => {
                        active.extend([Field::SourceAddress, Field::DestinationAddress]);
                    }
                    (AddressDirection::Either, AddressKind::Mac) => {
                        active.extend([Field::SourceMac, Field::DestinationMac]);
                    }
                },
                UnknownField::Port(direction) => match direction {
                    AddressDirection::Source => {
                        active.insert(Field::SourcePort);
                    }
                    AddressDirection::Destination => {
                        active.insert(Field::DestinationPort);
                    }
                    AddressDirection::Either => {
                        active.extend([Field::SourcePort, Field::DestinationPort]);
                    }
                },
                UnknownField::ProcessName => {
                    active.insert(Field::ProcessName);
                }
                UnknownField::ProcessId => {
                    active.insert(Field::ProcessId);
                }
                UnknownField::Direction => {
                    active.insert(Field::Direction);
                }
            },
        }
    }
}

pub(super) struct Outcome {
    pub filter: Option<PacketFilterSet>,
    pub add_track: bool,
    pub packets: bool,
    pub track_filter: Option<PacketFilterSet>,
}

fn install_snapshot(state: &mut State, snapshot: FacetSnapshot) {
    let preserve_order = state.ui.interacting_options;
    let prior_order: HashMap<Field, Vec<String>> = state
        .model
        .fields
        .iter()
        .map(|(field, rows)| (*field, rows.iter().map(|row| row.value.clone()).collect()))
        .collect();
    let mut model = Model::default();
    model.matching_frames = snapshot.total_frames;
    let mut values = HashMap::new();
    for (field, rows) in snapshot.rows {
        for row in rows {
            let token = format!("{field:?}:{:?}", row.value);
            let selected = state
                .selected
                .get(&field)
                .is_some_and(|items| items.contains(&row.value));
            values.insert(token.clone(), (field, row.value.clone()));
            model
                .fields
                .entry(ui_field(field))
                .or_default()
                .push(OptionRow {
                    value: token,
                    label: label(&row.value),
                    base_bytes: row.count.captured_bytes,
                    matching_frames: row.count.conditional_frames,
                    selected,
                    stale_counts: false,
                });
        }
    }
    // Keep the previous candidate set through active pointer/keyboard use so
    // rows do not collapse under the user. Missing counts remain visibly unknown.
    for (field, old_rows) in &state.model.fields {
        for old in old_rows {
            if values.contains_key(&old.value) {
                continue;
            }
            let Some((source_field, value)) = state.values.get(&old.value) else {
                continue;
            };
            let selected = state
                .selected
                .get(source_field)
                .is_some_and(|selected| selected.contains(value));
            if !preserve_order && !selected {
                continue;
            }
            let mut retained = old.clone();
            retained.selected = selected;
            retained.stale_counts = true;
            values.insert(old.value.clone(), (*source_field, value.clone()));
            model.fields.entry(*field).or_default().push(retained);
        }
    }
    for rows in model.fields.values_mut() {
        rank_rows(rows);
    }
    if preserve_order {
        for (field, rows) in &mut model.fields {
            if let Some(previous) = prior_order.get(field) {
                retain_order(rows, previous);
            }
        }
    }
    state.partial = !snapshot.partial_fields.is_empty();
    state.missing_lengths = snapshot.missing_length_frames;
    state.model = model;
    state.values = values;
    state.rank_pending = preserve_order;
}
fn compare_rank(a: &OptionRow, b: &OptionRow) -> std::cmp::Ordering {
    a.stale_counts
        .cmp(&b.stale_counts)
        .then((b.matching_frames > 0).cmp(&(a.matching_frames > 0)))
        .then(b.matching_frames.cmp(&a.matching_frames))
        .then(b.base_bytes.cmp(&a.base_bytes))
        .then(a.label.cmp(&b.label))
        .then(a.value.cmp(&b.value))
}
fn rank_rows(rows: &mut [OptionRow]) {
    rows.sort_by(compare_rank);
}
fn retain_order(rows: &mut [OptionRow], previous: &[String]) {
    let positions: HashMap<&str, usize> = previous
        .iter()
        .enumerate()
        .map(|(index, value)| (value.as_str(), index))
        .collect();
    rows.sort_by(|a, b| {
        let a_pos = positions.get(a.value.as_str()).copied();
        let b_pos = positions.get(b.value.as_str()).copied();
        match (a_pos, b_pos) {
            (Some(a), Some(b)) => a.cmp(&b),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => compare_rank(a, b),
        }
    });
}
fn release_rank(state: &mut State) {
    for rows in state.model.fields.values_mut() {
        rows.retain(|row| !row.stale_counts || row.selected);
        rank_rows(rows);
    }
    state.rank_pending = false;
}
fn sync_selection(state: &mut State) {
    for rows in state.model.fields.values_mut() {
        for row in rows {
            row.selected = state.values.get(&row.value).is_some_and(|(field, value)| {
                state
                    .selected
                    .get(field)
                    .is_some_and(|values| values.contains(value))
            });
        }
    }
}

pub(super) fn show(
    ui: &mut egui::Ui,
    generation: u64,
    session: &source::Session,
    base: FrameQuery,
    range: (f64, f64),
    current: &PacketFilterSet,
) -> Outcome {
    show_replay(ui, generation, session, base, range, current, None)
}

/// `replay` uses the exact packet-list playhead and optional tied-frame cursor.
pub(super) fn show_replay(
    ui: &mut egui::Ui,
    generation: u64,
    session: &source::Session,
    base: FrameQuery,
    range: (f64, f64),
    current: &PacketFilterSet,
    replay: Option<(f64, Option<(f64, usize)>)>,
) -> Outcome {
    show_replay_with_track_filters(ui, generation, session, base, range, current, replay, None)
}

/// Like `show_replay`, with the owning track's fixed rules supplied separately
/// from the temporary conditions being edited in this pane.
pub(super) fn show_replay_with_track_filters(
    ui: &mut egui::Ui,
    generation: u64,
    session: &source::Session,
    mut base: FrameQuery,
    range: (f64, f64),
    current: &PacketFilterSet,
    replay: Option<(f64, Option<(f64, usize)>)>,
    track_filter: Option<&PacketFilterSet>,
) -> Outcome {
    use std::time::{Duration, Instant};
    let shared = shared_state(ui.ctx(), generation);
    let mut state = shared.lock().expect("facet pane lock");
    if *current != state.last_combined {
        state.selected.clear();
        state.advanced = current.clone();
        state.last_combined = current.clone();
        sync_selection(&mut state);
    }
    // Custom/active track membership is already in the scope index; the right
    // pane's advanced predicate must not change the base-byte ranking.
    base.filter = PacketFilterSet::default();
    let request = Request {
        query: base,
        range,
        revision: session.data_revision(),
        selected: state.selected.clone(),
        advanced: state.advanced.clone(),
        replay,
    };
    if state
        .running
        .as_ref()
        .is_some_and(|running| !running.same_conditions(&request))
    {
        state.job = None;
        state.running = None;
        state.last_started = None;
    }
    let current_published = state.published.as_ref() == Some(&request);
    if state.job.is_none() && !current_published {
        let elapsed = state.last_started.map_or(Duration::MAX, |t| t.elapsed());
        if elapsed >= Duration::from_millis(300) {
            match FacetJob::new_with_advanced(
                session,
                request.query.clone(),
                request.range.0,
                request.range.1,
                request.selected.clone(),
                request.advanced.clone(),
            ) {
                Ok(job) => {
                    state.job = Some(job.with_replay(request.replay));
                    state.running = Some(request.clone());
                    state.last_started = Some(Instant::now());
                }
                Err(_) => {
                    state.last_started = Some(Instant::now());
                }
            }
        }
    }
    if let Some(job) = &mut state.job {
        if !job.step(session, 256) {
            state.job = None;
            state.running = None;
            state.last_started = None;
        }
    }
    if state.job.as_ref().is_some_and(FacetJob::is_done) {
        if let Some(snapshot) = state.job.take().and_then(FacetJob::finish) {
            install_snapshot(&mut state, snapshot);
            state.published = state.running.take();
            // Leave a quiet interval even when a large scan outlasted its
            // initial throttle, so live capture cannot trigger back-to-back scans.
            state.last_started = Some(Instant::now());
        }
    }
    let pending = state.published.as_ref() != Some(&request);
    if pending {
        let delay = if state.job.is_some() {
            Duration::from_millis(16)
        } else {
            Duration::from_millis(300)
                .saturating_sub(
                    state
                        .last_started
                        .map_or(Duration::MAX, |time| time.elapsed()),
                )
                .max(Duration::from_millis(16))
        };
        ui.ctx().request_repaint_after(delay);
    }
    state.model.pending = pending;
    state.model.has_snapshot = state.published.is_some();
    state.model.partial = state.partial;
    state.model.missing_lengths = state.missing_lengths;
    state.model.active_fields = active_fields(&state);
    if let Some(track_filter) = track_filter {
        add_filter_fields(&mut state.model.active_fields, track_filter);
    }
    state.model.track_filter = track_filter.cloned();
    state.model.advanced_read_only = !crate::packet_filter_ui::can_edit(&state.advanced);
    state.model.advanced = (!state.advanced.is_empty())
        .then(|| crate::packet_filter_ui::filter_label(&state.advanced));
    let actions = {
        let State {
            ui: pane, model, ..
        } = &mut *state;
        visual_filter::show(ui, pane, model)
    };
    if state.rank_pending && !state.ui.interacting_options {
        release_rank(&mut state);
    }
    let mut add_track = false;
    let mut updated_track_filter = None;
    let mut advanced_anchor = None;
    for action in actions {
        match action {
            Action::Toggle(_, token) => {
                if let Some((field, value)) = state.values.get(&token).cloned() {
                    let values = state.selected.entry(field).or_default();
                    if let Some(i) = values.iter().position(|v| v == &value) {
                        values.remove(i);
                    } else {
                        values.push(value);
                    }
                    sync_selection(&mut state);
                }
            }
            Action::ClearFacets => {
                state.selected.clear();
                sync_selection(&mut state);
            }
            Action::ClearAdvanced => {
                state.advanced = PacketFilterSet::default();
            }
            Action::AddTrack => add_track = true,
            Action::TrackFilterChanged(filter) => updated_track_filter = Some(filter),
            Action::EditAdvanced(anchor, open) => advanced_anchor = Some((anchor, open)),
        }
    }
    if let Some((anchor, open)) = advanced_anchor {
        if let Some(advanced) =
            crate::packet_filter_ui::show_anchored(ui, &state.advanced, anchor, open)
        {
            state.advanced = advanced;
        }
    }
    let next = combined(&state);
    let filter = (next != state.last_combined).then(|| next.clone());
    state.last_combined = next;
    Outcome {
        filter,
        add_track,
        packets: state.packets,
        track_filter: updated_track_filter,
    }
}
pub(super) fn set_packets(ctx: &egui::Context, generation: u64, packets: bool) {
    shared_state(ctx, generation)
        .lock()
        .expect("facet pane lock")
        .packets = packets;
}
pub(super) fn packets(ctx: &egui::Context, generation: u64) -> bool {
    shared_state(ctx, generation)
        .lock()
        .expect("facet pane lock")
        .packets
}

/// Invalidate cached membership after a current custom track changes in place.
/// Preserve the visible rows and selections until a replacement is published.
pub(super) fn invalidate(ctx: &egui::Context, generation: u64) {
    let shared = shared_state(ctx, generation);
    let mut state = shared.lock().expect("facet pane lock");
    state.published = None;
    state.running = None;
    state.job = None;
    state.last_started = None;
    state.model.pending = true;
    ctx.request_repaint();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::{packet_filter::FilterPredicate, Address};

    fn option(value: &str, frames: u64, bytes: u64, selected: bool) -> OptionRow {
        OptionRow {
            value: value.into(),
            label: value.into(),
            base_bytes: bytes,
            matching_frames: frames,
            selected,
            stale_counts: false,
        }
    }

    #[test]
    fn contextual_match_count_precedes_zero_and_bytes_break_ties() {
        let mut rows = vec![
            option("zero-large", 0, 900, false),
            option("one", 1, 1, false),
            option("two", 2, 2, false),
        ];
        rank_rows(&mut rows);
        assert_eq!(
            rows.iter()
                .map(|row| row.value.as_str())
                .collect::<Vec<_>>(),
            ["two", "one", "zero-large"]
        );
    }

    #[test]
    fn checked_rows_keep_their_order_during_result_refresh_then_rerank() {
        let prior = vec!["checked".into(), "other".into(), "zero".into()];
        let mut updated = vec![
            option("zero", 0, 1000, false),
            option("other", 4, 500, false),
            option("checked", 0, 1, true),
        ];
        retain_order(&mut updated, &prior);
        assert_eq!(
            updated
                .iter()
                .map(|row| row.value.as_str())
                .collect::<Vec<_>>(),
            ["checked", "other", "zero"]
        );
        // Once the pointer leaves, the current counts—not stale ordering—win.
        rank_rows(&mut updated);
        assert_eq!(
            updated
                .iter()
                .map(|row| row.value.as_str())
                .collect::<Vec<_>>(),
            ["other", "zero", "checked"]
        );
    }

    #[test]
    fn interaction_holds_missing_rows_with_unknown_counts_then_releases_them() {
        let keep_value = V::Text("keep".into());
        let held_value = V::Text("held".into());
        let keep = format!("{:?}:{keep_value:?}", F::Protocol);
        let held = format!("{:?}:{held_value:?}", F::Protocol);
        let revision = source::sample().data_revision();
        let mut state = State::default();
        state.ui.interacting_options = true;
        state.model.fields.insert(
            Field::Protocol,
            vec![option(&held, 90, 9000, false), option(&keep, 2, 200, false)],
        );
        state.values.insert(held.clone(), (F::Protocol, held_value));
        state
            .values
            .insert(keep.clone(), (F::Protocol, keep_value.clone()));
        install_snapshot(
            &mut state,
            FacetSnapshot {
                revision,
                total_frames: 2,
                rows: BTreeMap::from([(
                    F::Protocol,
                    vec![source::visual_filter_data::FacetRow {
                        value: keep_value,
                        count: source::visual_filter_data::FacetCount {
                            captured_bytes: 200,
                            conditional_frames: 2,
                        },
                    }],
                )]),
                partial_fields: Default::default(),
                missing_length_frames: 0,
            },
        );
        let held_row = state.model.fields[&Field::Protocol]
            .iter()
            .find(|row| row.value == held)
            .unwrap();
        assert!(held_row.stale_counts);
        assert_eq!(state.model.fields[&Field::Protocol][0].value, held);
        assert_eq!(
            state.model.fields[&Field::Protocol]
                .iter()
                .find(|row| row.value == keep)
                .unwrap()
                .matching_frames,
            2
        );
        release_rank(&mut state);
        assert!(state.model.fields[&Field::Protocol]
            .iter()
            .all(|row| row.value != held));
        assert_eq!(state.model.fields[&Field::Protocol][0].value, keep);
    }

    #[test]
    fn category_activity_comes_from_selected_and_advanced_conditions() {
        let mut state = State::default();
        state.selected.insert(
            F::SourceMac,
            vec![V::Address(Address::Mac([1, 2, 3, 4, 5, 6]))],
        );
        state.advanced = PacketFilterSet::new(
            FilterMode::Any,
            vec![
                FilterCondition {
                    relation: FilterRelation::Is,
                    predicate: FilterPredicate::CapturedLength(64..=1500),
                },
                FilterCondition {
                    relation: FilterRelation::IsNot,
                    predicate: FilterPredicate::ProcessName("browser".into()),
                },
            ],
        )
        .unwrap();
        let active = active_fields(&state);
        assert!(active.contains(&Field::SourceMac));
        assert!(active.contains(&Field::Length));
        assert!(active.contains(&Field::ProcessName));
        assert!(!active.contains(&Field::Protocol));
    }

    #[test]
    fn category_activity_includes_every_fixed_track_group() {
        let first = PacketFilterSet::new(
            FilterMode::All,
            vec![FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::Protocol("tcp".into()),
            }],
        )
        .unwrap();
        let second = PacketFilterSet::new(
            FilterMode::Any,
            vec![
                FilterCondition {
                    relation: FilterRelation::Is,
                    predicate: FilterPredicate::CapturedLength(64..=1500),
                },
                FilterCondition {
                    relation: FilterRelation::Is,
                    predicate: FilterPredicate::ProcessId(7),
                },
            ],
        )
        .unwrap();
        let track = first.intersect(&second);
        let mut active = std::collections::HashSet::new();
        add_filter_fields(&mut active, &track);
        assert!(active.contains(&Field::Protocol));
        assert!(active.contains(&Field::Length));
        assert!(active.contains(&Field::ProcessId));
        assert_eq!(active.len(), 3);
    }

    #[test]
    fn displayed_families_have_independent_typed_filter_groups() {
        assert_ne!(ui_field(F::SourceIp), ui_field(F::SourceMac));
        assert_ne!(ui_field(F::DestinationIp), ui_field(F::DestinationMac));
        assert_ne!(ui_field(F::ProcessName), ui_field(F::ProcessId));
        assert_eq!(ui_field(F::SourceIp).label(), "源 IP");
        assert_eq!(ui_field(F::SourceMac).label(), "源 MAC");
        assert_eq!(ui_field(F::ProcessName).label(), "进程名");
        assert_eq!(ui_field(F::ProcessId).label(), "PID");
        let mut state = State::default();
        state.selected.insert(
            F::SourceIp,
            vec![
                V::Address(Address::Ip("192.0.2.1".parse().unwrap())),
                V::Address(Address::Ip("192.0.2.2".parse().unwrap())),
            ],
        );
        state.selected.insert(
            F::SourceMac,
            vec![V::Address(Address::Mac([0, 1, 2, 3, 4, 5]))],
        );
        state
            .selected
            .insert(F::ProcessName, vec![V::Text("browser".into())]);
        state.selected.insert(F::ProcessId, vec![V::ProcessId(42)]);
        let filter = combined(&state);
        let groups: Vec<_> = filter.groups().collect();
        assert_eq!(groups.len(), 4);
        assert!(groups.iter().any(|group| group.len() == 2
            && group
                .iter()
                .flatten()
                .all(|c| matches!(c.predicate, FilterPredicate::Address { .. }))));
        assert!(groups.iter().any(|group| group.iter().flatten().any(
            |c| matches!(&c.predicate, FilterPredicate::ProcessName(name) if name == "browser")
        )));
        assert!(groups.iter().any(|group| group
            .iter()
            .flatten()
            .any(|c| matches!(c.predicate, FilterPredicate::ProcessId(42)))));
    }
}
