//! Single-owner background session executor. The UI sends bounded jobs and polls
//! their individual receivers; no session or recording is copied to the UI.
use super::index::OrderedTimes;
use super::packet_filter::{PacketFilterSet, TextMatchMemo};
use super::{indexed_time_bins, Packet, TimePostings};
use super::{
    Address, AddressDirection, AddressMatcher, AddressProtocolCounts, AddressSeries, AppKey,
    DataRevision, SectionIndex, Session, TrackRange,
};
use protocol_analyzer_core::Icmpv4Kind;
use std::collections::BTreeMap;
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::thread;
use std::time::Instant;

/// Work is processed FIFO by one decoder. Submit a barrier only after every
/// earlier capture batch has been accepted; receiving it proves that all
/// preceding `Prepared` events were emitted, not that the UI committed them.
pub enum PrepareCommand {
    Plain {
        sequence: u64,
        source: protocol_analyzer_core::SourceMetadata,
        observations: Vec<protocol_analyzer_core::Observation>,
    },
    Evidenced {
        sequence: u64,
        source: protocol_analyzer_core::SourceMetadata,
        frames: Vec<protocol_analyzer_core::ObservedFrame>,
    },
    Barrier {
        sequence: u64,
    },
}
pub enum PrepareEvent {
    Prepared {
        sequence: u64,
        result: Result<super::PreparedLiveBatch, String>,
    },
    Barrier {
        sequence: u64,
    },
}
pub struct PreparationWorker {
    commands: Option<SyncSender<PrepareCommand>>,
    results: Receiver<PrepareEvent>,
}
impl PreparationWorker {
    /// Both queued commands and queued results are bounded by `capacity`.
    pub fn start(capacity: usize) -> Self {
        let (commands, incoming) = mpsc::sync_channel(capacity.max(1));
        let (outgoing, results) = mpsc::sync_channel(capacity.max(1));
        thread::spawn(move || {
            while let Ok(command) = incoming.recv() {
                let event = match command {
                    PrepareCommand::Plain {
                        sequence,
                        source,
                        observations,
                    } => PrepareEvent::Prepared {
                        sequence,
                        result: super::PreparedLiveBatch::plain(source, observations),
                    },
                    PrepareCommand::Evidenced {
                        sequence,
                        source,
                        frames,
                    } => PrepareEvent::Prepared {
                        sequence,
                        result: super::PreparedLiveBatch::evidenced(source, frames),
                    },
                    PrepareCommand::Barrier { sequence } => PrepareEvent::Barrier { sequence },
                };
                if outgoing.send(event).is_err() {
                    break;
                }
            }
        });
        Self {
            commands: Some(commands),
            results,
        }
    }
    /// A rejected command is returned intact; retry it before later commands.
    pub fn try_send(&self, command: PrepareCommand) -> Result<(), (SubmitError, PrepareCommand)> {
        let Some(queue) = &self.commands else {
            return Err((SubmitError::Closed, command));
        };
        match queue.try_send(command) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(command)) => Err((SubmitError::Busy, command)),
            Err(TrySendError::Disconnected(command)) => Err((SubmitError::Closed, command)),
        }
    }
    pub fn try_recv(&self) -> Result<PrepareEvent, mpsc::TryRecvError> {
        self.results.try_recv()
    }
    /// Close submissions; continue draining results until disconnected.
    pub fn close(&mut self) {
        self.commands.take();
    }
}

/// Validates FIFO sequence and performs the session commit. A barrier returns
/// `Ok(Some(sequence))` only if every preceding event was committed without
/// error. The owner must reject submissions across session replacement.
#[derive(Default)]
pub struct PreparationCommitter {
    next_sequence: u64,
    failed: bool,
}
impl PreparationCommitter {
    pub fn new(first_sequence: u64) -> Self {
        Self {
            next_sequence: first_sequence,
            failed: false,
        }
    }
    pub fn commit_event(
        &mut self,
        session: &mut Session,
        event: PrepareEvent,
    ) -> Result<Option<u64>, String> {
        let sequence = match &event {
            PrepareEvent::Prepared { sequence, .. } | PrepareEvent::Barrier { sequence } => {
                *sequence
            }
        };
        if sequence != self.next_sequence {
            self.failed = true;
            session.mark_ingest_incomplete();
            return Err(format!(
                "out-of-order prepared batch: expected {}, received {}",
                self.next_sequence, sequence
            ));
        }
        self.next_sequence = self
            .next_sequence
            .checked_add(1)
            .ok_or_else(|| "preparation sequence exhausted".to_owned())?;
        match event {
            PrepareEvent::Prepared { result, .. } => {
                let result = result.and_then(|batch| session.commit_prepared(batch).map(|_| ()));
                if result.is_err() {
                    self.failed = true;
                    session.mark_ingest_incomplete();
                }
                result.map(|_| None)
            }
            PrepareEvent::Barrier { sequence } if !self.failed => Ok(Some(sequence)),
            PrepareEvent::Barrier { .. } => {
                Err("capture preparation or commit was incomplete".into())
            }
        }
    }
}

type Job = Box<dyn FnOnce(&mut Session) + Send + 'static>;

/// A full queue is explicit backpressure: callers may retry or replace an
/// obsolete pending query, but must not silently discard captured frames.
pub enum SubmitError {
    Busy,
    Closed,
}

pub struct SessionWorker {
    sender: Option<SyncSender<Job>>,
}
impl SessionWorker {
    /// Moves the sole session into a dedicated worker. At most `capacity` jobs
    /// wait in addition to the job currently executing.
    pub fn start(session: Session, capacity: usize) -> Self {
        let (sender, receiver) = mpsc::sync_channel::<Job>(capacity.max(1));
        thread::spawn(move || {
            let mut session = session;
            while let Ok(job) = receiver.recv() {
                job(&mut session);
            }
            // Session and private raw spool are released on this thread.
        });
        Self {
            sender: Some(sender),
        }
    }
    /// Submit without blocking the UI. Each result channel holds only one
    /// result; dropping a receiver safely discards a superseded result.
    pub fn try_submit<F, R>(&self, job: F) -> Result<Receiver<R>, (SubmitError, F)>
    where
        F: FnOnce(&mut Session) -> R + Send + 'static,
        R: Send + 'static,
    {
        let Some(queue) = self.sender.as_ref() else {
            return Err((SubmitError::Closed, job));
        };
        let (sender, receiver) = mpsc::sync_channel(1);
        // Recover the original closure on rejection, so captured frames can be
        // retried without a silent application-level drop.
        let slot = std::sync::Arc::new(std::sync::Mutex::new(Some(job)));
        let for_worker = slot.clone();
        let wrapped: Job = Box::new(move |session| {
            if let Some(job) = for_worker.lock().unwrap().take() {
                let _ = sender.send(job(session));
            }
        });
        match queue.try_send(wrapped) {
            Ok(()) => Ok(receiver),
            Err(error) => {
                let reason = match error {
                    TrySendError::Full(_) => SubmitError::Busy,
                    TrySendError::Disconnected(_) => SubmitError::Closed,
                };
                let job = slot
                    .lock()
                    .unwrap()
                    .take()
                    .expect("rejected job remains available");
                Err((reason, job))
            }
        }
    }
    /// Close the queue. Queued work finishes before the session is dropped.
    pub fn close(&mut self) {
        self.sender.take();
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PageScope {
    Overall,
    Application(Option<AppKey>),
    Address(Address, AddressDirection),
    AddressMatch(AddressMatcher, AddressDirection),
    Protocol(String),
    Custom(u64),
}
impl PageScope {
    pub fn address_match(matcher: AddressMatcher, direction: AddressDirection) -> Self {
        match matcher {
            AddressMatcher::Exact(address) => Self::Address(address, direction),
            matcher => Self::AddressMatch(matcher, direction),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtocolQuery {
    All,
    Exact(&'static str),
    Icmpv4(Icmpv4Kind),
}
impl ProtocolQuery {
    fn label(self) -> Option<&'static str> {
        match self {
            Self::All => None,
            Self::Exact(label) => Some(label),
            Self::Icmpv4(_) => Some("ICMP"),
        }
    }

    pub fn matches(self, session: &Session, id: usize) -> bool {
        match self {
            Self::All => true,
            Self::Exact(label) => session.packets[id].protocol == label,
            Self::Icmpv4(kind) => session.packet_icmpv4_kind(id) == Some(kind),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrameQuery {
    pub section: u32,
    pub scope: PageScope,
    pub protocol: ProtocolQuery,
    pub filter: PacketFilterSet,
    /// Compatibility text query. The interactive UI uses a TextContains rule.
    pub text: String,
}
#[derive(Clone)]
pub struct PageQuery {
    pub section: u32,
    pub start: f64,
    pub end: f64,
    pub scope: PageScope,
    pub text: String,
    pub offset: usize,
    pub limit: usize,
}
#[derive(Clone, Debug)]
pub struct PacketRow {
    pub id: usize,
    pub time: f64,
    pub protocol: String,
    pub source: String,
    pub destination: String,
    pub info: String,
}
pub struct PacketPage {
    pub revision: DataRevision,
    pub total: usize,
    pub rows: Vec<PacketRow>,
}

// The workbench keeps this many IDs inline before opening an indexed view.
// A cold filter over at most this many candidates can return the same
// bounded result without preparing a full-track projection.
pub const INLINE_PACKET_LIST_ROWS: usize = 500;

// Cap both the synchronous work and retained IDs for each of two viewport
// projections. Broad queries continue through the resumable history scan.
const WINDOW_QUERY_CANDIDATES: usize = 128_000;
const WINDOW_QUERY_ENTRIES: usize = 2;
const LIVE_WINDOW_QUERY_CANDIDATES: usize = 1024;
// Check only a small delivered suffix on the UI thread. Larger changes keep
// the existing exact rebuild path rather than doing unbounded inline work.
const WINDOW_QUERY_APPEND_CHECK_LIMIT: usize = 1024;

pub(super) struct FrameWindowCache {
    query: FrameQuery,
    revision: DataRevision,
    start: f64,
    end: f64,
    matches: TimePostings,
}

pub(super) struct FrameQueryCache {
    query: FrameQuery,
    revision: DataRevision,
    matches: TimePostings,
    scanned: Option<QueryScan>,
    track: Option<CustomTrackProtocols>,
}

#[derive(Default)]
struct CustomTrackProtocols {
    totals: BTreeMap<String, usize>,
    primary: Option<String>,
    times: BTreeMap<String, TimePostings>,
}

impl CustomTrackProtocols {
    fn append(&mut self, session: &Session, entries: impl IntoIterator<Item = (f64, usize)>) {
        let mut incoming = BTreeMap::<&String, Vec<(f64, usize)>>::new();
        for (time, id) in entries {
            let protocol = &session.packets[id].protocol;
            self.note(protocol);
            // The primary protocol's bins are the total minus the other
            // protocols. A single-protocol track needs no extra postings.
            if self.primary.get_or_insert_with(|| protocol.clone()) != protocol {
                incoming.entry(protocol).or_default().push((time, id));
            }
        }
        for (protocol, entries) in incoming {
            let times = match self.times.get_mut(protocol) {
                Some(times) => times,
                None => self.times.entry(protocol.clone()).or_default(),
            };
            times.append(&session.packets, entries);
        }
    }

    fn note(&mut self, protocol: &String) {
        if let Some(count) = self.totals.get_mut(protocol) {
            *count += 1;
        } else {
            self.totals.insert(protocol.clone(), 1);
        }
    }
}

pub(super) struct CustomTrackIndex {
    rules: PacketFilterSet,
    cache: Option<FrameQueryCache>,
    next_untimed: usize,
    pending_untimed: BTreeMap<String, usize>,
    published: Option<DataRevision>,
    requested: bool,
}
enum QueryScan {
    Initial {
        after: Option<(f64, usize)>,
        through: (f64, usize),
    },
    Appends {
        next: usize,
        matches: Vec<(f64, usize)>,
    },
}

fn compare_entry(left: &(f64, usize), right: &(f64, usize)) -> std::cmp::Ordering {
    left.0.total_cmp(&right.0).then(left.1.cmp(&right.1))
}

impl SectionIndex {
    fn page_times<'a>(&'a self, scope: &PageScope, packets: &'a [Packet]) -> OrderedTimes<'a> {
        match scope {
            PageScope::Overall => Some(&self.times),
            PageScope::Application(Some(key)) => self.app_times.get(key),
            PageScope::Application(None) => Some(self.unknown_app_times()),
            PageScope::Address(..) | PageScope::AddressMatch(..) | PageScope::Custom(_) => None,
            PageScope::Protocol(protocol) => self.protocol_times.get(protocol),
        }
        .map_or(OrderedTimes::EMPTY, |series| series.view(packets))
    }
}

impl Session {
    pub fn set_custom_track(&mut self, id: u64, rules: PacketFilterSet) {
        if self
            .custom_tracks
            .get(&id)
            .is_some_and(|track| track.rules == rules)
        {
            return;
        }
        self.clear_custom_frame_query(id);
        self.custom_tracks.insert(
            id,
            CustomTrackIndex {
                rules,
                cache: None,
                next_untimed: 0,
                pending_untimed: BTreeMap::new(),
                published: None,
                requested: true,
            },
        );
    }

    pub fn remove_custom_track(&mut self, id: u64) {
        self.custom_tracks.remove(&id);
        self.clear_custom_frame_query(id);
    }

    /// Keep projections for drawn lanes and the selected lane. Offscreen
    /// definitions are cheap and can be prepared again after scrolling.
    pub fn set_custom_track_demand(&mut self, requested: impl IntoIterator<Item = u64>) {
        let requested: std::collections::BTreeSet<_> = requested.into_iter().collect();
        for (&id, track) in &mut self.custom_tracks {
            track.requested = requested.contains(&id);
            if !track.requested && track.cache.is_some() {
                track.cache = None;
                track.published = None;
            }
        }
    }

    fn clear_custom_frame_query(&self, id: u64) {
        let mut cache = self.query_cache();
        if cache
            .as_ref()
            .is_some_and(|entry| entry.query.scope == PageScope::Custom(id))
        {
            *cache = None;
        }
        self.frame_window_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|entry| entry.query.scope != PageScope::Custom(id));
    }

    pub fn custom_track_ready(&self, id: u64) -> bool {
        self.custom_tracks.get(&id).is_some_and(|track| {
            track.published == Some(self.data_revision())
                && track
                    .cache
                    .as_ref()
                    .is_some_and(|cache| cache.query.section == self.active_section)
        })
    }

    /// One owned cursor per enabled track. The same clip and pane query can
    /// reuse the prepared scope without moving a different track's cursor.
    pub fn prepare_custom_tracks(&mut self, deadline: Instant) -> bool {
        let mut tracks = std::mem::take(&mut self.custom_tracks);
        let revision = self.data_revision();
        let section = self.active_section;
        let (mut complete, mut worked) = (true, false);
        // Rotate the starting lane so a large historical scan cannot starve
        // an already prepared track's appended packets.
        let start = self.custom_track_prepare_after;
        let mut next = start;
        let (tail, head): (Vec<_>, Vec<_>) = tracks
            .iter()
            .filter_map(|(&id, track)| track.requested.then_some(id))
            .partition(|&id| id >= start);
        for id in tail.into_iter().chain(head) {
            let track = tracks.get_mut(&id).expect("registered custom track");
            if track.published == Some(revision)
                && track
                    .cache
                    .as_ref()
                    .is_some_and(|cache| cache.query.section == section)
            {
                continue;
            }
            if worked && Instant::now() >= deadline {
                complete = false;
                break;
            }
            next = id.wrapping_add(1);
            worked = true;
            complete &= self.prepare_custom_track(track, section, deadline);
        }
        self.custom_tracks = tracks;
        self.custom_track_prepare_after = next;
        complete
    }

    fn prepare_custom_track(
        &self,
        track: &mut CustomTrackIndex,
        section: u32,
        deadline: Instant,
    ) -> bool {
        let revision = self.data_revision();
        let query = FrameQuery {
            section,
            scope: PageScope::Overall,
            protocol: ProtocolQuery::All,
            filter: track.rules.clone(),
            text: String::new(),
        };
        if track
            .cache
            .as_ref()
            .is_none_or(|cache| cache.query.section != section)
        {
            self.initialize_custom_track(track, &query);
        }
        let untimed = self.untimed_indices(section);
        let mut text = TextMatchMemo::default();
        while track.next_untimed < untimed.len() {
            let end = (track.next_untimed + 1024).min(untimed.len());
            for &id in &untimed[track.next_untimed..end] {
                if track.rules.matches(self, id, &mut text) {
                    let protocol = &self.packets[id].protocol;
                    if let Some(count) = track.pending_untimed.get_mut(protocol) {
                        *count += 1;
                    } else {
                        track.pending_untimed.insert(protocol.clone(), 1);
                    }
                }
            }
            track.next_untimed = end;
            if end < untimed.len() && Instant::now() >= deadline {
                return false;
            }
        }

        let (series, residual) = self.query_series(&query);
        if !self.fill_frame_query(&query, series, residual, &mut track.cache, Some(deadline)) {
            return false;
        }
        let protocols = track
            .cache
            .as_mut()
            .and_then(|cache| cache.track.as_mut())
            .expect("custom protocol index");
        for (protocol, count) in std::mem::take(&mut track.pending_untimed) {
            *protocols.totals.entry(protocol).or_default() += count;
        }
        track.published = Some(revision);
        true
    }

    fn initialize_custom_track(&self, track: &mut CustomTrackIndex, query: &FrameQuery) {
        track.published = None;
        track.next_untimed = 0;
        track.pending_untimed.clear();
        let (series, _) = self.query_series(query);
        track.cache = Some(FrameQueryCache::new(
            query,
            self.data_revision(),
            series,
            true,
        ));
    }

    fn published_custom_track(&self, section: u32, id: u64) -> Option<&CustomTrackIndex> {
        self.custom_tracks.get(&id).filter(|track| {
            track.published.is_some()
                && track
                    .cache
                    .as_ref()
                    .is_some_and(|cache| cache.query.section == section)
        })
    }

    fn track_data_revision(&self, section: u32, scope: &PageScope) -> DataRevision {
        let revision = self.data_revision();
        match scope {
            PageScope::Custom(id) => self
                .published_custom_track(section, *id)
                .and_then(|track| track.published)
                .unwrap_or(DataRevision {
                    packet_count: 0,
                    ..revision
                }),
            _ => revision,
        }
    }

    fn replay_times(
        &self,
        section: u32,
        scope: &PageScope,
        protocol: Option<&str>,
    ) -> OrderedTimes<'_> {
        if let PageScope::Custom(id) = scope {
            return self
                .custom_tracks
                .get(id)
                .and_then(|track| track.cache.as_ref())
                .filter(|cache| cache.query.section == section && self.custom_track_ready(*id))
                .map_or(OrderedTimes::EMPTY, |cache| {
                    cache.matches.view(&self.packets)
                });
        }
        if let PageScope::AddressMatch(matcher, direction) = scope {
            return self
                .comparison_index(section, matcher, *direction)
                .filter(|index| protocol.is_none_or(|label| index.protocols.contains_key(label)))
                .map_or(OrderedTimes::EMPTY, |index| {
                    OrderedTimes::Pairs(&index.timed.times)
                });
        }
        let Some(index) = self.index.get(&section) else {
            return OrderedTimes::EMPTY;
        };
        if let PageScope::Address(address, direction) = scope {
            return index
                .addresses
                .get(address)
                .filter(|series| {
                    protocol.is_none_or(|protocol| {
                        address_totals(series, *direction, &self.packets).contains(protocol)
                    })
                })
                .map_or(OrderedTimes::EMPTY, |series| {
                    series.timed(*direction, &self.packets)
                });
        }
        match (scope, protocol) {
            (PageScope::Overall, Some(protocol)) => index
                .protocol_times
                .get(protocol)
                .map_or(OrderedTimes::EMPTY, |series| series.view(&self.packets)),
            (PageScope::Application(key), Some(protocol)) => index
                .application_protocol_times(key)
                .and_then(|series| series.get(protocol))
                .map_or(OrderedTimes::EMPTY, |series| series.view(&self.packets)),
            (PageScope::Protocol(expected), Some(protocol)) if expected != protocol => {
                OrderedTimes::EMPTY
            }
            _ => index.page_times(scope, &self.packets),
        }
    }

    /// Borrow candidates in [start, end). Address tracks still require the
    /// caller's protocol predicate.
    pub fn replay_range(
        &self,
        section: u32,
        scope: &PageScope,
        protocol: Option<&str>,
        start: f64,
        end: f64,
    ) -> TrackRange<'_> {
        TrackRange::between(self.replay_times(section, scope, protocol), start, end)
    }

    pub(super) fn query_series(&self, query: &FrameQuery) -> (OrderedTimes<'_>, bool) {
        if matches!(query.scope, PageScope::Overall) && matches!(query.protocol, ProtocolQuery::All)
        {
            if let Some(key) = query.filter.required_transport_flow() {
                if let Some(seed) = self.flow_candidate_series(query.section, key) {
                    return (seed, false);
                }
            }
        }
        let label = query.protocol.label();
        let series = self.replay_times(query.section, &query.scope, label);
        let protocol_residual = matches!(query.protocol, ProtocolQuery::Icmpv4(_))
            || (label.is_some()
                && matches!(
                    query.scope,
                    PageScope::Address(..) | PageScope::AddressMatch(..) | PageScope::Custom(_)
                ));
        (series, protocol_residual)
    }

    /// Borrow the smaller endpoint posting only if every possible raw-fallback
    /// candidate in the section was covered by both displayed IP endpoints,
    /// or the shared raw parser proved it cannot be a transport match.
    fn flow_candidate_series(
        &self,
        section: u32,
        key: &protocol_analyzer_core::TransportFlowKey,
    ) -> Option<OrderedTimes<'_>> {
        if section != key.section {
            return Some(OrderedTimes::EMPTY);
        }
        let Some(index) = self.index.get(&section) else {
            return Some(OrderedTimes::EMPTY);
        };
        if index.flow_seed_unsafe {
            return None;
        }
        let posting = |ip| {
            index
                .addresses
                .get(&Address::Ip(ip))
                .map_or(OrderedTimes::EMPTY, |series| {
                    series.timed(AddressDirection::Either, &self.packets)
                })
        };
        let a = posting(key.a.ip());
        let b = posting(key.b.ip());
        Some(if a.len() <= b.len() { a } else { b })
    }

    fn requires_scan(query: &FrameQuery, protocol_residual: bool) -> bool {
        protocol_residual || !query.text.is_empty() || !query.filter.is_empty()
    }

    fn use_window_query(series: OrderedTimes<'_>, start: f64, end: f64, limit: usize) -> bool {
        if !start.is_finite() || !end.is_finite() || end <= start {
            return false;
        }
        let count = TrackRange::between(series, start, end).count();
        count > INLINE_PACKET_LIST_ROWS
            && count <= limit
            && count <= series.len() / 2
    }

    fn window_query_candidate_limit(&self) -> usize {
        if self.capture.format == "live" && !self.live_finished {
            LIVE_WINDOW_QUERY_CANDIDATES
        } else {
            WINDOW_QUERY_CANDIDATES
        }
    }

    fn can_use_window_query(&self, query: &FrameQuery, series: OrderedTimes<'_>, start: f64, end: f64) -> bool {
        // Raw-frame matching stays on the paced path. An active capture may
        // synchronously build only a small, bounded metadata-only viewport.
        !query.filter.requires_transport_bytes()
            && Self::use_window_query(series, start, end, self.window_query_candidate_limit())
    }

    fn window_cache_survives_append(
        &self,
        entry: &FrameWindowCache,
        query: &FrameQuery,
        revision: DataRevision,
        start: f64,
        end: f64,
    ) -> bool {
        if entry.query != *query || entry.start > start || entry.end < end
            || !entry.revision.is_prefix_of(revision)
        {
            return false;
        }
        let Some(added) = revision.packet_count.checked_sub(entry.revision.packet_count) else {
            return false;
        };
        if added > WINDOW_QUERY_APPEND_CHECK_LIMIT {
            return false;
        }
        self.packets
            .get(entry.revision.packet_count..revision.packet_count)
            .is_some_and(|packets| packets.iter().all(|packet| {
                packet.section != query.section || !packet.time.is_finite()
                    || packet.time < entry.start || packet.time >= entry.end
            }))
    }

    fn query_cache(&self) -> std::sync::MutexGuard<'_, Option<FrameQueryCache>> {
        self.frame_query_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// Scope and query changes may require a fresh pass over substantial
    /// metadata. Leave that work for bounded repaint slices in the UI.
    pub fn should_prepare_frame_query(&self, query: &FrameQuery, start: f64, end: f64) -> bool {
        const MIN_CANDIDATES: usize = 100_000;
        // Keep incremental catch-up close to one paced scan block. A live
        // burst can otherwise put nearly 100k new IDs on the caller thread.
        const MAX_INLINE_APPENDS: usize = 1024;
        let (series, protocol_residual) = self.query_series(query);
        let raw_flow = query.filter.requires_transport_bytes();
        if (series.len() < MIN_CANDIDATES && !raw_flow)
            || !Self::requires_scan(query, protocol_residual)
        {
            return false;
        }
        // Raw flow checks must use paced scans, including static sessions.
        if self.can_use_window_query(query, series, start, end) {
            return false;
        }
        let revision = self.data_revision();
        let needs_preparation = self.query_cache().as_ref().is_none_or(|entry| {
            entry.query != *query
                || entry.scanned.is_some()
                || entry.revision.session_id != revision.session_id
                || revision
                    .packet_count
                    .saturating_sub(entry.revision.packet_count)
                    >= MAX_INLINE_APPENDS
        });
        let inline_limit = if raw_flow {
            32
        } else {
            INLINE_PACKET_LIST_ROWS
        };
        needs_preparation && TrackRange::between(series, start, end).count() > inline_limit
    }

    pub fn prepare_frame_query(&self, query: &FrameQuery, deadline: Instant) -> bool {
        let (series, protocol_residual) = self.query_series(query);
        if series.is_empty() || !Self::requires_scan(query, protocol_residual) {
            return true;
        }
        self.fill_frame_query(
            query,
            series,
            protocol_residual,
            &mut self.query_cache(),
            Some(deadline),
        )
    }

    pub fn cancel_frame_query(&self) {
        self.cancel_frame_query_except(None);
    }

    /// An inline range can pause a compatible scan without discarding its
    /// cursor. No incomplete projection is available to range readers.
    pub fn cancel_frame_query_except(&self, keep: Option<&FrameQuery>) {
        let mut cache = self.query_cache();
        if cache
            .as_ref()
            .is_some_and(|entry| entry.scanned.is_some() && Some(&entry.query) != keep)
        {
            *cache = None;
        }
    }

    /// Borrow an exact time window for a read-only consumer. Indexed queries
    /// need no copy. A small uncached window checks only its visible candidates.
    pub fn with_frame_range<R>(
        &self,
        query: &FrameQuery,
        start: f64,
        end: f64,
        consume: impl FnOnce(TrackRange<'_>) -> R,
    ) -> R {
        let (series, protocol_residual) = self.query_series(query);
        if series.is_empty() || !start.is_finite() || end.is_nan() || end <= start {
            return consume(TrackRange {
                entries: OrderedTimes::EMPTY,
            });
        }
        if !Self::requires_scan(query, protocol_residual) {
            return consume(TrackRange::between(series, start, end));
        }
        let mut cache = self.query_cache();
        let revision = self.data_revision();
        if let Some(entry) = cache.as_ref().filter(|entry| {
            entry.query == *query && entry.revision == revision && entry.scanned.is_none()
        }) {
            return consume(TrackRange::between(
                entry.matches.view(&self.packets),
                start,
                end,
            ));
        }

        let window = TrackRange::between(series, start, end);
        if window.count() == 0 {
            return consume(window);
        }
        if window.count() <= INLINE_PACKET_LIST_ROWS {
            drop(cache);
            let mut text = TextMatchMemo::default();
            let ids: Vec<_> = window
                .ids()
                .filter(|&id| self.frame_query_matches(query, protocol_residual, id, &mut text))
                .collect();
            return consume(TrackRange {
                entries: OrderedTimes::Wide(&ids, &self.packets),
            });
        }

        if self.can_use_window_query(query, series, start, end) {
            drop(cache);
            let mut windows = self
                .frame_window_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(position) = windows.iter().position(|entry| {
                self.window_cache_survives_append(entry, query, revision, start, end)
                    && TrackRange::between(series, entry.start, entry.end).count()
                        <= self.window_query_candidate_limit()
            }) {
                let mut entry = windows.remove(position);
                entry.revision = revision;
                windows.push(entry);
            } else {
                // Nearby pans can reuse this projection. Fall back to the exact
                // requested range if padding would exceed the work budget.
                let margin = (end - start) / 4.0;
                let expanded_start = start - margin;
                let expanded_end = end + margin;
                let (covered_start, covered_end) = if expanded_start.is_finite()
                    && expanded_end.is_finite()
                    && TrackRange::between(series, expanded_start, expanded_end).count()
                        <= self.window_query_candidate_limit()
                {
                    (expanded_start, expanded_end)
                } else {
                    (start, end)
                };
                let mut text = TextMatchMemo::default();
                let mut matches = TimePostings::default();
                for id in TrackRange::between(series, covered_start, covered_end).ids() {
                    if self.frame_query_matches(query, protocol_residual, id, &mut text) {
                        matches.push(id);
                    }
                }
                if windows.len() == WINDOW_QUERY_ENTRIES {
                    windows.remove(0);
                }
                windows.push(FrameWindowCache {
                    query: query.clone(),
                    revision,
                    start: covered_start,
                    end: covered_end,
                    matches,
                });
            }
            let entry = windows.last().expect("viewport projection");
            return consume(TrackRange::between(
                entry.matches.view(&self.packets),
                start,
                end,
            ));
        }

        self.fill_frame_query(query, series, protocol_residual, &mut cache, None);
        let matches = &cache.as_ref().expect("complete frame query").matches;
        consume(TrackRange::between(matches.view(&self.packets), start, end))
    }

    /// Build a scoped match projection without replacing the history cache.
    /// Indexed queries and windows over the caller's cap keep their own path.
    pub fn bounded_frame_matches(
        &self,
        query: &FrameQuery,
        start: f64,
        end: f64,
        maximum: usize,
    ) -> Option<Vec<usize>> {
        let (series, residual) = self.query_series(query);
        if !Self::requires_scan(query, residual) {
            return None;
        }
        let window = TrackRange::between(series, start, end);
        if window.count() > maximum {
            return None;
        }
        let mut text = TextMatchMemo::default();
        Some(
            window
                .ids()
                .filter(|&id| self.frame_query_matches(query, residual, id, &mut text))
                .collect(),
        )
    }

    pub(super) fn frame_query_matches(
        &self,
        query: &FrameQuery,
        protocol_residual: bool,
        id: usize,
        text: &mut TextMatchMemo,
    ) -> bool {
        (!protocol_residual || query.protocol.matches(self, id))
            && query.filter.matches(self, id, text)
            && text.matches(&self.packets[id], &query.text)
    }

    fn fill_frame_query(
        &self,
        query: &FrameQuery,
        series: OrderedTimes<'_>,
        protocol_residual: bool,
        cache: &mut Option<FrameQueryCache>,
        deadline: Option<Instant>,
    ) -> bool {
        let revision = self.data_revision();
        let current = cache.as_ref().is_some_and(|entry| {
            entry.query == *query
                && entry.revision.session_id == revision.session_id
                && entry.revision.packet_count <= revision.packet_count
        });
        if !current {
            *cache = Some(FrameQueryCache::new(query, revision, series, false));
        }
        let entry = cache.as_mut().expect("frame query cache");
        if entry.scanned.is_none() && entry.revision == revision {
            return true;
        }

        let block = if query.filter.requires_transport_bytes() {
            32
        } else {
            1024
        };
        let timed_out = || deadline.is_some_and(|deadline| Instant::now() >= deadline);
        let mut worked = false;
        let mut text = TextMatchMemo::default();
        let mut matches =
            |id: usize| self.frame_query_matches(query, protocol_residual, id, &mut text);

        let (mut next, mut incoming) = match entry.scanned.take() {
            Some(QueryScan::Initial { after, through }) => {
                // The cursor uses the stable timeline key, not a slice offset.
                // A live late arrival can shift offsets between repaint slices.
                let mut position = after.map_or(0, |after| {
                    series.partition_point(|item| compare_entry(&item, &after).is_le())
                });
                let limit = series.partition_point(|item| compare_entry(&item, &through).is_le());
                while position < limit {
                    let end = if deadline.is_some() {
                        (position + block).min(limit)
                    } else {
                        limit
                    };
                    let first_match = entry.matches.len();
                    for id in series.slice(position..end).ids() {
                        if entry.revision.includes(id) && matches(id) {
                            entry.matches.push(id);
                        }
                    }
                    if let Some(track) = entry.track.as_mut() {
                        let view = entry.matches.view(&self.packets);
                        track.append(self, view.slice(first_match..view.len()).iter());
                    }
                    position = end;
                    worked = true;
                    if position < limit && timed_out() {
                        entry.scanned = Some(QueryScan::Initial {
                            after: Some(series.at(position - 1)),
                            through,
                        });
                        return false;
                    }
                }
                (entry.revision.packet_count, Vec::new())
            }
            Some(QueryScan::Appends { next, matches }) => (next, matches),
            None => (entry.revision.packet_count, Vec::new()),
        };

        // New entries omitted from the initial snapshot are considered once by
        // arrival ID, including new frames inserted before the ordered cursor.
        while next < revision.packet_count {
            if worked && timed_out() {
                entry.scanned = Some(QueryScan::Appends {
                    next,
                    matches: incoming,
                });
                return false;
            }
            let end = if deadline.is_some() {
                (next + block).min(revision.packet_count)
            } else {
                revision.packet_count
            };
            incoming.extend((next..end).filter_map(|id| {
                let packet = &self.packets[id];
                if packet.section != query.section || !packet.time.is_finite() {
                    return None;
                }
                let key = (packet.time, id);
                let position = series
                    .binary_search_by(|item| compare_entry(&item, &key))
                    .ok()?;
                matches(id).then_some(series.at(position))
            }));
            next = end;
            worked = true;
        }
        if !incoming.is_empty() {
            if let Some(track) = entry.track.as_mut() {
                track.append(self, incoming.iter().copied());
            }
            entry.matches.append(&self.packets, incoming);
        }
        entry.revision = revision;
        true
    }

    /// Half-open time range, ordered by timestamp then stable arrival ID.
    /// Only visible rows are copied.
    pub fn packet_page(&self, query: &PageQuery) -> PacketPage {
        let frames = FrameQuery {
            section: query.section,
            scope: query.scope.clone(),
            protocol: ProtocolQuery::All,
            filter: PacketFilterSet::default(),
            text: query.text.trim().to_lowercase(),
        };
        let end = if query.end.is_finite() {
            query.end
        } else {
            f64::NAN
        };
        self.with_frame_range(&frames, query.start, end, |range| PacketPage {
            revision: self.data_revision(),
            total: range.count(),
            rows: range
                .page_ids(query.offset, query.limit.min(1024))
                .map(|id| {
                    let p = &self.packets[id];
                    let (source, destination) = self.packet_endpoints(id);
                    PacketRow {
                        id,
                        time: p.time,
                        protocol: p.protocol.clone(),
                        source,
                        destination,
                        info: p.info.to_string(),
                    }
                })
                .collect(),
        })
    }
}

impl FrameQueryCache {
    fn new(
        query: &FrameQuery,
        revision: DataRevision,
        series: OrderedTimes<'_>,
        track: bool,
    ) -> Self {
        Self {
            query: query.clone(),
            revision,
            matches: TimePostings::default(),
            scanned: series.last().map(|through| QueryScan::Initial {
                after: None,
                through,
            }),
            track: track.then(CustomTrackProtocols::default),
        }
    }
}

/// A bounded page of the application catalog. Counts cover the full section,
/// including frames without timestamps; process and effective identities remain distinct.
pub struct TrackCatalogPage {
    pub revision: DataRevision,
    pub total: usize,
    pub tracks: std::sync::Arc<[TrackSummary]>,
}
pub struct TrackSummary {
    pub scope: PageScope,
    pub protocol_totals: std::sync::Arc<[(String, usize)]>,
}
#[derive(Clone, Debug)]
pub struct TrackPoint {
    pub id: usize,
    pub time: f64,
    pub protocol: String,
}
pub struct TrackView {
    /// Last revision that changed the visible data or full-track totals.
    pub revision: DataRevision,
    pub total: usize,
    /// Full-section protocol totals, including untimed frames.
    pub protocol_totals: std::sync::Arc<[(String, usize)]>,
    /// Half-open view interval, excluding untimed frames.
    pub protocol_bins: std::sync::Arc<[(String, Vec<usize>)]>,
    /// Present only when the view has at most `max_points` frames.
    pub points: Option<std::sync::Arc<[TrackPoint]>>,
    /// Last indexed timestamp in this view, retained for dense renderers.
    pub last_time: Option<f64>,
    request: TrackViewRequest,
    scope_total: usize,
    checked_revision: DataRevision,
}

struct TrackViewRequest {
    section: u32,
    scope: PageScope,
    start: f64,
    end: f64,
    bins: usize,
    max_points: usize,
}

#[derive(Clone, Copy)]
enum TrackTotals<'a> {
    Empty,
    Many(&'a std::collections::BTreeMap<String, usize>),
    Few(&'a [(String, usize)]),
    One(&'a str, usize),
}

fn address_totals<'a>(
    series: &'a AddressSeries,
    direction: AddressDirection,
    packets: &'a [Packet],
) -> TrackTotals<'a> {
    match series {
        AddressSeries::One(hit) if hit.matches(direction) => {
            TrackTotals::One(&packets[hit.entry.1].protocol, 1)
        }
        AddressSeries::One(_) => TrackTotals::Empty,
        AddressSeries::Many(series) => {
            let side = series.for_direction(direction);
            match &side.protocol_counts {
                AddressProtocolCounts::Empty => TrackTotals::Empty,
                AddressProtocolCounts::One(first) => {
                    TrackTotals::One(&packets[*first].protocol, side.count)
                }
                AddressProtocolCounts::Few(counts) => TrackTotals::Few(counts),
                AddressProtocolCounts::Many(counts) => TrackTotals::Many(counts),
            }
        }
    }
}

impl<'a> TrackTotals<'a> {
    fn contains(self, protocol: &str) -> bool {
        match self {
            Self::Empty => false,
            Self::One(name, _) => name == protocol,
            Self::Few(counts) => counts
                .binary_search_by(|(name, _)| name.as_str().cmp(protocol))
                .is_ok(),
            Self::Many(counts) => counts.contains_key(protocol),
        }
    }

    fn count(self) -> usize {
        match self {
            Self::Empty => 0,
            Self::Few(counts) => counts.iter().map(|(_, count)| count).sum(),
            Self::Many(counts) => counts.values().sum(),
            Self::One(_, count) => count,
        }
    }

    fn snapshot(self) -> std::sync::Arc<[(String, usize)]> {
        match self {
            Self::Empty => [].into(),
            Self::Few(counts) => counts.into(),
            Self::Many(counts) => totals_arc(Some(counts)),
            Self::One(name, count) => [(name.to_owned(), count)].into(),
        }
    }

    fn single_protocol(self) -> Option<&'a str> {
        match self {
            Self::One(name, _) => Some(name),
            Self::Many(counts) if counts.len() == 1 => {
                counts.first_key_value().map(|(name, _)| name.as_str())
            }
            _ => None,
        }
    }
}

impl TrackView {
    /// The track identity stays fixed. A live session never removes entries
    /// or changes the origin of an already timed section, so equal counts
    /// for an unchanged window prove identical timed entries. Untimed or
    /// out-of-range packets can still update the full-track totals.
    pub fn refresh(&mut self, session: &Session, (start, end): (f64, f64), bins: usize) {
        let revision = session.track_data_revision(self.request.section, &self.request.scope);
        let bins = bins.min(2048);
        let request = &mut self.request;
        let moved = request.start != start || request.end != end || request.bins != bins;
        if !moved && self.checked_revision == revision {
            return;
        }
        request.start = start;
        request.end = end;
        request.bins = bins;
        let series = session.track_series(request.section, &request.scope);
        let entries = track_window(series.times, start, end);
        let scope_total = series.totals.count();
        let same_session = self.checked_revision.session_id == revision.session_id
            && self.checked_revision.packet_count <= revision.packet_count;
        if !same_session || scope_total != self.scope_total {
            self.protocol_totals = series.totals.snapshot();
            self.scope_total = scope_total;
            self.revision = revision;
        }
        if moved || !same_session || entries.len() != self.total {
            (self.protocol_bins, self.points) =
                session.track_view_data(request, entries, series.totals);
            self.total = entries.len();
            self.last_time = entries.last().map(|(time, _)| time);
            self.revision = revision;
        }
        // An unrelated append does not invalidate the renderer's content key.
        self.checked_revision = revision;
    }
}

struct TrackSeries<'a> {
    times: OrderedTimes<'a>,
    totals: TrackTotals<'a>,
}

fn track_window(entries: OrderedTimes<'_>, start: f64, end: f64) -> OrderedTimes<'_> {
    if !end.is_finite() {
        return OrderedTimes::EMPTY;
    }
    TrackRange::between(entries, start, end).entries
}

fn totals_arc(
    map: Option<&std::collections::BTreeMap<String, usize>>,
) -> std::sync::Arc<[(String, usize)]> {
    map.into_iter()
        .flat_map(|m| m.iter().map(|(k, v)| (k.clone(), *v)))
        .collect::<Vec<_>>()
        .into()
}
impl Session {
    /// At most 128 catalog entries are copied. Request only visible rows.
    pub fn track_catalog_page(
        &self,
        section: u32,
        offset: usize,
        limit: usize,
    ) -> TrackCatalogPage {
        let apps = self.index.get(&section).map(|i| &i.app_protocol_counts);
        let total = apps.map_or(0, |m| m.len());
        let tracks = apps
            .into_iter()
            .flat_map(|m| m.iter())
            .skip(offset)
            .take(limit.min(128))
            .map(|(key, counts)| TrackSummary {
                scope: PageScope::Application(key.clone()),
                protocol_totals: totals_arc(Some(counts)),
            })
            .collect::<Vec<_>>()
            .into();
        TrackCatalogPage {
            revision: self.data_revision(),
            total,
            tracks,
        }
    }
    /// The keys in an existing section only grow as live frames are appended.
    pub fn application_catalog_revision(&self, section: u32) -> (u64, usize) {
        let keys = self
            .index
            .get(&section)
            .map_or(0, |idx| idx.visible_app_count);
        (self.session_id, keys)
    }

    /// Application rows have the same sort order as the original catalog.
    pub fn application_catalog_keys(&self, section: u32) -> impl Iterator<Item = &Option<AppKey>> {
        self.index
            .get(&section)
            .into_iter()
            .flat_map(|idx| idx.app_protocol_counts.keys())
            .filter(|key| key.as_ref().is_none_or(|key| !key.effective))
    }

    fn track_series<'a>(&'a self, section: u32, scope: &'a PageScope) -> TrackSeries<'a> {
        let empty = TrackSeries {
            times: OrderedTimes::EMPTY,
            totals: TrackTotals::Empty,
        };
        if let PageScope::Custom(id) = scope {
            return self
                .published_custom_track(section, *id)
                .and_then(|track| track.cache.as_ref())
                .and_then(|cache| cache.track.as_ref().map(|protocols| (cache, protocols)))
                .map_or(empty, |(cache, protocols)| TrackSeries {
                    times: cache.matches.view(&self.packets),
                    totals: TrackTotals::Many(&protocols.totals),
                });
        }
        let Some(idx) = self.index.get(&section) else {
            return empty;
        };
        match scope {
            PageScope::Overall => TrackSeries {
                times: idx.times.view(&self.packets),
                totals: TrackTotals::Many(&idx.protocols),
            },
            PageScope::Application(key) => {
                let times = match key {
                    Some(key) => idx.app_times.get(key),
                    None => Some(idx.unknown_app_times()),
                }
                .map_or(OrderedTimes::EMPTY, |series| series.view(&self.packets));
                let totals = idx
                    .app_protocol_counts
                    .get(key)
                    .map_or(TrackTotals::Empty, TrackTotals::Many);
                TrackSeries { times, totals }
            }
            PageScope::Address(address, direction) => {
                idx.addresses.get(address).map_or(empty, |series| {
                    let totals = address_totals(series, *direction, &self.packets);
                    TrackSeries {
                        times: series.timed(*direction, &self.packets),
                        totals,
                    }
                })
            }
            PageScope::AddressMatch(matcher, direction) => self
                .comparison_index(section, matcher, *direction)
                .map_or(empty, |index| TrackSeries {
                    times: OrderedTimes::Pairs(&index.timed.times),
                    totals: TrackTotals::Many(&index.protocols),
                }),
            PageScope::Protocol(protocol) => {
                let times = idx
                    .protocol_times
                    .get(protocol)
                    .map_or(OrderedTimes::EMPTY, |series| series.view(&self.packets));
                let totals = idx
                    .protocols
                    .get(protocol)
                    .map_or(TrackTotals::Empty, |&count| {
                        TrackTotals::One(protocol, count)
                    });
                TrackSeries { times, totals }
            }
            PageScope::Custom(_) => unreachable!("custom tracks use their prepared series"),
        }
    }

    pub fn track_view_count(&self, section: u32, scope: &PageScope, start: f64, end: f64) -> usize {
        track_window(self.track_series(section, scope).times, start, end).len()
    }

    /// Snapshot a single visible track. Bins are capped at 2048 and point
    /// copies at 1024. No point list is materialized for dense ranges.
    pub fn track_view(
        &self,
        section: u32,
        scope: &PageScope,
        start: f64,
        end: f64,
        bins: usize,
        max_points: usize,
    ) -> TrackView {
        let request = TrackViewRequest {
            section,
            scope: scope.clone(),
            start,
            end,
            bins: bins.min(2048),
            max_points: max_points.min(1024),
        };
        let series = self.track_series(section, scope);
        let entries = track_window(series.times, start, end);
        let (protocol_bins, points) = self.track_view_data(&request, entries, series.totals);
        let revision = self.track_data_revision(section, scope);
        TrackView {
            revision,
            total: entries.len(),
            protocol_totals: series.totals.snapshot(),
            protocol_bins,
            points,
            last_time: entries.last().map(|(time, _)| time),
            request,
            scope_total: series.totals.count(),
            checked_revision: revision,
        }
    }

    fn track_view_data(
        &self,
        request: &TrackViewRequest,
        entries: OrderedTimes<'_>,
        totals: TrackTotals<'_>,
    ) -> (
        std::sync::Arc<[(String, Vec<usize>)]>,
        Option<std::sync::Arc<[TrackPoint]>>,
    ) {
        let TrackViewRequest {
            section,
            scope,
            start,
            end,
            bins,
            max_points,
        } = request;
        let (section, start, end, bins) = (*section, *start, *end, *bins);
        let mut per_protocol = Vec::new();
        if bins > 0 && !entries.is_empty() {
            let custom = match scope {
                PageScope::Custom(id) => self
                    .published_custom_track(section, *id)
                    .and_then(|track| track.cache.as_ref())
                    .and_then(|cache| cache.track.as_ref()),
                _ => None,
            };
            let indexed = self.index.get(&section).and_then(|idx| match scope {
                PageScope::Overall => Some(&idx.protocol_times),
                PageScope::Application(key) => idx.application_protocol_times(key),
                _ => None,
            });
            if let Some(protocols) = custom {
                let mut primary = super::timestamp_bins(entries, start, end, bins);
                for (protocol, times) in &protocols.times {
                    let values = indexed_time_bins(times.view(&self.packets), start, end, bins);
                    if values.iter().all(|&value| value == 0) {
                        continue;
                    }
                    for (total, &count) in primary.iter_mut().zip(&values) {
                        *total -= count;
                    }
                    per_protocol.push((protocol.clone(), values));
                }
                if primary.iter().any(|&count| count != 0) {
                    let protocol = protocols
                        .primary
                        .as_ref()
                        .expect("timed custom track protocol");
                    per_protocol.push((protocol.clone(), primary));
                    per_protocol.sort_unstable_by(|a, b| a.0.cmp(&b.0));
                }
            } else if let Some(series) = indexed {
                for (protocol, times) in series {
                    let values = indexed_time_bins(times.view(&self.packets), start, end, bins);
                    if values.iter().any(|&value| value != 0) {
                        per_protocol.push((protocol.clone(), values));
                    }
                }
            } else if let Some(protocol) = totals.single_protocol() {
                // The exact address timestamp index is sufficient when one
                // protocol accounts for the entire track, even on live pans.
                per_protocol.push((
                    protocol.to_owned(),
                    super::timestamp_bins(entries, start, end, bins),
                ));
            } else {
                // Mixed-protocol addresses share one timestamp series. Walk
                // it once and borrow interned protocol names in the hot loop.
                let mut counts = std::collections::BTreeMap::<&str, Vec<usize>>::new();
                let mut bin = 0;
                let mut edge = super::time_bin_edge(start, end, bins, 1);
                for (time, id) in entries.iter() {
                    while bin + 1 < bins && time >= edge {
                        bin += 1;
                        edge = super::time_bin_edge(start, end, bins, bin + 1);
                    }
                    counts
                        .entry(self.packets[id].protocol.as_str())
                        .or_insert_with(|| vec![0; bins])[bin] += 1;
                }
                per_protocol.extend(
                    counts
                        .into_iter()
                        .map(|(name, values)| (name.to_owned(), values)),
                );
            }
        }
        let points = (entries.len() <= *max_points).then(|| {
            entries
                .iter()
                .map(|(time, id)| TrackPoint {
                    id,
                    time,
                    protocol: self.packets[id].protocol.clone(),
                })
                .collect::<Vec<_>>()
                .into()
        });
        (per_protocol.into(), points)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn query() -> PageQuery {
        PageQuery {
            section: 0,
            start: 0.0,
            end: 18.0,
            scope: PageScope::Overall,
            text: String::new(),
            offset: 10,
            limit: 5,
        }
    }
    #[test]
    fn pages_are_bounded_ordered_and_versioned() {
        let session = super::super::sample();
        let page = session.packet_page(&query());
        assert_eq!(page.revision, session.data_revision());
        assert_eq!(page.total, 180);
        assert_eq!(
            page.rows.iter().map(|row| row.id).collect::<Vec<_>>(),
            vec![10, 11, 12, 13, 14]
        );
        let mut q = query();
        q.end = 1.0;
        q.offset = 0;
        q.limit = 3000;
        let page = session.packet_page(&q);
        assert_eq!(page.total, 10);
        assert_eq!(page.rows.len(), 10);
        q.scope = PageScope::Protocol("does-not-exist".into());
        assert_eq!(session.packet_page(&q).total, 0);
        q.scope = PageScope::Overall;
        q.text = "unlikely-nonexistent-string".into();
        assert_eq!(session.packet_page(&q).total, 0);
    }

    #[test]
    fn active_indexed_historical_window_reuses_suffix_and_rebuilds_for_late_frames() {
        use protocol_analyzer_core::{Observation, SourceMetadata};
        let source = SourceMetadata { backend: "window-cache-test".into(), interface: None, clock: None };
        let raw = super::super::sample().raw(0).unwrap();
        let packet = |time: u64, section| Observation {
            timestamp_ticks: Some(time), ticks_per_second: Some(1),
            timestamp_offset_seconds: Some(0), interface_id: 0, section,
            linktype: 1, original_len: raw.len() as u32, data: raw.clone(),
        };
        let mut session = Session::new_live_indexed(source).unwrap();
        session.append_live((0..4_000).map(|i| packet(i, 0))
            .chain(std::iter::once(packet(0, 1))).collect()).unwrap();
        assert!(!session.live_finished);
        let query = FrameQuery {
            section: 0, scope: PageScope::Overall, protocol: ProtocolQuery::All,
            filter: PacketFilterSet::default(), text: session.packets[0].protocol.to_lowercase(),
        };
        let (start, end) = (100.0, 701.0);
        assert!(!session.should_prepare_frame_query(&query, start, end));
        let initial = session.with_frame_range(&query, start, end, |r| r.ids().collect::<Vec<_>>());
        assert_eq!(initial.len(), 601);
        assert!(session.query_cache().is_none(), "no full-history query was created");
        let (pointer, old_revision, covered_start, covered_end) = {
            let cache = session.frame_window_cache.lock().unwrap();
            assert_eq!(cache.len(), 1);
            let entry = &cache[0];
            let (series, _) = session.query_series(&query);
            assert!(TrackRange::between(series, entry.start, entry.end).count() <= LIVE_WINDOW_QUERY_CANDIDATES,
                "live window including padding must remain bounded");
            (entry.matches.as_ptr(), entry.revision, entry.start, entry.end)
        };
        assert!(!pointer.is_null());
        session.append_live(vec![packet(9_000, 0), packet(300, 1)]).unwrap();
        let unaffected = session.with_frame_range(&query, start, end, |r| r.ids().collect::<Vec<_>>());
        assert_eq!(unaffected, initial);
        {
            let cache = session.frame_window_cache.lock().unwrap();
            assert_eq!(cache.len(), 1, "no old projection was rebuilt");
            assert_eq!(cache[0].matches.as_ptr(), pointer, "reuse original allocation");
            assert!(old_revision.is_prefix_of(cache[0].revision));
            assert_eq!(cache[0].revision, session.data_revision());
        }

        // A late arrival in the padded coverage but outside the requested
        // range must also invalidate, otherwise a later pan would miss it.
        let late_time = (end + covered_end) / 2.0;
        assert!(late_time > end && late_time < covered_end && covered_start < start);
        let late_tick = late_time.floor() as u64;
        assert!((late_tick as f64) > end && (late_tick as f64) < covered_end);
        let late_id = session.packets.len();
        session.append_live(vec![packet(late_tick, 0)]).unwrap();
        assert_eq!(session.with_frame_range(&query, start, end, |r| r.ids().collect::<Vec<_>>()), initial);
        {
            let cache = session.frame_window_cache.lock().unwrap();
            assert_eq!(cache.len(), 2, "late frame must rebuild the projection");
            assert_ne!(cache.last().unwrap().matches.as_ptr(), pointer);
        }
        let panned = session.with_frame_range(&query, start, late_tick as f64 + 1.0, |r| r.ids().collect::<Vec<_>>());
        assert!(panned.contains(&late_id), "reused coverage must include the late arrival");
        let last_pointer = session.frame_window_cache.lock().unwrap().last().unwrap().matches.as_ptr();
        session.append_live((0..=WINDOW_QUERY_APPEND_CHECK_LIMIT).map(|i| packet(10_000 + i as u64, 0)).collect()).unwrap();
        assert_eq!(session.with_frame_range(&query, start, end, |r| r.ids().collect::<Vec<_>>()), initial);
        assert_ne!(session.frame_window_cache.lock().unwrap().last().unwrap().matches.as_ptr(), last_pointer,
            "a suffix above the inline cap must take the exact rebuild path");

        // Preserve same-interaction results for a broad live query below the
        // existing preparation threshold; larger histories are tested below.
        assert!(session.packets.len() < 100_000);
        assert!(!session.should_prepare_frame_query(&query, 0.0, 4_000.0));
        assert!(session.query_cache().is_none());

        // Raw transport matching remains paced even for a small viewport.
        let key = protocol_analyzer_core::inspect_transport(1, &raw).unwrap().flow_key(0, 0);
        let mut raw_query = query.clone();
        raw_query.filter = PacketFilterSet::new(
            super::super::packet_filter::FilterMode::All,
            vec![super::super::packet_filter::FilterCondition {
                relation: super::super::packet_filter::FilterRelation::Is,
                predicate: super::super::packet_filter::FilterPredicate::TransportFlow(key),
            }],
        ).unwrap();
        assert!(session.should_prepare_frame_query(&raw_query, start, end));
        assert!(session.query_cache().is_none());
        assert!(!session.prepare_frame_query(&query, Instant::now()), "wide cold query starts in a bounded scan block");
    }

    #[test]
    fn cold_filters_use_only_inline_candidates_and_keep_tied_replay_exact() {
        let mut session = super::super::sample();
        let display = session.packets[0].display.clone();
        let text = session.packets[0].protocol.to_lowercase();
        let mut postings = TimePostings::default();
        session.packets = (0..100_000)
            .map(|id| {
                postings.push(id);
                Packet {
                    time: if id == 127 { 126.0 } else { id as f64 },
                    section: 0,
                    original_len: 0,
                    display: display.clone(),
                }
            })
            .collect();
        session.index.get_mut(&0).unwrap().times = postings;
        let query = FrameQuery {
            section: 0,
            scope: PageScope::Overall,
            protocol: ProtocolQuery::All,
            filter: PacketFilterSet::new(
                super::super::packet_filter::FilterMode::All,
                vec![super::super::packet_filter::FilterCondition {
                    relation: super::super::packet_filter::FilterRelation::Is,
                    predicate: super::super::packet_filter::FilterPredicate::TextContains(text),
                }],
            )
            .unwrap(),
            text: String::new(),
        };
        let start = 100.0;
        let end = start + INLINE_PACKET_LIST_ROWS as f64;
        assert!(!session.should_prepare_frame_query(&query, start, end + 1.0));
        assert!(!session.should_prepare_frame_query(&query, start, end));
        let check_page = |range: TrackRange<'_>| {
            assert_eq!(range.count(), INLINE_PACKET_LIST_ROWS);
            assert_eq!(range.page_ids(0, 2).collect::<Vec<_>>(), [100, 101]);
            assert_eq!(
                range
                    .page_ids(INLINE_PACKET_LIST_ROWS - 2, usize::MAX)
                    .collect::<Vec<_>>(),
                [598, 599],
            );
            assert_eq!(range.page_ids(usize::MAX, 1).len(), 0);
            let cursor = Some((126.0, 126));
            let prefix = range.through(126.0, cursor);
            assert_eq!(prefix.page_ids(24, 10).collect::<Vec<_>>(), [124, 125, 126]);
            assert_eq!(
                range.step(126.0, cursor, true, |_| true),
                Some((126.0, 127))
            );
        };
        session.with_frame_range(&query, start, end, check_page);
        assert!(
            session.query_cache().is_none(),
            "thin filter retains no track cache"
        );

        assert_eq!(
            session.with_frame_range(&query, start, end + 1.0, |r| r.count()),
            501
        );
        assert_eq!(session.frame_window_cache.lock().unwrap().len(), 1);
        let mut missing = query.clone();
        missing.text = "no matching packet".into();
        assert_eq!(
            session.with_frame_range(&missing, start, end + 1.0, |r| r.count()),
            0
        );
        assert_eq!(
            session.with_frame_range(&query, start, end + 1.0, |r| r.count()),
            501
        );
        assert_eq!(session.frame_window_cache.lock().unwrap().len(), 2);

        // Active capture can answer this bounded metadata-only range inline.
        let format = session.capture.format;
        session.capture.format = "live";
        session.live_finished = false;
        assert!(!session.should_prepare_frame_query(&query, start, end + 1.0));
        session.capture.format = format;

        // Crossing the existing inline boundary can still warm the full index.
        assert!(session.prepare_frame_query(&query, Instant::now() + Duration::from_secs(5)));
        assert_eq!(
            session.query_cache().as_ref().unwrap().matches.len(),
            100_000
        );
        session.with_frame_range(&query, start, end, check_page);
        assert_eq!(
            session.with_frame_range(&query, start, end + 1.0, |range| range.count()),
            501
        );
    }

    #[test]
    fn exact_flow_uses_safe_small_endpoint_posting_and_falls_back_on_unknowns() {
        use super::super::packet_filter::{
            FilterCondition, FilterMode, FilterPredicate, FilterRelation,
        };
        use protocol_analyzer_core::{Observation, SourceMetadata};
        let forward = super::super::sample().raw(0).unwrap();
        let mut reverse = forward.clone();
        reverse[26..30].copy_from_slice(&forward[30..34]);
        reverse[30..34].copy_from_slice(&forward[26..30]);
        reverse[34..36].copy_from_slice(&forward[36..38]);
        reverse[36..38].copy_from_slice(&forward[34..36]);
        let key = protocol_analyzer_core::inspect_transport(1, &forward)
            .unwrap()
            .flow_key(0, 0);
        let mut session = Session::new_live(SourceMetadata {
            backend: "flow seed test".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        let observation = |id: u64, data: Vec<u8>| Observation {
            timestamp_ticks: Some(id),
            ticks_per_second: Some(1),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: data.len() as u32,
            data,
        };
        let mut frames = Vec::new();
        for id in 0..1000u64 {
            let mut raw = forward.clone();
            raw[26..30].copy_from_slice(&[198, 51, 100, 1]);
            raw[30..34].copy_from_slice(&[203, 0, 113, 1]);
            if id < 10 {
                raw[26..30].copy_from_slice(&forward[26..30]);
            }
            if id < 4 {
                raw[30..34].copy_from_slice(&forward[30..34]);
            }
            frames.push(observation(id, raw));
        }
        frames.push(observation(1000, forward.clone()));
        frames.push(observation(1001, reverse.clone()));
        session.append_live(frames).unwrap();
        let exact = PacketFilterSet::for_transport_flow(key);
        let query = FrameQuery {
            section: 0,
            scope: PageScope::Overall,
            protocol: ProtocolQuery::All,
            filter: exact.clone(),
            text: String::new(),
        };
        let (seed, _) = session.query_series(&query);
        assert_eq!(seed.len(), 6); // Four shared-endpoint packets plus two true frames.
        let full = session.replay_times(0, &PageScope::Overall, None);
        let mut text = TextMatchMemo::default();
        let expected: Vec<_> = full
            .ids()
            .filter(|&id| exact.matches(&session, id, &mut text))
            .collect();
        assert_eq!(expected, [0, 1, 2, 3, 1000, 1001]);
        assert_eq!(
            session.with_frame_range(&query, -1.0, 2000.0, |r| r.ids().collect::<Vec<_>>()),
            expected
        );
        session.set_custom_track(7, exact.clone());
        while !session.prepare_custom_tracks(Instant::now() + Duration::from_millis(10)) {}
        let custom = FrameQuery {
            scope: PageScope::Custom(7),
            filter: PacketFilterSet::default(),
            ..query.clone()
        };
        assert_eq!(
            session.with_frame_range(&custom, -1.0, 2000.0, |r| r.ids().collect::<Vec<_>>()),
            expected
        );
        session.append_live(vec![observation(1, reverse)]).unwrap();
        while !session.prepare_custom_tracks(Instant::now() + Duration::from_millis(10)) {}
        assert_eq!(
            session.with_frame_range(&custom, -1.0, 2000.0, |r| r.ids().collect::<Vec<_>>()),
            [0, 1, 1002, 2, 3, 1000, 1001]
        );
        let flow = FilterCondition {
            relation: FilterRelation::Is,
            predicate: FilterPredicate::TransportFlow(key),
        };
        let other = FilterCondition {
            relation: FilterRelation::Is,
            predicate: FilterPredicate::Protocol("UDP".into()),
        };
        let or = PacketFilterSet::from_rows(vec![vec![flow.clone()], vec![other]]).unwrap();
        let negated = PacketFilterSet::new(
            FilterMode::All,
            vec![FilterCondition {
                relation: FilterRelation::IsNot,
                ..flow
            }],
        )
        .unwrap();
        for filter in [or, negated] {
            let q = FrameQuery {
                filter,
                ..query.clone()
            };
            assert_eq!(session.query_series(&q).0.len(), 1003);
        }
        let mut arp = vec![0u8; 42];
        arp[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
        arp[14..16].copy_from_slice(&1u16.to_be_bytes());
        arp[16..18].copy_from_slice(&0x0800u16.to_be_bytes());
        arp[18] = 6;
        arp[19] = 4;
        let mut icmp = forward.clone();
        icmp[23] = 1;
        session
            .append_live(vec![
                observation(2, vec![0; 10]),
                observation(3, arp),
                observation(4, icmp),
            ])
            .unwrap();
        assert_eq!(
            session.query_series(&query).0.len(),
            8,
            "non-transport frames must retain the seed"
        );
        while !session.prepare_custom_tracks(Instant::now() + Duration::from_millis(10)) {}
        assert_eq!(
            session.with_frame_range(&custom, -1.0, 2000.0, |r| r.ids().collect::<Vec<_>>()),
            [0, 1, 1002, 2, 3, 1000, 1001]
        );
        // Force a real valid transport observation with missing projected ports.
        // It can match via raw fallback, so the section must stop seeding.
        let source = SourceMetadata {
            backend: "missing projection".into(),
            interface: None,
            clock: None,
        };
        let mut prepared =
            super::super::PreparedLiveBatch::plain(source, vec![observation(2, forward)]).unwrap();
        prepared.displays[0].ports = super::super::TransportPorts::default();
        session.commit_prepared(prepared).unwrap();
        assert_eq!(
            session.query_series(&query).0.len(),
            1007,
            "valid transport missing its projection must force fallback"
        );
        while !session.prepare_custom_tracks(Instant::now() + Duration::from_millis(10)) {}
        assert_eq!(
            session.with_frame_range(&custom, -1.0, 2000.0, |r| r.ids().collect::<Vec<_>>()),
            [0, 1, 1002, 2, 1006, 3, 1000, 1001]
        );
    }

    #[test]
    fn exact_flow_seed_matches_full_scan_for_pktap_sections_interfaces_and_untimed() {
        use protocol_analyzer_core::{Observation, SourceMetadata};
        let raw = super::super::sample().raw(0).unwrap();
        let key = protocol_analyzer_core::inspect_transport(1, &raw)
            .unwrap()
            .flow_key(0, 0);
        let wrap = |payload: &[u8], v2: bool| {
            let mut data = if v2 {
                let mut data = vec![0; 40];
                data[0] = 40;
                data[6..8].copy_from_slice(&1u16.to_le_bytes());
                data[36..40].copy_from_slice(&0x0008_0000u32.to_le_bytes());
                data
            } else {
                let mut data = vec![0; 108];
                data[..4].copy_from_slice(&108u32.to_le_bytes());
                data[4..8].copy_from_slice(&1u32.to_le_bytes());
                data[8..12].copy_from_slice(&1u32.to_le_bytes());
                data
            };
            data.extend_from_slice(payload);
            data
        };
        let make = |ticks, section, interface_id, data: Vec<u8>| Observation {
            timestamp_ticks: ticks,
            ticks_per_second: Some(1_000_000),
            timestamp_offset_seconds: Some(0),
            interface_id,
            section,
            linktype: protocol_analyzer_core::pktap::DLT_PKTAP,
            original_len: data.len() as u32,
            data,
        };
        let mut other = raw.clone();
        other[26..30].copy_from_slice(&[198, 51, 100, 1]);
        other[30..34].copy_from_slice(&[203, 0, 113, 1]);
        let mut session = Session::new_live(SourceMetadata {
            backend: "pktap seed test".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session
            .append_live(vec![
                make(Some(2_000_000), 0, 0, wrap(&raw, false)),
                make(Some(1_000_000), 0, 0, wrap(&raw, true)),
                make(Some(1_000_000), 0, 0, wrap(&raw, false)),
                make(Some(3_000_000), 0, 1, wrap(&raw, false)),
                make(Some(3_000_000), 1, 0, wrap(&raw, false)),
                make(None, 0, 0, wrap(&raw, false)),
                make(Some(4_000_000), 0, 0, wrap(&other, false)),
            ])
            .unwrap();
        let filter = PacketFilterSet::for_transport_flow(key);
        let query = FrameQuery {
            section: 0,
            scope: PageScope::Overall,
            protocol: ProtocolQuery::All,
            filter: filter.clone(),
            text: String::new(),
        };
        let full = session.replay_times(0, &PageScope::Overall, None);
        let mut text = TextMatchMemo::default();
        let expected: Vec<_> = full
            .ids()
            .filter(|&id| filter.matches(&session, id, &mut text))
            .collect();
        assert_eq!(expected, [1, 2, 0]);
        assert_eq!(
            session.with_frame_range(&query, -2.0, 4.0, |r| r.ids().collect::<Vec<_>>()),
            expected
        );
        assert_eq!(session.packet_timestamp_ns(5), None);
        assert!(session.query_series(&query).0.len() < full.len());
        session.set_custom_track(8, filter);
        while !session.prepare_custom_tracks(Instant::now() + Duration::from_millis(10)) {}
        let custom = FrameQuery {
            scope: PageScope::Custom(8),
            filter: PacketFilterSet::default(),
            ..query
        };
        assert_eq!(
            session.with_frame_range(&custom, -2.0, 4.0, |r| r.ids().collect::<Vec<_>>()),
            expected
        );
    }

    #[test]
    fn transport_flow_query_is_paced_even_below_history_scan_threshold() {
        use protocol_analyzer_core::{Observation, SourceMetadata};
        let raw = super::super::sample().raw(0).unwrap();
        let key = protocol_analyzer_core::inspect_transport(1, &raw)
            .unwrap()
            .flow_key(0, 0);
        let mut session = Session::new_live(SourceMetadata {
            backend: "paced transport filter test".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session
            .append_live(
                (0..40)
                    .map(|tick| Observation {
                        timestamp_ticks: Some(tick),
                        ticks_per_second: Some(1),
                        timestamp_offset_seconds: Some(0),
                        interface_id: 0,
                        section: 0,
                        linktype: 1,
                        original_len: raw.len() as u32,
                        data: raw.clone(),
                    })
                    .collect(),
            )
            .unwrap();
        let query = FrameQuery {
            section: 0,
            scope: PageScope::Overall,
            protocol: ProtocolQuery::All,
            filter: PacketFilterSet::for_transport_flow(key),
            text: String::new(),
        };
        assert!(session.should_prepare_frame_query(&query, 0.0, 40.0));
        assert!(!session.prepare_frame_query(&query, Instant::now()));
        assert!(session.prepare_frame_query(&query, Instant::now() + Duration::from_secs(2)));
        session.with_frame_range(&query, 0.0, 40.0, |range| {
            assert_eq!(range.ids().collect::<Vec<_>>(), (0..40).collect::<Vec<_>>());
        });
    }

    #[test]
    fn million_frame_live_filter_defers_large_backlog_and_keeps_late_ids_unique() {
        let mut session = super::super::sample();
        let display = session.packets[0].display.clone();
        let text = session.packets[0].protocol.to_lowercase();
        let old_len = 1_300_000usize;
        let new_len = 81_920usize;
        session.capture.format = "live";
        session.live_finished = false;
        session.packets = (0..old_len)
            .map(|id| Packet {
                time: id as f64,
                section: 0,
                original_len: 0,
                display: display.clone(),
            })
            .collect();
        let mut postings = TimePostings::default();
        for id in 0..old_len {
            postings.push(id);
        }
        session.index.get_mut(&0).unwrap().times = postings.clone();
        let query = FrameQuery {
            section: 0,
            scope: PageScope::Overall,
            protocol: ProtocolQuery::All,
            filter: PacketFilterSet::default(),
            text,
        };
        *session.query_cache() = Some(FrameQueryCache {
            query: query.clone(),
            revision: session.data_revision(),
            matches: postings,
            scanned: None,
            track: None,
        });
        let mut late = Vec::with_capacity(new_len);
        for id in old_len..old_len + new_len {
            let time = if id % 2 == 0 {
                100.0
            } else {
                (id - old_len) as f64 + 0.5
            };
            session.packets.push(Packet {
                time,
                section: 0,
                original_len: 0,
                display: display.clone(),
            });
            late.push((time, id));
        }
        session
            .index
            .get_mut(&0)
            .unwrap()
            .times
            .append(&session.packets, late);
        assert!(session.should_prepare_frame_query(&query, 0.0, old_len as f64 + 1.0));
        assert!(!session.should_prepare_frame_query(&query, 0.0, 1.0));
        // Previous policy treated this exact backlog (<100k) as inline. Run
        // that same synchronous path against a separate copy of the cache.
        let original = session.query_cache().take().unwrap();
        *session.query_cache() = Some(FrameQueryCache {
            query: original.query.clone(),
            revision: original.revision,
            matches: original.matches.clone(),
            scanned: None,
            track: None,
        });
        assert!(session.data_revision().packet_count - original.revision.packet_count < 100_000);
        let started = Instant::now();
        let legacy_count =
            session.with_frame_range(&query, 0.0, old_len as f64 + 1.0, |range| range.count());
        let legacy_time = started.elapsed();
        assert_eq!(legacy_count, old_len + new_len);
        *session.query_cache() = Some(original);
        let mut calls = 0;
        let mut elapsed = Vec::new();
        loop {
            let started = Instant::now();
            let done = session.prepare_frame_query(&query, started);
            elapsed.push(started.elapsed());
            calls += 1;
            if done {
                break;
            }
            // Capture may advance while this cursor is being prepared. Use
            // one late frame every ten slices to verify eventual catch-up.
            if calls % 10 == 0 && calls <= 70 {
                let id = session.packets.len();
                let time = old_len as f64 - 0.25;
                session.packets.push(Packet {
                    time,
                    section: 0,
                    original_len: 0,
                    display: display.clone(),
                });
                session
                    .index
                    .get_mut(&0)
                    .unwrap()
                    .times
                    .append(&session.packets, vec![(time, id)]);
            }
            assert!(calls <= 100, "incremental scan failed to make progress");
        }
        assert!(calls >= 2, "backlog must require multiple paced slices");
        eprintln!(
            "1.3m filter backlog={} legacy_sync_us={} slices={} max_slice_us={} final_slice_us={}",
            new_len,
            legacy_time.as_micros(),
            calls,
            elapsed.iter().max().unwrap().as_micros(),
            elapsed.last().unwrap().as_micros()
        );
        assert!(!session.should_prepare_frame_query(&query, 0.0, old_len as f64 + 1.0));
        session.with_frame_range(&query, 0.0, old_len as f64 + 1.0, |range| {
            assert_eq!(range.count(), session.packets.len());
            let mut seen = vec![false; session.packets.len()];
            let mut previous: Option<(f64, usize)> = None;
            for id in range.ids() {
                assert!(!std::mem::replace(&mut seen[id], true), "duplicate ID {id}");
                let current = (session.packets[id].time, id);
                if let Some(prior) = previous {
                    assert!(prior
                        .0
                        .total_cmp(&current.0)
                        .then(prior.1.cmp(&current.1))
                        .is_le());
                }
                previous = Some(current);
            }
            assert!(seen.into_iter().all(|present| present));
        });
    }

    #[test]
    fn window_filter_invalidates_for_late_arrivals_and_changed_custom_track() {
        use super::super::packet_filter::{
            FilterCondition, FilterMode, FilterPredicate, FilterRelation,
        };
        use protocol_analyzer_core::{Observation, SourceMetadata};
        let bytes = super::super::sample().raw(0).unwrap();
        let mut session = Session::new_live(SourceMetadata {
            backend: "window-cache test".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        let packet = |time| Observation {
            timestamp_ticks: Some(time),
            ticks_per_second: Some(1),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: bytes.len() as u32,
            data: bytes.clone(),
        };
        session
            .append_live((0..1600).map(packet).collect())
            .unwrap();
        let mut query = FrameQuery {
            section: 0,
            scope: PageScope::Overall,
            protocol: ProtocolQuery::All,
            filter: PacketFilterSet::default(),
            text: session.packets[0].protocol.to_lowercase(),
        };
        let ids = |session: &Session, query: &FrameQuery| {
            session.with_frame_range(query, 100.0, 701.0, |r| r.ids().collect::<Vec<_>>())
        };
        assert!(!session.should_prepare_frame_query(&query, 100.0, 701.0));
        assert_eq!(ids(&session, &query), (100..701).collect::<Vec<_>>());
        assert!(session.query_cache().is_none(), "bounded live viewport must not build the full-history projection");
        {
            let windows = session.frame_window_cache.lock().unwrap();
            assert_eq!(windows.len(), 1);
            let (series, _) = session.query_series(&query);
            assert!(TrackRange::between(series, windows[0].start, windows[0].end).count()
                <= LIVE_WINDOW_QUERY_CANDIDATES);
        }
        session.finish_live(
            protocol_analyzer_core::StopReason::UserStopped,
            protocol_analyzer_core::Knowledge::Unknown,
            protocol_analyzer_core::Knowledge::Unknown,
            protocol_analyzer_core::Knowledge::Unknown,
        );
        *session.query_cache() = None;
        assert_eq!(ids(&session, &query), (100..701).collect::<Vec<_>>());
        assert_eq!(session.frame_window_cache.lock().unwrap().len(), 1);
        session.append_live(vec![packet(100), packet(701)]).unwrap();
        let got = ids(&session, &query);
        assert_eq!(&got[..3], &[100, 1600, 101]);
        assert_eq!(got.len(), 602);
        assert!(!got.contains(&1601));

        let all = PacketFilterSet::default();
        session.set_custom_track(7, all);
        assert!(session.prepare_custom_tracks(Instant::now() + Duration::from_secs(5)));
        query.scope = PageScope::Custom(7);
        assert_eq!(ids(&session, &query), got);
        let none = PacketFilterSet::new(
            FilterMode::All,
            vec![FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::TextContains("no matching packet".into()),
            }],
        )
        .unwrap();
        session.set_custom_track(7, none);
        assert!(session.prepare_custom_tracks(Instant::now() + Duration::from_secs(5)));
        assert!(ids(&session, &query).is_empty());
    }

    #[test]
    fn text_page_cache_reuses_scope_and_invalidates_after_late_append() {
        use protocol_analyzer_core::{Observation, SourceMetadata};
        let bytes = super::super::sample().raw(0).unwrap();
        let mut session = Session::new_live(SourceMetadata {
            backend: "test".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        let packet = |time| Observation {
            timestamp_ticks: Some(time),
            ticks_per_second: Some(1),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: bytes.len() as u32,
            data: bytes.clone(),
        };
        session.append_live(vec![packet(2), packet(4)]).unwrap();
        let mut q = query();
        q.start = -2.0;
        q.end = 3.0;
        q.offset = 0;
        q.text = session.packets[0].protocol.to_lowercase();
        let full = FrameQuery {
            section: q.section,
            scope: q.scope.clone(),
            protocol: ProtocolQuery::All,
            filter: PacketFilterSet::default(),
            text: q.text.clone(),
        };
        assert!(session.prepare_frame_query(&full, Instant::now() + Duration::from_secs(1)));
        assert_eq!(session.packet_page(&q).total, 2);
        {
            let mut cache = session.frame_query_cache.lock().unwrap();
            cache.as_mut().unwrap().matches.reserve(8);
        }
        let original_ptr = session
            .frame_query_cache
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .matches
            .as_ptr();
        let mut other_section = packet(5);
        other_section.section = 1;
        session.append_live(vec![other_section]).unwrap();
        assert_eq!(session.packet_page(&q).total, 2);
        assert_eq!(
            session
                .frame_query_cache
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .matches
                .as_ptr(),
            original_ptr
        );
        session.append_live(vec![packet(5)]).unwrap();
        q.end = 4.0;
        assert_eq!(
            session
                .packet_page(&q)
                .rows
                .iter()
                .map(|r| r.id)
                .collect::<Vec<_>>(),
            vec![0, 1, 3]
        );
        assert_eq!(
            session
                .frame_query_cache
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .matches
                .as_ptr(),
            original_ptr
        );
        q.start = 1.0;
        assert_eq!(session.packet_page(&q).total, 2);
        session.append_live(vec![packet(1)]).unwrap();
        q.start = -2.0;
        let page = session.packet_page(&q);
        assert_eq!(page.total, 4);
        assert_eq!(
            page.rows.iter().map(|r| r.id).collect::<Vec<_>>(),
            vec![4, 0, 1, 3]
        );
        q.scope = PageScope::Protocol("not-a-protocol".into());
        assert_eq!(session.packet_page(&q).total, 0);
    }

    #[test]
    fn pending_frame_query_cancels_and_publishes_only_complete_results() {
        use protocol_analyzer_core::{Observation, SourceMetadata};

        let bytes = super::super::sample().raw(0).unwrap();
        let mut session = Session::new_live(SourceMetadata {
            backend: "synthetic".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session
            .append_live(
                (0..2500)
                    .map(|id| Observation {
                        timestamp_ticks: Some(id / 4),
                        ticks_per_second: Some(1),
                        timestamp_offset_seconds: Some(0),
                        interface_id: 0,
                        section: 0,
                        linktype: 1,
                        original_len: bytes.len() as u32,
                        data: bytes.clone(),
                    })
                    .collect(),
            )
            .unwrap();
        let mut query = FrameQuery {
            section: 0,
            scope: PageScope::Overall,
            protocol: ProtocolQuery::Exact("UDP"),
            filter: PacketFilterSet::default(),
            text: "udp if 0".into(),
        };
        assert!(!session.prepare_frame_query(&query, Instant::now()));
        assert_eq!(session.query_cache().as_ref().unwrap().matches.len(), 1024);
        session.cancel_frame_query_except(Some(&query));
        assert_eq!(
            session.with_frame_range(&query, 0.0, 125.0, |range| range.count()),
            INLINE_PACKET_LIST_ROWS
        );
        assert_eq!(session.query_cache().as_ref().unwrap().matches.len(), 1024);
        assert!(!session.prepare_frame_query(&query, Instant::now()));
        assert_eq!(session.query_cache().as_ref().unwrap().matches.len(), 2048);
        let mut other = query.clone();
        other.text = "missing".into();
        session.cancel_frame_query_except(Some(&other));
        assert!(session.query_cache().is_none());
        assert!(!session.prepare_frame_query(&query, Instant::now()));
        session.cancel_frame_query();
        assert!(session.query_cache().is_none());

        query.text = "missing".into();
        assert!(!session.prepare_frame_query(&query, Instant::now()));
        assert!(!session.prepare_frame_query(&query, Instant::now()));
        assert!(session.prepare_frame_query(&query, Instant::now()));
        assert_eq!(
            session.with_frame_range(&query, 0.0, 625.0, |range| range.count()),
            0
        );
        query.text = "udp if 0".into();
        assert_eq!(
            session.with_frame_range(&query, 0.0, 625.0, |range| range.count()),
            2500
        );
    }

    #[test]
    fn indexed_protocol_views_match_scan_at_500k() {
        let mut session = super::super::sample();
        let display = session.packets[0].display.clone();
        let times: Vec<_> = (0..500_000).map(|id| (id as f64 / 1000.0, id)).collect();
        session.packets = times
            .iter()
            .map(|&(time, _)| Packet {
                time,
                section: 0,
                original_len: 0,
                display: display.clone(),
            })
            .collect();
        let idx = session.index.get_mut(&0).unwrap();
        let mut postings = TimePostings::default();
        for &(_, id) in &times {
            postings.push(id);
        }
        idx.times = postings.clone();
        idx.protocol_times.clear();
        idx.protocol_times.insert("ICMP".into(), postings);
        idx.protocols.clear();
        idx.protocols.insert("ICMP".into(), times.len());
        let scope = PageScope::Protocol("ICMP".into());
        for (start, end) in [(0.0, 500.0), (100.0, 100.025)] {
            let view = session.track_view(0, &scope, start, end, 100, 0);
            let mut expected = vec![0usize; 100];
            let edges: Vec<_> = (1..100)
                .map(|i| start + (end - start) * i as f64 / 100.0)
                .collect();
            for &(t, _) in &times {
                if t >= start && t < end {
                    let bin = edges.partition_point(|edge| *edge <= t);
                    expected[bin] += 1;
                }
            }
            assert_eq!(view.total, expected.iter().sum::<usize>());
            assert_eq!(&view.protocol_bins[0].1, &expected);
        }
        let started = std::time::Instant::now();
        for _ in 0..20 {
            std::hint::black_box(session.track_view(0, &scope, 0.0, 500.0, 500, 0));
        }
        let indexed = started.elapsed();
        let started = std::time::Instant::now();
        for _ in 0..20 {
            let mut bins = vec![0usize; 500];
            for &(t, _) in &times {
                bins[(t as usize).min(499)] += 1;
            }
            std::hint::black_box(bins);
        }
        eprintln!(
            "500k ICMP 20 x 500 bins: indexed={indexed:?}, scan={:?}",
            started.elapsed()
        );
    }
    #[test]
    fn dense_track_retains_last_timestamp_and_refreshes_it() {
        use protocol_analyzer_core::{Observation, SourceMetadata};
        let bytes = super::super::sample().raw(0).unwrap();
        let packet = |tick| Observation {
            timestamp_ticks: Some(tick),
            ticks_per_second: Some(1_000),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: bytes.len() as u32,
            data: bytes.clone(),
        };
        let mut session = Session::new_live(SourceMetadata {
            backend: "dense endpoint".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session
            .append_live((0..=1024).map(packet).collect())
            .unwrap();
        let scope = PageScope::Overall;
        let mut view = session.track_view(0, &scope, 0.0, 2.0, 16, 1024);
        assert_eq!(view.total, 1025);
        assert!(view.points.is_none());
        assert_eq!(view.last_time, Some(1.024));
        session.append_live(vec![packet(1500)]).unwrap();
        view.refresh(&session, (0.0, 2.0), 16);
        assert_eq!(view.last_time, Some(1.5));
        view.refresh(&session, (0.0, 1.0), 16);
        assert!(view.last_time.unwrap() < 1.0);
    }

    #[test]
    fn scoped_totals_include_untimed_and_views_are_half_open_after_append() {
        use protocol_analyzer_core::{Observation, SourceMetadata};
        let sample = super::super::sample();
        let bytes = sample.raw(0).unwrap();
        let packet = |time: Option<u64>| Observation {
            timestamp_ticks: time,
            ticks_per_second: time.map(|_| 1),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: bytes.len() as u32,
            data: bytes.clone(),
        };
        let mut session = Session::new_live(SourceMetadata {
            backend: "test".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session
            .append_live(vec![packet(Some(2)), packet(None)])
            .unwrap();
        session
            .append_live(vec![packet(Some(1)), packet(Some(3))])
            .unwrap();
        let scope = PageScope::Application(None);
        let catalog = session.track_catalog_page(0, 0, 128);
        assert_eq!(catalog.total, 1);
        assert_eq!(
            catalog.tracks[0]
                .protocol_totals
                .iter()
                .map(|(_, n)| n)
                .sum::<usize>(),
            4
        );
        let view = session.track_view(0, &scope, -1.0, 1.0, 4, 2);
        assert_eq!(view.total, 2);
        assert_eq!(
            view.protocol_totals.iter().map(|(_, n)| n).sum::<usize>(),
            4
        );
        assert_eq!(
            view.protocol_bins
                .iter()
                .flat_map(|(_, b)| b)
                .sum::<usize>(),
            2
        );
        assert_eq!(
            view.points
                .as_ref()
                .unwrap()
                .iter()
                .map(|p| p.id)
                .collect::<Vec<_>>(),
            vec![2, 0]
        );
        let dense = session.track_view(0, &scope, -1.0, 2.0, 3, 2);
        assert!(dense.points.is_none());
        let address = "192.0.2.1".parse().unwrap();
        let view = session.track_view(
            0,
            &PageScope::Address(address, AddressDirection::Source),
            -1.0,
            1.0,
            2,
            3,
        );
        assert_eq!(view.total, 2);
        assert_eq!(
            view.protocol_totals.iter().map(|(_, n)| n).sum::<usize>(),
            4
        );
        assert_eq!(
            view.protocol_bins
                .iter()
                .flat_map(|(_, b)| b)
                .sum::<usize>(),
            2
        );
        let imported = sample.track_view(0, &PageScope::Application(None), 0.0, 18.0, 18, 0);
        assert_eq!(
            imported
                .protocol_totals
                .iter()
                .map(|(_, n)| n)
                .sum::<usize>(),
            180
        );
        assert_eq!(
            imported
                .protocol_bins
                .iter()
                .flat_map(|(_, b)| b)
                .sum::<usize>(),
            180
        );
    }
    #[test]
    fn prepared_batches_commit_in_order_before_barrier_and_match_sync() {
        use protocol_analyzer_core::{Observation, SourceMetadata};
        let source = SourceMetadata {
            backend: "synthetic".into(),
            interface: Some("test".into()),
            clock: None,
        };
        let bytes = super::super::sample().raw(0).unwrap();
        let observation = |time| Observation {
            timestamp_ticks: Some(time),
            ticks_per_second: Some(10),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: bytes.len() as u32,
            data: bytes.clone(),
        };
        let batches = [
            vec![observation(10), observation(8)],
            vec![observation(13), observation(11)],
        ];
        let mut baseline = Session::new_live(source.clone()).unwrap();
        let mut actual = Session::new_live(source.clone()).unwrap();
        let mut worker = PreparationWorker::start(3);
        for (sequence, batch) in batches.iter().enumerate() {
            baseline.append_live(batch.clone()).unwrap();
            assert!(worker
                .try_send(PrepareCommand::Plain {
                    sequence: sequence as u64,
                    source: source.clone(),
                    observations: batch.clone()
                })
                .is_ok());
        }
        assert!(worker
            .try_send(PrepareCommand::Barrier { sequence: 2 })
            .is_ok());
        for sequence in 0..2 {
            match worker.results.recv_timeout(Duration::from_secs(2)).unwrap() {
                PrepareEvent::Prepared {
                    sequence: got,
                    result,
                } => {
                    assert_eq!(got, sequence);
                    actual.commit_prepared(result.unwrap()).unwrap();
                }
                _ => panic!("barrier overtook prepared work"),
            }
        }
        assert!(matches!(
            worker.results.recv_timeout(Duration::from_secs(2)).unwrap(),
            PrepareEvent::Barrier { sequence: 2 }
        ));
        assert_eq!(actual.packets.len(), baseline.packets.len());
        for id in 0..actual.packets.len() {
            assert_eq!(actual.raw(id).unwrap(), baseline.raw(id).unwrap());
            assert_eq!(actual.packets[id].time, baseline.packets[id].time);
            assert_eq!(actual.packets[id].protocol, baseline.packets[id].protocol);
            assert_eq!(actual.packet_endpoints(id), baseline.packet_endpoints(id));
            assert_eq!(
                actual.fields(id).unwrap().len(),
                baseline.fields(id).unwrap().len()
            );
        }
        assert_eq!(
            actual.time_bins(0, -1.0, 1.0, 10),
            baseline.time_bins(0, -1.0, 1.0, 10)
        );
        worker.close();
    }
    #[test]
    fn commit_barrier_requires_order_and_success() {
        use protocol_analyzer_core::SourceMetadata;
        let source = SourceMetadata {
            backend: "test".into(),
            interface: None,
            clock: None,
        };
        let mut session = Session::new_live(source).unwrap();
        let mut tracker = PreparationCommitter::new(0);
        assert!(tracker
            .commit_event(
                &mut session,
                PrepareEvent::Prepared {
                    sequence: 0,
                    result: Err("decode failed".into())
                }
            )
            .is_err());
        assert!(tracker
            .commit_event(&mut session, PrepareEvent::Barrier { sequence: 1 })
            .is_err());
        let mut other = PreparationCommitter::new(0);
        assert!(other
            .commit_event(&mut session, PrepareEvent::Barrier { sequence: 1 })
            .is_err());
        let mut clean = PreparationCommitter::new(4);
        assert_eq!(
            clean
                .commit_event(&mut session, PrepareEvent::Barrier { sequence: 4 })
                .unwrap(),
            Some(4)
        );
    }
    #[test]
    fn worker_has_bounded_queue_and_returns_pages() {
        let mut worker = SessionWorker::start(super::super::sample(), 1);
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let first = worker
            .try_submit(move |_| {
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
            })
            .ok()
            .unwrap();
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let second = worker
            .try_submit(|session| session.packet_page(&query()))
            .ok()
            .unwrap();
        assert!(matches!(
            worker.try_submit(|_| ()),
            Err((SubmitError::Busy, _))
        ));
        release_tx.send(()).unwrap();
        first.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(
            second.recv_timeout(Duration::from_secs(2)).unwrap().total,
            180
        );
        worker.close();
        assert!(matches!(
            worker.try_submit(|_| ()),
            Err((SubmitError::Closed, _))
        ));
    }
}

#[cfg(test)]
mod track_boundary_tests {
    use super::*;
    use protocol_analyzer_core::{Observation, SourceMetadata};

    #[test]
    fn mixed_address_exact_fractional_edge_matches_other_track_bin_queries() {
        let udp = super::super::sample().raw(0).unwrap();
        let mut icmp = udp.clone();
        icmp[23] = 1;
        icmp[34..42].copy_from_slice(&[8, 0, 0, 0, 0, 1, 0, 1]);
        let observation = |ticks, data: Vec<u8>| Observation {
            timestamp_ticks: Some(ticks),
            ticks_per_second: Some(100),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: data.len() as u32,
            data,
        };
        let mut session = Session::new_live(SourceMetadata {
            backend: "boundary-test".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session
            .append_live(vec![
                observation(0, udp.clone()),
                observation(10001, icmp),
                observation(10033, udp.clone()),
                observation(10097, udp),
            ])
            .unwrap();
        let scope = PageScope::Address("192.0.2.1".parse().unwrap(), AddressDirection::Source);
        let range = (100.01, 100.97);
        assert_eq!(
            super::super::time_bin_edge(range.0, range.1, 3, 1),
            session.packets[2].time
        );
        let view = session.track_view(0, &scope, range.0, range.1, 3, 4);
        assert_eq!(view.total, 2);
        assert_eq!(
            view.protocol_bins.as_ref(),
            &[
                ("ICMP".to_owned(), vec![1, 0, 0]),
                ("UDP".to_owned(), vec![0, 1, 0]),
            ]
        );
        assert_eq!(
            view.protocol_bins.as_ref(),
            session
                .track_view(0, &PageScope::Overall, range.0, range.1, 3, 4)
                .protocol_bins
                .as_ref()
        );
    }
}
