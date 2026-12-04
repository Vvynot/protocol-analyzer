//! Small reusable indexed-query and chart-cache types.
use super::{AddressMatchIndex, AppKey, Packet};
use std::{cmp::Ordering, ops::Range};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DataRevision {
    pub(super) session_id: u64,
    pub(super) packet_count: usize,
}
impl DataRevision {
    pub fn includes(self, id: usize) -> bool {
        id < self.packet_count
    }

    pub fn is_prefix_of(self, newer: Self) -> bool {
        self.session_id == newer.session_id && self.packet_count <= newer.packet_count
    }
}

/// A single track. CIDR matching uses a snapshot belonging to the same session and section.
#[derive(Clone, Copy)]
pub enum TrackScope<'a> {
    Overall,
    Application(Option<&'a AppKey>),
    Address(&'a AddressMatchIndex),
}
/// A time-ordered posting list. Repeated addresses borrow their times by
/// arrival ID from the existing packet rows; other indexes retain pairs.
#[derive(Clone, Copy)]
pub(super) enum OrderedTimes<'a> {
    Pairs(&'a [(f64, usize)]),
    Consecutive(usize, usize, &'a [Packet]),
    Compact(&'a [u32], &'a [Packet]),
    Wide(&'a [usize], &'a [Packet]),
}

impl<'a> OrderedTimes<'a> {
    pub(super) const EMPTY: Self = Self::Pairs(&[]);

    pub(super) fn len(self) -> usize {
        match self {
            Self::Pairs(pairs) => pairs.len(),
            Self::Consecutive(start, end, _) => end - start,
            Self::Compact(ids, _) => ids.len(),
            Self::Wide(ids, _) => ids.len(),
        }
    }

    pub(super) fn is_empty(self) -> bool {
        self.len() == 0
    }

    pub(super) fn slice(self, range: Range<usize>) -> Self {
        match self {
            Self::Pairs(pairs) => Self::Pairs(&pairs[range]),
            Self::Consecutive(start, end, packets) => {
                assert!(range.start <= range.end && range.end <= end - start);
                Self::Consecutive(start + range.start, start + range.end, packets)
            }
            Self::Compact(ids, packets) => Self::Compact(&ids[range], packets),
            Self::Wide(ids, packets) => Self::Wide(&ids[range], packets),
        }
    }

    fn id(self, n: usize) -> usize {
        match self {
            Self::Pairs(pairs) => pairs[n].1,
            Self::Consecutive(start, end, _) => {
                assert!(n < end - start);
                start + n
            }
            Self::Compact(ids, _) => ids[n] as usize,
            Self::Wide(ids, _) => ids[n],
        }
    }

    pub(super) fn ids(self) -> impl DoubleEndedIterator<Item = usize> + ExactSizeIterator + 'a {
        (0..self.len()).map(move |n| self.id(n))
    }

    pub(super) fn at(self, n: usize) -> (f64, usize) {
        match self {
            Self::Pairs(pairs) => pairs[n],
            Self::Consecutive(start, end, packets) => {
                assert!(n < end - start);
                let id = start + n;
                (packets[id].time, id)
            }
            Self::Compact(ids, packets) => {
                let id = ids[n] as usize;
                (packets[id].time, id)
            }
            Self::Wide(ids, packets) => {
                let id = ids[n];
                (packets[id].time, id)
            }
        }
    }

    pub(super) fn get(self, n: usize) -> Option<(f64, usize)> {
        (n < self.len()).then(|| self.at(n))
    }

    pub(super) fn last(self) -> Option<(f64, usize)> {
        self.len().checked_sub(1).map(|n| self.at(n))
    }

    pub(super) fn iter(
        self,
    ) -> impl DoubleEndedIterator<Item = (f64, usize)> + ExactSizeIterator + 'a {
        (0..self.len()).map(move |n| self.at(n))
    }

    pub(super) fn partition_point(self, mut p: impl FnMut((f64, usize)) -> bool) -> usize {
        match self {
            Self::Pairs(pairs) => pairs.partition_point(|&pair| p(pair)),
            Self::Consecutive(start, end, packets) => {
                range_partition(start, end, |id| p((packets[id].time, id)))
            }
            Self::Compact(ids, packets) => {
                ids.partition_point(|&id| p((packets[id as usize].time, id as usize)))
            }
            Self::Wide(ids, packets) => ids.partition_point(|&id| p((packets[id].time, id))),
        }
    }

    pub(super) fn binary_search_by(
        self,
        mut compare: impl FnMut((f64, usize)) -> Ordering,
    ) -> Result<usize, usize> {
        match self {
            Self::Pairs(pairs) => pairs.binary_search_by(|&pair| compare(pair)),
            Self::Consecutive(start, end, packets) => {
                let n = range_partition(start, end, |id| compare((packets[id].time, id)).is_lt());
                if start + n < end && compare((packets[start + n].time, start + n)).is_eq() {
                    Ok(n)
                } else {
                    Err(n)
                }
            }
            Self::Compact(ids, packets) => {
                ids.binary_search_by(|&id| compare((packets[id as usize].time, id as usize)))
            }
            Self::Wide(ids, packets) => ids.binary_search_by(|&id| compare((packets[id].time, id))),
        }
    }
}

fn range_partition(start: usize, end: usize, mut before: impl FnMut(usize) -> bool) -> usize {
    let mut low = 0;
    let mut high = end - start;
    while low < high {
        let mid = low + (high - low) / 2;
        if before(start + mid) {
            low = mid + 1;
        } else {
            high = mid;
        }
    }
    low
}

pub struct TrackRange<'a> {
    pub(super) entries: OrderedTimes<'a>,
}
impl TrackRange<'_> {
    pub(super) fn between(entries: OrderedTimes<'_>, start: f64, end: f64) -> TrackRange<'_> {
        if !start.is_finite() || end.is_nan() || end <= start {
            return TrackRange {
                entries: OrderedTimes::EMPTY,
            };
        }
        let first = entries.partition_point(|entry| entry.0 < start);
        let last = entries.partition_point(|entry| entry.0 < end);
        TrackRange {
            entries: entries.slice(first..last),
        }
    }

    pub fn count(&self) -> usize {
        self.entries.len()
    }
    /// Ordinal of the first frame at or after the relative time.
    pub fn lower_bound(&self, time: f64) -> usize {
        self.entries.partition_point(|entry| entry.0 < time)
    }
    pub fn ids(&self) -> impl DoubleEndedIterator<Item = usize> + '_ {
        self.entries.ids()
    }

    /// Borrow the requested ordinal slice before mapping entries to IDs.
    pub fn page_ids(
        &self,
        offset: usize,
        limit: usize,
    ) -> impl DoubleEndedIterator<Item = usize> + ExactSizeIterator + '_ {
        let len = self.entries.len();
        let first = offset.min(len);
        let last = first.saturating_add(limit).min(len);
        self.entries.slice(first..last).ids()
    }

    pub fn latest(&self, limit: usize) -> Vec<usize> {
        self.ids().rev().take(limit).collect()
    }
    pub fn contains(&self, time: f64, id: usize) -> bool {
        self.entries
            .binary_search_by(|entry| entry.0.total_cmp(&time).then(entry.1.cmp(&id)))
            .is_ok()
    }
    /// Seek to the playhead, or past the last frame reached by a step, and
    /// inspect candidates in playback order until one matches.
    pub fn step(
        &self,
        playhead: f64,
        cursor: Option<(f64, usize)>,
        forward: bool,
        mut matches: impl FnMut(usize) -> bool,
    ) -> Option<(f64, usize)> {
        let split = match cursor {
            Some((time, id)) if time.is_finite() => self.entries.partition_point(|entry| {
                let order = entry.0.total_cmp(&time).then(entry.1.cmp(&id));
                order.is_lt() || (forward && order.is_eq())
            }),
            None if playhead.is_finite() => self
                .entries
                .partition_point(|entry| entry.0 < playhead || (!forward && entry.0 == playhead)),
            _ => return None,
        };
        if forward {
            self.entries
                .slice(split..self.entries.len())
                .iter()
                .find(|&(_, id)| matches(id))
        } else {
            self.entries
                .slice(0..split)
                .iter()
                .rev()
                .find(|&(_, id)| matches(id))
        }
    }
    /// The visible replay prefix, including the playhead's timestamp or the
    /// last reached arrival ID within that timestamp when stepping.
    pub fn through(&self, playhead: f64, cursor: Option<(f64, usize)>) -> TrackRange<'_> {
        let end = self.entries.partition_point(|(time, id)| {
            time < playhead
                || (time == playhead && cursor.is_none_or(|(_, cursor_id)| id <= cursor_id))
        });
        TrackRange {
            entries: self.entries.slice(0..end),
        }
    }
    /// Nearest timestamp within tolerance; ties select the earlier time and then arrival ID.
    pub fn nearest(&self, at: f64, tolerance: f64) -> Option<usize> {
        if !at.is_finite() || !tolerance.is_finite() || tolerance < 0.0 {
            return None;
        }
        let i = self.entries.partition_point(|p| p.0 < at);
        let after = self.entries.get(i);
        let before = i.checked_sub(1).map(|i| self.entries.at(i)).map(|(t, _)| {
            let first = self.entries.partition_point(|p| p.0 < t);
            self.entries.at(first)
        });
        let best = match (before, after) {
            (Some(a), Some(b)) => {
                if at - a.0 <= b.0 - at {
                    a
                } else {
                    b
                }
            }
            (Some(a), None) => a,
            (None, Some(b)) => b,
            (None, None) => return None,
        };
        ((best.0 - at).abs() <= tolerance).then_some(best.1)
    }
}
/// Bounded, single-entry density cache. Use one instance per independent chart.
#[derive(Default)]
pub struct TimeBinCache {
    pub(super) key: Option<(u32, u64, u64, usize, u64)>,
    pub(super) revision: Option<DataRevision>,
    pub(super) values: Vec<usize>,
    pub hits: u64,
    pub rebuilds: u64,
}

/// A single bounded cache entry for the protocol series of one chart.
#[derive(Default)]
pub struct ProtocolBinCache {
    pub(super) key: Option<(u32, u64, u64, usize, u64)>,
    pub(super) revision: Option<DataRevision>,
    pub(super) values: std::collections::BTreeMap<String, Vec<usize>>,
    pub hits: u64,
    pub rebuilds: u64,
}
