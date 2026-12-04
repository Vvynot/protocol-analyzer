use super::{index::OrderedTimes, Packet};

/// A sorted index of stable arrival IDs sharing the time in the packet row.
#[derive(Clone)]
pub(super) enum TimePostings {
    Consecutive(usize, usize),
    Compact(Vec<u32>),
    Wide(Vec<usize>),
}

impl Default for TimePostings {
    fn default() -> Self {
        Self::Compact(Vec::new())
    }
}

impl TimePostings {
    pub(super) fn len(&self) -> usize {
        match self {
            Self::Consecutive(start, end) => end - start,
            Self::Compact(ids) => ids.len(),
            Self::Wide(ids) => ids.len(),
        }
    }

    pub(super) fn sort(&mut self, packets: &[Packet]) {
        let compare = |left: usize, right: usize| {
            packets[left]
                .time
                .total_cmp(&packets[right].time)
                .then(left.cmp(&right))
        };
        match self {
            Self::Consecutive(..) => return,
            Self::Compact(ids) => ids.sort_unstable_by(|&a, &b| compare(a as usize, b as usize)),
            Self::Wide(ids) => ids.sort_unstable_by(|&a, &b| compare(a, b)),
        }
        self.compact_consecutive();
    }

    #[cfg(test)]
    pub(super) fn reserve(&mut self, extra: usize) {
        match self {
            Self::Consecutive(..) => {}
            Self::Compact(ids) => ids.reserve(extra),
            Self::Wide(ids) => ids.reserve(extra),
        }
    }

    #[cfg(test)]
    pub(super) fn as_ptr(&self) -> *const () {
        match self {
            Self::Consecutive(..) => std::ptr::null(),
            Self::Compact(ids) => ids.as_ptr().cast(),
            Self::Wide(ids) => ids.as_ptr().cast(),
        }
    }

    pub(super) fn push(&mut self, id: usize) {
        self.materialize(1);
        if let Self::Compact(ids) = self {
            if let Ok(id) = u32::try_from(id) {
                ids.push(id);
                return;
            }
            *self = Self::Wide(ids.iter().map(|&id| id as usize).collect());
        }
        if let Self::Wide(ids) = self {
            ids.push(id);
        }
    }

    pub(super) fn view<'a>(&'a self, packets: &'a [Packet]) -> OrderedTimes<'a> {
        match self {
            Self::Consecutive(start, end) => OrderedTimes::Consecutive(*start, *end, packets),
            Self::Compact(ids) => OrderedTimes::Compact(ids, packets),
            Self::Wide(ids) => OrderedTimes::Wide(ids, packets),
        }
    }

    pub(super) fn append(&mut self, packets: &[Packet], mut incoming: Vec<(f64, usize)>) {
        if incoming.is_empty() {
            return;
        }
        incoming
            .sort_unstable_by(|left, right| left.0.total_cmp(&right.0).then(left.1.cmp(&right.1)));
        if let Self::Consecutive(start, end) = self {
            let extends = incoming[0].1 == *end
                && (*start == *end || packets[*end - 1].time.total_cmp(&incoming[0].0).is_le())
                && incoming
                    .windows(2)
                    .all(|w| w[0].1.checked_add(1) == Some(w[1].1));
            if extends {
                *end += incoming.len();
                return;
            }
            self.materialize(incoming.len());
        }
        let was_empty = self.len() == 0;
        if let Self::Compact(ids) = self {
            if packets.len().saturating_sub(1) > u32::MAX as usize {
                *self = Self::Wide(ids.iter().map(|&id| id as usize).collect());
            }
        }
        let key = |id: usize| (packets[id].time, id);
        match self {
            Self::Compact(ids) => merge(ids, &incoming, |id| id as u32, |id| key(id as usize)),
            Self::Wide(ids) => merge(ids, &incoming, |id| id, key),
            Self::Consecutive(..) => unreachable!(),
        }
        if was_empty {
            self.compact_consecutive();
        }
    }

    fn materialize(&mut self, additional: usize) {
        if let Self::Consecutive(start, end) = *self {
            // Match Vec's geometric growth after a late batch so a short prefix
            // does not leave a permanently inflated near-double allocation.
            let needed = (end - start).saturating_add(additional);
            let capacity = needed.checked_next_power_of_two().unwrap_or(needed);
            *self = if end.saturating_sub(1) <= u32::MAX as usize {
                let mut ids = Vec::with_capacity(capacity);
                ids.extend((start..end).map(|id| id as u32));
                Self::Compact(ids)
            } else {
                let mut ids = Vec::with_capacity(capacity);
                ids.extend(start..end);
                Self::Wide(ids)
            };
        }
    }

    fn compact_consecutive(&mut self) {
        let bounds = match self {
            Self::Compact(ids)
                if !ids.is_empty() && ids.windows(2).all(|w| w[0].checked_add(1) == Some(w[1])) =>
            {
                (ids[ids.len() - 1] as usize)
                    .checked_add(1)
                    .map(|end| (ids[0] as usize, end))
            }
            Self::Wide(ids)
                if !ids.is_empty() && ids.windows(2).all(|w| w[0].checked_add(1) == Some(w[1])) =>
            {
                ids[ids.len() - 1].checked_add(1).map(|end| (ids[0], end))
            }
            _ => None,
        };
        if let Some((start, end)) = bounds {
            *self = Self::Consecutive(start, end);
        }
    }
}

fn merge<T: Copy>(
    ids: &mut Vec<T>,
    incoming: &[(f64, usize)],
    encode: impl Fn(usize) -> T,
    key: impl Fn(T) -> (f64, usize),
) {
    let before_or_equal = |left: (f64, usize), right: (f64, usize)| {
        left.0
            .total_cmp(&right.0)
            .then(left.1.cmp(&right.1))
            .is_le()
    };
    if ids
        .last()
        .is_none_or(|&old| before_or_equal(key(old), incoming[0]))
    {
        ids.extend(incoming.iter().map(|&(_, id)| encode(id)));
        return;
    }
    let mut old_end = ids.len();
    let mut result_end = old_end + incoming.len();
    ids.resize(result_end, encode(0));
    // For a late batch, shift disjoint suffixes into the same allocation.
    // Binary bounds avoid touching every old packet row for one late frame.
    for &entry in incoming.iter().rev() {
        let split = ids[..old_end].partition_point(|&old| before_or_equal(key(old), entry));
        result_end -= old_end - split;
        ids.copy_within(split..old_end, result_end);
        result_end -= 1;
        ids[result_end] = encode(entry.1);
        old_end = split;
    }
}

#[cfg(test)]
mod tests {
    use super::super::{sample, Packet};
    use super::{merge, TimePostings};

    #[test]
    fn consecutive_ranges_extend_and_fall_back_for_late_or_missing_ids() {
        let session = sample();
        let display = session.packets[0].display.clone();
        let packets: Vec<_> = [0.0, 1.0, 1.0, 3.0, 0.5, 5.0, 6.0]
            .into_iter()
            .map(|time| Packet {
                time,
                section: 0,
                original_len: 0,
                display: display.clone(),
            })
            .collect();
        let mut posting = TimePostings::default();
        posting.append(&packets, vec![(0.0, 0), (1.0, 1)]);
        posting.append(&packets, vec![(1.0, 2), (3.0, 3)]);
        assert!(matches!(posting, TimePostings::Consecutive(0, 4)));
        let view = posting.view(&packets);
        assert_eq!(view.ids().collect::<Vec<_>>(), [0, 1, 2, 3]);
        assert_eq!(view.partition_point(|(time, _)| time < 1.0), 1);
        assert_eq!(
            view.binary_search_by(|(time, id)| time.total_cmp(&1.0).then(id.cmp(&2))),
            Ok(2)
        );
        assert_eq!(view.slice(1..3).ids().collect::<Vec<_>>(), [1, 2]);
        posting.append(&packets, vec![(0.5, 4), (6.0, 6)]);
        assert!(matches!(posting, TimePostings::Compact(_)));
        assert_eq!(
            posting.view(&packets).ids().collect::<Vec<_>>(),
            [0, 4, 1, 2, 3, 6]
        );
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn posting_widens_after_the_last_compact_id_without_losing_prior_ids() {
        let limit = u32::MAX as usize;
        let mut posting = TimePostings::default();
        posting.push(1);
        posting.push(limit);
        assert!(matches!(&posting, TimePostings::Compact(ids) if ids == &[1, u32::MAX]));
        posting.push(limit + 1);
        assert!(matches!(&posting, TimePostings::Wide(ids) if ids == &[1, limit, limit + 1]));
    }

    #[test]
    fn late_runs_merge_in_place_and_keep_timestamp_ties_in_arrival_order() {
        let key = |id: u32| ((id.wrapping_mul(31) % 17) as f64, id as usize);
        let mut compact = Vec::with_capacity(1024);
        let mut expected = Vec::new();
        let allocation = compact.as_ptr();
        for first in (0..1024u32).step_by(17) {
            let mut incoming: Vec<_> = (first..(first + 17).min(1024)).map(key).collect();
            incoming.sort_unstable_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));
            expected.extend(incoming.iter().map(|&(_, id)| id as u32));
            expected.sort_unstable_by(|&a, &b| key(a).0.total_cmp(&key(b).0).then(a.cmp(&b)));
            merge(&mut compact, &incoming, |id| id as u32, key);
            assert_eq!(compact, expected);
            assert_eq!(compact.as_ptr(), allocation);
        }
    }
}
