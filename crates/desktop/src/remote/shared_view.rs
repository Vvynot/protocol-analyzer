//! UI-neutral adapters for the common timeline and packet-list renderers.
//! These hold only viewport summaries and pages, never a synthetic Session.
use super::range_view::{Data, Filter, Request, Row, Scope};
use crate::source::session_worker::PacketRow;
use std::collections::BTreeMap;

fn require_shared_filter(filter: &Filter) -> Result<(), String> {
    if filter.source_mac.is_some()
        || filter.destination_mac.is_some()
        || filter.source_ip.is_some()
        || filter.destination_ip.is_some()
    {
        return Err("远端地址筛选与本机语义尚未完全一致".into());
    }
    if filter
        .protocol
        .as_ref()
        .is_some_and(|p| !PROTOCOLS.contains(&p.as_str()))
    {
        return Err("远端暂不支持此协议筛选".into());
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimeBounds {
    pub first_ns: u64,
    pub last_ns: u64,
}
impl TimeBounds {
    pub fn new(first_ns: u64, last_ns: u64) -> Result<Self, String> {
        if last_ns < first_ns {
            return Err("远端时间范围无效".into());
        }
        Ok(Self { first_ns, last_ns })
    }
    /// Whole observed support in absolute nanoseconds; end is exclusive and
    /// uses i128 so even a u64::MAX final timestamp is representable.
    pub fn absolute(self) -> (i128, i128) {
        (i128::from(self.first_ns), i128::from(self.last_ns) + 1)
    }
    pub fn seconds(self, timestamp: u64) -> f64 {
        (i128::from(timestamp) - i128::from(self.first_ns)) as f64 / 1e9
    }
    pub fn duration_seconds(self) -> f64 {
        (i128::from(self.last_ns) - i128::from(self.first_ns)) as f64 / 1e9
    }
    /// Convert a half-open workbench view relative to first_ns, clipped to the
    /// observed support. Floor the start and ceil the end to avoid losing a
    /// frame when a floating-point viewport edge lies between nanoseconds.
    pub fn scope(
        self,
        through_id: u64,
        start: f64,
        end: f64,
        filter: Filter,
    ) -> Result<Scope, String> {
        require_shared_filter(&filter)?;
        if !start.is_finite() || !end.is_finite() || end <= start {
            return Err("视窗时间范围无效".into());
        }
        let first = i128::from(self.first_ns);
        let (low, high) = self.absolute();
        let convert = |seconds: f64, round_up: bool| -> Result<i128, String> {
            let ns = seconds * 1e9;
            if !ns.is_finite() || ns < i128::MIN as f64 || ns >= i128::MAX as f64 {
                return Err("视窗时间超出范围".into());
            }
            first
                .checked_add(if round_up {
                    ns.ceil() as i128
                } else {
                    ns.floor() as i128
                })
                .ok_or_else(|| "视窗时间超出范围".into())
        };
        let start_ns = convert(start, false)?.max(low);
        let end_ns = convert(end, true)?.min(high);
        if end_ns <= start_ns {
            return Err("视窗不包含远端会话范围".into());
        }
        Ok(Scope {
            through_id,
            start_ns,
            end_ns,
            filter,
        })
    }
    pub fn packet_row(self, row: &Row) -> Result<PacketRow, String> {
        if row.time_ns < self.first_ns || row.time_ns > self.last_ns {
            return Err("远端报文时标超出所选会话边界".into());
        }
        let id = row
            .packet_id
            .checked_sub(1)
            .and_then(|n| usize::try_from(n).ok())
            .ok_or("远端帧序号超出本机范围")?;
        // v1 summary rows do not expose typed ports. Do not invent them from
        // display strings; exact transport endpoints require packet detail.
        let side = |ip: &Option<String>, mac: &Option<String>| {
            ip.as_ref()
                .or(mac.as_ref())
                .cloned()
                .unwrap_or_else(|| "未知".into())
        };
        Ok(PacketRow {
            id,
            time: self.seconds(row.time_ns),
            protocol: row.protocol.clone(),
            source: side(&row.source_ip, &row.source_mac),
            destination: side(&row.destination_ip, &row.destination_mac),
            info: row.summary.clone(),
        })
    }
}

/// Translate only filter expressions with exactly equivalent remote semantics.
/// Unsupported ORs, negation, address directions and fields fail closed so
/// callers can explain the limitation instead of silently broadening a query.
pub fn exact_filter(
    filter: &crate::source::packet_filter::PacketFilterSet,
) -> Result<Filter, String> {
    use crate::source::packet_filter::{FilterPredicate, FilterRelation};
    let mut output = Filter::default();
    for group in filter.groups() {
        if group.is_empty() {
            continue;
        }
        if group.len() != 1 {
            return Err("远端暂不支持或条件".into());
        }
        for condition in &group[0] {
            if condition.relation != FilterRelation::Is {
                return Err("远端暂不支持排除条件".into());
            }
            let (slot, value) = match &condition.predicate {
                FilterPredicate::Protocol(label) if PROTOCOLS.contains(&label.as_str()) => {
                    (&mut output.protocol, label.clone())
                }
                // The local address index also exposes ARP sender/target
                // addresses and fallback-parsed endpoints. v1 remote Row only
                // filters decoder IP/Ethernet fields, so even exact addresses
                // cannot yet be promised equivalent for all captured frames.
                FilterPredicate::Address { .. } => {
                    return Err("远端地址筛选与本机语义尚未完全一致".into())
                }
                _ => return Err("远端暂不支持此筛选条件".into()),
            };
            if slot.as_ref().is_some_and(|old| old != &value) {
                return Err("远端无法表达冲突的筛选条件".into());
            }
            *slot = Some(value);
        }
    }
    Ok(output)
}

/// Choosing the data provider must happen before a query is issued. A caller
/// can preserve the user's expression by loading the complete shared Session
/// whenever the remote protocol cannot express it exactly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProviderRoute {
    Range(Filter),
    FullSession { reason: String },
}
pub fn provider_route(
    range_supported: bool,
    filter: &crate::source::packet_filter::PacketFilterSet,
) -> ProviderRoute {
    if !range_supported {
        return ProviderRoute::FullSession {
            reason: "远端未声明按视窗查询能力".into(),
        };
    }
    match exact_filter(filter) {
        Ok(filter) => ProviderRoute::Range(filter),
        Err(reason) => ProviderRoute::FullSession { reason },
    }
}

/// Protocol names with exact local/remote semantics for pushdown.
const PROTOCOLS: [&str; 5] = ["TCP", "UDP", "ICMP", "ICMPv6", "ARP"];

/// A fixed snapshot's bounded histogram. New agents provide all protocols in
/// one scan; older agents provide a truthful unclassified total instead of
/// silently launching six expensive scans or fabricating protocol classes.
pub struct ProtocolBuckets {
    scope: Scope,
    width_ns: i128,
    protocol_capable: bool,
    counts: BTreeMap<String, BTreeMap<i128, u64>>,
    next: Option<u64>,
    complete: bool,
}
impl ProtocolBuckets {
    pub fn new(scope: Scope, width_ns: i128, protocol_capable: bool) -> Result<Self, String> {
        require_shared_filter(&scope.filter)?;
        if width_ns <= 0 || scope.end_ns <= scope.start_ns || scope.start_ns < 0 {
            return Err("协议桶范围无效".into());
        }
        let span = scope
            .end_ns
            .checked_sub(scope.start_ns)
            .ok_or("协议桶范围无效")?;
        if (span - 1) / width_ns + 1 > 256 {
            return Err("协议桶数量超过限制".into());
        }
        Ok(Self {
            scope,
            width_ns,
            protocol_capable,
            counts: BTreeMap::new(),
            next: None,
            complete: false,
        })
    }
    pub fn next_request(&self) -> Option<Request> {
        if self.complete {
            return None;
        }
        Some(if self.protocol_capable {
            Request::ProtocolBuckets {
                scope: self.scope.clone(),
                width_ns: self.width_ns,
                after_id: self.next,
            }
        } else {
            Request::Buckets {
                scope: self.scope.clone(),
                width_ns: self.width_ns,
                after_id: self.next,
            }
        })
    }
    pub fn accept(&mut self, request: &Request, data: &Data) -> Result<(), String> {
        if self.next_request().as_ref() != Some(request) {
            return Err("协议桶请求或续页不匹配".into());
        }
        let (snapshot, next, entries): (u64, Option<u64>, Vec<(i128, u64, Vec<(String, u64)>)>) =
            match (self.protocol_capable, data) {
                (true, Data::ProtocolBuckets(page)) => (
                    page.snapshot,
                    page.next_after_id,
                    page.buckets
                        .iter()
                        .map(|b| {
                            (
                                b.start_ns,
                                b.count,
                                b.protocols.iter().map(|(p, n)| (p.clone(), *n)).collect(),
                            )
                        })
                        .collect(),
                ),
                (false, Data::Buckets(page)) => {
                    let name = self
                        .scope
                        .filter
                        .protocol
                        .as_deref()
                        .unwrap_or("未细分")
                        .to_owned();
                    (
                        page.snapshot,
                        page.next_after_id,
                        page.buckets
                            .iter()
                            .map(|b| (b.start_ns, b.count, vec![(name.clone(), b.count)]))
                            .collect(),
                    )
                }
                _ => return Err("协议桶响应类型不匹配".into()),
            };
        if snapshot != self.scope.through_id || entries.len() > 256 {
            return Err("协议桶快照或数量不匹配".into());
        }
        let previous = self.next.unwrap_or(0);
        if next.is_some_and(|n| n <= previous || n > snapshot) {
            return Err("协议桶续页无效".into());
        }
        let mut staged = self.counts.clone();
        let mut seen = std::collections::BTreeSet::new();
        let mut page_total = 0u64;
        for (start, total, protocols) in entries {
            if total == 0
                || start < self.scope.start_ns
                || start >= self.scope.end_ns
                || (start - self.scope.start_ns) % self.width_ns != 0
                || !seen.insert(start)
                || protocols.is_empty()
                || protocols.len() > 64
            {
                return Err("协议桶结果无效".into());
            }
            let mut sum = 0u64;
            for (name, count) in protocols {
                if name.is_empty() || name.chars().count() > 64 || count == 0 {
                    return Err("协议桶分项无效".into());
                }
                sum = sum.checked_add(count).ok_or("协议桶计数溢出")?;
                let value = staged.entry(name).or_default().entry(start).or_default();
                *value = value.checked_add(count).ok_or("协议桶计数溢出")?;
            }
            if sum != total {
                return Err("协议桶总数与分项不一致".into());
            }
            page_total = page_total.checked_add(total).ok_or("协议桶计数溢出")?;
        }
        if page_total > next.unwrap_or(snapshot) - previous {
            return Err("协议桶计数超过扫描范围".into());
        }
        let sum = staged
            .values()
            .flat_map(|p| p.values())
            .try_fold(0u64, |a, b| a.checked_add(*b))
            .ok_or("协议桶计数溢出")?;
        if sum > snapshot {
            return Err("协议桶计数超过快照".into());
        }
        self.counts = staged;
        self.next = next;
        self.complete = next.is_none();
        Ok(())
    }
    pub fn is_complete(&self) -> bool {
        self.complete
    }
    pub fn is_protocol_classified(&self) -> bool {
        self.protocol_capable || self.scope.filter.protocol.is_some()
    }
    /// Partial histograms are deliberately unavailable to the common timeline.
    pub fn bins(&self) -> Result<Option<Vec<(String, Vec<usize>)>>, String> {
        if !self.complete {
            return Ok(None);
        }
        let len =
            usize::try_from((self.scope.end_ns - self.scope.start_ns - 1) / self.width_ns + 1)
                .map_err(|_| "协议桶数量无效")?;
        let mut result = Vec::new();
        for (protocol, counts) in &self.counts {
            let mut bins = vec![0usize; len];
            for (&start, &count) in counts {
                let i = usize::try_from((start - self.scope.start_ns) / self.width_ns)
                    .map_err(|_| "协议桶索引无效")?;
                *bins.get_mut(i).ok_or("协议桶索引越界")? =
                    usize::try_from(count).map_err(|_| "协议桶超出本机范围")?;
            }
            result.push((protocol.clone(), bins));
        }
        Ok(Some(result))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::packet_filter::{
        FilterCondition, FilterMode, FilterPredicate, FilterRelation, PacketFilterSet,
    };

    #[test]
    fn bounds_preserve_absolute_nanoseconds_and_source_ordinals() {
        let bounds = TimeBounds::new(1_700_000_000_000_000_000, 1_700_000_001_000_000_000).unwrap();
        let scope = bounds.scope(5, 0.25, 0.75, Filter::default()).unwrap();
        assert_eq!(
            (scope.start_ns, scope.end_ns),
            (1_700_000_000_250_000_000, 1_700_000_000_750_000_000)
        );
        let row = Row {
            packet_id: 3,
            time_ns: 1_700_000_000_500_000_000,
            linktype: 1,
            captured_len: 1,
            original_len: 1,
            protocol: "UDP".into(),
            summary: "recorded".into(),
            source_ip: Some("192.0.2.1".into()),
            destination_ip: None,
            source_mac: None,
            destination_mac: None,
        };
        let result = bounds.packet_row(&row).unwrap();
        assert_eq!(
            (result.id, result.time, result.source.as_str()),
            (2, 0.5, "192.0.2.1")
        );
        assert_eq!(result.destination, "未知");
        assert_eq!(
            TimeBounds::new(u64::MAX, u64::MAX).unwrap().absolute().1,
            i128::from(u64::MAX) + 1
        );
        assert!(bounds.scope(5, f64::NAN, 1.0, Filter::default()).is_err());
    }
    #[test]
    fn exact_filter_rejects_unsupported_conditions_instead_of_broadening() {
        let c = |predicate| FilterCondition {
            relation: FilterRelation::Is,
            predicate,
        };
        let tcp = c(FilterPredicate::Protocol("TCP".into()));
        let input = PacketFilterSet::new(FilterMode::All, vec![tcp.clone()]).unwrap();
        assert_eq!(
            exact_filter(&input).unwrap().protocol.as_deref(),
            Some("TCP")
        );
        assert!(matches!(
            provider_route(true, &input),
            ProviderRoute::Range(_)
        ));
        assert!(matches!(
            provider_route(false, &input),
            ProviderRoute::FullSession { .. }
        ));
        let ip = c(FilterPredicate::Address {
            direction: crate::source::AddressDirection::Source,
            matcher: "192.0.2.1".parse().unwrap(),
        });
        let address = PacketFilterSet::new(FilterMode::All, vec![ip]).unwrap();
        assert!(exact_filter(&address).is_err());
        assert!(matches!(
            provider_route(true, &address),
            ProviderRoute::FullSession { .. }
        ));
        assert!(exact_filter(
            &PacketFilterSet::new(
                FilterMode::Any,
                vec![tcp.clone(), c(FilterPredicate::Protocol("UDP".into()))]
            )
            .unwrap()
        )
        .is_err());
        assert!(exact_filter(
            &PacketFilterSet::new(
                FilterMode::All,
                vec![FilterCondition {
                    relation: FilterRelation::IsNot,
                    predicate: tcp.predicate
                }]
            )
            .unwrap()
        )
        .is_err());
    }
    #[test]
    fn protocol_series_single_scan_and_legacy_total_fallback() {
        use crate::remote::range_view::{Bucket, Buckets, ProtocolBucket, ProtocolBucketPage};
        let scope = Scope {
            through_id: 10,
            start_ns: 100,
            end_ns: 120,
            filter: Filter::default(),
        };
        let mut series = ProtocolBuckets::new(scope.clone(), 10, true).unwrap();
        assert!(series.bins().unwrap().is_none());
        let request = series.next_request().unwrap();
        assert!(matches!(request, Request::ProtocolBuckets { .. }));
        let page = Data::ProtocolBuckets(ProtocolBucketPage {
            buckets: vec![ProtocolBucket {
                start_ns: 100,
                count: 4,
                protocols: BTreeMap::from([
                    ("TCP".into(), 1),
                    ("UDP".into(), 2),
                    ("ICMPv6".into(), 1),
                ]),
            }],
            next_after_id: None,
            snapshot: 10,
        });
        series.accept(&request, &page).unwrap();
        let bins = series.bins().unwrap().unwrap();
        assert!(bins.contains(&("TCP".into(), vec![1, 0])));
        assert!(bins.contains(&("UDP".into(), vec![2, 0])));
        assert!(bins.contains(&("ICMPv6".into(), vec![1, 0])));
        assert!(series.is_protocol_classified());
        let mut legacy = ProtocolBuckets::new(scope, 10, false).unwrap();
        let request = legacy.next_request().unwrap();
        assert!(matches!(request, Request::Buckets { .. }));
        legacy
            .accept(
                &request,
                &Data::Buckets(Buckets {
                    buckets: vec![Bucket {
                        start_ns: 100,
                        count: 4,
                    }],
                    next_after_id: None,
                    snapshot: 10,
                }),
            )
            .unwrap();
        assert_eq!(
            legacy.bins().unwrap().unwrap(),
            vec![("未细分".into(), vec![4, 0])]
        );
        assert!(!legacy.is_protocol_classified());
    }
    #[test]
    fn invalid_partial_page_does_not_mutate_accumulator() {
        use crate::remote::range_view::{Bucket, Buckets};
        let scope = Scope {
            through_id: 10,
            start_ns: 100,
            end_ns: 120,
            filter: Filter::default(),
        };
        let mut series = ProtocolBuckets::new(scope, 10, false).unwrap();
        let request = series.next_request().unwrap();
        let bad = Data::Buckets(Buckets {
            buckets: vec![
                Bucket {
                    start_ns: 100,
                    count: 2,
                },
                Bucket {
                    start_ns: 105,
                    count: 1,
                },
            ],
            next_after_id: Some(5),
            snapshot: 10,
        });
        assert!(series.accept(&request, &bad).is_err());
        let good = Data::Buckets(Buckets {
            buckets: vec![Bucket {
                start_ns: 100,
                count: 1,
            }],
            next_after_id: Some(5),
            snapshot: 10,
        });
        series.accept(&request, &good).unwrap();
        assert_eq!(series.counts["未细分"][&100], 1);
    }
}
