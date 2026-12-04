//! Snapshot-bound remote data for the shared Analyzer. No synthetic Session is created.
use super::timeline_ui::{RemoteTimelineFrame, TimelineProtocolBins};
use crate::remote::{
    feed::SourceId,
    range_view::{Data, Detail, Failure, RangeView, Request, Row, Scope},
    shared_view::{ProtocolBuckets, TimeBounds},
};
use eframe::egui;
use std::{collections::VecDeque, sync::Arc};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Chart {
    Overview,
    Viewport,
}

enum Task {
    Histogram(Chart, ProtocolBuckets, i128, i128),
    Rows(Scope, Option<u64>),
    Detail(Row, u64),
}

/// One worker and one immutable selected-source snapshot. Histograms are published
/// only once all server pages are verified; raw bytes only after row identity checks.
pub(super) struct ViewportProvider {
    worker: RangeView,
    pub source: SourceId,
    pub bounds: TimeBounds,
    pub through_id: u64,
    pub overview: Option<TimelineProtocolBins>,
    pub viewport: Option<TimelineProtocolBins>,
    pub rows: Vec<Row>,
    pub next_before: Option<u64>,
    pub detail: Option<Detail>,
    pub error: Option<String>,
    pub frame: RemoteTimelineFrame,
    overview_scope: Option<Scope>,
    viewport_scope: Option<Scope>,
    rows_scope: Option<Scope>,
    queue: VecDeque<Task>,
    inflight: Option<(u64, Request, Task)>,
    selected: Option<(u64, u64)>,
}
impl ViewportProvider {
    pub fn new(worker: RangeView, bounds: TimeBounds, through_id: u64) -> Self {
        let source = worker.source().clone();
        let duration = bounds.duration_seconds().max(0.000_000_001);
        let frame =
            RemoteTimelineFrame::new(i128::from(bounds.first_ns), (0.0, duration), Some(duration));
        Self {
            worker,
            source,
            bounds,
            through_id,
            overview: None,
            viewport: None,
            rows: Vec::new(),
            next_before: None,
            detail: None,
            error: None,
            frame,
            overview_scope: None,
            viewport_scope: None,
            rows_scope: None,
            queue: VecDeque::new(),
            inflight: None,
            selected: None,
        }
    }
    pub fn sync_scopes(
        &mut self,
        view: (f64, f64),
        selection: Option<(f64, f64)>,
        filter: crate::remote::range_view::Filter,
    ) -> Result<(), String> {
        let (start_ns, end_ns) = self.bounds.absolute();
        let overall = Scope {
            through_id: self.through_id,
            start_ns,
            end_ns,
            filter: filter.clone(),
        };
        let duration = self.bounds.duration_seconds().max(0.000_000_001);
        let to_scope = |range: (f64, f64)| {
            let start = range.0.clamp(0.0, duration);
            let end = range.1.clamp(0.0, duration + 0.000_000_001);
            self.bounds.scope(
                self.through_id,
                start,
                end.max(start + 0.000_000_001),
                filter.clone(),
            )
        };
        let viewport = to_scope(view)?;
        let rows = if let Some(range) = selection {
            to_scope(range)?
        } else {
            overall.clone()
        };
        let width = |scope: &Scope| ((scope.end_ns - scope.start_ns + 255) / 256).max(1);
        if self.overview_scope.as_ref() != Some(&overall) {
            self.overview = None;
            self.histogram(Chart::Overview, overall.clone(), width(&overall))?;
            self.overview_scope = Some(overall);
        }
        if self.viewport_scope.as_ref() != Some(&viewport) {
            self.viewport = None;
            self.histogram(Chart::Viewport, viewport.clone(), width(&viewport))?;
            self.viewport_scope = Some(viewport);
        }
        if self.rows_scope.as_ref() != Some(&rows) {
            self.rows.clear();
            self.next_before = None;
            self.page(rows.clone(), None)?;
            self.rows_scope = Some(rows);
        }
        Ok(())
    }
    pub fn histogram(&mut self, chart: Chart, scope: Scope, width_ns: i128) -> Result<(), String> {
        self.check_scope(&scope)?;
        let start = scope.start_ns;
        let bins = ProtocolBuckets::new(scope, width_ns, self.worker.supports_protocol_buckets())?;
        self.queue
            .retain(|task| !matches!(task, Task::Histogram(c, ..) if *c == chart));
        self.queue
            .push_back(Task::Histogram(chart, bins, start, width_ns));
        Ok(())
    }
    pub fn page(&mut self, scope: Scope, before: Option<u64>) -> Result<(), String> {
        self.check_scope(&scope)?;
        self.queue.retain(|task| !matches!(task, Task::Rows(..)));
        self.queue.push_back(Task::Rows(scope, before));
        Ok(())
    }
    pub fn select(&mut self, row: &Row) -> Result<(), String> {
        if !self.rows.iter().any(|candidate| candidate == row) || row.packet_id > self.through_id {
            return Err("所选帧不在当前远端快照中".into());
        }
        self.selected = Some((self.through_id, row.packet_id));
        self.detail = None;
        self.queue.retain(|task| !matches!(task, Task::Detail(..)));
        self.queue
            .push_front(Task::Detail(row.clone(), self.through_id));
        Ok(())
    }
    fn check_scope(&self, scope: &Scope) -> Result<(), String> {
        let (start, end) = self.bounds.absolute();
        if scope.through_id != self.through_id
            || scope.start_ns < start
            || scope.end_ns > end
            || scope.start_ns >= scope.end_ns
        {
            return Err("远端查询不属于当前来源快照".into());
        }
        Ok(())
    }
    pub fn poll(&mut self, ctx: &egui::Context) {
        if let Some(result) = self.worker.take() {
            let Some((generation, request, task)) = self.inflight.take() else {
                self.error = Some("收到未请求的远端结果".into());
                return;
            };
            if result.source != self.source
                || result.generation != generation
                || result.request != request
            {
                self.error = Some("远端结果来源或请求代数不匹配".into());
                return;
            }
            let result = result.result.map_err(|e| match e {
                Failure::Unsupported => "远端不支持此查询".to_owned(),
                Failure::Failed(s) => s,
            });
            if let Err(error) = result.and_then(|data| self.accept(task, &request, data)) {
                self.error = Some(error);
                self.queue.clear();
                return;
            }
        }
        if self.inflight.is_some() || self.error.is_some() {
            return;
        }
        if let Some(task) = self.queue.pop_front() {
            let request = match &task {
                Task::Histogram(_, bins, ..) => match bins.next_request() {
                    Some(r) => r,
                    None => return,
                },
                Task::Rows(scope, before_id) => Request::Rows {
                    scope: scope.clone(),
                    before_id: *before_id,
                    limit: 128,
                },
                Task::Detail(row, through_id) => Request::Detail {
                    through_id: *through_id,
                    packet_id: row.packet_id,
                },
            };
            match self.worker.submit(request.clone(), ctx) {
                Ok(generation) => self.inflight = Some((generation, request, task)),
                Err(error) => self.error = Some(error),
            }
        }
    }
    fn accept(&mut self, task: Task, request: &Request, data: Data) -> Result<(), String> {
        match (task, data) {
            (Task::Histogram(chart, mut bins, start, width), data) => {
                // A newer viewport request supersedes an in-flight response;
                // never publish the old geometry while its replacement waits.
                if self
                    .queue
                    .iter()
                    .any(|task| matches!(task, Task::Histogram(next, ..) if *next == chart))
                {
                    return Ok(());
                }
                bins.accept(request, &data)?;
                if let Some(protocols) = bins.bins()? {
                    let count = protocols.first().map_or_else(
                        || match request {
                            Request::Buckets { scope, .. }
                            | Request::ProtocolBuckets { scope, .. } => {
                                ((scope.end_ns - scope.start_ns - 1) / width + 1) as usize
                            }
                            _ => 0,
                        },
                        |(_, counts)| counts.len(),
                    );
                    let result = TimelineProtocolBins {
                        origin_ns: i128::from(self.bounds.first_ns),
                        start_ns: start,
                        width_ns: width,
                        bins: count,
                        protocols: Arc::from(protocols),
                    };
                    match chart {
                        Chart::Overview => self.overview = Some(result),
                        Chart::Viewport => self.viewport = Some(result),
                    }
                } else {
                    self.queue
                        .push_front(Task::Histogram(chart, bins, start, width));
                }
            }
            (Task::Rows(_, _), Data::Rows(page)) if page.snapshot == self.through_id => {
                if self.queue.iter().any(|task| matches!(task, Task::Rows(..))) {
                    return Ok(());
                }
                self.rows = page.rows;
                self.next_before = page.next_before_id;
            }
            (Task::Detail(expected, snapshot), Data::Detail(detail)) => {
                if self.selected != Some((snapshot, expected.packet_id)) {
                    return Ok(());
                }
                if snapshot != self.through_id
                    || detail.row != expected
                    || detail.raw.len() != expected.captured_len as usize
                {
                    return Err("远端详情与所选行不匹配".into());
                }
                self.detail = Some(detail);
            }
            _ => return Err("远端响应类型或快照不匹配".into()),
        }
        Ok(())
    }
    #[cfg(test)]
    pub fn idle(&self) -> bool {
        self.inflight.is_none() && self.queue.is_empty()
    }
}
