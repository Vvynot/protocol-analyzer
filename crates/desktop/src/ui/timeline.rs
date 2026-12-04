use super::*;

const RULER_HEIGHT: f32 = 20.0;
const RULER_LABEL_GAP: f32 = 7.0;
pub(super) const TRACK_ROW_HEIGHT: f32 = 42.0;
const MIN_TRACK_GUTTER: f32 = 80.0;
const TRACK_LABEL_INSET: f32 = 6.0;
const CHART_EDGE: Color32 = theme::HAIRLINE;
const SELECTION_ALPHA: u8 = 72;

/// A complete, evenly spaced protocol histogram from one immutable snapshot.
/// Absolute timestamps remain integral until the origin is subtracted; this
/// avoids losing subsecond precision on modern Unix timestamps.
#[derive(Clone)]
pub(super) struct TimelineProtocolBins {
    pub origin_ns: i128,
    pub start_ns: i128,
    pub width_ns: i128,
    pub bins: usize,
    pub protocols: std::sync::Arc<[(String, Vec<usize>)]>,
}

/// The controller installs this only around the shared remote timeline pass.
/// Times in `bounds` and `latest` are seconds relative to `origin_ns`.
/// Reuse this value across passes and replace it when the source changes.
#[derive(Clone)]
pub(super) struct RemoteTimelineFrame {
    pub origin_ns: i128,
    pub bounds: (f64, f64),
    pub latest: Option<f64>,
    pub overview: Option<TimelineProtocolBins>,
    pub detail: Option<TimelineProtocolBins>,
    pub overview_geometry: std::sync::Arc<std::sync::Mutex<TimelineProtocolGeometry>>,
    pub detail_geometry: std::sync::Arc<std::sync::Mutex<TimelineProtocolGeometry>>,
}

impl RemoteTimelineFrame {
    pub(super) fn new(origin_ns: i128, bounds: (f64, f64), latest: Option<f64>) -> Self {
        Self { origin_ns, bounds, latest, overview: None, detail: None,
            overview_geometry: Default::default(), detail_geometry: Default::default() }
    }
}

/// Set before drawing both shared axes; clear before any local timeline pass.
pub(super) fn set_remote_timeline_frame(ctx: &egui::Context, frame: Option<RemoteTimelineFrame>) {
    ctx.data_mut(|data| data.insert_temp(egui::Id::new("shared-remote-timeline"), frame));
}

fn remote_timeline_frame(ctx: &egui::Context) -> Option<RemoteTimelineFrame> {
    ctx.data(|data| data.get_temp::<Option<RemoteTimelineFrame>>(egui::Id::new("shared-remote-timeline"))).flatten()
}

/// Own one instance per source and per chart (overview/detail). Source changes
/// must replace this cache. Only complete histogram responses belong here;
/// pending or partial responses should retain their explicit UI state.
#[derive(Default)]
pub(super) struct TimelineProtocolGeometry {
    key: Option<(i128, i128, usize, u64, u32, u32, u32, u8)>,
    protocols: Option<std::sync::Arc<[(String, Vec<usize>)]>>,
    geometry: plot_ui::PlacedPlot,
}

impl TimelineProtocolGeometry {
    /// Paint with the exact density renderer and physical-pixel placement used
    /// by local charts. `range` is in seconds relative to `origin_ns`.
    pub(super) fn paint(
        &mut self,
        ui: &egui::Ui,
        rect: Rect,
        range: (f64, f64),
        data: &TimelineProtocolBins,
        chart_style: ChartStyle,
        overview: bool,
    ) -> Result<(), &'static str> {
        let offset = data.start_ns.checked_sub(data.origin_ns).ok_or("时间范围溢出")?;
        let _end = data.width_ns.checked_mul(data.bins as i128)
            .and_then(|span| data.start_ns.checked_add(span)).ok_or("时间范围溢出")?;
        if data.width_ns <= 0 || data.bins == 0 || data.bins > 256
            || data.protocols.iter().any(|(_, counts)| counts.len() != data.bins)
            || !range.0.is_finite() || !range.1.is_finite() || range.1 <= range.0
            || rect.width() <= 0.0 || rect.height() <= 0.0 {
            return Err("时间桶或视窗无效");
        }
        let step = data.width_ns as f64 / 1e9;
        let span = plot_ui::chart_span(range);
        let ppp = ui.ctx().pixels_per_point().max(0.1);
        let style = if overview { 0 } else { match chart_style {
            ChartStyle::Bars => 0, ChartStyle::Line => 1, ChartStyle::Smooth => 2,
        }};
        let key = (data.width_ns, offset, data.bins, span.to_bits(),
            rect.width().to_bits(), rect.height().to_bits(), ppp.to_bits(), style);
        let changed = self.key != Some(key) || self.protocols.as_ref().is_none_or(|old| {
            !std::sync::Arc::ptr_eq(old, &data.protocols) && *old != data.protocols
        });
        if changed {
            let classes = plot_ui::bucket_bins(data.protocols.iter().cloned(), data.bins);
            let order = plot_ui::protocol_order(&classes);
            self.geometry.set(plot_ui::density_shape(&classes, order,
                (step / span) as f32 * rect.width(), rect.height(), ppp, style, step));
            self.key = Some(key);
            self.protocols = Some(data.protocols.clone());
        }
        let start = offset as f64 / 1e9;
        let x = rect.left() + ((start - range.0) / span) as f32 * rect.width();
        let shape = self.geometry.at(x, rect.top(), ppp);
        ui.painter().with_clip_rect(ui.clip_rect().intersect(rect)).add(shape);
        Ok(())
    }
}

fn plot_hairline(pixels_per_point: f32, color: Color32) -> Stroke {
    Stroke::new(1.0 / pixels_per_point.max(0.1), color)
}

pub(super) fn detail_navigation_input(
    ui: &egui::Ui,
    response: &egui::Response,
    chart: Rect,
    plain_wheel: bool,
) -> Option<DetailGesture> {
    if chart.width() <= 0.0 {
        return None;
    }
    let dragging = response.dragged_by(egui::PointerButton::Middle)
        || response.dragged_by(egui::PointerButton::Secondary);
    let started = response.drag_started_by(egui::PointerButton::Middle)
        || response.drag_started_by(egui::PointerButton::Secondary);
    let released = response.drag_stopped_by(egui::PointerButton::Middle)
        || response.drag_stopped_by(egui::PointerButton::Secondary);
    if dragging || started || released {
        let start_x = started
            .then(|| ui.input(|i| i.pointer.press_origin().map(|p| p.x)))
            .flatten();
        return Some(DetailGesture::Drag {
            owner: response.id,
            start_x,
            x: response.interact_pointer_pos().map(|p| p.x),
            width: chart.width(),
            released,
        });
    }
    ui.input(|input| {
        let pointer = input.pointer.hover_pos()?;
        if !response.hovered() || !response.rect.contains(pointer) || input.pointer.primary_down() {
            return None;
        }
        let fraction = f64::from((pointer.x - chart.left()) / chart.width()).clamp(0.0, 1.0);
        let pinch = input
            .events
            .iter()
            .filter_map(|event| match event {
                egui::Event::Zoom(factor) if factor.is_finite() && *factor > 0.0 => {
                    Some(f64::from(*factor))
                }
                _ => None,
            })
            .product::<f64>();
        let scroll = input.raw_scroll_delta;
        if pinch != 1.0 {
            Some(DetailGesture::Zoom {
                fraction,
                factor: 1.0 / pinch,
            })
        } else if scroll.x.abs() > scroll.y.abs() {
            Some(DetailGesture::Pan {
                fraction: -f64::from(scroll.x / chart.width()),
            })
        } else if scroll.y != 0.0
            && (plain_wheel || input.modifiers.command || input.modifiers.ctrl)
        {
            Some(DetailGesture::Zoom {
                fraction,
                factor: (-f64::from(scroll.y) * 0.008).exp(),
            })
        } else {
            None
        }
    })
}

#[derive(Clone, Copy, Default)]
pub(super) struct LaneOverlays {
    pub guides: Option<(f64, f64)>,
    pub follow_end: Option<f64>,
    pub support_start: f64,
    pub clock_origin: Option<i128>,
    pub preparing: bool,
}

fn bin_clock_caption(origin: Option<i128>, start: f64, end: f64) -> String {
    capture_clock::range_labels(origin, (start, end), 9, true)
        .map_or_else(|| "采集时间未知".into(), |(a, b)| format!("{a} —\n{b}"))
}

fn chart_hover_time(
    time: f64,
    plotted_bounds: Option<(f64, f64)>,
    seconds_per_pixel: f64,
) -> Result<f64, &'static str> {
    let (first, last) = plotted_bounds
        .filter(|(first, last)| first <= last)
        .ok_or("当前采集段暂无带时标的报文")?;
    // A snapped drawing pixel can straddle the first or last timestamp.
    if time < first && first - time >= seconds_per_pixel {
        Err("首条有时标报文之前")
    } else if time > last && time - last >= seconds_per_pixel {
        Err("末条已显示报文之后")
    } else {
        Ok(time.clamp(first, last))
    }
}

fn paint_guides(
    painter: &egui::Painter,
    rect: Rect,
    range: (f64, f64),
    (start, end): (f64, f64),
    ppp: f32,
) {
    for time in [start, end] {
        if let Some(x) = guide_x(rect, range, time, ppp) {
            painter.vline(
                x,
                rect.y_range(),
                Stroke::new(1.0_f32, with_alpha(TIME_SELECTION, 160)),
            );
        }
    }
}

fn guide_x(rect: Rect, range: (f64, f64), time: f64, ppp: f32) -> Option<f32> {
    (time.is_finite() && time >= range.0 && time <= range.1).then(|| {
        let fraction = ((time - range.0) / (range.1 - range.0).max(1e-9)) as f32;
        pixel_edge(rect.left() + fraction * rect.width(), ppp.max(0.1))
    })
}

// Stable identity accents are separate from the packet-protocol palette.
fn app_accent(key: &Option<source::AppKey>) -> Color32 {
    let Some(key) = key else {
        return Color32::from_rgb(83, 97, 112);
    };
    const COLORS: [Color32; 8] = [
        Color32::from_rgb(38, 91, 148),
        Color32::from_rgb(30, 114, 112),
        Color32::from_rgb(77, 90, 157),
        Color32::from_rgb(64, 113, 91),
        Color32::from_rgb(103, 78, 143),
        Color32::from_rgb(43, 106, 138),
        Color32::from_rgb(76, 95, 122),
        Color32::from_rgb(58, 112, 132),
    ];
    let mut hash = 0xcbf29ce484222325u64;
    let pid = key.pid.unwrap_or_default().to_le_bytes();
    for byte in key
        .name
        .as_deref()
        .unwrap_or("")
        .bytes()
        .chain(pid)
        .chain([u8::from(key.effective), u8::from(key.pid.is_some())])
    {
        hash = (hash ^ u64::from(byte)).wrapping_mul(0x100000001b3);
    }
    COLORS[hash as usize % COLORS.len()]
}

// Preserve both the recognizable prefix and the distinguishing suffix within
// the existing time-axis gutter. Full identity remains in the hover text.
fn compact_track_label<'a>(
    painter: &egui::Painter,
    name: &'a str,
    width: f32,
    font: &egui::FontId,
) -> std::borrow::Cow<'a, str> {
    let fits = |text: &str| {
        painter
            .layout_no_wrap(text.to_owned(), font.clone(), theme::INK)
            .size()
            .x
            <= width
    };
    if fits(name) {
        return std::borrow::Cow::Borrowed(name);
    }
    let boundaries: Vec<_> = name
        .char_indices()
        .map(|(index, _)| index)
        .chain([name.len()])
        .collect();
    let chars = boundaries.len() - 1;
    let mut low = 0;
    let mut high = chars.saturating_sub(1);
    while low < high {
        let n = (low + high + 1) / 2;
        let first = (n + 1) / 2;
        let last = n / 2;
        let candidate = format!(
            "{}…{}",
            &name[..boundaries[first]],
            &name[boundaries[chars - last]..]
        );
        if fits(&candidate) {
            low = n;
        } else {
            high = n - 1;
        }
    }
    let first = (low + 1) / 2;
    let last = low / 2;
    std::borrow::Cow::Owned(format!(
        "{}…{}",
        &name[..boundaries[first]],
        &name[boundaries[chars - last]..]
    ))
}

fn paint_selection(painter: &egui::Painter, rect: Rect) {
    if rect.width() <= 0.0 || rect.height() <= 0.0 {
        return;
    }
    painter.rect_filled(rect, 0.0, with_alpha(TIME_SELECTION, SELECTION_ALPHA));
    painter.rect_stroke(
        rect,
        0.0,
        Stroke::new(1.5, TIME_SELECTION),
        egui::StrokeKind::Inside,
    );
}

// Keep the ruler and horizontal time mapping fixed while giving short windows
// enough vertical room for multiple application tracks.
fn detail_timeline_height(window_height: f32) -> f32 {
    62.0 + (window_height - 560.0).clamp(0.0, 160.0) * (46.0 / 160.0)
}

pub(super) fn track_gutter(width: f32) -> f32 {
    (width * 0.30)
        .clamp(MIN_TRACK_GUTTER, 224.0)
        .min((width - 1.0).max(0.0))
}

pub(super) fn connection_lane_label(first: &str, second: &str) -> String {
    format!("{first}\n↔ {second}")
}

fn track_chart_left(row: Rect) -> f32 {
    row.left() + track_gutter(row.width())
}

// Use a 1/2/5 interval while aligning the production ticks to the absolute clock.
fn ruler_step(range: (f64, f64), width: f32, overview: bool) -> Option<(f64, usize)> {
    let span = range.1 - range.0;
    if !span.is_finite() || span <= 0.0 || !width.is_finite() || width <= 0.0 {
        return None;
    }
    let target = ((width / if overview { 160.0 } else { 120.0 }) as usize).max(2);
    let desired = span / target as f64;
    let magnitude = 10_f64.powf(desired.log10().floor());
    let multiplier = [1.0, 2.0, 5.0, 10.0]
        .into_iter()
        .find(|m| magnitude * m >= desired)
        .unwrap_or(10.0);
    Some((magnitude * multiplier, target))
}

fn ruler_times(
    range: (f64, f64),
    step: f64,
    target: usize,
    phase: f64,
) -> impl Iterator<Item = f64> {
    let first = ((range.0 + phase) / step).ceil() * step;
    (0..=target + 1)
        .map(move |i| first + i as f64 * step - phase)
        .take_while(move |t| *t <= range.1 + step * 1e-9)
}

fn paint_viewport_clock_bounds(
    painter: &egui::Painter,
    (left, right): (f32, f32),
    y: f32,
    (start_ns, end_ns): (Option<i128>, Option<i128>),
    digits: u8,
    show_date: bool,
) -> Option<(f32, f32)> {
    let start = capture_clock::format_local(start_ns, digits, show_date)?;
    let end = capture_clock::format_local(end_ns, digits, show_date)?;
    if start == end {
        return None;
    }
    let font = theme::numeric(10.5);
    let start = painter.layout_no_wrap(start, font.clone(), theme::INK);
    let end = painter.layout_no_wrap(end, font, theme::INK);
    let start_right = left + start.size().x;
    let end_left = right - end.size().x;
    if start_right + RULER_LABEL_GAP > end_left {
        return None;
    }
    painter.galley(Pos2::new(left, y), start, theme::INK);
    painter.galley(Pos2::new(end_left, y), end, theme::INK);
    Some((start_right, end_left))
}

#[cfg(test)]
pub(super) fn ruler_ticks(range: (f64, f64), width: f32, overview: bool) -> Vec<f64> {
    ruler_step(range, width, overview).map_or_else(Vec::new, |(step, target)| {
        ruler_times(range, step, target, 0.0).collect()
    })
}

pub(super) fn clipped_sides(interval: (f64, f64), context: (f64, f64)) -> (bool, bool) {
    (
        interval.0.min(interval.1) < context.0,
        interval.0.max(interval.1) > context.1,
    )
}

fn selection_outside_view((a, b): (f64, f64), view: (f64, f64)) -> bool {
    a.max(b) <= view.0 || a.min(b) >= view.1
}

fn boundary_chevron(painter: &egui::Painter, rect: Rect, left: bool, y: f32, color: Color32) {
    let x = if left {
        rect.left() + 2.0
    } else {
        rect.right() - 2.0
    };
    let inward = if left { 5.0 } else { -5.0 };
    let tip = Pos2::new(x, y);
    painter.line_segment(
        [tip, Pos2::new(x + inward, y - 4.0)],
        Stroke::new(1.3_f32, color),
    );
    painter.line_segment(
        [tip, Pos2::new(x + inward, y + 4.0)],
        Stroke::new(1.3_f32, color),
    );
}

pub(super) fn zoom_context(range: (f64, f64), anchor: f64, factor: f64) -> (f64, f64) {
    if !factor.is_finite() || factor <= 0.0 {
        return range;
    }
    let fraction = ((anchor - range.0) / (range.1 - range.0)).clamp(0.0, 1.0);
    let span = ((range.1 - range.0) * factor).clamp(navigation::MIN_SPAN, 1e12);
    let start = anchor - fraction * span;
    (start, start + span)
}

pub(super) fn overview_part(
    p: Pos2,
    band: Rect,
    context: (f64, f64),
    view: (f64, f64),
) -> Option<OverviewPart> {
    if !band.contains(p) {
        return None;
    }
    let px =
        |t: f64| band.left() + ((t - context.0) / (context.1 - context.0)) as f32 * band.width();
    let left = px(view.0).clamp(band.left(), band.right());
    let right = px(view.1).clamp(band.left(), band.right());
    if right <= left {
        return Some(OverviewPart::Background);
    }
    let handle_y = (band.top() + 5.0)..=(band.top() + 17.0);
    if right - left >= 16.0 && handle_y.contains(&p.y) {
        if view.0 >= context.0 && view.0 < context.1 && (left..=left + 6.0).contains(&p.x) {
            return Some(OverviewPart::Left);
        }
        if view.1 > context.0 && view.1 <= context.1 && (right - 6.0..=right).contains(&p.x) {
            return Some(OverviewPart::Right);
        }
    }
    if (left..=right).contains(&p.x) {
        Some(OverviewPart::Frame)
    } else {
        Some(OverviewPart::Background)
    }
}

fn move_overview_frame(
    view: (f64, f64),
    part: OverviewPart,
    delta: f64,
    support_start: f64,
    data_end: f64,
    live_tail: f64,
) -> (f64, f64) {
    let view = if live_tail == 0.0 {
        navigation::end_at_most(view, data_end)
    } else {
        view
    };
    // The detail's existing pre-capture space is part of its viewport.
    let bounds = (
        support_start.min(view.0),
        data_end + (view.1 - view.0) * live_tail,
    );
    let (left, right) = navigation::pan_in(view, 0.0, bounds);
    match part {
        OverviewPart::Frame => navigation::pan_in(view, delta, bounds),
        OverviewPart::Left => {
            // Keeping a right edge in the live tail requires enough visible
            // span for that same tail to remain within its allowed fraction.
            let minimum = if live_tail > 0.0 {
                navigation::MIN_SPAN.max((right - data_end) / live_tail)
            } else {
                navigation::MIN_SPAN
            };
            (
                (left + delta).clamp(bounds.0, (right - minimum).max(bounds.0)),
                right,
            )
        }
        OverviewPart::Right => {
            // Solve right <= data_end + (right - left) * live_tail.
            let maximum = ((data_end - left * live_tail) / (1.0 - live_tail)).max(right);
            (
                left,
                (right + delta).clamp((left + navigation::MIN_SPAN).min(right), maximum),
            )
        }
        OverviewPart::Background => view,
    }
}

impl Analyzer {
    pub(super) fn timeline_selection_navigation(&mut self, ui: &mut egui::Ui) {
        if self.focused_selection != self.selection {
            self.focused_selection = None;
        }
        let Some(_) = self.selection.filter(|_| !self.selection_editing()) else {
            return;
        };
        let returning = self.focused_selection.is_some() && self.previous_view.is_some();
        let (caption, hint) = if returning {
            ("上一视图", "返回定位选区前的时间视窗")
        } else {
            ("定位选区", "将主视窗移到当前选区（F）")
        };
        let width = theme::control_width(ui, "定位选区").max(theme::control_width(ui, "上一视图"));
        ui.push_id("selection-navigation", |ui| {
            ui.allocate_ui_with_layout(
                egui::vec2(width, theme::CONTROL_HEIGHT),
                *ui.layout(),
                |ui| {
                    ui.visuals_mut().widgets.inactive.fg_stroke.color = theme::MUTED;
                    if theme::header_action(ui, caption, false)
                        .on_hover_text(hint)
                        .clicked()
                    {
                        if returning {
                            self.previous_view();
                        } else {
                            self.focus_selection();
                        }
                    }
                },
            );
        });
    }

    pub(super) fn timeline(&mut self, ui: &mut egui::Ui, overview: bool) {
        let remote = remote_timeline_frame(ui.ctx());
        if !self.follow_live {
            self.view = navigation::end_at_most(self.view, remote.as_ref().map_or_else(|| self.navigation_end(), |source| source.bounds.1));
        }
        let height = if overview {
            47.0
        } else {
            detail_timeline_height(ui.ctx().screen_rect().height())
        };
        let (outer_rect, outer) =
            ui.allocate_exact_size(Vec2::new(ui.available_width(), height), Sense::hover());
        let rect = Rect::from_min_max(
            Pos2::new(
                track_chart_left(outer_rect),
                outer_rect.top() + RULER_HEIGHT,
            ),
            Pos2::new(
                outer_rect.right(),
                if overview {
                    outer_rect.top() + 42.0
                } else {
                    outer_rect.bottom()
                },
            ),
        );
        let ruler = Rect::from_min_max(
            Pos2::new(rect.left(), outer_rect.top()),
            Pos2::new(rect.right(), rect.top()),
        );
        let response = ui.interact(
            if overview { rect } else { rect.union(ruler) },
            outer.id.with("timeline-controls"),
            Sense::click_and_drag(),
        );
        let range = if overview { remote.as_ref().map(|source| self.overview_context.unwrap_or(source.bounds)) }
            else { None }.unwrap_or_else(|| self.timeline_range(overview));
        let support_start = remote.as_ref().map_or_else(|| self.timeline_support_start(), |source| source.bounds.0);
        let data_end = remote.as_ref().map_or_else(|| self.navigation_end(), |source| source.bounds.1);
        let live_tail = 0.0;
        if overview && response.hovered() {
            if let Some(gesture) = detail_navigation_input(ui, &response, rect, true) {
                match gesture {
                    DetailGesture::Zoom { fraction, factor } => {
                        let anchor = range.0 + fraction * (range.1 - range.0);
                        self.overview_context = Some(zoom_context(range, anchor, factor));
                    }
                    DetailGesture::Pan { fraction } => {
                        let delta = fraction * (range.1 - range.0);
                        self.overview_context = Some((range.0 + delta, range.1 + delta));
                    }
                    DetailGesture::Drag { .. } => {}
                }
            }
        } else if !overview {
            if let Some(gesture) = detail_navigation_input(ui, &response, rect, true) {
                if let Some(source) = remote.as_ref() {
                    self.apply_remote_timeline_gesture(gesture, source.bounds);
                } else {
                    self.apply_detail_gesture(gesture);
                }
            }
        }
        if overview && response.drag_started_by(egui::PointerButton::Primary) {
            self.overview_drag = ui.input(|i| i.pointer.press_origin()).and_then(|p| {
                overview_part(p, rect, range, self.view).map(|part| OverviewDrag {
                    part,
                    x: p.x,
                    context: range,
                    view: navigation::end_at_most(self.view, data_end),
                })
            });
            if self.overview_drag.is_some() {
                response.request_focus();
            }
        }
        if overview
            && (response.dragged_by(egui::PointerButton::Primary)
                || response.drag_stopped_by(egui::PointerButton::Primary))
        {
            if let (Some(drag), Some(p)) = (self.overview_drag, response.interact_pointer_pos()) {
                let delta =
                    (p.x - drag.x) as f64 / rect.width() as f64 * (drag.context.1 - drag.context.0);
                match drag.part {
                    OverviewPart::Background => {
                        self.overview_context =
                            Some((drag.context.0 - delta, drag.context.1 - delta))
                    }
                    part => {
                        if self.follow_live {
                            self.overview_context =
                                Some(navigation::end_at_most(drag.context, data_end));
                        }
                        self.follow_live = false;
                        self.view = move_overview_frame(
                            drag.view,
                            part,
                            delta,
                            support_start,
                            data_end,
                            live_tail,
                        );
                    }
                }
            }
        }
        if overview && response.drag_stopped_by(egui::PointerButton::Primary) {
            self.overview_drag = None;
        }
        if overview && response.clicked() {
            if let Some(p) = response
                .interact_pointer_pos()
                .filter(|p| rect.contains(*p))
            {
                response.request_focus();
                self.follow_live = false;
                let t = Self::x_time(rect, p.x, range);
                let delta = t - (self.view.0 + self.view.1) / 2.0;
                self.view = move_overview_frame(
                    self.view,
                    OverviewPart::Frame,
                    delta,
                    support_start,
                    data_end,
                    live_tail,
                );
            }
        }
        if overview && response.has_focus() {
            let (left, right, zoom_in, zoom_out, shift) = ui.input(|i| {
                let modified = i.modifiers.command || i.modifiers.ctrl || i.modifiers.alt;
                (
                    i.key_pressed(egui::Key::ArrowLeft),
                    i.key_pressed(egui::Key::ArrowRight),
                    !modified
                        && (i.key_pressed(egui::Key::Plus)
                            || (i.key_pressed(egui::Key::Equals) && !i.modifiers.shift)),
                    !modified && i.key_pressed(egui::Key::Minus) && !i.modifiers.shift,
                    i.modifiers.shift,
                )
            });
            if zoom_in != zoom_out {
                let anchor = (self.view.0 + self.view.1) * 0.5;
                let factor = if zoom_in { 0.8 } else { 1.25 };
                let zoomed = zoom_context(self.view, anchor, factor);
                self.follow_live = false;
                self.view = move_overview_frame(
                    zoomed,
                    OverviewPart::Frame,
                    0.0,
                    support_start,
                    data_end,
                    live_tail,
                );
            } else if left != right {
                let direction = if left { -1.0 } else { 1.0 };
                if shift {
                    let delta = direction * (range.1 - range.0) / 10.0;
                    self.overview_context = Some((range.0 + delta, range.1 + delta));
                } else {
                    let delta = direction * (self.view.1 - self.view.0) / 10.0;
                    self.follow_live = false;
                    self.view = move_overview_frame(
                        self.view,
                        OverviewPart::Frame,
                        delta,
                        support_start,
                        data_end,
                        live_tail,
                    );
                }
            }
        }
        if !overview
            && self.replay_active
            && (response.has_focus() || response.lost_focus())
            && ui.input_mut(|input| input.consume_key(egui::Modifiers::NONE, egui::Key::Escape))
        {
            self.dismiss_timeline_replay();
            response.surrender_focus();
            ui.ctx().request_repaint();
        }
        let can_seek = remote.is_none() && !overview && self.replay_active && self.can_replay();
        if !overview {
            self.apply_timeline_primary(ui, rect, ruler, &response, can_seek);
            response.context_menu(|ui| {
                if ui
                    .add_enabled(self.selection.is_some(), egui::Button::new("聚焦选区 (F)"))
                    .clicked()
                {
                    self.focus_selection();
                    ui.close_menu();
                }
                if ui
                    .add_enabled(
                        self.previous_view.is_some(),
                        egui::Button::new("返回上一视图"),
                    )
                    .clicked()
                {
                    self.previous_view();
                    ui.close_menu();
                }
            });
        }
        if !self.follow_live {
            self.view = navigation::end_at_most(self.view, data_end);
        }
        if let Some(context) = self.overview_context {
            self.overview_context = Some(navigation::end_at_most(context, data_end));
        }
        // Apply the current input before painting. The ruler, chart and
        // subsequent lanes all use the resulting viewport in this same pass.
        let range = if overview { remote.as_ref().map(|source| self.overview_context.unwrap_or(source.bounds)) }
            else { None }.unwrap_or_else(|| self.timeline_range(overview));
        let support_x =
            plot_ui::latest_pixel_edge(rect, range, support_start, ui.ctx().pixels_per_point());
        let ruler_hover = response
            .hover_pos()
            .filter(|p| {
                can_seek
                    && ruler.contains(*p)
                    && p.x >= support_x
                    && self.pan_origin.is_none()
                    && !matches!(self.timeline_press, Some(TimelinePress::Content(..)))
            })
            .and_then(|pointer| self.ruler_seek_time(rect, pointer.x, range));
        let grid = self.paint_timeline(ui, outer_rect, rect, range, overview, &response);
        let rail = Rect::from_min_max(
            if overview {
                Pos2::new(outer_rect.left(), rect.top())
            } else {
                outer_rect.min
            },
            Pos2::new(
                rect.left() - 2.0,
                if overview {
                    rect.bottom()
                } else {
                    ruler.bottom()
                },
            ),
        );
        theme::line(
            ui.painter(),
            rail.shrink2(Vec2::new(TRACK_LABEL_INSET, 0.0)),
            if overview { "总览" } else { "包/秒" },
            egui::FontId::proportional(11.0),
            theme::MUTED,
            egui::Align::Min,
        );
        let label = ui.interact(rail, outer.id.with("timeline-label"), Sense::hover());
        crate::packet_list::hover_card::show(&label, || {
            Some(format!(
                "{}\n当前桶宽 {}",
                if overview {
                    "带手柄的框是下方视窗，填色标记报文选区。可拖动视窗或两端，单击空白可居中；聚焦后按 + / − 缩放。"
                } else {
                    plot_ui::RATE_AXIS_TOOLTIP
                },
                plot_ui::format_bin_width(grid.step)
            ))
        });
        if !overview && remote.is_none() {
            self.paint_playhead_ruler(ui, ruler, rect, range, ruler_hover);
        }
        let cursor = if overview {
            let part = self.overview_drag.map(|drag| drag.part).or_else(|| {
                response
                    .hover_pos()
                    .and_then(|pointer| overview_part(pointer, rect, range, self.view))
            });
            match part {
                Some(OverviewPart::Left | OverviewPart::Right) => {
                    egui::CursorIcon::ResizeHorizontal
                }
                Some(_) if response.dragged() => egui::CursorIcon::Grabbing,
                Some(_) => egui::CursorIcon::Grab,
                None => egui::CursorIcon::Default,
            }
        } else if self.pan_origin.is_some() && response.dragged() {
            egui::CursorIcon::Grabbing
        } else if matches!(self.timeline_press, Some(TimelinePress::Ruler)) {
            egui::CursorIcon::ResizeHorizontal
        } else if ruler_hover.is_some() {
            egui::CursorIcon::PointingHand
        } else if self.timeline_press.is_none()
            && response
                .hover_pos()
                .is_some_and(|p| ruler.contains(p) || p.x < support_x)
        {
            egui::CursorIcon::Default
        } else {
            let handle = self.track_scope == TrackScope::Overall
                && self.selection.is_some_and(|(a, b)| {
                    response.hover_pos().is_some_and(|pointer| {
                        [a, b].into_iter().any(|t| {
                            t >= range.0
                                && t <= range.1
                                && (pointer.x
                                    - rect.left()
                                    - ((t - range.0) / (range.1 - range.0)) as f32 * rect.width())
                                .abs()
                                    <= 8.0
                        })
                    })
                });
            if self.drag_handle.is_some() || handle {
                egui::CursorIcon::ResizeHorizontal
            } else {
                egui::CursorIcon::Crosshair
            }
        };
        let response = response.on_hover_and_drag_cursor(cursor);
        crate::packet_list::hover_card::show(&response, || {
            if remote.is_some() {
                return Some(if overview { "拖动视窗或两端以调整范围" } else { "滚轮缩放 · 双指平移 · 拖动框选" }.to_owned());
            }
            if let Some(time) = ruler_hover {
                let label = capture_clock::format_local(
                    capture_clock::relative_ns(self.clock_origin(), time),
                    6,
                    true,
                )
                .unwrap_or_else(|| "采集时间未知".into());
                return Some(format!("定位回放 · {label}"));
            }
            if let Some(pointer) = response
                .hover_pos()
                .filter(|pointer| rect.contains(*pointer) && pointer.x < rect.right())
            {
                let latest = if overview {
                    self.overview_latest_endpoint()
                } else {
                    self.live_follow_endpoint()
                };
                let plotted_bounds = self
                    .session
                    .time_bounds(self.session.active_section)
                    .map(|(first, last)| (first, latest.map_or(last, |end| end.min(last))));
                let time = Self::x_time(rect, pointer.x, range);
                let seconds_per_pixel =
                    (range.1 - range.0) / f64::from(rect.width() * ui.ctx().pixels_per_point());
                let time = match chart_hover_time(time, plotted_bounds, seconds_per_pixel) {
                    Ok(time) => time,
                    Err(status) => return Some(status.to_owned()),
                };
                let bin = grid.bin_index(time)?;
                let (start, end) = (grid.edge(bin), grid.edge(bin + 1));
                let counts = self
                    .session
                    .protocol_bins(self.session.active_section, start, end, 1);
                Some(plot_ui::format_bin_tooltip(
                    start,
                    end,
                    Some(&bin_clock_caption(self.clock_origin(), start, end)),
                    counts.into_iter().filter_map(|(name, values)| {
                        values
                            .first()
                            .copied()
                            .filter(|&count| count > 0)
                            .map(|count| (name, count))
                    }),
                ))
            } else {
                Some(
                    if overview {
                        "单击居中；拖背景移动总览，拖框或边缘调整下方视窗；滚轮或捏合缩放总览"
                    } else {
                        "滚轮缩放 · 双指平移 · 拖动框选 · 右键或中键平移"
                    }
                    .to_owned(),
                )
            }
        });
    }

    fn apply_remote_timeline_gesture(&mut self, gesture: DetailGesture, bounds: (f64, f64)) {
        let old = self.view;
        if self.timeline_press.is_some() || self.track_drag_start.is_some() { return; }
        match gesture {
            DetailGesture::Zoom { fraction, factor } if self.pan_origin.is_none() => {
                let anchor = old.0 + fraction.clamp(0.0, 1.0) * (old.1 - old.0);
                self.view = navigation::zoom(old, anchor, factor, bounds);
            }
            DetailGesture::Pan { fraction } if self.pan_origin.is_none() => {
                self.view = navigation::pan_in(old, fraction * (old.1 - old.0), bounds);
            }
            DetailGesture::Drag { owner, start_x, x, width, released } => {
                if let Some(start_x) = start_x { self.pan_origin = Some(DetailPan { owner, start_x, view: old }); }
                if let Some(pan) = self.pan_origin.as_ref().filter(|pan| pan.owner == owner) {
                    if let Some(x) = x.filter(|_| width.is_finite() && width > 0.0) {
                        let delta = -f64::from(x - pan.start_x) / f64::from(width) * (pan.view.1 - pan.view.0);
                        self.view = navigation::pan_in(pan.view, delta, bounds);
                    }
                    if released { self.pan_origin = None; }
                }
            }
            _ => {}
        }
        if self.view != old { self.follow_live = false; }
    }

    pub(super) fn dismiss_timeline_replay(&mut self) {
        self.replay_active = false;
        self.playing = false;
        self.playhead = self.session.duration();
        self.replay_cursor = None;
        self.rebuild_filter();
    }

    fn ruler_seek_time(&self, rect: Rect, x: f32, view: (f64, f64)) -> Option<f64> {
        let time = Self::x_time(rect, x, view);
        let (start, end) = self.replay_bounds();
        (time >= start && time <= end).then_some(time)
    }

    fn apply_timeline_primary(
        &mut self,
        ui: &egui::Ui,
        rect: Rect,
        ruler: Rect,
        response: &egui::Response,
        can_seek: bool,
    ) {
        use egui::PointerButton::Primary;

        let (pressed, released, down) = ui.input(|input| {
            let mut pressed = None;
            let mut released = None;
            for event in &input.events {
                if let egui::Event::PointerButton {
                    pos,
                    button: Primary,
                    pressed: is_pressed,
                    ..
                } = event
                {
                    if *is_pressed {
                        pressed = Some(*pos);
                        released = None;
                    } else {
                        released = Some(*pos);
                    }
                }
            }
            (pressed, released, input.pointer.primary_down())
        });
        // egui keeps one interaction owner across the entire chart. Its hit at
        // press time determines the action even if the pointer crosses the axis.
        if let Some(origin) = pressed {
            self.timeline_press = None;
            let support_x = plot_ui::latest_pixel_edge(
                rect,
                self.view,
                remote_timeline_frame(ui.ctx()).map_or_else(|| self.timeline_support_start(), |source| source.bounds.0),
                ui.ctx().pixels_per_point(),
            );
            if self.pan_origin.is_none()
                && response.rect.contains(origin)
                && origin.x >= support_x
                && (response.is_pointer_button_down_on() || response.clicked_by(Primary))
            {
                self.timeline_press = if ruler.contains(origin) {
                    if can_seek && self.ruler_seek_time(rect, origin.x, self.view).is_some() {
                        response.request_focus();
                        Some(TimelinePress::Ruler)
                    } else {
                        None
                    }
                } else {
                    Some(TimelinePress::Content(origin, self.view))
                };
            }
        }

        let range = self.view;
        match self.timeline_press {
            Some(TimelinePress::Ruler) if can_seek => {
                if let Some(pointer) = released.or_else(|| response.interact_pointer_pos()) {
                    if self.replay_seek(Self::x_time(rect, pointer.x, range)) {
                        ui.ctx().request_repaint();
                    }
                }
            }
            Some(TimelinePress::Content(origin, projection)) => {
                self.apply_timeline_content(ui, rect, projection, response, origin);
            }
            _ => {}
        }
        if !down {
            self.timeline_press = None;
            if self.drag_start.take().is_some() {
                self.drag_handle = None;
                self.selection = self.selection.and_then(|(a, b)| {
                    ((b - a).abs() >= navigation::MIN_SPAN).then_some((a.min(b), a.max(b)))
                });
                if remote_timeline_frame(ui.ctx()).is_none() { self.rebuild_filter(); }
            }
        }
    }

    fn apply_timeline_content(
        &mut self,
        ui: &egui::Ui,
        rect: Rect,
        range: (f64, f64),
        response: &egui::Response,
        origin: Pos2,
    ) {
        use egui::PointerButton::Primary;

        let remote = remote_timeline_frame(ui.ctx());
        let Some((support_start, data_end)) = remote.as_ref().map(|source| source.bounds)
            .or_else(|| self.session.time_bounds(self.session.active_section).filter(|_| remote.is_none()))
        else {
            return;
        };
        let at_time = |x| Self::x_time(rect, x, range).clamp(support_start, data_end);
        if response.drag_started_by(Primary) {
            self.follow_live = false;
            self.view = navigation::end_at_most(self.view, data_end);
            if remote.is_none() { self.set_scope(TrackScope::Overall); }
            self.drag_start = Some(at_time(origin.x));
            self.drag_handle = self.selection.and_then(|(a, b)| {
                let px = |t: f64| {
                    rect.left() + ((t - range.0) / (range.1 - range.0)) as f32 * rect.width()
                };
                let da = (origin.x - px(a)).abs();
                let db = (origin.x - px(b)).abs();
                (da.min(db) <= 8.0).then_some(da <= db)
            });
        }
        if response.dragged_by(Primary) || response.drag_stopped_by(Primary) {
            if let (Some(start), Some(pointer)) = (self.drag_start, response.interact_pointer_pos())
            {
                let t = at_time(pointer.x);
                self.selection = match (self.drag_handle, self.selection) {
                    (Some(true), Some((_, b))) => Some((t, b.clamp(support_start, data_end))),
                    (Some(false), Some((a, _))) => Some((a.clamp(support_start, data_end), t)),
                    _ => Some((start.clamp(support_start, data_end), t)),
                };
            }
        }
        if remote.is_none() && response.clicked_by(Primary) {
            if let Some(pointer) = response.interact_pointer_pos() {
                let target = Self::x_time(rect, pointer.x, range);
                let tolerance = (range.1 - range.0) * 6.0 / rect.width() as f64;
                let nearest = self
                    .session
                    .track_range(
                        self.session.active_section,
                        source::TrackScope::Overall,
                        range.0,
                        range.1 + 1e-9,
                    )
                    .ok()
                    .and_then(|slice| slice.nearest(target, tolerance));
                if let Some(index) = nearest {
                    self.activate_frame(index);
                }
            }
        }
    }

    fn paint_playhead_ruler(
        &self,
        ui: &egui::Ui,
        ruler: Rect,
        rect: Rect,
        range: (f64, f64),
        hover: Option<f64>,
    ) {
        let painter = ui.painter_at(ruler.union(rect));
        let playhead = self.replay_active.then_some(self.playhead);
        let preview = hover.filter(|time| Some(*time) != playhead);
        for (time, color) in [(preview, with_alpha(PURPLE, 105)), (playhead, PURPLE)] {
            if let Some(time) = time.filter(|time| *time >= range.0 && *time <= range.1) {
                let x =
                    rect.left() + ((time - range.0) / (range.1 - range.0)) as f32 * rect.width();
                let y = ruler.bottom();
                let tip = Pos2::new(x, y);
                painter.add(egui::Shape::convex_polygon(
                    vec![
                        Pos2::new(x - 4.0, y - 5.0),
                        Pos2::new(x + 4.0, y - 5.0),
                        tip,
                    ],
                    color,
                    Stroke::NONE,
                ));
                painter.line_segment(
                    [tip, Pos2::new(x, rect.bottom())],
                    Stroke::new(1.5_f32, color),
                );
            }
        }
    }

    pub(super) fn timeline_range(&self, overview: bool) -> (f64, f64) {
        if !overview {
            return self.view;
        }
        self.overview_range()
    }

    fn paint_timeline(
        &mut self,
        ui: &mut egui::Ui,
        outer_rect: Rect,
        rect: Rect,
        range: (f64, f64),
        overview: bool,
        response: &egui::Response,
    ) -> plot_ui::StableGrid {
        let painter = ui.painter_at(rect);
        painter.rect_filled(rect, 2.0, TIMELINE_BG);
        let ppp = ui.ctx().pixels_per_point().max(0.1);
        painter.rect_stroke(
            rect,
            2.0,
            plot_hairline(ppp, CHART_EDGE),
            egui::StrokeKind::Inside,
        );
        if !overview {
            for (rate, label) in [(100.0, "100"), (10_000.0, "10k")] {
                let y = rect.bottom() - plot_ui::rate_height(rate, rect.height());
                painter.hline(
                    rect.x_range(),
                    y,
                    plot_hairline(ppp, with_alpha(CHART_EDGE, 125)),
                );
                if rect.height() >= 36.0 {
                    ui.painter_at(outer_rect).text(
                        Pos2::new(rect.left() - 5.0, y),
                        egui::Align2::RIGHT_CENTER,
                        label,
                        theme::numeric(9.0),
                        theme::MUTED,
                    );
                }
            }
        }
        let remote = remote_timeline_frame(ui.ctx());
        let latest = remote.as_ref().map_or_else(|| if overview {
            self.overview_latest_endpoint()
        } else {
            self.live_follow_endpoint()
        }, |source| source.latest.filter(|_| overview || self.follow_live));
        let bounds = remote.as_ref().map(|source| source.bounds)
            .or_else(|| self.session.time_bounds(self.session.active_section).filter(|_| remote.is_none()));
        let grid = if let Some(source) = remote.as_ref() {
            let data = if overview { &source.overview } else { &source.detail };
            let geometry = if overview { &source.overview_geometry } else { &source.detail_geometry };
            let painted = data.as_ref().filter(|data| {
                if data.origin_ns != source.origin_ns { return false; }
                let start = data.start_ns.checked_sub(data.origin_ns);
                let end = data.width_ns.checked_mul(data.bins as i128)
                    .and_then(|span| start.and_then(|start| start.checked_add(span)));
                match (start, end) {
                    (Some(start), Some(end)) => {
                        let start = start as f64 / 1e9;
                        let end = end as f64 / 1e9;
                        start <= range.0.max(source.bounds.0) + 1e-9
                            && end + 1e-9 >= range.1.min(source.bounds.1)
                    }
                    _ => false,
                }
            })
                .and_then(|data| geometry.lock().ok().and_then(|mut cache| {
                    cache.paint(ui, rect, range, data, self.chart_style, overview).ok().map(|_| data)
                }));
            if let Some(data) = painted {
                plot_ui::StableGrid { start: data.start_ns.checked_sub(data.origin_ns).unwrap_or_default() as f64 / 1e9,
                    step: data.width_ns as f64 / 1e9, bins: data.bins }
            } else {
                painter.text(rect.center(), egui::Align2::CENTER_CENTER, "等待范围数据",
                    egui::FontId::proportional(11.0), theme::MUTED);
                plot_ui::stable_grid(range, density_bins(rect.width(), ppp))
            }
        } else if let Some((first, last)) = bounds {
            let left = plot_ui::latest_pixel_edge(rect, range, first, ppp);
            let right = plot_ui::latest_pixel_edge(rect, range, latest.unwrap_or(last), ppp);
            let mut chart = ui.new_child(
                egui::UiBuilder::new()
                    .id_salt("overview-density")
                    .max_rect(rect),
            );
            chart.set_clip_rect(ui.clip_rect().intersect(Rect::from_min_max(
                Pos2::new(left.min(right), rect.top()),
                Pos2::new(right, rect.bottom()),
            )));
            self.paint_chart(&chart, rect, range, overview)
        } else {
            self.paint_chart(ui, rect, range, overview)
        };
        if remote.is_none() { if let Some((first, last)) = bounds {
            let end = latest.unwrap_or(last);
            if (end == range.1 || first == end) && end >= range.0 && end <= range.1 {
                if let Some(index) = self
                    .session
                    .time_indices(self.session.active_section, end, end.next_up())
                    .next()
                {
                    if let Some(mark) = plot_ui::endpoint_pixel(rect, range, end, ppp) {
                        painter.rect_filled(
                            mark,
                            0.0,
                            protocol_color(&self.session.packets[index].protocol),
                        );
                    }
                }
            }
        }}
        let px = |t: f64| rect.left() + ((t - range.0) / (range.1 - range.0)) as f32 * rect.width();
        if overview {
            if let Some((first, last)) = bounds {
                let x0 = px(first).max(rect.left());
                let x1 = px(latest.unwrap_or(last)).min(rect.right());
                if x1 > x0 {
                    let y = rect.top() + 2.0;
                    painter.line_segment(
                        [Pos2::new(x0, y), Pos2::new(x1, y)],
                        plot_hairline(ppp, with_alpha(TEAL, 125)),
                    );
                }
            }
            let x1 = px(self.view.0).clamp(rect.left(), rect.right());
            let x2 = px(self.view.1).clamp(rect.left(), rect.right());
            if x2 > x1 {
                let interacting = response.hovered() || response.dragged() || response.has_focus();
                let frame_color = if interacting {
                    theme::ACCENT
                } else {
                    with_alpha(theme::ACCENT, 215)
                };
                for (left, right) in [(rect.left(), x1), (x2, rect.right())] {
                    if right > left {
                        painter.rect_filled(
                            Rect::from_min_max(
                                Pos2::new(left, rect.top() + 1.0),
                                Pos2::new(right, rect.bottom() - 1.0),
                            ),
                            0.0,
                            with_alpha(TIMELINE_BG, 76),
                        );
                    }
                }
                let frame = Rect::from_min_max(
                    Pos2::new(x1, rect.top() + 1.0),
                    Pos2::new(x2, rect.bottom() - 1.0),
                );
                painter.rect_stroke(
                    frame,
                    1.0,
                    Stroke::new(if response.has_focus() { 1.5 } else { 1.0 }, frame_color),
                    egui::StrokeKind::Inside,
                );
                if x2 - x1 >= 16.0 {
                    let top = rect.center().y - 5.0;
                    if self.view.0 >= range.0 && self.view.0 < range.1 {
                        painter.rect_filled(
                            Rect::from_min_size(Pos2::new(x1, top), Vec2::new(3.0, 10.0)),
                            1.0,
                            theme::ACCENT,
                        );
                    }
                    if self.view.1 > range.0 && self.view.1 <= range.1 {
                        painter.rect_filled(
                            Rect::from_min_size(Pos2::new(x2 - 3.0, top), Vec2::new(3.0, 10.0)),
                            1.0,
                            theme::ACCENT,
                        );
                    }
                }
            }
        }
        if let Some((a, b)) = self
            .selection
            .filter(|_| !overview && self.track_scope == TrackScope::Overall)
        {
            let x1 = px(a.min(b)).clamp(rect.left(), rect.right());
            let x2 = px(a.max(b)).clamp(rect.left(), rect.right());
            paint_selection(
                &painter,
                Rect::from_min_max(Pos2::new(x1, rect.top()), Pos2::new(x2, rect.bottom())),
            );
            for time in [a, b] {
                if let Some(x) = guide_x(rect, range, time, ppp) {
                    painter.vline(x, rect.y_range(), Stroke::new(1.5_f32, TIME_SELECTION));
                    let handle = Rect::from_center_size(
                        Pos2::new(x, rect.top() + 7.0),
                        Vec2::new(9.0, 13.0),
                    );
                    painter.rect_filled(
                        handle,
                        2.0,
                        if response.hovered() {
                            TIME_SELECTION
                        } else {
                            with_alpha(TIME_SELECTION, 160)
                        },
                    );
                }
            }
        }
        if overview {
            let visible_view = (self.view.0.max(remote.as_ref().map_or_else(|| self.timeline_support_start(), |source| source.bounds.0)), self.view.1);
            let (before, after) = clipped_sides(visible_view, range);
            if before {
                boundary_chevron(&painter, rect, true, rect.top() + 10.0, theme::ACCENT);
            }
            if after {
                boundary_chevron(&painter, rect, false, rect.top() + 10.0, theme::ACCENT);
            }
            if let Some((a, b)) = self.selection {
                let x0 = px(a.min(b)).max(rect.left());
                let x1 = px(a.max(b)).min(rect.right());
                if x1 > x0 {
                    let band =
                        Rect::from_min_max(Pos2::new(x0, rect.top()), Pos2::new(x1, rect.bottom()));
                    painter.rect_filled(band, 0.0, with_alpha(TIME_SELECTION, 58));
                    for y in [band.top() + 0.5, band.bottom() - 0.5] {
                        painter.hline(band.x_range(), y, Stroke::new(1.0_f32, TIME_SELECTION));
                    }
                    for time in [a, b] {
                        if let Some(x) = guide_x(rect, range, time, ppp) {
                            painter.vline(x, band.y_range(), Stroke::new(1.5_f32, TIME_SELECTION));
                        }
                    }
                }
                let (before, after) = clipped_sides((a, b), range);
                if before {
                    boundary_chevron(&painter, rect, true, rect.bottom() - 7.0, TIME_SELECTION);
                }
                if after {
                    boundary_chevron(&painter, rect, false, rect.bottom() - 7.0, TIME_SELECTION);
                }
            }
        } else if self.show_comparison_guides && self.track_scope != TrackScope::Overall {
            if let Some(selection) = self.selection {
                paint_guides(&painter, rect, range, selection, ppp);
            }
        }
        if !overview && (self.track_scope == TrackScope::Overall || self.show_comparison_guides) {
            if let Some(selection) = self.selection {
                let (before, after) = clipped_sides(selection, range);
                if before {
                    boundary_chevron(&painter, rect, true, rect.bottom() - 7.0, TIME_SELECTION);
                }
                if after {
                    boundary_chevron(&painter, rect, false, rect.bottom() - 7.0, TIME_SELECTION);
                }
            }
        }
        if let Some(end) = latest.filter(|end| *end >= range.0 && *end <= range.1) {
            let x = plot_ui::latest_pixel_edge(rect, range, end, ppp);
            painter.line_segment(
                [
                    Pos2::new(x, rect.top() + 2.0),
                    Pos2::new(x, rect.bottom() - 2.0),
                ],
                Stroke::new(1.0_f32, TEAL),
            );
            painter.text(
                Pos2::new(x - 5.0, rect.top() + 3.0),
                egui::Align2::RIGHT_TOP,
                "最新",
                egui::FontId::proportional(10.0),
                TEAL,
            );
        }
        if !overview && remote.is_none() {
            if let Some(time) = self.selected_timeline_time(range) {
                let x = px(time).clamp(rect.left(), rect.right());
                let y = rect.bottom() - 5.0;
                painter.add(egui::Shape::convex_polygon(
                    vec![
                        Pos2::new(x, y - 4.0),
                        Pos2::new(x + 3.0, y),
                        Pos2::new(x, y + 4.0),
                        Pos2::new(x - 3.0, y),
                    ],
                    theme::ACCENT,
                    Stroke::NONE,
                ));
            }
        }
        if overview && self.replay_active && self.playhead >= range.0 && self.playhead <= range.1 {
            let x = px(self.playhead);
            painter.line_segment(
                [Pos2::new(x, rect.top()), Pos2::new(x, rect.bottom())],
                Stroke::new(1.5_f32, PURPLE),
            );
        }
        let ruler_painter = ui.painter_at(outer_rect);
        let support_start = remote.as_ref().map_or_else(|| self.timeline_support_start(), |source| source.bounds.0).max(range.0);
        if let Some((step, target)) = ruler_step(range, rect.width(), overview) {
            if let Some(origin) = remote.as_ref().map(|source| source.origin_ns).or_else(|| self.clock_origin().filter(|_| remote.is_none())) {
                let step_ns = (step * 1_000_000_000.0).round().max(1.0) as i128;
                let phase = origin.rem_euclid(step_ns) as f64 / 1_000_000_000.0;
                let digits = (-step.log10()).ceil().clamp(0.0, 9.0) as u8;
                let start_ns = capture_clock::relative_ns(Some(origin), support_start);
                let end_ns = capture_clock::relative_ns(Some(origin), range.1);
                let show_date = capture_clock::spans_dates(start_ns, end_ns);
                let label_y = outer_rect.top() + 2.0;
                let (mut last_label_right, end_label_left) = if !overview
                    && !(self.follow_live && self.capture_busy())
                    && support_start < range.1
                {
                    // The packet list can show an independent selection; keep the viewport
                    // clock bounds on its own ruler. Live following retains regularly spaced ticks.
                    paint_viewport_clock_bounds(
                        &ruler_painter,
                        (px(support_start), rect.right()),
                        label_y,
                        (start_ns, end_ns),
                        digits.max(3),
                        show_date,
                    )
                } else {
                    None
                }
                .unwrap_or((f32::NEG_INFINITY, f32::INFINITY));
                let mut ticks = ruler_times(range, step, target, phase)
                    .filter(|time| *time >= support_start)
                    .peekable();
                let fallback =
                    latest.filter(|t| ticks.peek().is_none() && *t >= range.0 && *t <= range.1);
                for (time, tick) in ticks.map(|t| (t, true)).chain(fallback.map(|t| (t, false))) {
                    let x = px(time);
                    let tick_top = if overview {
                        rect.bottom() - 4.0
                    } else {
                        rect.top()
                    };
                    painter.line_segment(
                        [Pos2::new(x, tick_top), Pos2::new(x, tick_top + 4.0)],
                        plot_hairline(ppp, CHART_EDGE),
                    );
                    let absolute = capture_clock::relative_ns(Some(origin), time).map(|ns| {
                        if tick {
                            (ns + step_ns / 2).div_euclid(step_ns) * step_ns
                        } else {
                            ns
                        }
                    });
                    if let Some(label) = capture_clock::format_local(absolute, digits, show_date) {
                        let galley =
                            ruler_painter.layout_no_wrap(label, theme::numeric(10.5), theme::MUTED);
                        let half = galley.size().x * 0.5;
                        if half * 2.0 > rect.width() {
                            continue;
                        }
                        let left = x.clamp(rect.left() + half, rect.right() - half) - half;
                        let right = left + half * 2.0;
                        if left >= last_label_right + RULER_LABEL_GAP
                            && right + RULER_LABEL_GAP <= end_label_left
                        {
                            ruler_painter.galley(Pos2::new(left, label_y), galley, theme::MUTED);
                            last_label_right = right;
                        }
                    }
                }
            } else if !overview && !self.session.packets.is_empty() {
                ruler_painter.text(
                    Pos2::new(rect.left() + 2.0, outer_rect.top() + 2.0),
                    egui::Align2::LEFT_TOP,
                    "采集时间未知",
                    egui::FontId::proportional(10.5),
                    theme::MUTED,
                );
            }
        }
        grid
    }

    fn selected_timeline_time(&self, range: (f64, f64)) -> Option<f64> {
        let packet = self.session.packets.get(self.selected?)?;
        (packet.section == self.session.active_section
            && packet.time.is_finite()
            && packet.time >= range.0
            && packet.time <= range.1)
            .then_some(packet.time)
    }
}

pub(super) fn draw_traffic_row(
    ui: &mut egui::Ui,
    group: &TrackGroup,
    range: (f64, f64),
    selection: Option<(f64, f64)>,
    active: bool,
    scope: TrackScope,
    bins: usize,
    chart_style: ChartStyle,
) -> Option<TrackAction> {
    let (rect, response) = ui.allocate_exact_size(
        Vec2::new(ui.available_width(), TRACK_ROW_HEIGHT),
        Sense::click_and_drag(),
    );
    let painter = ui.painter_at(rect);
    painter.rect_filled(
        rect,
        2.0,
        if active {
            theme::SELECTION
        } else {
            TIMELINE_BG
        },
    );
    let left = track_chart_left(rect);
    let gesture = detail_navigation_input(
        ui,
        &response,
        Rect::from_min_max(Pos2::new(left, rect.top()), rect.max),
        false,
    );
    let width = (rect.right() - left).max(1.0);
    let span = (range.1 - range.0).max(1e-9);
    painter
        .with_clip_rect(Rect::from_min_max(
            rect.min,
            Pos2::new(left - 4.0, rect.bottom()),
        ))
        .text(
            Pos2::new(rect.left() + TRACK_LABEL_INSET, rect.center().y),
            egui::Align2::LEFT_CENTER,
            &group.label,
            egui::FontId::proportional(10.0),
            theme::INK,
        );
    if let Some((a, b)) = selection.filter(|_| active) {
        let x1 = (left + ((a.min(b) - range.0) / span) as f32 * width).clamp(left, rect.right());
        let x2 = (left + ((a.max(b) - range.0) / span) as f32 * width).clamp(left, rect.right());
        paint_selection(
            &painter,
            Rect::from_min_max(Pos2::new(x1, rect.top()), Pos2::new(x2, rect.bottom())),
        );
    }
    let pixels_per_point = ui.ctx().pixels_per_point().max(0.1);
    let sparse = group.entries.len() as f32 <= width * pixels_per_point / 6.0;
    if sparse {
        for (_, time, proto) in &group.entries {
            let x = left + ((*time - range.0) / span) as f32 * width;
            if x >= left && x <= rect.right() {
                let pixel = 1.0 / pixels_per_point;
                let left = pixel_floor(x, pixels_per_point)
                    .min(pixel_floor(rect.right(), pixels_per_point) - pixel);
                painter.rect_filled(
                    Rect::from_min_max(
                        Pos2::new(left, pixel_edge(rect.bottom() - 18.0, pixels_per_point)),
                        Pos2::new(
                            left + pixel,
                            pixel_edge(rect.bottom() - 5.0, pixels_per_point),
                        ),
                    ),
                    0.0,
                    with_alpha(protocol_color(proto), 190),
                );
            }
        }
    } else {
        let grid = plot_ui::stable_grid(range, bins);
        let span_ns = ((span * 1e9).round() as i64).max(1);
        let stable_span = span_ns as f64 / 1e9;
        let key = plot_ui::GroupKey {
            grid,
            span_ns,
            width: width.to_bits(),
            height: rect.height().to_bits(),
            ppp: pixels_per_point.to_bits(),
            style: match chart_style {
                ChartStyle::Bars => 0,
                ChartStyle::Line => 1,
                ChartStyle::Smooth => 2,
            },
        };
        let mut geometry = group.geometry_cache.borrow_mut();
        if geometry.as_ref().is_none_or(|(old, _)| *old != key) {
            let count_key = (grid.start.to_bits(), grid.step.to_bits(), grid.bins);
            let mut cache = group.density_cache.borrow_mut();
            if cache.as_ref().is_none_or(|(old, _)| *old != count_key) {
                let mut counts = vec![[0u32; 7]; grid.bins];
                let end = grid.start + grid.step * grid.bins as f64;
                for (_, time, proto) in &group.entries {
                    if *time < grid.start || *time >= end {
                        continue;
                    }
                    let i = (((*time - grid.start) / grid.step) as usize).min(grid.bins - 1);
                    let p = protocol_bucket(proto);
                    counts[i][p] = counts[i][p].saturating_add(1);
                }
                *cache = Some((count_key, counts));
            }
            let counts = &cache.as_ref().expect("density cache initialized").1;
            let classes = counts
                .iter()
                .map(|v| v.map(|n| n as usize))
                .collect::<Vec<_>>();
            let order = plot_ui::protocol_order(&classes);
            let pixel_width = (grid.step / stable_span) as f32 * width;
            *geometry = Some((
                key,
                plot_ui::density_shape(
                    &classes,
                    order,
                    pixel_width,
                    rect.height(),
                    pixels_per_point,
                    key.style,
                    grid.step,
                ),
            ));
        }
        let mut shape = geometry
            .as_ref()
            .expect("group geometry initialized")
            .1
            .clone();
        let origin = pixel_edge(
            left + ((grid.start - range.0) / stable_span) as f32 * width,
            pixels_per_point,
        );
        shape.translate(egui::vec2(origin, rect.top()));
        painter
            .with_clip_rect(Rect::from_min_max(Pos2::new(left, rect.top()), rect.max))
            .add(shape);
    }

    let pointer = response.interact_pointer_pos();
    let clicked = response.clicked();
    let drag_started = response.drag_started_by(egui::PointerButton::Primary);
    let dragging = response.dragged_by(egui::PointerButton::Primary);
    let drag_finished = response.drag_stopped_by(egui::PointerButton::Primary);
    let at_time = |x: f32| range.0 + ((x - left) / width).clamp(0.0, 1.0) as f64 * span;
    let frame = if clicked {
        pointer.filter(|p| p.x >= left).and_then(|p| {
            let target = at_time(p.x);
            nearest_track_frame(&group.entries, target, span * 6.0 / width as f64)
        })
    } else {
        None
    };
    let drag_start = if drag_started {
        ui.input(|i| i.pointer.press_origin())
            .filter(|p| p.x >= left)
            .map(|p| at_time(p.x))
    } else {
        None
    };
    let drag_time = if dragging || drag_finished {
        pointer.map(|p| at_time(p.x))
    } else {
        None
    };
    let chart_rect = Rect::from_min_max(Pos2::new(left, rect.top()), rect.max);
    crate::packet_list::hover_card::show(&response, || {
        let hovered = ui
            .input(|input| input.pointer.hover_pos())
            .filter(|p| chart_rect.contains(*p))
            .and_then(|p| {
                plot_ui::hover_bin(plot_ui::stable_grid(range, bins), range, chart_rect, p.x)
            })
            .map(|(start, end)| {
                let start = start.max(range.0);
                let end = end.min(range.1);
                let first = group.entries.partition_point(|entry| entry.1 < start);
                let last = group.entries.partition_point(|entry| entry.1 < end);
                let mut counts = std::collections::BTreeMap::<String, usize>::new();
                for (_, _, protocol) in &group.entries[first..last] {
                    *counts.entry(protocol.clone()).or_default() += 1;
                }
                plot_ui::format_bin_tooltip(start, end, None, counts)
            });
        Some(hovered.unwrap_or_else(|| {
            if group.label == "进程未知" {
                "这次采集没有附带进程信息".to_owned()
            } else {
                group.label.clone()
            }
        }))
    });
    (gesture.is_some() || clicked || drag_start.is_some() || dragging || drag_finished).then_some(
        TrackAction {
            gesture,
            scope,
            clicked,
            frame,
            drag_start,
            drag_time,
            drag_finished,
        },
    )
}

/// Geometry owned by one visible track. The caller discards it when the
/// track identity changes. Only inputs affecting pixels invalidate its mesh.
#[derive(Default)]
pub(super) struct IndexedTrackGeometry {
    key: Option<IndexedTrackKey>,
    geometry: plot_ui::PlacedPlot,
    points: Option<std::sync::Arc<[source::session_worker::TrackPoint]>>,
    protocol_bins: Option<std::sync::Arc<[(String, Vec<usize>)]>>,
    classes: Vec<[usize; 7]>,
    order: [usize; 7],
}

#[derive(Clone, Copy, PartialEq)]
struct IndexedTrackKey {
    revision: source::DataRevision,
    grid: plot_ui::StableGrid,
    layout: IndexedLayout,
}

#[derive(Clone, Copy, PartialEq)]
struct IndexedLayout {
    span: f64,
    width: f32,
    height: f32,
    ppp: f32,
    style: u8,
}

impl IndexedTrackGeometry {
    fn prepare(&mut self, key: IndexedTrackKey, view: &source::session_worker::TrackView) {
        if self.key == Some(key) {
            return;
        }
        let layout = key.layout;
        let grid = key.grid;
        let rebuild_layout = self.key.is_none_or(|old| {
            old.layout != layout || old.grid.step != grid.step || old.grid.bins != grid.bins
        });
        let event_ticks = plot_ui::show_event_ticks(grid.step);
        let new_points = view.points.as_ref().filter(|_| event_ticks);
        let points_changed = match (self.points.as_ref(), new_points) {
            (None, None) => false,
            (Some(old), Some(new)) => {
                let origin_changed = self.key.is_some_and(|old| old.grid.start != grid.start);
                origin_changed
                    || (!std::sync::Arc::ptr_eq(old, new)
                        && (old.len() != new.len()
                            || old.iter().zip(new.iter()).any(|(a, b)| {
                                a.time != b.time
                                    || protocol_bucket(&a.protocol) != protocol_bucket(&b.protocol)
                            })))
            }
            _ => true,
        };
        let totals = plot_ui::bucket_totals(
            view.protocol_totals
                .iter()
                .map(|(name, count)| (name.as_str(), *count)),
        );
        let order = plot_ui::protocol_order(&[totals]);
        let counts_changed = self.protocol_bins.as_ref().is_none_or(|old| {
            !std::sync::Arc::ptr_eq(old, &view.protocol_bins) && *old != view.protocol_bins
        });
        if counts_changed || rebuild_layout || points_changed || self.order != order {
            self.classes.clear();
            self.classes.resize(grid.bins, [0; 7]);
            for (protocol, counts) in view.protocol_bins.iter() {
                let bucket = protocol_bucket(protocol);
                for (values, count) in self.classes.iter_mut().zip(counts) {
                    values[bucket] = values[bucket].saturating_add(*count);
                }
            }
            let mut shape = plot_ui::density_shape(
                &self.classes,
                order,
                (grid.step / layout.span) as f32 * layout.width,
                layout.height,
                layout.ppp,
                layout.style,
                grid.step,
            );
            if let Some(points) = new_points {
                let points = points
                    .iter()
                    .filter(|point| {
                        grid.bin_index(point.time)
                            .is_some_and(|i| self.classes[i].iter().sum::<usize>() == 1)
                    })
                    .map(|point| {
                        (
                            ((point.time - grid.start) / layout.span) as f32 * layout.width,
                            protocol_bucket(&point.protocol),
                        )
                    });
                shape = plot_ui::with_event_ticks(shape, points, layout.height, layout.ppp);
            }
            self.geometry.set(shape);
        }
        self.points = new_points.cloned();
        self.order = order;
        self.protocol_bins = Some(view.protocol_bins.clone());
        self.key = Some(key);
    }
}

/// Draw a bounded indexed view. Request `view` on the absolute grid and
/// use the exact viewport for drawing, pointer selection and nearest frames.
pub(super) fn draw_indexed_traffic_row(
    ui: &mut egui::Ui,
    label: &str,
    view: &source::session_worker::TrackView,
    range: (f64, f64),
    selection: Option<(f64, f64)>,
    active: bool,
    scope: TrackScope,
    grid: plot_ui::StableGrid,
    chart_style: ChartStyle,
    overlays: LaneOverlays,
    cache: &mut IndexedTrackGeometry,
    nearest: impl FnOnce(f64, f64) -> Option<usize>,
) -> Option<TrackAction> {
    let (rect, outer) = ui.allocate_exact_size(
        Vec2::new(ui.available_width(), TRACK_ROW_HEIGHT),
        Sense::hover(),
    );
    let painter = ui.painter_at(rect);
    painter.rect_filled(
        rect,
        2.0,
        if active {
            theme::SELECTION
        } else {
            TIMELINE_BG
        },
    );
    let left = track_chart_left(rect);
    let chart = Rect::from_min_max(Pos2::new(left, rect.top()), rect.max);
    let ppp = ui.ctx().pixels_per_point().max(0.1);
    painter.rect_stroke(
        chart,
        2.0,
        plot_hairline(ppp, CHART_EDGE),
        egui::StrokeKind::Inside,
    );
    let response = ui
        .interact(
            chart,
            outer.id.with("track-controls"),
            Sense::click_and_drag(),
        )
        .on_hover_and_drag_cursor(egui::CursorIcon::Crosshair);
    let gesture = detail_navigation_input(ui, &response, chart, false);
    let width = (rect.right() - left).max(1.0);
    let span = (range.1 - range.0).max(1e-9);
    let label_left = rect.left()
        + TRACK_LABEL_INSET
        + if matches!(&scope, TrackScope::RecordedName(..)) {
            20.0
        } else {
            0.0
        };
    let label_rect = Rect::from_min_max(
        Pos2::new(label_left, rect.top()),
        Pos2::new((left - 4.0).max(label_left), rect.bottom()),
    );
    if let TrackScope::App(key) = &scope {
        let accent = app_accent(key);
        painter.rect_filled(
            Rect::from_min_max(rect.min, Pos2::new(left, rect.bottom())),
            2.0,
            with_alpha(accent, 16),
        );
        painter.rect_filled(
            Rect::from_min_max(
                rect.min,
                Pos2::new((rect.left() + 3.0).min(left), rect.bottom()),
            ),
            1.0,
            accent,
        );
        let name = key
            .as_ref()
            .and_then(|key| key.name.as_deref())
            .unwrap_or(if key.is_some() {
                "未命名进程"
            } else {
                "进程未知"
            });
        let pid = key.as_ref().and_then(|key| key.pid);
        let name_font = egui::FontId::proportional(12.0);
        let displayed_name = compact_track_label(&painter, name, label_rect.width(), &name_font);
        if let Some(pid) = pid {
            let name_rect = Rect::from_min_max(
                label_rect.min,
                Pos2::new(label_rect.right(), label_rect.center().y + 1.0),
            );
            let pid_rect = Rect::from_min_max(
                Pos2::new(label_rect.left(), label_rect.center().y),
                label_rect.max,
            );
            let pid_text = format!("PID {pid}");
            let pid_font = egui::FontId::proportional(10.5);
            let caption_fits = painter
                .layout_no_wrap(pid_text.clone(), pid_font.clone(), theme::MUTED)
                .size()
                .x
                <= pid_rect.width();
            let displayed_pid = if caption_fits {
                pid_text
            } else {
                compact_track_label(&painter, &pid.to_string(), pid_rect.width(), &pid_font)
                    .into_owned()
            };
            theme::line(
                &painter,
                name_rect,
                &displayed_name,
                name_font,
                theme::INK,
                egui::Align::Min,
            );
            theme::line(
                &painter,
                pid_rect,
                &displayed_pid,
                pid_font,
                theme::MUTED,
                egui::Align::Min,
            );
        } else {
            theme::line(
                &painter,
                label_rect,
                &displayed_name,
                name_font,
                theme::INK,
                egui::Align::Min,
            );
        }
    } else if let Some((first, second)) = label.split_once("\n↔ ") {
        painter.rect_filled(
            Rect::from_min_max(rect.min, Pos2::new(left, rect.bottom())),
            2.0,
            with_alpha(theme::ACCENT, 16),
        );
        let second = format!("↔ {second}");
        let font = egui::FontId::proportional(11.5);
        for (text, top, bottom) in [
            (first, label_rect.top(), label_rect.center().y),
            (second.as_str(), label_rect.center().y, label_rect.bottom()),
        ] {
            let display = compact_track_label(&painter, text, label_rect.width(), &font);
            theme::line(
                &painter,
                Rect::from_min_max(
                    Pos2::new(label_rect.left(), top),
                    Pos2::new(label_rect.right(), bottom),
                ),
                &display,
                font.clone(),
                theme::INK,
                egui::Align::Min,
            );
        }
    } else if overlays.preparing {
        let middle = label_rect.center().y;
        theme::line(
            &painter,
            Rect::from_min_max(label_rect.min, Pos2::new(label_rect.right(), middle)),
            label,
            egui::FontId::proportional(11.0),
            theme::INK,
            egui::Align::Min,
        );
        theme::line(
            &painter,
            Rect::from_min_max(Pos2::new(label_rect.left(), middle), label_rect.max),
            "准备中",
            egui::FontId::proportional(10.0),
            theme::MUTED,
            egui::Align::Min,
        );
    } else {
        let font = egui::FontId::proportional(11.0);
        let displayed = compact_track_label(&painter, label, label_rect.width(), &font);
        theme::line(
            &painter,
            label_rect,
            &displayed,
            font,
            theme::INK,
            egui::Align::Min,
        );
    }
    let style = match chart_style {
        ChartStyle::Bars => 0,
        ChartStyle::Line => 1,
        ChartStyle::Smooth => 2,
    };
    let layout = IndexedLayout {
        span: plot_ui::chart_span(range),
        width,
        height: rect.height(),
        ppp,
        style,
    };
    cache.prepare(
        IndexedTrackKey {
            revision: view.revision,
            grid,
            layout,
        },
        view,
    );
    let origin = left + ((grid.start - range.0) / layout.span) as f32 * width;
    let shape = cache.geometry.at(origin, rect.top(), ppp);
    let end = overlays.follow_end.map_or(rect.right(), |end| {
        plot_ui::latest_pixel_edge(chart, range, end, ppp)
    });
    let support_x = plot_ui::latest_pixel_edge(chart, range, overlays.support_start, ppp);
    painter
        .with_clip_rect(Rect::from_min_max(
            Pos2::new(support_x.min(end), rect.top()),
            Pos2::new(end, rect.bottom()),
        ))
        .add(shape);
    if grid
        .bin_index(range.1)
        .is_some_and(|i| grid.edge(i) == range.1)
        && (view.last_time == Some(range.1)
            || view
                .points
                .as_ref()
                .is_some_and(|points| points.iter().any(|point| point.time == range.1)))
    {
        if let Some(mark) = plot_ui::endpoint_pixel(chart, range, range.1, ppp) {
            painter.rect_filled(mark, 0.0, theme::INK);
        }
    }
    // Draw the band and its handles over the density, as on the main chart.
    if let Some((a, b)) = selection.filter(|_| active) {
        let x1 = (left + ((a.min(b) - range.0) / span) as f32 * width).clamp(left, rect.right());
        let x2 = (left + ((a.max(b) - range.0) / span) as f32 * width).clamp(left, rect.right());
        if x2 > x1 {
            paint_selection(
                &painter,
                Rect::from_min_max(Pos2::new(x1, rect.top()), Pos2::new(x2, rect.bottom())),
            );
            for time in [a, b] {
                if let Some(x) = guide_x(chart, range, time, ppp) {
                    painter.rect_filled(
                        Rect::from_center_size(
                            Pos2::new(x, rect.top() + 7.0),
                            Vec2::new(9.0, 13.0),
                        ),
                        2.0,
                        TIME_SELECTION,
                    );
                }
            }
        }
    }
    if !active {
        if let Some(selection) = overlays.guides {
            paint_guides(&painter, chart, range, selection, ppp);
        }
    }
    let pointer = response.interact_pointer_pos();
    let clicked = response.clicked() && pointer.is_some_and(|p| p.x >= support_x);
    let drag_started = response.drag_started_by(egui::PointerButton::Primary);
    let dragging = response.dragged_by(egui::PointerButton::Primary);
    let drag_finished = response.drag_stopped_by(egui::PointerButton::Primary);
    let at_time = |x: f32| range.0 + ((x - left) / width).clamp(0.0, 1.0) as f64 * span;
    let frame = if clicked {
        pointer
            .filter(|p| p.x >= support_x)
            .and_then(|p| nearest(at_time(p.x), span * 6.0 / width as f64))
    } else {
        None
    };
    let drag_start = if drag_started {
        ui.input(|i| i.pointer.press_origin())
            .filter(|p| p.x >= support_x)
            .map(|p| {
                if let Some((a, b)) = selection.filter(|_| active) {
                    let (start, end) = (a.min(b), a.max(b));
                    let x_start = left + ((start - range.0) / span) as f32 * width;
                    let x_end = left + ((end - range.0) / span) as f32 * width;
                    let ds = if start >= range.0 && start <= range.1 {
                        (p.x - x_start).abs()
                    } else {
                        f32::INFINITY
                    };
                    let de = if end >= range.0 && end <= range.1 {
                        (p.x - x_end).abs()
                    } else {
                        f32::INFINITY
                    };
                    if ds.min(de) <= 8.0 {
                        return if ds <= de { end } else { start };
                    }
                }
                at_time(p.x).max(overlays.support_start)
            })
    } else {
        None
    };
    let drag_time = if dragging || drag_finished {
        pointer.map(|p| at_time(p.x).max(overlays.support_start))
    } else {
        None
    };
    let label_area = Rect::from_min_max(
        Pos2::new(label_left, rect.top()),
        Pos2::new(left, rect.bottom()),
    );
    let label_response = ui.interact(label_area, outer.id.with("track-label"), Sense::click());
    crate::packet_list::hover_card::show(&label_response, || {
        Some(if let TrackScope::RecordedName(_, name) = &scope {
            format!("记录名称：{name}；汇总该名称下的进程")
        } else if label == "进程未知" {
            "这次采集没有附带进程信息".to_owned()
        } else {
            label.to_owned()
        })
    });
    crate::packet_list::hover_card::show(&response, || {
        if overlays.preparing {
            return Some("正在准备轨道".into());
        }
        let pointer = ui.input(|i| i.pointer.hover_pos());
        let bin = pointer
            .filter(|p| p.x >= support_x && p.x < chart.right() && chart.contains(*p))
            .and_then(|p| grid.bin_index(at_time(p.x)))?;
        let start = grid.edge(bin);
        let end = grid.edge(bin + 1);
        let counts = view.protocol_bins.iter().filter_map(|(name, values)| {
            values
                .get(bin)
                .copied()
                .filter(|n| *n > 0)
                .map(|n| (name.as_str(), n))
        });
        Some(plot_ui::format_bin_tooltip(
            start,
            end,
            Some(&bin_clock_caption(overlays.clock_origin, start, end)),
            counts,
        ))
    });
    (gesture.is_some()
        || clicked
        || label_response.clicked()
        || drag_start.is_some()
        || dragging
        || drag_finished)
        .then_some(TrackAction {
            gesture,
            scope,
            clicked: clicked || label_response.clicked(),
            frame,
            drag_start,
            drag_time,
            drag_finished,
        })
}

#[cfg(test)]
mod indexed_tests {
    use super::*;

    #[test]
    fn shared_timeline_uses_remote_protocol_bins_and_waits_when_missing() {
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        let origin = 1_700_000_000_000_000_000i128;
        let mut source = RemoteTimelineFrame::new(origin, (0.0, 2.0), None);
        let bins = TimelineProtocolBins { origin_ns: origin, start_ns: origin,
            width_ns: 1_000_000_000, bins: 2, protocols: vec![("UDP".into(), vec![2, 1])].into() };
        source.overview = Some(bins.clone());
        source.detail = Some(bins);
        app.view = (0.0, 2.0);
        let render = |app: &mut Analyzer, source: RemoteTimelineFrame| {
            set_remote_timeline_frame(&ctx, Some(source));
            ctx.run(egui::RawInput { screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(780.0, 560.0))), ..Default::default() }, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| { app.timeline(ui, true); app.timeline(ui, false); });
            })
        };
        let output = render(&mut app, source.clone());
        assert!(!output.shapes.iter().any(|shape| matches!(&shape.shape, egui::Shape::Text(text) if text.galley.text() == "等待范围数据")));
        assert!(output.shapes.iter().filter(|shape| matches!(&shape.shape, egui::Shape::Mesh(_))).count() >= 2);
        source.detail = None;
        let waiting = render(&mut app, source);
        assert_eq!(waiting.shapes.iter().filter(|shape| matches!(&shape.shape, egui::Shape::Text(text) if text.galley.text() == "等待范围数据")).count(), 1);
        set_remote_timeline_frame(&ctx, None);
    }

    #[test]
    fn external_protocol_geometry_keeps_integer_origin_and_reuses_mesh() {
        let ctx = egui::Context::default();
        let mut cache = TimelineProtocolGeometry::default();
        let origin = 1_700_000_000_000_000_000i128;
        let mut data = TimelineProtocolBins {
            origin_ns: origin, start_ns: origin + 100_000_000, width_ns: 100_000_000,
            bins: 2, protocols: vec![("UDP".into(), vec![1, 2])].into(),
        };
        let render = |cache: &mut TimelineProtocolGeometry, data: &TimelineProtocolBins| {
            ctx.run(egui::RawInput::default(), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    let rect = Rect::from_min_size(egui::pos2(50.0, 50.0), egui::vec2(200.0, 42.0));
                    cache.paint(ui, rect, (0.0, 1.0), data, ChartStyle::Bars, false).unwrap();
                });
            })
        };
        let mesh = |output: egui::FullOutput| output.shapes.into_iter().find_map(|shape| match shape.shape {
            egui::Shape::Mesh(mesh) => Some(mesh), _ => None,
        }).expect("protocol density");
        let first = mesh(render(&mut cache, &data));
        let second = mesh(render(&mut cache, &data));
        assert!(std::sync::Arc::ptr_eq(&first, &second));
        data.protocols = vec![("TCP".into(), vec![1, 2])].into();
        let changed = mesh(render(&mut cache, &data));
        assert!(!std::sync::Arc::ptr_eq(&second, &changed));
    }

    #[test]
    fn dense_lane_paints_exact_right_edge_without_nearest_query() {
        use protocol_analyzer_core::{Observation, SourceMetadata};
        let data = source::sample().raw(0).unwrap();
        let mut session = Session::new_live(SourceMetadata {
            backend: "dense lane".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session
            .append_live(
                (0..=1024)
                    .map(|tick| Observation {
                        timestamp_ticks: Some(tick),
                        ticks_per_second: Some(1024),
                        timestamp_offset_seconds: Some(0),
                        interface_id: 0,
                        section: 0,
                        linktype: 1,
                        original_len: data.len() as u32,
                        data: data.clone(),
                    })
                    .collect(),
            )
            .unwrap();
        let range = (0.0, 1.0);
        let grid = plot_ui::stable_grid(range, 100);
        let view = session.track_view(
            0,
            &PageScope::Overall,
            grid.start,
            grid.edge(grid.bins),
            grid.bins,
            1024,
        );
        assert!(view.points.is_none());
        assert_eq!(view.last_time, Some(1.0));
        let ctx = egui::Context::default();
        let mut cache = IndexedTrackGeometry::default();
        let output = ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(1000.0, 400.0))),
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    draw_indexed_traffic_row(
                        ui,
                        "dense",
                        &view,
                        range,
                        None,
                        true,
                        TrackScope::Overall,
                        grid,
                        ChartStyle::Bars,
                        LaneOverlays::default(),
                        &mut cache,
                        |_, _| panic!("painting must not query nearest"),
                    );
                });
            },
        );
        assert!(output.shapes.iter().any(|shape| matches!(&shape.shape,
            egui::Shape::Rect(rect) if rect.fill == theme::INK && rect.rect.width() > 0.0 && rect.rect.width() <= 1.0)));
    }

    #[test]
    fn single_packet_history_ends_at_its_timestamp_and_paints_a_marker() {
        use protocol_analyzer_core::{Observation, SourceMetadata};
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        let data = source::sample().raw(0).unwrap();
        let mut session = Session::new_live(SourceMetadata {
            backend: "single-point fixture".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session
            .append_live(vec![Observation {
                timestamp_ticks: Some(0),
                ticks_per_second: Some(1_000_000),
                timestamp_offset_seconds: Some(0),
                interface_id: 0,
                section: 0,
                linktype: 1,
                original_len: data.len() as u32,
                data,
            }])
            .unwrap();
        app.load(session, "single point".into());
        app.follow_live = false;
        let color = protocol_color(&app.session.packets[0].protocol);
        let output = ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(800.0, 500.0))),
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| app.timeline(ui, false));
            },
        );
        assert_eq!(app.navigation_end(), 0.0);
        assert_eq!(app.view.1, 0.0);
        assert!(app.view.0 < 0.0);
        assert!(output.shapes.iter().any(|shape| matches!(&shape.shape,
            egui::Shape::Rect(rect) if rect.fill == color && rect.rect.width() > 0.0)));
    }

    #[test]
    fn chart_drag_leaves_follow_and_never_selects_the_live_tail() {
        use protocol_analyzer_core::{Observation, SourceMetadata};
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        let data = source::sample().raw(0).unwrap();
        let mut session = Session::new_live(SourceMetadata {
            backend: "drag fixture".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session
            .append_live(
                [0, 10_000_000]
                    .into_iter()
                    .map(|ticks| Observation {
                        timestamp_ticks: Some(ticks),
                        ticks_per_second: Some(1_000_000),
                        timestamp_offset_seconds: Some(0),
                        interface_id: 0,
                        section: 0,
                        linktype: 1,
                        original_len: data.len() as u32,
                        data: data.clone(),
                    })
                    .collect(),
            )
            .unwrap();
        app.load(session, "drag fixture".into());
        app.begin_live_follow(10.0, 20.0);
        let original = app.view;
        let frame = |app: &mut Analyzer, events| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(800.0, 500.0))),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| app.timeline(ui, false));
                },
            )
        };
        let output = frame(&mut app, vec![]);
        let plot = output
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Rect(rect) if rect.fill == TIMELINE_BG => Some(rect.rect),
                _ => None,
            })
            .unwrap();
        let from = Pos2::new(plot.left() + plot.width() * 0.6, plot.center().y);
        let to = Pos2::new(plot.left() + plot.width() * 0.96, plot.center().y);
        let press = egui::Event::PointerButton {
            pos: from,
            button: egui::PointerButton::Primary,
            pressed: true,
            modifiers: egui::Modifiers::NONE,
        };
        frame(&mut app, vec![egui::Event::PointerMoved(from), press]);
        frame(&mut app, vec![egui::Event::PointerMoved(to)]);
        assert!(!app.follow_live);
        assert_eq!(app.view.1, 10.0);
        let (start, end) = app.selection.unwrap();
        assert!((start - Analyzer::x_time(plot, from.x, original)).abs() < 1e-9);
        assert_eq!(end, 10.0);
    }

    #[test]
    fn selected_marker_tracks_a_valid_frame_and_includes_right_edge() {
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx));
        let index = 10;
        let time = app.session.packets[index].time;
        app.selected = Some(index);
        assert_eq!(app.selected_timeline_time((time - 1.0, time)), Some(time));
        app.selection = Some((time - 0.5, time));
        app.replay_active = true;
        app.follow_live = true;
        assert_eq!(app.selected_timeline_time((time - 1.0, time)), Some(time));
        assert_eq!(app.selected_timeline_time((time + 0.1, time + 1.0)), None);
        app.session.active_section = u32::MAX;
        assert_eq!(app.selected_timeline_time((time - 1.0, time)), None);
        app.selected = Some(usize::MAX);
        assert_eq!(app.selected_timeline_time((time - 1.0, time)), None);
    }

    #[test]
    fn manual_navigation_leaves_the_live_tail_at_the_data_edge() {
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        let end = app.navigation_end();
        app.follow_live = true;
        app.view = navigation::latest(end, 2.0, LIVE_TAIL_FRACTION);
        app.live_frame = Some(LiveFrame {
            end: Some(end),
            detail_span: 2.0,
            overview_span: 4.0,
            overview: navigation::latest(end, 4.0, LIVE_TAIL_FRACTION),
        });
        assert!(app.apply_detail_gesture(DetailGesture::Pan { fraction: 0.1 }));
        assert!(!app.follow_live);
        assert!(app.view.1 <= end);
        assert!(app.overview_range().1 <= end);
        assert!((app.view.1 - app.view.0 - 2.0).abs() < 1e-9);
    }

    #[test]
    fn bin_clock_caption_keeps_precise_boundaries_and_cross_date() {
        let (start, end) = (0..48)
            .map(|hour| (hour as f64 * 3600.0, (hour + 1) as f64 * 3600.0))
            .find(|&(start, end)| {
                capture_clock::spans_dates(
                    capture_clock::relative_ns(Some(0), start),
                    capture_clock::relative_ns(Some(0), end),
                )
            })
            .expect("a local date boundary within two days");
        let (a, b) = capture_clock::range_labels(Some(0), (start, end), 9, true).unwrap();
        assert_eq!(
            bin_clock_caption(Some(0), start, end),
            format!("{a} —\n{b}")
        );
        assert_eq!(bin_clock_caption(None, start, end), "采集时间未知");
    }

    #[test]
    fn chart_hover_keeps_padding_and_empty_capture_separate_from_observed_bins() {
        let observed = Some((2.0, 4.0));
        assert_eq!(chart_hover_time(3.0, observed, 0.01), Ok(3.0));
        assert_eq!(chart_hover_time(1.995, observed, 0.01), Ok(2.0));
        assert_eq!(chart_hover_time(4.005, observed, 0.01), Ok(4.0));
        assert_eq!(chart_hover_time(2.005, Some((2.0, 2.0)), 0.01), Ok(2.0));
        assert_eq!(
            chart_hover_time(1.9, observed, 0.01),
            Err("首条有时标报文之前")
        );
        assert_eq!(
            chart_hover_time(4.1, observed, 0.01),
            Err("末条已显示报文之后")
        );
        assert_eq!(
            chart_hover_time(3.0, None, 0.01),
            Err("当前采集段暂无带时标的报文")
        );
    }

    #[test]
    fn detail_ruler_keeps_viewport_bounds_visible_with_a_separate_selection() {
        let sizes = [
            egui::vec2(180.0, 560.0),
            egui::vec2(216.0, 560.0),
            egui::vec2(456.0, 560.0),
            egui::vec2(866.0, 900.0),
        ];
        for size in sizes {
            let ctx = egui::Context::default();
            let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
            let first_view = (1.137, 1.787);
            let advanced_view = (1.167, 1.817);
            let outside_selection = Some((3.0, 4.0));
            let frames = [
                ("offline", first_view, None, false, false),
                ("selected", first_view, outside_selection, false, false),
                ("following", first_view, outside_selection, true, true),
                ("append", advanced_view, outside_selection, true, true),
                ("history", advanced_view, outside_selection, false, true),
                ("stopped", advanced_view, outside_selection, true, false),
                ("restarted", first_view, outside_selection, true, true),
            ];
            for (state, view, selection, following, capture_busy) in frames {
                let (start, end) =
                    capture_clock::range_labels(app.clock_origin(), view, 3, false).unwrap();
                app.view = view;
                app.selection = selection;
                app.follow_live = following;
                // Exercise the same busy path used while capture writes are being drained.
                app.prepare_outstanding = usize::from(capture_busy);
                let out = ctx.run(
                    egui::RawInput {
                        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, size)),
                        ..Default::default()
                    },
                    |ctx| {
                        egui::CentralPanel::default().show(ctx, |ui| app.timeline(ui, false));
                    },
                );
                let chart = out
                    .shapes
                    .iter()
                    .find_map(|shape| match &shape.shape {
                        egui::Shape::Rect(rect)
                            if rect.stroke.color == CHART_EDGE
                                && rect.rect.width() > MIN_TRACK_GUTTER =>
                        {
                            Some(rect.rect)
                        }
                        _ => None,
                    })
                    .unwrap();
                let labels: Vec<_> = out
                    .shapes
                    .iter()
                    .filter_map(|shape| {
                        let egui::Shape::Text(text) = &shape.shape else {
                            return None;
                        };
                        let bounds = text.galley.mesh_bounds.translate(text.pos.to_vec2());
                        (text.galley.text().contains(':')
                            && bounds.bottom() < chart.top()
                            && text.galley.rows.len() == 1
                            && shape.clip_rect.contains_rect(bounds))
                        .then_some((text.galley.text(), bounds))
                    })
                    .collect();
                eprintln!("{size:?} {state} chart={chart:?} ruler={labels:?}");
                assert_eq!(app.view, view);
                assert_eq!(app.selection, selection);
                let bound = |label: &str| {
                    labels
                        .iter()
                        .find_map(|&(text, bounds)| (text == label).then_some(bounds))
                };
                if size.x < 216.0 || (capture_busy && following) {
                    assert!(bound(&start).is_none() && bound(&end).is_none(), "{state}");
                    assert!(
                        !labels.is_empty(),
                        "fixed tick labels remain during {state}"
                    );
                    continue;
                }
                let left = bound(&start).expect("visible one-line start time");
                let right = bound(&end).expect("visible one-line end time");
                assert!((left.left() - chart.left()).abs() < 3.0);
                assert!((right.right() - chart.right()).abs() < 3.0);
                for (text, middle) in labels {
                    if text != start && text != end {
                        assert!(left.right() < middle.left() && middle.right() < right.left());
                    }
                }
            }
        }
    }

    #[test]
    fn overview_selection_fills_height_at_common_chart_origin() {
        for (width, height) in [(780.0, 560.0), (1280.0, 800.0)] {
            for ppp in [1.0, 2.0] {
                let ctx = egui::Context::default();
                let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
                app.overview_context = Some((0.0, 10.0));
                app.view = (1.0, 8.0);
                app.selection = Some((2.0, 6.0));
                let mut input = egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(width, height))),
                    ..Default::default()
                };
                input
                    .viewports
                    .get_mut(&egui::ViewportId::ROOT)
                    .unwrap()
                    .native_pixels_per_point = Some(ppp);
                let out = ctx.run(input.clone(), |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| app.timeline(ui, true));
                });
                let band = out
                    .shapes
                    .iter()
                    .find_map(|shape| match &shape.shape {
                        egui::Shape::Rect(rect) if rect.fill == with_alpha(TIME_SELECTION, 58) => {
                            Some(rect.rect)
                        }
                        _ => None,
                    })
                    .expect("full-height selected band");
                let chart = out
                    .shapes
                    .iter()
                    .find_map(|shape| match &shape.shape {
                        egui::Shape::Rect(rect) if rect.stroke.color == CHART_EDGE => {
                            assert_eq!(rect.stroke.width * ppp, 1.0);
                            Some(rect.rect)
                        }
                        _ => None,
                    })
                    .unwrap();
                assert!((chart.left() - (8.0 + track_gutter(width - 16.0))).abs() < 0.01);
                assert!(out.shapes.iter().any(|shape| {
                    matches!(&shape.shape, egui::Shape::Rect(rect)
                        if rect.stroke.color == with_alpha(theme::ACCENT, 215)
                            && rect.stroke.width == 1.0
                            && chart.contains_rect(rect.rect))
                }));
                assert_eq!(out.shapes.iter().filter(|shape| {
                    matches!(&shape.shape, egui::Shape::Rect(rect)
                        if rect.fill == with_alpha(TIMELINE_BG, 76) && chart.contains_rect(rect.rect))
                }).count(), 2);
                assert_eq!(
                    out.shapes
                        .iter()
                        .filter(|shape| {
                            matches!(&shape.shape, egui::Shape::Rect(rect)
                                if rect.fill == theme::ACCENT && rect.rect.size() == Vec2::new(3.0, 10.0))
                        })
                        .count(),
                    2
                );
                assert_eq!(band.y_range(), chart.y_range());
                assert!((band.left() - (chart.left() + chart.width() * 0.2)).abs() < 0.01);
                assert!((band.right() - (chart.left() + chart.width() * 0.6)).abs() < 0.01);
                app.selection = Some((-2.0, 6.0));
                let clipped = ctx.run(input, |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| app.timeline(ui, true));
                });
                let band = clipped
                    .shapes
                    .iter()
                    .find_map(|shape| match &shape.shape {
                        egui::Shape::Rect(rect) if rect.fill == with_alpha(TIME_SELECTION, 58) => {
                            Some(rect.rect)
                        }
                        _ => None,
                    })
                    .unwrap();
                assert!((band.left() - chart.left()).abs() < 0.01);
                let endpoint_lines: Vec<_> = clipped
                    .shapes
                    .iter()
                    .filter_map(|shape| match &shape.shape {
                        egui::Shape::LineSegment { points, stroke }
                            if stroke.color == TIME_SELECTION
                                && stroke.width == 1.5
                                && (points[0].y - points[1].y).abs() > 10.0 =>
                        {
                            Some(points[0].x)
                        }
                        _ => None,
                    })
                    .collect();
                assert_eq!(endpoint_lines.len(), 1);
                assert!(
                    (endpoint_lines[0] - pixel_edge(chart.left() + chart.width() * 0.6, ppp)).abs()
                        < 0.01
                );
            }
        }
    }

    #[test]
    fn startup_overview_grab_and_live_resume_preserve_both_viewports() {
        use protocol_analyzer_core::{Observation, SourceMetadata};

        let raw = source::sample().raw(0).unwrap();
        for (size, ppp) in [
            (egui::vec2(780.0, 560.0), 1.0),
            (egui::vec2(1280.0, 800.0), 2.0),
        ] {
            let ctx = egui::Context::default();
            let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
            app.load(
                Session::new_live(SourceMetadata {
                    backend: "injected clocks".into(),
                    interface: None,
                    clock: None,
                })
                .unwrap(),
                "overview fixture".into(),
            );
            let append = |app: &mut Analyzer, timestamps: &[u64]| {
                app.session
                    .append_live(
                        timestamps
                            .iter()
                            .map(|&ticks| Observation {
                                timestamp_ticks: Some(ticks),
                                ticks_per_second: Some(1_000),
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
                app.publish_live_frame();
            };
            append(&mut app, &[1_000, 3_000]);
            app.begin_live_follow(30.0, 60.0);
            let draw = |app: &mut Analyzer, events| {
                let mut input = egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, size)),
                    events,
                    ..Default::default()
                };
                input
                    .viewports
                    .get_mut(&egui::ViewportId::ROOT)
                    .unwrap()
                    .native_pixels_per_point = Some(ppp);
                ctx.run(input, |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        app.timeline(ui, true);
                        app.timeline(ui, false);
                    });
                })
                .shapes
            };
            let charts = |shapes: &[egui::epaint::ClippedShape]| {
                let charts = shapes
                    .iter()
                    .filter_map(|shape| match &shape.shape {
                        egui::Shape::Rect(r) if r.stroke.color == CHART_EDGE => Some(r.rect),
                        _ => None,
                    })
                    .collect::<Vec<_>>();
                assert_eq!(charts.len(), 2);
                (charts[0], charts[1])
            };
            let (overview, _) = charts(&draw(&mut app, vec![]));
            let initial_view = app.view;
            let initial_overview = app.overview_range();
            let history_view = navigation::end_at_most(initial_view, 2.0);
            let history_overview = navigation::end_at_most(initial_overview, 2.0);
            let press = egui::pos2(
                overview.left() + overview.width() * 0.65,
                overview.center().y,
            );
            let button = |pos, pressed| egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            };
            draw(
                &mut app,
                vec![egui::Event::PointerMoved(press), button(press, true)],
            );
            assert!(app.follow_live, "press alone does not leave follow");
            let left = press - egui::vec2(15.0, 0.0);
            draw(&mut app, vec![egui::Event::PointerMoved(left)]);
            assert!(!app.follow_live);
            assert_eq!(app.view, history_view, "held at startup left bound");
            assert_eq!(app.overview_range(), history_overview);

            // Both a genuine timestamp before the fixed origin and several new
            // latest packets arrive during the same held gesture.
            append(&mut app, &[500, 5_000, 6_000, 9_000]);
            assert_eq!(app.session.time_bounds(0), Some((-0.5, 8.0)));
            draw(&mut app, vec![]);
            assert_eq!(
                app.view, history_view,
                "append alone cannot move the grabbed frame"
            );
            let right = press + egui::vec2(34.0, 0.0);
            let delta = f64::from(right.x - press.x) / f64::from(overview.width()) * 60.0;
            draw(&mut app, vec![egui::Event::PointerMoved(right)]);
            assert!((app.view.0 - history_view.0 - delta).abs() < 1e-9);
            assert!((app.view.1 - history_view.1 - delta).abs() < 1e-9);
            draw(&mut app, vec![button(right, false)]);
            assert!(app.overview_drag.is_none());

            draw(&mut app, vec![egui::Event::Zoom(1.25)]);
            let overview_span = app.overview_range().1 - app.overview_range().0;
            assert!((overview_span - 48.0).abs() < 1e-9);
            app.return_to_latest();
            let mut latest = 8.0;
            let mut last_left = app.overview_range().0;
            for end in [
                8.0, 8.017, 8.742, 12.4, 27.53, 28.714, 35.986, 49.365, 63.008,
            ] {
                append(&mut app, &[775, ((end + 1.0_f64) * 1_000.0).round() as u64]);
                let shapes = draw(&mut app, vec![]);
                let (overview, detail) = charts(&shapes);
                let (left, right) = app.overview_range();
                assert!((right - left - overview_span).abs() < 1e-9);
                assert!(
                    (left - last_left - (end - latest)).abs() < 1e-9,
                    "left edge moves with published time"
                );
                assert!((app.view.1 - app.view.0 - 30.0).abs() < 1e-9);
                for chart in [overview, detail] {
                    let marker = shapes
                        .iter()
                        .find_map(|shape| match &shape.shape {
                            egui::Shape::LineSegment { points, stroke }
                                if stroke.color == TEAL
                                    && points[0].x == points[1].x
                                    && chart.contains(points[0]) =>
                            {
                                Some(points[0].x)
                            }
                            _ => None,
                        })
                        .expect("visible published latest edge");
                    let expected = chart.left() + chart.width() * 0.8;
                    assert!((marker - expected).abs() <= 1.0 / ppp);
                }
                last_left = left;
                latest = end;
            }
        }
    }

    #[test]
    fn lane_gestures_navigate_without_taking_vertical_scroll_or_primary_drag() {
        let ctx = egui::Context::default();
        let session = source::sample();
        let range = (0.0, 10.0);
        let grid = plot_ui::stable_grid(range, 64);
        let (start, end) = grid.range();
        let view = session.track_view(
            0,
            &source::session_worker::PageScope::Overall,
            start,
            end,
            grid.bins,
            1024,
        );
        let mut cache = IndexedTrackGeometry::default();
        let mut draw = |events| {
            let mut gesture = None;
            let _ = ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(780.0, 560.0))),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        gesture = draw_indexed_traffic_row(
                            ui,
                            "test",
                            &view,
                            range,
                            None,
                            false,
                            TrackScope::App(None),
                            grid,
                            ChartStyle::Smooth,
                            LaneOverlays::default(),
                            &mut cache,
                            |_, _| None,
                        )
                        .and_then(|action| action.gesture);
                    });
                },
            );
            gesture
        };
        let pointer = Pos2::new(300.0, 25.0);
        assert!(draw(vec![egui::Event::PointerMoved(pointer)]).is_none());
        assert!(matches!(
            draw(vec![egui::Event::Zoom(2.0)]),
            Some(DetailGesture::Zoom { factor: 0.5, .. })
        ));
        let wheel = |x, y| egui::Event::MouseWheel {
            unit: egui::MouseWheelUnit::Point,
            delta: Vec2::new(x, y),
            modifiers: egui::Modifiers::NONE,
        };
        assert!(
            matches!(draw(vec![wheel(30.0, 0.0)]), Some(DetailGesture::Pan { fraction }) if fraction < 0.0)
        );
        assert!(draw(vec![wheel(0.0, 30.0)]).is_none());
        let button = |pressed| egui::Event::PointerButton {
            pos: pointer,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        assert!(draw(vec![button(true)]).is_none());
        assert!(draw(vec![egui::Event::PointerMoved(
            pointer + Vec2::new(20.0, 0.0)
        )])
        .is_none());
        assert!(draw(vec![button(false)]).is_none());
        assert!(draw(vec![egui::Event::PointerMoved(pointer)]).is_none());
        let middle = |pressed| egui::Event::PointerButton {
            pos: pointer,
            button: egui::PointerButton::Middle,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        assert!(draw(vec![middle(true)]).is_none());
        assert!(
            matches!(draw(vec![egui::Event::PointerMoved(pointer + Vec2::new(30.0, 0.0))]), Some(DetailGesture::Drag { x: Some(x), .. }) if x > pointer.x)
        );
    }

    #[test]
    fn overview_bounds_keep_the_other_handle_fixed_and_respect_live_tail() {
        assert_eq!(
            move_overview_frame((2.0, 6.0), OverviewPart::Frame, -10.0, 0.0, 12.0, 0.0),
            (0.0, 4.0)
        );
        assert_eq!(
            move_overview_frame((2.0, 6.0), OverviewPart::Frame, 20.0, 0.0, 12.0, 0.0),
            (8.0, 12.0)
        );
        assert_eq!(
            move_overview_frame((2.0, 6.0), OverviewPart::Left, -30.0, 0.0, 12.0, 0.0),
            (0.0, 6.0)
        );
        assert_eq!(
            move_overview_frame((2.0, 6.0), OverviewPart::Right, 30.0, 0.0, 12.0, 0.0),
            (2.0, 12.0)
        );
        let (left, right) =
            move_overview_frame((2.0, 6.0), OverviewPart::Left, 30.0, 0.0, 12.0, 0.0);
        assert_eq!(right, 6.0);
        assert!((right - left - navigation::MIN_SPAN).abs() < 1e-9);
        let (left, right) =
            move_overview_frame((2.0, 6.0), OverviewPart::Right, 30.0, 0.0, 12.0, 0.18);
        assert_eq!(left, 2.0);
        assert!((right - (12.0 + 0.18 * (right - left))).abs() < 1e-9);
        let clamped = move_overview_frame((left, right), OverviewPart::Left, 10.0, 0.0, 12.0, 0.18);
        assert!((clamped.0 - left).abs() < 1e-9);
        assert!((clamped.1 - right).abs() < 1e-9);
        assert_eq!(
            move_overview_frame((0.0, 4.0), OverviewPart::Frame, -5.0, -1.0, 12.0, 0.20),
            (-1.0, 3.0)
        );
        assert_eq!(
            move_overview_frame((-22.0, 8.0), OverviewPart::Right, -1.0, 0.0, 2.0, 0.20),
            (-22.0, 7.0)
        );
    }

    #[test]
    fn indexed_live_clip_ends_at_latest_for_all_styles_and_dpi() {
        let session = source::sample();
        let range = (0.0, 10.0);
        let grid = plot_ui::stable_grid(range, 64);
        let (start, end) = grid.range();
        let view = session.track_view(
            0,
            &source::session_worker::PageScope::Overall,
            start,
            end,
            grid.bins,
            1024,
        );
        let original_bins = view.protocol_bins.clone();
        for ppp in [1.0, 2.0, 3.0] {
            let ctx = egui::Context::default();
            ctx.set_pixels_per_point(ppp);
            let mut cache = IndexedTrackGeometry::default();
            for style in [ChartStyle::Bars, ChartStyle::Line, ChartStyle::Smooth] {
                let mut out = None;
                for _ in 0..2 {
                    out = Some(ctx.run(
                        egui::RawInput {
                            screen_rect: Some(Rect::from_min_size(
                                Pos2::ZERO,
                                egui::vec2(780.0, 560.0),
                            )),
                            ..Default::default()
                        },
                        |ctx| {
                            egui::CentralPanel::default().show(ctx, |ui| {
                                draw_indexed_traffic_row(
                                    ui,
                                    "test",
                                    &view,
                                    range,
                                    None,
                                    false,
                                    TrackScope::App(None),
                                    grid,
                                    style,
                                    LaneOverlays {
                                        guides: None,
                                        follow_end: Some(7.3),
                                        ..LaneOverlays::default()
                                    },
                                    &mut cache,
                                    |_, _| None,
                                );
                            });
                        },
                    ));
                }
                let out = out.unwrap();
                let chart = out
                    .shapes
                    .iter()
                    .find_map(|s| match &s.shape {
                        egui::Shape::Rect(r) if r.stroke.color == CHART_EDGE => Some(r.rect),
                        _ => None,
                    })
                    .unwrap();
                let mesh = out
                    .shapes
                    .iter()
                    .find(|s| matches!(s.shape, egui::Shape::Mesh(_) | egui::Shape::Vec(_)))
                    .unwrap();
                let edge = plot_ui::latest_pixel_edge(chart, range, 7.3, ppp);
                assert_eq!(mesh.clip_rect.right(), edge);
                assert!((edge * ppp).fract().abs() < 0.0001);
                assert!(edge <= chart.left() + chart.width() * 0.73);
            }
        }
        assert_eq!(view.protocol_bins, original_bins);
    }

    #[test]
    fn selection_guide_is_passive_and_active_handle_keeps_opposite_endpoint() {
        let session = source::sample();
        let range = (0.0, 10.0);
        let grid = plot_ui::stable_grid(range, 64);
        let (start, end) = grid.range();
        let view = session.track_view(
            0,
            &source::session_worker::PageScope::Overall,
            start,
            end,
            grid.bins,
            1024,
        );
        let ctx = egui::Context::default();
        let mut caches = [
            IndexedTrackGeometry::default(),
            IndexedTrackGeometry::default(),
        ];
        let overlays = LaneOverlays {
            guides: Some((2.0, 5.0)),
            follow_end: Some(7.0),
            ..LaneOverlays::default()
        };
        let draw = |caches: &mut [IndexedTrackGeometry; 2], events| {
            let mut action = None;
            let output = ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(780.0, 560.0))),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        ui.set_max_width(458.0);
                        for (i, cache) in caches.iter_mut().enumerate() {
                            let result = draw_indexed_traffic_row(
                                ui,
                                "example",
                                &view,
                                range,
                                Some((2.0, 5.0)),
                                i == 0,
                                TrackScope::App(None),
                                grid,
                                ChartStyle::Bars,
                                overlays,
                                cache,
                                |_, _| None,
                            );
                            if i == 0 {
                                action = result;
                            } else {
                                assert!(result.is_none());
                            }
                        }
                    });
                },
            );
            (output, action)
        };
        draw(&mut caches, vec![]);
        let (out, _) = draw(&mut caches, vec![]);
        let guide_color = with_alpha(TIME_SELECTION, 160);
        let guides: Vec<_> = out
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::LineSegment { points, stroke } if stroke.color == guide_color => {
                    Some(*points)
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            guides.len(),
            2,
            "both passive guides belong to the inactive lane"
        );
        let chart = out
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::Shape::Rect(r) if r.stroke.color == CHART_EDGE => Some(r.rect),
                _ => None,
            })
            .unwrap();
        assert_eq!(guide_x(chart, range, -1.0, 1.0), None);
        assert_eq!(guide_x(chart, range, 11.0, 1.0), None);
        let expected_x = chart.left() + chart.width() * 0.2;
        assert!((guides[0][0].x - expected_x.round()).abs() <= 0.01);
        assert!((guides[1][0].x - chart.center().x.round()).abs() <= 0.01);
        let fills = out
            .shapes
            .iter()
            .filter(|s| matches!(&s.shape, egui::Shape::Rect(r) if r.fill.a() == SELECTION_ALPHA))
            .count();
        assert_eq!(fills, 1, "only the active lane is tinted");
        let press = egui::pos2(expected_x, 20.0);
        let moved = egui::pos2(chart.left() + chart.width() * 0.3, 20.0);
        let button = |pos, pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        draw(
            &mut caches,
            vec![egui::Event::PointerMoved(press), button(press, true)],
        );
        let (_, action) = draw(&mut caches, vec![egui::Event::PointerMoved(moved)]);
        let action = action.expect("drag active endpoint");
        assert_eq!(action.drag_start, Some(5.0));
        assert!((action.drag_time.unwrap() - 3.0).abs() < 0.03);
        draw(&mut caches, vec![button(moved, false)]);
    }

    #[test]
    fn compact_rail_aligns_charts_and_exposes_unclipped_track_identity() {
        let session = source::sample();
        let view = session.track_view(
            0,
            &source::session_worker::PageScope::Overall,
            0.0,
            10.0,
            64,
            1024,
        );
        let key = Some(source::AppKey {
            effective: false,
            pid: Some(41001),
            name: Some("a-very-long-application-name".into()),
        });
        let label = "a-very-long-application-name · 41001";
        for size in [egui::vec2(456.0, 560.0), egui::vec2(866.0, 900.0)] {
            let ctx = egui::Context::default();
            let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
            app.view = (0.0, 10.0);
            app.overview_context = Some(app.view);
            let mut cache = IndexedTrackGeometry::default();
            let mut frame = |time, events| {
                let mut input = egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, size)),
                    time: Some(time),
                    events,
                    ..Default::default()
                };
                input
                    .viewports
                    .get_mut(&egui::ViewportId::ROOT)
                    .unwrap()
                    .native_pixels_per_point = Some(2.0);
                ctx.run(input, |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        app.timeline(ui, true);
                        app.timeline(ui, false);
                        let font = egui::FontId::proportional(12.0);
                        for name in ["demo-curl", "demo-ping"] {
                            assert_eq!(
                                compact_track_label(
                                    ui.painter(),
                                    name,
                                    track_gutter(ui.available_width()) - 10.0,
                                    &font
                                ),
                                name
                            );
                        }
                        draw_indexed_traffic_row(
                            ui,
                            label,
                            &view,
                            (0.0, 10.0),
                            Some((1.0, 2.0)),
                            true,
                            TrackScope::App(key.clone()),
                            plot_ui::StableGrid {
                                start: 0.0,
                                step: 10.0 / 64.0,
                                bins: 64,
                            },
                            ChartStyle::Bars,
                            LaneOverlays::default(),
                            &mut cache,
                            |_, _| None,
                        );
                    });
                })
            };
            let output = frame(0.0, vec![]);
            let charts: Vec<_> = output
                .shapes
                .iter()
                .filter_map(|shape| match &shape.shape {
                    egui::Shape::Rect(r) if r.stroke.color == CHART_EDGE => Some(r.rect),
                    _ => None,
                })
                .collect();
            assert_eq!(charts.len(), 3);
            let left = charts[0].left();
            let gutter = track_gutter(size.x - 16.0);
            assert_eq!(left, 8.0 + gutter);
            assert!(gutter > MIN_TRACK_GUTTER);
            for chart in &charts {
                assert_eq!(chart.x_range(), charts[0].x_range());
                assert_eq!(chart.right(), size.x - 8.0);
            }
            let labels: Vec<_> = output
                .shapes
                .iter()
                .filter_map(|shape| match &shape.shape {
                    egui::Shape::Text(text)
                        if text.galley.job.text.contains('…')
                            || text.galley.job.text
                                == key.as_ref().unwrap().name.as_deref().unwrap()
                            || matches!(
                                text.galley.job.text.as_str(),
                                "PID 41001" | "41001" | "总览" | "包/秒" | "100" | "10k"
                            ) =>
                    {
                        Some((text.pos.x + text.galley.size().x, &text.galley.job.text))
                    }
                    _ => None,
                })
                .collect();
            assert_eq!(labels.len(), 6);
            assert!(labels.iter().all(|(text_right, _)| *text_right < left));
            assert!(labels
                .iter()
                .any(|(_, text)| matches!(text.as_str(), "PID 41001" | "41001")));

            let mesh = output
                .shapes
                .iter()
                .position(|shape| {
                    shape.clip_rect.y_range() == charts[2].y_range()
                        && matches!(&shape.shape, egui::Shape::Mesh(m) if !m.is_empty())
                })
                .expect("visible lane density");
            let selection = output
                .shapes
                .iter()
                .position(|shape| {
                    matches!(&shape.shape, egui::Shape::Rect(rect)
                    if rect.rect.y_range() == charts[2].y_range()
                        && rect.fill == with_alpha(TIME_SELECTION, SELECTION_ALPHA))
                })
                .expect("selected lane tint");
            assert!(
                selection > mesh,
                "selection draws above the denser chart fill"
            );
            let hover = Pos2::new(left - gutter / 2.0, charts[2].center().y);
            frame(0.1, vec![egui::Event::PointerMoved(hover)]);
            let card = frame(1.0, vec![]);
            assert!(card
                .shapes
                .iter()
                .any(|shape| matches!(&shape.shape, egui::Shape::Text(text)
                if text.galley.job.text == label && text.pos.x + text.galley.size().x > left)));
        }
    }

    #[test]
    fn pinned_connection_keeps_both_port_endpoints_on_shared_track_geometry() {
        let label = connection_lane_label("192.0.2.25:49372", "192.0.2.1:49371");
        let session = source::sample();
        let view = session.track_view(
            0,
            &source::session_worker::PageScope::Overall,
            0.0,
            10.0,
            64,
            1024,
        );
        for width in [456.0, 866.0] {
            let ctx = egui::Context::default();
            let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
            let mut cache = IndexedTrackGeometry::default();
            let output = ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(width, 560.0))),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        app.timeline(ui, true);
                        app.timeline(ui, false);
                        draw_indexed_traffic_row(
                            ui,
                            &label,
                            &view,
                            (0.0, 10.0),
                            None,
                            false,
                            TrackScope::Custom(1),
                            plot_ui::StableGrid {
                                start: 0.0,
                                step: 10.0 / 64.0,
                                bins: 64,
                            },
                            ChartStyle::Smooth,
                            LaneOverlays::default(),
                            &mut cache,
                            |_, _| None,
                        );
                    });
                },
            );
            let x = 8.0 + track_gutter(width - 16.0);
            let charts: Vec<_> = output
                .shapes
                .iter()
                .filter_map(|shape| match &shape.shape {
                    egui::Shape::Rect(rect) if rect.stroke.color == CHART_EDGE => Some(rect.rect),
                    _ => None,
                })
                .collect();
            assert_eq!(charts.len(), 3);
            assert!(charts.iter().all(|&r| r.left() == x));
            let bounds = |label: &str| {
                output
                    .shapes
                    .iter()
                    .find_map(|shape| match &shape.shape {
                        egui::Shape::Text(text) if text.galley.text() == label => {
                            let r = text.galley.mesh_bounds.translate(text.pos.to_vec2());
                            shape.clip_rect.contains_rect(r).then_some(r)
                        }
                        _ => None,
                    })
                    .unwrap_or_else(|| {
                        panic!("missing full connection endpoint {label} at {width}pt")
                    })
            };
            let first = bounds("192.0.2.25:49372");
            let second = bounds("↔ 192.0.2.1:49371");
            assert!(first.bottom() < second.top());
            assert!(first.right().max(second.right()) < x);
            eprintln!(
                "{width}pt gutter={}pt first={first:?} second={second:?}",
                x - 8.0
            );
        }
    }

    #[test]
    fn colliding_application_names_keep_distinct_visible_suffixes() {
        let session = source::sample();
        let view = session.track_view(
            0,
            &source::session_worker::PageScope::Overall,
            0.0,
            10.0,
            64,
            1024,
        );
        let keys: Vec<_> = [
            ("com.example.analytics.worker-01", 41001),
            ("com.example.analytics.worker-05", 41005),
        ]
        .into_iter()
        .map(|(name, pid)| {
            Some(source::AppKey {
                effective: false,
                pid: Some(pid),
                name: Some(name.into()),
            })
        })
        .collect();
        assert_eq!(app_accent(&keys[0]), app_accent(&keys[1]));
        for scale in [1.0, 2.0] {
            let ctx = egui::Context::default();
            ctx.set_pixels_per_point(scale);
            let mut caches = [
                IndexedTrackGeometry::default(),
                IndexedTrackGeometry::default(),
            ];
            let output = ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(474.0, 560.0))),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        let lane_rect =
                            Rect::from_min_size(ui.cursor().min, egui::vec2(458.0, 100.0));
                        let mut lane_ui = ui.new_child(egui::UiBuilder::new().max_rect(lane_rect));
                        assert_eq!(
                            compact_track_label(
                                lane_ui.painter(),
                                "Safari",
                                84.0,
                                &egui::FontId::proportional(12.0)
                            ),
                            "Safari"
                        );
                        for (key, cache) in keys.iter().zip(caches.iter_mut()) {
                            let label = key.as_ref().unwrap().name.as_ref().unwrap();
                            draw_indexed_traffic_row(
                                &mut lane_ui,
                                label,
                                &view,
                                (0.0, 10.0),
                                None,
                                false,
                                TrackScope::App(key.clone()),
                                plot_ui::StableGrid {
                                    start: 0.0,
                                    step: 10.0 / 64.0,
                                    bins: 64,
                                },
                                ChartStyle::Bars,
                                LaneOverlays::default(),
                                cache,
                                |_, _| None,
                            );
                        }
                    });
                },
            );
            let row = output
                .shapes
                .iter()
                .find_map(|shape| match &shape.shape {
                    egui::Shape::Rect(rect)
                        if rect.fill == TIMELINE_BG
                            && (rect.rect.height() - TRACK_ROW_HEIGHT).abs() < 0.1 =>
                    {
                        Some(rect.rect)
                    }
                    _ => None,
                })
                .expect("actual application row");
            let chart_left = row.left() + track_gutter(row.width());
            let mut names = Vec::new();
            let mut pids = Vec::new();
            for shape in &output.shapes {
                if let egui::Shape::Text(text) = &shape.shape {
                    let displayed: String = text
                        .galley
                        .rows
                        .iter()
                        .flat_map(|row| row.glyphs.iter().map(|glyph| glyph.chr))
                        .collect();
                    if text.galley.job.text.contains('…') {
                        assert_eq!(displayed, text.galley.job.text);
                        assert!(
                            shape.clip_rect.right() <= chart_left + 1.0 / scale,
                            "clip={} expected={} scale={} text={}",
                            shape.clip_rect.right(),
                            chart_left,
                            scale,
                            displayed
                        );
                        names.push(displayed);
                    } else if let Some(pid) = displayed.strip_prefix("PID ") {
                        assert!(
                            shape.clip_rect.right() <= chart_left + 1.0 / scale,
                            "clip={} expected={} scale={} text={}",
                            shape.clip_rect.right(),
                            chart_left,
                            scale,
                            displayed
                        );
                        pids.push(pid.to_owned());
                    } else if displayed.chars().all(|c| c.is_ascii_digit()) {
                        assert!(
                            shape.clip_rect.right() <= chart_left + 1.0 / scale,
                            "clip={} expected={} scale={} text={}",
                            shape.clip_rect.right(),
                            chart_left,
                            scale,
                            displayed
                        );
                        pids.push(displayed);
                    }
                }
            }
            assert_eq!(
                names.len(),
                2,
                "row={row:?}, texts={:?}",
                output
                    .shapes
                    .iter()
                    .filter_map(|s| match &s.shape {
                        egui::Shape::Text(t) => Some(t.galley.text()),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
            );
            assert_ne!(names[0], names[1]);
            assert!(names[0].ends_with("01") && names[1].ends_with("05"));
            assert_eq!(pids, ["41001", "41005"]);
        }
    }

    #[test]
    fn selection_and_app_accents_keep_bounded_contrast_and_geometry() {
        fn luminance(color: Color32) -> f64 {
            let channel = |n: u8| {
                let s = f64::from(n) / 255.0;
                if s <= 0.04045 {
                    s / 12.92
                } else {
                    ((s + 0.055) / 1.055).powf(2.4)
                }
            };
            0.2126 * channel(color.r()) + 0.7152 * channel(color.g()) + 0.0722 * channel(color.b())
        }
        let contrast = |a, b| {
            let (a, b) = (luminance(a), luminance(b));
            (a.max(b) + 0.05) / (a.min(b) + 0.05)
        };
        assert!(contrast(CHART_EDGE, TIMELINE_BG) < contrast(TIME_SELECTION, TIMELINE_BG));
        assert!(contrast(theme::ACCENT, TIMELINE_BG) >= 3.0);
        assert!(contrast(TIME_SELECTION, TIMELINE_BG) >= 3.0);
        assert!(contrast(theme::INK, TIMELINE_BG) >= 4.5);
        assert!(contrast(theme::MUTED, TIMELINE_BG) >= 4.5);
        let app = |name: &str, pid| {
            Some(source::AppKey {
                effective: false,
                pid: Some(pid),
                name: Some(name.into()),
            })
        };
        let curl = app("demo-curl", 41001);
        assert_eq!(app_accent(&curl), app_accent(&curl.clone()));
        assert_ne!(app_accent(&curl), app_accent(&app("demo-ping", 42002)));
        assert_eq!(SELECTION_ALPHA, 72);

        // The timeline uses a fixed light plot surface even when egui's outer
        // visuals are dark; the same selection geometry is used at each DPI.
        for theme in [egui::Theme::Light, egui::Theme::Dark] {
            for ppp in [1.0, 2.0, 3.0] {
                let ctx = egui::Context::default();
                ctx.set_theme(theme);
                ctx.set_pixels_per_point(ppp);
                let area = Rect::from_min_size(Pos2::new(20.0, 20.0), egui::vec2(80.0, 40.0));
                let output = ctx.run(Default::default(), |ctx| {
                    egui::CentralPanel::default()
                        .show(ctx, |ui| paint_selection(ui.painter(), area));
                });
                let selection_shapes: Vec<_> = output
                    .shapes
                    .iter()
                    .filter_map(|shape| match &shape.shape {
                        egui::Shape::Rect(rect) if rect.rect == area => Some(rect),
                        _ => None,
                    })
                    .collect();
                assert_eq!(selection_shapes.len(), 2);
                assert!(selection_shapes
                    .iter()
                    .any(|shape| shape.fill.a() == SELECTION_ALPHA));
                assert!(
                    selection_shapes
                        .iter()
                        .any(|shape| shape.stroke.color == TIME_SELECTION
                            && shape.stroke.width == 1.5)
                );
            }
        }
    }

    #[test]
    fn toolbar_navigation_handles_visible_changed_and_cleared_selection() {
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        app.view = (1.0, 9.0);
        app.selection = Some((3.0, 5.0));
        let render = |app: &mut Analyzer| {
            ctx.run(egui::RawInput::default(), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    app.timeline_selection_navigation(ui);
                });
            })
        };
        let contains = |output: &egui::FullOutput, label: &str| {
            output.shapes.iter().any(|shape| {
            matches!(&shape.shape, egui::Shape::Text(text) if text.galley.text() == label)
        })
        };
        assert!(contains(&render(&mut app), "定位选区"));
        let original = app.view;
        app.focus_selection();
        assert!(contains(&render(&mut app), "上一视图"));
        app.previous_view();
        assert_eq!(app.view, original);
        app.focus_selection();
        app.selection = Some((4.0, 6.0));
        let changed = render(&mut app);
        assert!(contains(&changed, "定位选区"));
        assert!(!contains(&changed, "上一视图"));
        app.selection = None;
        let cleared = render(&mut app);
        assert!(!contains(&cleared, "定位选区"));
        assert!(!contains(&cleared, "上一视图"));
    }

    #[test]
    fn toolbar_selection_navigation_preserves_range_and_keeps_rate_scale_visible() {
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        app.view = (6.0, 8.0);
        app.selection = Some((3.0, 5.0));
        let frame = |app: &mut Analyzer, events| {
            let input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(780.0, 560.0))),
                events,
                ..Default::default()
            };
            ctx.run(input, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    ui.horizontal(|ui| app.timeline_selection_navigation(ui));
                    app.timeline(ui, false);
                });
            })
        };
        let press = |pos, pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        for (caption, expected_view, expected_back) in [
            ("定位选区", (3.0, 5.0), Some((6.0, 8.0))),
            ("上一视图", (6.0, 8.0), None),
        ] {
            let ready = frame(&mut app, vec![]);
            let chart = ready
                .shapes
                .iter()
                .find_map(|shape| match &shape.shape {
                    egui::Shape::Rect(rect) if rect.fill == TIMELINE_BG => Some(rect.rect),
                    _ => None,
                })
                .unwrap();
            let label = |expected: &str| {
                ready
                    .shapes
                    .iter()
                    .find_map(|shape| match &shape.shape {
                        egui::Shape::Text(text) if text.galley.text() == expected => {
                            Some(text.galley.mesh_bounds.translate(text.pos.to_vec2()))
                        }
                        _ => None,
                    })
                    .unwrap()
            };
            let button = label(caption);
            assert!(button.bottom() < chart.top());
            assert!(label("100").right() < chart.left());
            assert!(label("10k").right() < chart.left());
            let pointer = button.center();
            frame(
                &mut app,
                vec![egui::Event::PointerMoved(pointer), press(pointer, true)],
            );
            frame(&mut app, vec![press(pointer, false)]);
            assert_eq!(app.view, expected_view);
            assert_eq!(app.selection, Some((3.0, 5.0)));
            assert_eq!(app.previous_view, expected_back);
        }
    }

    #[test]
    fn ruler_needs_explicit_replay_and_escape_keeps_selection_and_frame_evidence() {
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        let view = (1.0, 9.0);
        let selection = Some((3.0, 5.0));
        app.view = view;
        app.track_scope = TrackScope::App(None);
        app.selection = selection;
        let render = |app: &mut Analyzer, events| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(780.0, 560.0))),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| app.timeline(ui, false));
                },
            )
        };
        let first = render(&mut app, vec![]);
        let chart = first
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Rect(rect) if rect.fill == TIMELINE_BG => Some(rect.rect),
                _ => None,
            })
            .unwrap();
        let point = |time: f64, y| {
            egui::pos2(
                chart.left() + ((time - view.0) / (view.1 - view.0)) as f32 * chart.width(),
                y,
            )
        };
        let click = |app: &mut Analyzer, pos| {
            let event = |pressed| egui::Event::PointerButton {
                pos,
                pressed,
                button: egui::PointerButton::Primary,
                modifiers: egui::Modifiers::NONE,
            };
            render(app, vec![egui::Event::PointerMoved(pos), event(true)]);
            render(app, vec![event(false)]);
        };
        let ruler_y = chart.top() - 8.0;
        let playhead = app.playhead;
        click(&mut app, point(4.0, ruler_y));
        assert!(!app.replay_active && !app.drawer_open);
        assert_eq!(app.playhead, playhead);

        app.replay_start();
        app.replay_active = true;
        click(&mut app, point(7.0, ruler_y));
        assert!(app.playing);
        assert_eq!(app.playhead, 3.0);
        click(&mut app, point(4.25, ruler_y));
        assert!(!app.playing);
        assert!((app.playhead - 4.25).abs() < 1e-6);
        let exited = render(
            &mut app,
            vec![egui::Event::Key {
                key: egui::Key::Escape,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: egui::Modifiers::NONE,
            }],
        );
        assert!(!app.replay_active);
        assert!(exited.shapes.iter().all(|shape| !matches!(&shape.shape,
            egui::Shape::LineSegment { stroke, .. } if stroke.color == PURPLE)));
        click(&mut app, point(4.1, chart.center().y));
        assert!(app.drawer_open);
        assert_eq!(app.selected, Some(41));
        assert_eq!(app.selection, selection);
        assert!(matches!(&app.track_scope, TrackScope::App(None)));
        assert_eq!(app.view, view);
    }

    #[test]
    fn compact_chart_keeps_range_drag_across_window_resize() {
        assert_eq!(detail_timeline_height(400.0), 62.0);
        assert_eq!(detail_timeline_height(560.0), 62.0);
        assert_eq!(detail_timeline_height(720.0), 108.0);
        assert_eq!(detail_timeline_height(800.0), 108.0);

        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        app.view = (2.0, 12.0);
        let run = |app: &mut Analyzer, height, events| {
            let input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(780.0, height))),
                events,
                ..Default::default()
            };
            let _ = ctx.run(input, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| app.timeline(ui, false));
            });
        };
        let chart_left = 8.0 + track_gutter(780.0 - 16.0);
        let start = egui::pos2(chart_left + 52.0, 50.0);
        let end = egui::pos2(chart_left + 172.0, 50.0);
        let button = |pos, pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        run(&mut app, 560.0, vec![]);
        run(
            &mut app,
            560.0,
            vec![egui::Event::PointerMoved(start), button(start, true)],
        );
        run(&mut app, 800.0, vec![egui::Event::PointerMoved(end)]);
        run(&mut app, 800.0, vec![button(end, false)]);
        let (a, b) = app.selection.expect("range drag survives resize");
        assert!(b > a);
        assert_eq!(app.view, (2.0, 12.0));
    }

    #[test]
    fn overview_keyboard_zoom_preserves_center_and_leaves_live_follow() {
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        app.load(source::sample(), "test".into());
        app.view = (2.0, 8.0);
        app.overview_context = Some((0.0, 10.0));
        let frame = |app: &mut Analyzer, events| {
            let input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1000.0, 400.0))),
                events,
                ..Default::default()
            };
            let _ = ctx.run(input, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| app.timeline(ui, true));
            });
        };
        let pointer = egui::pos2(500.0, 35.0);
        let button = |pressed| egui::Event::PointerButton {
            pos: pointer,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        frame(&mut app, vec![]);
        frame(
            &mut app,
            vec![egui::Event::PointerMoved(pointer), button(true)],
        );
        frame(&mut app, vec![button(false)]);
        app.follow_live = true;
        let center = (app.view.0 + app.view.1) * 0.5;
        frame(
            &mut app,
            vec![egui::Event::Key {
                key: egui::Key::Plus,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: egui::Modifiers::NONE,
            }],
        );
        assert!(((app.view.0 + app.view.1) * 0.5 - center).abs() < 1e-9);
        assert!((app.view.1 - app.view.0 - 4.8).abs() < 1e-9);
        assert!(!app.follow_live);
    }

    #[test]
    fn chart_applies_pinch_wheel_and_horizontal_scroll_before_painting() {
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        app.view = (4.0, 12.0);
        app.follow_live = true;
        let frame = |app: &mut Analyzer, events| {
            let input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1000.0, 400.0))),
                events,
                ..Default::default()
            };
            let out = ctx.run(input, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| app.timeline(ui, false));
            });
            out.shapes
                .into_iter()
                .find_map(|shape| match shape.shape {
                    egui::Shape::Mesh(mesh) => Some(mesh),
                    _ => None,
                })
                .expect("chart mesh")
        };
        let wheel = |x, y| egui::Event::MouseWheel {
            unit: egui::MouseWheelUnit::Point,
            delta: egui::vec2(x, y),
            modifiers: egui::Modifiers::NONE,
        };
        let _ = frame(&mut app, vec![]);
        let original = app.view;
        let _ = frame(
            &mut app,
            vec![
                egui::Event::PointerMoved(egui::pos2(40.0, 30.0)),
                egui::Event::Zoom(1.25),
            ],
        );
        assert_eq!(app.view, original);
        assert!(app.follow_live);
        let pointer = egui::pos2(325.0, 35.0);
        let when = frame(
            &mut app,
            vec![
                egui::Event::PointerMoved(pointer),
                egui::Event::Zoom(1.25),
                wheel(0.0, 4.0),
            ],
        );
        let zoomed = app.view;
        assert!(!app.follow_live);
        assert!((zoomed.1 - zoomed.0 - 6.4).abs() < 1e-9);
        assert!(std::sync::Arc::ptr_eq(&when, &frame(&mut app, vec![])));
        let when = frame(&mut app, vec![wheel(0.0, 4.0)]);
        let wheeled = app.view;
        assert!(wheeled.1 - wheeled.0 < zoomed.1 - zoomed.0);
        assert!(std::sync::Arc::ptr_eq(&when, &frame(&mut app, vec![])));
        let when = frame(&mut app, vec![wheel(14.0, 1.0)]);
        assert!(app.view.0 < wheeled.0);
        assert!(((app.view.1 - app.view.0) - (wheeled.1 - wheeled.0)).abs() < 1e-9);
        assert!(std::sync::Arc::ptr_eq(&when, &frame(&mut app, vec![])));
        assert_eq!(app.selection, None);
    }

    #[test]
    fn out_of_range_append_keeps_the_indexed_mesh_and_late_append_rebuilds() {
        use protocol_analyzer_core::{Observation, SourceMetadata};
        use source::session_worker::PageScope;
        let bytes = source::sample().raw(0).unwrap();
        let packet = |time| Observation {
            timestamp_ticks: Some(time),
            ticks_per_second: Some(1024),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: bytes.len() as u32,
            data: bytes.clone(),
        };
        for step in [1.0, 1.0 / 1024.0] {
            let mut session = Session::new_live(SourceMetadata {
                backend: "test".into(),
                interface: None,
                clock: None,
            })
            .unwrap();
            session.append_live(vec![packet(0), packet(1)]).unwrap();
            let mut cache = IndexedTrackGeometry::default();
            let grid = plot_ui::StableGrid {
                start: 0.0,
                step,
                bins: 3,
            };
            let layout = IndexedLayout {
                span: 3.0 * step,
                width: 900.0,
                height: 108.0,
                ppp: 1.25,
                style: 2,
            };
            let render = |session: &Session, cache: &mut IndexedTrackGeometry| {
                let (start, end) = grid.range();
                let view = session.track_view(0, &PageScope::Overall, start, end, grid.bins, 1024);
                cache.prepare(
                    IndexedTrackKey {
                        revision: view.revision,
                        grid,
                        layout,
                    },
                    &view,
                );
                let shape = cache.geometry.at(95.7, 12.5, layout.ppp);
                let density = match shape {
                    egui::Shape::Vec(layers) if plot_ui::show_event_ticks(step) => {
                        assert_eq!(layers.len(), 2);
                        layers.into_iter().next().unwrap()
                    }
                    density => density,
                };
                let egui::Shape::Mesh(mesh) = density else {
                    panic!("expected density mesh")
                };
                mesh
            };
            let first = render(&session, &mut cache);
            session.append_live(vec![packet(8192)]).unwrap();
            let second = render(&session, &mut cache);
            assert!(std::sync::Arc::ptr_eq(&first, &second));
            session.append_live(vec![packet(2)]).unwrap();
            let third = render(&session, &mut cache);
            assert!(!std::sync::Arc::ptr_eq(&second, &third));
            assert_ne!(second.vertices, third.vertices);
        }
    }

    #[test]
    fn indexed_track_reuses_and_invalidates_geometry_and_queries_only_on_click() {
        use source::session_worker::PageScope;
        let session = source::sample();
        let ctx = egui::Context::default();
        let mut cache = IndexedTrackGeometry::default();
        let calls = std::cell::Cell::new(0);
        let frame = |cache: &mut IndexedTrackGeometry, events, range| {
            let input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(1000.0, 400.0))),
                events,
                ..Default::default()
            };
            let grid = plot_ui::stable_grid(range, 100);
            let (start, end) = grid.range();
            let view = session.track_view(0, &PageScope::Overall, start, end, grid.bins, 1024);
            let _ = ctx.run(input, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    draw_indexed_traffic_row(
                        ui,
                        "example",
                        &view,
                        range,
                        None,
                        true,
                        TrackScope::Overall,
                        grid,
                        ChartStyle::Bars,
                        LaneOverlays::default(),
                        cache,
                        |_, _| {
                            calls.set(calls.get() + 1);
                            Some(4)
                        },
                    );
                });
            });
        };
        frame(&mut cache, vec![], (0.0, 10.0));
        let first = cache.key;
        frame(&mut cache, vec![], (0.0, 10.0));
        assert!(cache.key == first);
        assert_eq!(calls.get(), 0);
        frame(&mut cache, vec![], (0.0, 9.0));
        assert!(cache.key != first);
        let center = egui::pos2(548.0, 50.0);
        let press = |pressed| egui::Event::PointerButton {
            pos: center,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::default(),
        };
        frame(
            &mut cache,
            vec![egui::Event::PointerMoved(center), press(true)],
            (0.0, 10.0),
        );
        frame(
            &mut cache,
            vec![egui::Event::PointerMoved(center), press(false)],
            (0.0, 10.0),
        );
        assert_eq!(calls.get(), 1);
    }
}
