use eframe::egui::{self, Align, Color32, FontId, Pos2, Rect, Sense, Stroke, Vec2};

use crate::{source::Packet, theme};

#[path = "ui/hover_card.rs"]
pub(crate) mod hover_card;

pub(crate) const ROW_HEIGHT: f32 = 27.0;
const STACKED_ROW_HEIGHT: f32 = 38.0;
const ROW_TOP_LINE: f32 = 19.0;
const SCROLLBAR_GUTTER: f32 = 13.0;
const TIME_GAP: f32 = 6.0;

fn visible_width(ui: &egui::Ui) -> f32 {
    let bounds = ui.available_rect_before_wrap().intersect(ui.clip_rect());
    bounds.width().max(0.0)
}

pub(super) fn scope_controls(
    ui: &mut egui::Ui,
    scope: &str,
    range: &str,
    range_color: Color32,
    tooltip: &str,
    buttons: &[&str],
    actions: impl FnOnce(&mut egui::Ui),
) {
    let available = visible_width(ui);
    let spacing = ui.spacing().item_spacing.x;
    let font = FontId::proportional(12.0);
    let text_width = |text: &str| measure(ui, text, &font);
    let button_font = egui::TextStyle::Button.resolve(ui.style());
    let actions_width = buttons
        .iter()
        .map(|text| measure(ui, text, &button_font) + 2.0 * ui.spacing().button_padding.x + spacing)
        .sum::<f32>();
    let range_width = text_width(range);
    let natural_scope = text_width(scope);
    let min_scope = natural_scope.min(88.0);
    let status_width = min_scope + spacing + range_width;
    let split_range = range
        .split_once('–')
        .filter(|_| range_width > available)
        .map(|(start, end)| (start, end, text_width("至"), text_width(end)));
    let label = |ui: &mut egui::Ui, text: &str, width: f32, color: Color32| {
        let response = ui.add_sized(
            [width, 21.0],
            egui::Label::new(egui::RichText::new(text).size(12.0).color(color))
                .truncate()
                .halign(Align::Min),
        );
        hover_card::show_in_pane(&response, ui.clip_rect(), || Some(tooltip.to_owned()));
    };
    let status = |ui: &mut egui::Ui, width: f32| {
        // Keep the scope adjacent to its clock; an unbounded label creates
        // detached captions at opposite edges of a wide pane.
        let scope_width = natural_scope.min((width - range_width - spacing).max(0.0));
        label(ui, scope, scope_width, theme::MUTED);
        label(ui, range, range_width, range_color);
    };
    if status_width + actions_width <= available {
        ui.horizontal(|ui| {
            status(ui, available - actions_width);
            actions(ui);
        });
        return;
    }

    if status_width <= available {
        ui.horizontal(|ui| status(ui, available));
    } else {
        label(ui, scope, available, theme::MUTED);
        if let Some((start, end, marker_width, end_width)) = split_range {
            label(ui, start, available, range_color);
            if marker_width + spacing + end_width <= available {
                ui.horizontal(|ui| {
                    label(ui, "至", marker_width, range_color);
                    label(ui, end, available - marker_width - spacing, range_color);
                });
            } else {
                label(ui, end, available, range_color);
            }
        } else {
            label(ui, range, available, range_color);
        }
    }
    if !buttons.is_empty() {
        ui.horizontal_wrapped(actions);
    }
}

fn measure(ui: &egui::Ui, text: &str, font: &FontId) -> f32 {
    ui.painter()
        .layout_no_wrap(text.to_owned(), font.clone(), theme::INK)
        .size()
        .x
        .ceil()
        + 2.0
}

/// These rects also drive the sticky headings. Keep the complete endpoints
/// available on hover when the visible column has to elide them.
struct Columns {
    compact: bool,
    protocol: Rect,
    endpoints: Rect,
    captured: Option<Rect>,
    time: Rect,
    frame: Rect,
}

/// Measured once per visible table; every row uses the same right-aligned
/// clock and frame columns even as virtualized rows move in and out.
pub(super) struct ColumnWidths {
    time: f32,
    frame: f32,
    captured: Option<f32>,
    stack_endpoints: bool,
}

const NUMERIC_SIZE: f32 = 11.5;

impl ColumnWidths {
    pub(super) fn new(ui: &egui::Ui, max_frame: usize) -> Self {
        let heading = FontId::proportional(11.0);
        let numeric = theme::numeric(NUMERIC_SIZE);
        let digits = (max_frame.max(1).ilog10() + 1) as usize;
        let widest = ui.fonts(|fonts| {
            ('0'..='9')
                .max_by(|&a, &b| {
                    fonts
                        .glyph_width(&numeric, a)
                        .total_cmp(&fonts.glyph_width(&numeric, b))
                })
                .unwrap_or('0')
        });
        let max_clock =
            format!("{widest}{widest}:{widest}{widest}:{widest}{widest}.{widest}{widest}{widest}");
        let max_frame = format!("#{}", widest.to_string().repeat(digits));
        let time = measure(ui, &max_clock, &numeric).max(measure(ui, "捕获时间", &heading));
        let frame = measure(ui, &max_frame, &numeric).max(measure(ui, "帧号", &heading));
        let width = visible_width(ui);
        // Keep byte counts optional: the endpoint pair, clock and frame are
        // the primary scanning anchors at smaller pane widths.
        let (protocol_offset, endpoints_offset) = leading_offsets(width < 375.0);
        let captured_width =
            measure(ui, "4294967295 B", &numeric).max(measure(ui, "已捕获", &heading));
        let protocol_width = measure(ui, "ICMP", &FontId::proportional(12.0)) + 10.0;
        let first_line_width = protocol_offset
            + protocol_width
            + 5.0
            + captured_width
            + TIME_GAP
            + time
            + TIME_GAP
            + frame
            + SCROLLBAR_GUTTER;
        let captured = (width >= first_line_width).then_some(captured_width);
        let endpoints_width = width
            - endpoints_offset
            - 5.0
            - time
            - TIME_GAP
            - frame
            - SCROLLBAR_GUTTER
            - captured.map_or(0.0, |value| value + TIME_GAP);
        Self {
            time,
            frame,
            captured,
            // A pair of IPv4 endpoints with ports is useful evidence. When
            // they would share a thin strip, give the pair a full second line.
            stack_endpoints: endpoints_width < 175.0,
        }
    }

    pub(super) fn row_height(&self) -> f32 {
        if self.stack_endpoints {
            STACKED_ROW_HEIGHT
        } else {
            ROW_HEIGHT
        }
    }
}

fn leading_offsets(compact: bool) -> (f32, f32) {
    if compact {
        (16.0, 51.0)
    } else {
        (24.0, 89.0)
    }
}

impl Columns {
    fn new(rect: Rect, widths: &ColumnWidths) -> Self {
        let compact = rect.width() < 375.0;
        let (protocol_offset, endpoints_offset) = leading_offsets(compact);
        let right = (rect.right() - SCROLLBAR_GUTTER).max(rect.left());
        let frame = (right - widths.frame).max(rect.left());
        let time_right = (frame - TIME_GAP).max(rect.left());
        let time = (time_right - widths.time).max(rect.left());
        let captured_right = (time - TIME_GAP).max(rect.left());
        let captured = widths.captured.map(|width| {
            let left = (captured_right - width).max(rect.left());
            (left, captured_right)
        });
        let content_right = captured.map_or(time, |(left, _)| left);
        let protocol = (rect.left() + protocol_offset).min(content_right);
        let endpoints_start = (rect.left() + endpoints_offset).min(content_right);
        let line_bottom = if widths.stack_endpoints {
            (rect.top() + ROW_TOP_LINE).min(rect.bottom())
        } else {
            rect.bottom()
        };
        let cell = |left, right| {
            Rect::from_min_max(
                Pos2::new(left, rect.top()),
                Pos2::new(f32::max(left, right), line_bottom),
            )
        };
        let (protocol_end, endpoints) = if widths.stack_endpoints {
            (
                content_right - 5.0,
                Rect::from_min_max(
                    Pos2::new((rect.left() + protocol_offset).min(right), line_bottom),
                    Pos2::new(right, rect.bottom()),
                ),
            )
        } else {
            (
                endpoints_start - 5.0,
                cell(endpoints_start, content_right - 5.0),
            )
        };
        Self {
            compact,
            protocol: cell(protocol, protocol_end),
            endpoints,
            captured: captured.map(|(left, right)| cell(left, right)),
            time: cell(time, time_right),
            frame: cell(frame, right),
        }
    }
}

pub(super) fn headings(ui: &mut egui::Ui, widths: &ColumnWidths) {
    let (_, rect) = ui.allocate_space(Vec2::new(visible_width(ui), 23.0));
    let columns = Columns::new(rect, widths);
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, 0, theme::TOOLBAR);
    painter.hline(
        rect.x_range(),
        rect.bottom() - 0.5,
        Stroke::new(1.0_f32, theme::HAIRLINE),
    );
    let heading = |column, text, align| {
        theme::line(
            &painter,
            column,
            text,
            FontId::proportional(11.5),
            theme::MUTED,
            align,
        );
    };
    heading(
        columns.protocol,
        if widths.stack_endpoints && widths.captured.is_none() {
            "协议 / 端点"
        } else {
            "协议"
        },
        Align::Min,
    );
    if !widths.stack_endpoints {
        heading(columns.endpoints, "源 → 目的", Align::Min);
    }
    heading(columns.time, "捕获时间", Align::Max);
    heading(columns.frame, "帧号", Align::Max);
    if let Some(column) = columns.captured {
        heading(column, "已捕获", Align::Max);
    }
}

fn paint_row_state(painter: &egui::Painter, rect: Rect, response: &egui::Response, selected: bool) {
    if selected || response.hovered() {
        painter.rect_filled(
            rect,
            0,
            if selected {
                theme::SELECTION
            } else {
                theme::ROLL_OVER
            },
        );
    }
    if selected {
        painter.vline(
            rect.left() + 1.0,
            rect.y_range(),
            Stroke::new(2.0_f32, theme::ACCENT),
        );
    }
    if selected && response.hovered() && !response.has_focus() {
        painter.rect_stroke(
            rect,
            0,
            Stroke::new(1.0_f32, theme::ACCENT),
            egui::StrokeKind::Inside,
        );
    }
    if response.has_focus() {
        theme::focus(painter, rect);
    }
}

/// Borrowed evidence used by both the local and remote row renderer.
/// `info` remains the recorded summary; no transport facts are inferred.
#[derive(Clone, Copy)]
pub(super) struct RowContent<'a> {
    pub protocol: &'a str,
    pub info: &'a str,
}
impl<'a> From<&'a Packet> for RowContent<'a> {
    fn from(packet: &'a Packet) -> Self {
        Self {
            protocol: &packet.protocol,
            info: &packet.info,
        }
    }
}
impl<'a> From<&'a crate::source::session_worker::PacketRow> for RowContent<'a> {
    fn from(packet: &'a crate::source::session_worker::PacketRow) -> Self {
        Self {
            protocol: &packet.protocol,
            info: &packet.info,
        }
    }
}

/// A single local row. Kept as a compatibility wrapper around the shared painter.
pub(super) fn row(
    ui: &mut egui::Ui,
    packet: &Packet,
    endpoints: (&str, &str),
    index: usize,
    _ordinal: usize,
    selected: bool,
    color: Color32,
    capture_clock: Option<&str>,
    captured_len: Option<usize>,
    widths: &ColumnWidths,
) -> bool {
    row_content(
        ui,
        packet.into(),
        endpoints,
        index,
        selected,
        color,
        capture_clock,
        captured_len,
        widths,
    )
}

/// Draw a previously validated remote page row without cloning its data. Use
/// the matching original row for timestamp/length and details; `id` is the
/// stable zero-based frame identity, not the page's visual ordinal.
pub(super) fn page_row(
    ui: &mut egui::Ui,
    packet: &crate::source::session_worker::PacketRow,
    selected: bool,
    color: Color32,
    capture_clock: Option<&str>,
    captured_len: Option<usize>,
    widths: &ColumnWidths,
) -> bool {
    row_content(
        ui,
        packet.into(),
        (&packet.source, &packet.destination),
        packet.id,
        selected,
        color,
        capture_clock,
        captured_len,
        widths,
    )
}

/// Shared single-row painter: headings, elision, hover, copying and selection
/// are identical regardless of the source that supplied the row.
pub(super) fn row_content(
    ui: &mut egui::Ui,
    packet: RowContent<'_>,
    endpoints: (&str, &str),
    index: usize,
    selected: bool,
    color: Color32,
    capture_clock: Option<&str>,
    captured_len: Option<usize>,
    widths: &ColumnWidths,
) -> bool {
    let (_, rect) = ui.allocate_space(Vec2::new(visible_width(ui), widths.row_height()));
    let response = ui.interact(
        rect,
        ui.make_persistent_id(("packet", index)),
        Sense::click(),
    );
    let columns = Columns::new(rect, widths);
    let time = capture_clock.unwrap_or("—");
    let exact_time = capture_clock.unwrap_or("捕获时间未知");
    let frame = format!("#{}", index + 1);
    let captured = captured_len.map(|len| format!("{len} B"));
    let captured_detail = captured.as_ref().map_or_else(
        || "已捕获字节数未知".to_owned(),
        |value| format!("已捕获 {value}"),
    );
    response.widget_info(|| {
        egui::WidgetInfo::selected(
            egui::WidgetType::SelectableLabel,
            true,
            selected,
            format!(
                "{} · {} → {} · {exact_time} · {frame} · {captured_detail}",
                packet.protocol, endpoints.0, endpoints.1
            ),
        )
    });
    let painter = ui.painter_at(rect);
    let row = rect.shrink2(Vec2::new(2.0, 1.0));
    paint_row_state(&painter, row, &response, selected);
    let dot_x = rect.left() + if columns.compact { 10.0 } else { 13.0 };
    painter.circle_filled(egui::pos2(dot_x, columns.protocol.center().y), 3.0, color);
    // The label stays inside its measured column, including for unknown or
    // unusually long protocol names. The marker carries the protocol color.
    theme::line(
        &painter,
        columns.protocol,
        packet.protocol,
        FontId::proportional(12.0),
        theme::INK,
        Align::Min,
    );
    let column = columns.endpoints;
    if column.width() >= 12.0 {
        let arrow = Rect::from_center_size(column.center(), Vec2::new(16.0, column.height()));
        let source = Rect::from_min_max(column.min, Pos2::new(arrow.left(), column.bottom()));
        let destination = Rect::from_min_max(Pos2::new(arrow.right(), column.top()), column.max);
        let font = FontId::proportional(if column.width() < 176.0 { 10.5 } else { 12.0 });
        endpoint(&painter, source, endpoints.0, &font);
        theme::line(
            &painter,
            arrow,
            "→",
            font.clone(),
            theme::INK,
            Align::Center,
        );
        endpoint(&painter, destination, endpoints.1, &font);
    }
    for (column, value, font, ink, align) in [
        (
            columns.time,
            time,
            theme::numeric(NUMERIC_SIZE),
            theme::MUTED,
            Align::Max,
        ),
        (
            columns.frame,
            frame.as_str(),
            theme::numeric(NUMERIC_SIZE),
            theme::MUTED,
            Align::Max,
        ),
    ] {
        theme::line(&painter, column, value, font, ink, align);
    }
    if let Some(column) = columns.captured {
        theme::line(
            &painter,
            column,
            captured.as_deref().unwrap_or("—"),
            theme::numeric(NUMERIC_SIZE),
            theme::MUTED,
            Align::Max,
        );
    }
    response.context_menu(|ui| {
        for (label, value) in [
            ("复制源端点", endpoints.0),
            ("复制目的端点", endpoints.1),
            ("复制帧号", frame.as_str()),
            ("复制报文摘要", packet.info),
        ] {
            if ui.button(label).clicked() {
                ui.ctx().copy_text(value.to_owned());
                ui.close_menu();
            }
        }
    });
    let clicked = response.clicked();
    if clicked {
        response.request_focus();
    }
    let response = response.on_hover_cursor(egui::CursorIcon::PointingHand);
    hover_card::show_in_pane(&response, ui.clip_rect(), || {
        Some(format!(
            "{} · {exact_time} · {frame} · {captured_detail}\n{}\n→ {}\n{}",
            packet.protocol, endpoints.0, endpoints.1, packet.info
        ))
    });
    clicked
}

/// Render an analysis object in the same scrollable results pane as the raw
/// packets. Its evidence, title and Inspector route are supplied by the query.
pub(super) fn analysis_row(
    ui: &mut egui::Ui,
    _ordinal: usize,
    primary: &str,
    secondary: &str,
    evidence_count: usize,
    selected: bool,
) -> bool {
    let size = Vec2::new(visible_width(ui), ANALYSIS_ROW_HEIGHT);
    let (rect, response) = ui.allocate_exact_size(size, Sense::click());
    let evidence = format!("{evidence_count} 帧");
    response.widget_info(|| {
        egui::WidgetInfo::selected(
            egui::WidgetType::SelectableLabel,
            true,
            selected,
            format!("{primary}，{secondary}，{evidence}"),
        )
    });
    let painter = ui.painter_at(rect);
    let inner = rect.shrink2(Vec2::new(2.0, 1.0));
    paint_row_state(&painter, inner, &response, selected);
    let left = inner.left() + 8.0;
    let right = (inner.right() - SCROLLBAR_GUTTER).max(left);
    let first = Rect::from_min_max(
        Pos2::new(left, inner.top() + 1.0),
        Pos2::new(right, inner.center().y + 1.0),
    );
    let second = Rect::from_min_max(
        Pos2::new(left, first.bottom()),
        Pos2::new(right, inner.bottom() - 1.0),
    );
    let secondary_font = FontId::proportional(11.5);
    let count_width = measure(ui, &evidence, &secondary_font);
    let evidence_column = Rect::from_min_max(
        Pos2::new((right - count_width).max(left), second.top()),
        second.max,
    );
    let summary_column = Rect::from_min_max(
        second.min,
        Pos2::new((evidence_column.left() - 5.0).max(left), second.bottom()),
    );
    let title_font = FontId::proportional(13.5);
    if let Some((a, b)) = primary
        .split_once(" ↔ ")
        .filter(|_| measure(ui, primary, &title_font) > first.width())
    {
        // Keep both hosts and their identifying suffixes on screen when a
        // long IPv6 pair cannot be written out in this column.
        let direction = Rect::from_center_size(first.center(), Vec2::new(16.0, first.height()));
        endpoint(
            &painter,
            Rect::from_min_max(first.min, egui::pos2(direction.left(), first.bottom())),
            a,
            &title_font,
        );
        theme::line(
            &painter,
            direction,
            "↔",
            title_font.clone(),
            theme::MUTED,
            Align::Center,
        );
        endpoint(
            &painter,
            Rect::from_min_max(egui::pos2(direction.right(), first.top()), first.max),
            b,
            &title_font,
        );
    } else {
        theme::line(
            &painter,
            first,
            primary,
            title_font.clone(),
            theme::INK,
            Align::Min,
        );
    }
    theme::line(
        &painter,
        summary_column,
        secondary,
        secondary_font.clone(),
        theme::MUTED,
        Align::Min,
    );
    theme::line(
        &painter,
        evidence_column,
        &evidence,
        secondary_font,
        theme::ACCENT,
        Align::Max,
    );
    response.context_menu(|ui| {
        if ui.button("复制对象摘要").clicked() {
            ui.ctx()
                .copy_text(format!("{primary}\n{secondary}\n{evidence}"));
            ui.close_menu();
        }
    });
    let clicked = response.clicked();
    if clicked {
        response.request_focus();
    }
    let response = response.on_hover_cursor(egui::CursorIcon::PointingHand);
    if let Some(pos) = response.hover_pos() {
        let hovered = if first.contains(pos) {
            Some((primary, first, title_font))
        } else if summary_column.contains(pos) {
            Some((secondary, summary_column, FontId::proportional(11.5)))
        } else {
            None
        };
        if let Some((text, column, font)) = hovered {
            let natural_width = painter
                .layout_no_wrap(text.to_owned(), font, theme::INK)
                .size()
                .x;
            if natural_width > column.width() {
                hover_card::show_in_pane(&response, ui.clip_rect(), || Some(text.to_owned()));
            }
        }
    }
    clicked
}

pub(super) const ANALYSIS_ROW_HEIGHT: f32 = 44.0;

fn endpoint(painter: &egui::Painter, rect: Rect, value: &str, font: &FontId) {
    if rect.width() <= 0.0 {
        return;
    }
    if !value.contains(':') && value.parse::<std::net::Ipv4Addr>().is_err() {
        theme::line(painter, rect, value, font.clone(), theme::INK, Align::Min);
        return;
    }
    let full = painter.layout_no_wrap(value.to_owned(), font.clone(), theme::INK);
    let galley = if full.size().x <= rect.width() {
        full
    } else {
        let ellipsis = painter.layout_no_wrap("…".into(), font.clone(), theme::INK);
        let usable = rect.width() - ellipsis.size().x - 1.0;
        if usable <= 0.0 {
            return;
        }
        // Addresses that share a subnet often only differ at the end.
        let glyphs = &full.rows[0].glyphs;
        let prefix_end = glyphs
            .iter()
            .take_while(|glyph| glyph.pos.x + glyph.advance_width <= usable * 0.36)
            .count();
        let suffix_len = glyphs
            .iter()
            .rev()
            .take_while(|glyph| full.size().x - glyph.pos.x <= usable * 0.64)
            .count();
        let abbreviated: String = glyphs[..prefix_end]
            .iter()
            .map(|glyph| glyph.chr)
            .chain(std::iter::once('…'))
            .chain(
                glyphs[glyphs.len() - suffix_len..]
                    .iter()
                    .map(|glyph| glyph.chr),
            )
            .collect();
        painter.layout_no_wrap(abbreviated, font.clone(), theme::INK)
    };
    let position = Pos2::new(rect.left(), rect.center().y - galley.size().y * 0.5);
    painter
        .with_clip_rect(rect)
        .galley(position, galley, theme::INK);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::{
        packet_filter::{FilterCondition, FilterPredicate, FilterRelation, PacketFilterSet},
        AddressDirection,
    };

    #[test]
    fn analysis_hover_only_expands_the_clipped_cell_under_the_pointer() {
        let ctx = egui::Context::default();
        ctx.style_mut(|style| style.interaction.tooltip_delay = 0.0);
        let screen = Rect::from_min_size(Pos2::ZERO, Vec2::new(780.0, 300.0));
        let render = |title, subtitle, pointer: Option<Pos2>| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(screen),
                    events: pointer.into_iter().map(egui::Event::PointerMoved).collect(),
                    ..Default::default()
                },
                |ctx| {
                    egui::SidePanel::right("analysis-host")
                        .resizable(false)
                        .exact_width(230.0)
                        .frame(egui::Frame::new())
                        .show(ctx, |ui| {
                            analysis_row(ui, 0, title, subtitle, 2, false);
                        });
                },
            )
        };
        let printed = |output: &egui::FullOutput, label: &str| {
            output
                .shapes
                .iter()
                .filter(|shape| {
                    matches!(&shape.shape, egui::Shape::Text(text)
                if text.galley.text() == label && !text.galley.elided)
                })
                .count()
        };
        let title_line = egui::pos2(600.0, 11.0);
        let summary_line = egui::pos2(600.0, 33.0);
        let compact = render("demo-curl", "Observed process", Some(title_line));
        assert_eq!(printed(&compact, "demo-curl"), 1);
        assert!(!compact
            .shapes
            .iter()
            .any(|shape| matches!(&shape.shape, egui::Shape::Text(text)
            if text.galley.text().contains("demo-curl\nObserved process"))));
        let long = "org.example.a-really-long-process-name-for-an-observed-application-123456789";
        render(long, "Observed process", None);
        let expanded = render(long, "Observed process", Some(title_line));
        assert_eq!(
            printed(&expanded, long),
            1,
            "full clipped title becomes visible"
        );
        let elsewhere = render(long, "Observed process", Some(summary_line));
        assert_eq!(
            printed(&elsewhere, long),
            0,
            "a fitting subtitle does not open the title"
        );
        let expanded_summary = render("demo-curl", long, Some(summary_line));
        assert_eq!(
            printed(&expanded_summary, long),
            1,
            "full clipped subtitle becomes visible"
        );
        assert_eq!(printed(&expanded_summary, "demo-curl"), 1);
    }

    #[test]
    fn local_and_borrowed_page_rows_render_the_same_labels_and_geometry() {
        use crate::source::session_worker::PacketRow;
        let session = crate::source::sample();
        let packet = &session.packets[0];
        let (source, destination) = session.packet_endpoints(0);
        let page = PacketRow {
            id: 0,
            time: packet.time,
            protocol: packet.protocol.clone(),
            source: source.clone(),
            destination: destination.clone(),
            info: packet.info.to_string(),
        };
        for width in [270.0, 660.0] {
            let render = |remote: bool| {
                let ctx = egui::Context::default();
                theme::install_numeric_font(&ctx);
                let output = ctx.run(
                    egui::RawInput {
                        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(width, 150.0))),
                        ..Default::default()
                    },
                    |ctx| {
                        egui::CentralPanel::default()
                            .frame(egui::Frame::new())
                            .show(ctx, |ui| {
                                let widths = ColumnWidths::new(ui, 100);
                                if remote {
                                    page_row(
                                        ui,
                                        &page,
                                        false,
                                        theme::ACCENT,
                                        Some("08:00:00.100"),
                                        Some(60),
                                        &widths,
                                    );
                                } else {
                                    row(
                                        ui,
                                        packet,
                                        (&source, &destination),
                                        0,
                                        0,
                                        false,
                                        theme::ACCENT,
                                        Some("08:00:00.100"),
                                        Some(60),
                                        &widths,
                                    );
                                }
                            });
                    },
                );
                output
                    .shapes
                    .iter()
                    .filter_map(|shape| match &shape.shape {
                        egui::Shape::Text(text) => Some((
                            text.galley.text().to_owned(),
                            text.pos.x.to_bits(),
                            text.pos.y.to_bits(),
                            text.galley.elided,
                        )),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
            };
            assert_eq!(
                render(false),
                render(true),
                "row contents differ at {width} points"
            );
        }
        let local: RowContent<'_> = packet.into();
        let remote: RowContent<'_> = (&page).into();
        assert_eq!((local.protocol, local.info), (remote.protocol, remote.info));
        assert!(std::ptr::eq(remote.protocol, page.protocol.as_str()));
        assert!(std::ptr::eq(remote.info, page.info.as_str()));
    }

    #[test]
    fn coursework_endpoints_and_clock_fit_both_workbench_sizes() {
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/coursework_attribution.pcapng");
        let session = crate::source::open(&fixture).unwrap();
        let packet = &session.packets[0];
        let (source_endpoint, destination_endpoint) = session.packet_endpoints(0);
        for (pane_width, should_stack) in
            [(270.0, true), (420.0, true), (522.0, false), (660.0, false)]
        {
            let ctx = egui::Context::default();
            theme::install_numeric_font(&ctx);
            let mut style = (*ctx.style()).clone();
            theme::configure(&mut style);
            crate::platform::configure_fonts(
                &eframe::CreationContext::_new_kittest(ctx.clone()),
                &mut style,
            );
            ctx.set_style(style);
            let screen = Rect::from_min_size(Pos2::ZERO, Vec2::new(pane_width, 160.0));
            let output = ctx.run(
                egui::RawInput {
                    screen_rect: Some(screen),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default()
                        .frame(egui::Frame::new())
                        .show(ctx, |ui| {
                            let widths = ColumnWidths::new(ui, 7);
                            assert_eq!(widths.stack_endpoints, should_stack);
                            headings(ui, &widths);
                            row(
                                ui,
                                packet,
                                (&source_endpoint, &destination_endpoint),
                                0,
                                0,
                                false,
                                theme::ACCENT,
                                Some("08:00:00.100"),
                                session.captured_len(0),
                                &widths,
                            );
                        });
                },
            );
            let visible = |label: &str| {
                output
                    .shapes
                    .iter()
                    .find_map(|shape| {
                        let egui::Shape::Text(text) = &shape.shape else {
                            return None;
                        };
                        let rect = text.galley.rect.translate(text.pos.to_vec2());
                        (text.galley.text() == label
                            && !text.galley.elided
                            && screen.contains_rect(rect)
                            && shape.clip_rect.expand(0.5).contains_rect(rect))
                        .then_some(rect)
                    })
                    .unwrap_or_else(|| panic!("{label} clipped at {pane_width}pt"))
            };
            let a = visible("192.0.2.10:51514");
            let b = visible("203.0.113.24:443");
            let arrow = visible("→");
            let capture = visible("08:00:00.100");
            assert!(
                a.right() <= arrow.left() && arrow.right() <= b.left(),
                "pane={pane_width} source={a:?} arrow={arrow:?} destination={b:?}"
            );
            assert_eq!(a.top() > capture.bottom(), should_stack);
            assert!(capture.right() < visible("#1").left());
            if pane_width >= 410.0 {
                let captured = visible(&format!("{} B", session.captured_len(0).unwrap()));
                assert!(captured.right() < capture.left());
                if should_stack {
                    assert!(b.top() > captured.bottom());
                } else {
                    assert!(b.right() < captured.left());
                }
            }
        }
    }

    #[test]
    fn v28_long_filter_groups_leave_two_complete_dates_and_the_clear_action_available() {
        const START: &str = "2026-11-18 23:59:59.999";
        const END: &str = "2026-11-19 00:00:01.004";
        const WIDTH: f32 = 184.0;
        let ctx = egui::Context::default();
        let mut style = (*ctx.style()).clone();
        theme::configure(&mut style);
        crate::platform::configure_fonts(
            &eframe::CreationContext::_new_kittest(ctx.clone()),
            &mut style,
        );
        ctx.set_style(style);
        let screen = Rect::from_min_size(Pos2::ZERO, Vec2::new(WIDTH, 392.0));
        let mut filter = PacketFilterSet::from_rows(
            (1..=12)
                .map(|end| {
                    vec![
                        FilterCondition {
                            relation: FilterRelation::Is,
                            predicate: FilterPredicate::Protocol("UDP".into()),
                        },
                        FilterCondition {
                            relation: FilterRelation::IsNot,
                            predicate: FilterPredicate::Address {
                                direction: AddressDirection::Either,
                                matcher: format!("2001:db8:abcd:ef01:2345:6789:abcd:{end:x}")
                                    .parse()
                                    .unwrap(),
                            },
                        },
                    ]
                })
                .collect(),
        )
        .unwrap();
        let mut render = |events| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(screen),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default()
                        .frame(egui::Frame::new())
                        .show(ctx, |ui| {
                            if let Some(next) = crate::packet_filter_ui::show(ui, &filter) {
                                filter = next;
                            }
                            scope_controls(
                                ui,
                                "com.example.organization.very-long-network-process",
                                &format!("{START}–{END}"),
                                theme::ACCENT,
                                &format!("{START}\n{END}\n左闭右开"),
                                &["导出选区…", "清除"],
                                |ui| {
                                    for text in ["导出选区…", "清除"] {
                                        let _ = ui.small_button(text);
                                    }
                                },
                            );
                        });
                },
            )
        };
        let visible_text = |frame: &egui::FullOutput, label: &str| {
            frame
                .shapes
                .iter()
                .find_map(|shape| match &shape.shape {
                    egui::Shape::Text(text)
                        if text.galley.text() == label && !text.galley.elided =>
                    {
                        let bounds = text.galley.rect.translate(text.pos.to_vec2());
                        (screen.contains_rect(bounds)
                            && shape.clip_rect.expand(0.5).contains_rect(bounds))
                        .then_some(bounds)
                    }
                    _ => None,
                })
                .unwrap_or_else(|| panic!("{label} must be visible at {WIDTH}pt"))
        };
        let click = |render: &mut dyn FnMut(Vec<egui::Event>) -> egui::FullOutput, pos: Pos2| {
            let button = |pressed| egui::Event::PointerButton {
                pos,
                pressed,
                button: egui::PointerButton::Primary,
                modifiers: egui::Modifiers::NONE,
            };
            render(vec![egui::Event::PointerMoved(pos), button(true)]);
            render(vec![button(false)]);
            render(Vec::new())
        };
        let initial = render(Vec::new());
        let start = visible_text(&initial, START);
        let end = visible_text(&initial, END);
        let separator = visible_text(&initial, "至");
        let export = visible_text(&initial, "导出选区…");
        visible_text(&initial, "清除");
        assert!(start.bottom() < end.top() && end.bottom() < export.top());
        assert!(separator.right() < end.left());

        let popup = click(&mut render, visible_text(&initial, "筛选 24").center());
        click(&mut render, visible_text(&popup, "清除筛选").center());
        assert!(filter.is_empty());
    }

    #[test]
    fn v28_scaled_pane_preserves_distinguishable_ipv6_endpoints_and_capture_milliseconds() {
        use protocol_analyzer_core::{Observation, SourceMetadata};
        const WIDTH: f32 = 184.0;
        const FRAME: usize = 993_456_789;
        let mut session = crate::source::Session::new_live(SourceMetadata {
            backend: "synthetic IPv6".into(),
            interface: None,
            clock: Some("realtime".into()),
        })
        .unwrap();
        let mut data = vec![0x60, 0, 0, 0, 0, 8, 17, 64];
        for address in [
            "2001:db8:0123:4567:89ab:cdef:0123:44af",
            "2001:db8:0123:4567:89ab:cdef:0123:77be",
        ] {
            data.extend(address.parse::<std::net::Ipv6Addr>().unwrap().octets());
        }
        data.extend([0xff, 0xfe, 0xd4, 0x31, 0, 8, 0, 0]);
        session
            .append_live(vec![Observation {
                timestamp_ticks: Some(1_700_000_000_321),
                ticks_per_second: Some(1000),
                timestamp_offset_seconds: Some(0),
                interface_id: 0,
                section: 0,
                linktype: 101,
                original_len: data.len() as u32,
                data,
            }])
            .unwrap();
        let ctx = egui::Context::default();
        theme::install_numeric_font(&ctx);
        ctx.style_mut(|style| style.interaction.tooltip_delay = 0.0);
        let clock_value =
            crate::capture_clock::format_local(session.packet_timestamp_ns(0), 3, false).unwrap();
        assert!(clock_value.ends_with(".321"));
        let packet = &session.packets[0];
        let (source_endpoint, destination_endpoint) = session.packet_endpoints(0);
        let screen = Rect::from_min_size(Pos2::ZERO, Vec2::new(780.0, 260.0));
        let right = Rect::from_min_max(Pos2::new(screen.right() - WIDTH, 0.0), screen.max);
        let render = |events| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(screen),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::SidePanel::right("narrow-list")
                        .resizable(false)
                        .exact_width(WIDTH)
                        .frame(egui::Frame::new())
                        .show(ctx, |ui| {
                            let widths = ColumnWidths::new(ui, FRAME);
                            headings(ui, &widths);
                            row(
                                ui,
                                packet,
                                (&source_endpoint, &destination_endpoint),
                                FRAME - 1,
                                0,
                                true,
                                theme::ACCENT,
                                Some(&clock_value),
                                session.captured_len(0),
                                &widths,
                            );
                        });
                },
            )
        };
        let output = render(Vec::new());
        assert!(!output.shapes.iter().any(|shape| matches!(&shape.shape,
            egui::Shape::Text(text) if text.galley.text() == format!("{} B", session.captured_len(0).unwrap()))));
        let text = |value: &str| {
            output
                .shapes
                .iter()
                .find_map(|shape| match &shape.shape {
                    egui::Shape::Text(text)
                        if !text.galley.elided && text.galley.text().ends_with(value) =>
                    {
                        let bounds = text.galley.rect.translate(text.pos.to_vec2());
                        shape
                            .clip_rect
                            .expand(0.5)
                            .contains_rect(bounds)
                            .then_some(bounds)
                    }
                    _ => None,
                })
                .unwrap_or_else(|| panic!("missing readable {value} in the {WIDTH}pt packet pane"))
        };
        // At this width even the address suffix may be abbreviated, but the
        // transport ports must not be silently removed from the visible pair.
        let source = text(":65534");
        let destination = text(":54321");
        let arrow = text("→");
        let clock = text(&clock_value);
        let frame = text("#993456789");
        assert!(source.right() < arrow.left() && arrow.right() < destination.left());
        assert!(clock.right() < frame.left() && right.contains_rect(frame));
        assert!(source.top() > clock.bottom());
        let hovered = render(vec![egui::Event::PointerMoved(frame.center())]);
        let full = hovered
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text)
                    if !text.galley.elided
                        && text.galley.text().contains(&source_endpoint)
                        && text.galley.text().contains(&destination_endpoint)
                        && text.galley.text().contains(&format!(
                            "已捕获 {} B",
                            session.captured_len(0).unwrap()
                        )) =>
                {
                    let bounds = text.galley.rect.translate(text.pos.to_vec2());
                    shape
                        .clip_rect
                        .expand(0.5)
                        .contains_rect(bounds)
                        .then_some(bounds)
                }
                _ => None,
            })
            .expect("row hover shows both full IPv6 endpoints and ports");
        assert!(screen.contains_rect(full));
        assert!(
            full.left() < right.left(),
            "a full card can extend beyond the narrow packet pane"
        );
        eprintln!("184pt pane clock={clock:?} frame={frame:?} source={source:?} destination={destination:?} hover={full:?}");
    }

    #[test]
    fn narrow_rows_fit_the_clock_and_large_frame_number_on_one_line() {
        const WIDTH: f32 = 250.0;
        let ctx = egui::Context::default();
        theme::install_numeric_font(&ctx);
        let session = crate::source::sample();
        let packet = &session.packets[0];
        let (source_endpoint, destination_endpoint) = session.packet_endpoints(0);
        let max_frame = usize::MAX;
        let mut row_height = ROW_HEIGHT;
        let output = ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(WIDTH, 140.0))),
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default()
                    .frame(egui::Frame::new())
                    .show(ctx, |ui| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        let widths = ColumnWidths::new(ui, max_frame);
                        row_height = widths.row_height();
                        headings(ui, &widths);
                        row(
                            ui,
                            packet,
                            (&source_endpoint, &destination_endpoint),
                            max_frame - 1,
                            0,
                            true,
                            theme::ACCENT,
                            Some("23:59:59.999"),
                            session.captured_len(0),
                            &widths,
                        );
                        row(
                            ui,
                            packet,
                            (&source_endpoint, &destination_endpoint),
                            max_frame - 2,
                            1,
                            false,
                            theme::ACCENT,
                            None,
                            None,
                            &widths,
                        );
                    });
            },
        );
        let text_box = |value: &str| {
            output
                .shapes
                .iter()
                .find_map(|shape| match &shape.shape {
                    egui::Shape::Text(text)
                        if text.galley.text() == value && !text.galley.elided =>
                    {
                        let bounds = Rect::from_min_size(text.pos, text.galley.size());
                        shape
                            .clip_rect
                            .expand(0.5)
                            .contains_rect(bounds)
                            .then_some(bounds)
                    }
                    _ => None,
                })
                .unwrap_or_else(|| panic!("{value} must fit its column"))
        };
        let time = text_box("23:59:59.999");
        let frame = text_box(&format!("#{max_frame}"));
        let unclocked = text_box("—");
        assert!(time.right() < frame.left());
        assert!(frame.right() < WIDTH);
        assert!((frame.center().y - time.center().y).abs() < 1.0);
        assert!((unclocked.center().y - time.center().y - row_height).abs() < 1.0);
    }
}
