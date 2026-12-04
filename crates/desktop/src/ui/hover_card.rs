use eframe::egui::{self, Pos2, Rect};

const WINDOW_INSET: f32 = 6.0;
const POINTER_GAP: f32 = 12.0;
const MAX_WIDTH: f32 = 420.0;
const MAX_HEIGHT: f32 = 248.0;
const VIEWPORT_HEIGHT_FRACTION: f32 = 0.72;

#[derive(Clone, Copy)]
struct HoverState {
    target: egui::Id,
    pass: u64,
    position: Pos2,
    still_since: f64,
    open: bool,
}

/// Paints measured hover text over the whole viewport. The source widget keeps
/// pointer ownership and its panel width never becomes the card's width.
pub(crate) fn show(response: &egui::Response, content: impl FnOnce() -> Option<String>) {
    show_impl(response, None, content);
}

pub(super) fn show_in_pane(
    response: &egui::Response,
    pane: Rect,
    content: impl FnOnce() -> Option<String>,
) {
    show_impl(response, Some(pane), content);
}

fn show_impl(
    response: &egui::Response,
    pane: Option<Rect>,
    content: impl FnOnce() -> Option<String>,
) {
    if !response.hovered() {
        return;
    }
    let ctx = &response.ctx;
    if ctx.memory(|memory| memory.any_popup_open()) {
        return;
    }
    let style = ctx.style();
    let pass = ctx.cumulative_pass_nr();
    let state_id = egui::Id::new(("measured-hover-card", ctx.viewport_id()));
    let previous = ctx.data(|data| data.get_temp::<HoverState>(state_id));
    let previous = previous.filter(|previous| {
        previous.target == response.id && previous.pass.saturating_add(1) >= pass
    });
    let Some((pointer, now, since_input)) = ctx.input(|input| {
        if !input.focused || input.pointer.any_down() {
            return None;
        }
        Some((
            input.pointer.hover_pos()?,
            input.time,
            input
                .time_since_last_scroll()
                .min(input.pointer.time_since_last_click()),
        ))
    }) else {
        return;
    };
    let mut state = HoverState {
        target: response.id,
        pass,
        position: pointer,
        still_since: previous
            .filter(|previous| pointer.distance(previous.position) <= 1.0)
            .map_or(now, |previous| previous.still_since),
        open: previous.is_some_and(|previous| previous.open),
    };
    let ready = if state.open {
        since_input
    } else {
        ((now - state.still_since) as f32).min(since_input)
    };
    let delay = style.interaction.tooltip_delay;
    if ready < delay {
        state.open = false;
        ctx.data_mut(|data| data.insert_temp(state_id, state));
        ctx.request_repaint_after_secs(delay - ready);
        return;
    }

    let screen = ctx.screen_rect().shrink(WINDOW_INSET);
    let frame = egui::Frame::popup(&style)
        .inner_margin(egui::Margin::symmetric(10, 7))
        .outer_margin(egui::Margin::ZERO);
    let margin = frame.total_margin();
    let text_width = screen.width().min(MAX_WIDTH) - margin.sum().x;
    let preferred_height =
        (screen.height() * VIEWPORT_HEIGHT_FRACTION).min(MAX_HEIGHT) - margin.sum().y;
    let maximum_height = screen.height().min(MAX_HEIGHT) - margin.sum().y;
    let font = egui::TextStyle::Body.resolve(&style);
    let line_height = ctx.fonts(|fonts| fonts.row_height(&font));
    if text_width <= 0.0 || preferred_height < line_height {
        return;
    }
    let Some(text) = content().filter(|text| !text.is_empty()) else {
        return;
    };
    let color = style.visuals.text_color();
    let mut job = egui::text::LayoutJob::simple(text, font, color, text_width);
    job.wrap.max_rows = (maximum_height / line_height).floor() as usize;
    // egui retains the measured galley while the same text, font and layout
    // budget repeat. Pointer motion does not invalidate the font layout.
    let galley = ctx.fonts(|fonts| {
        let natural = fonts.layout_job(job);
        // Let a complete, modestly taller card use the remaining viewport.
        // Long content still uses the smaller budget, leaving context visible.
        if !natural.elided && natural.size().y <= maximum_height {
            return natural;
        }
        let text_height = preferred_height;
        let mut job = (*natural.job).clone();
        job.wrap.max_rows = (text_height / line_height).floor() as usize;
        let galley = fonts.layout_job(job);
        if galley.size().y <= text_height {
            return galley;
        }
        // A fallback font can have taller glyph rows than the body font.
        let visible_rows = galley
            .rows
            .iter()
            .take_while(|row| row.rect.bottom() <= text_height)
            .count();
        let mut job = (*galley.job).clone();
        job.wrap.max_rows = visible_rows;
        fonts.layout_job(job)
    });
    if galley.rows.is_empty() {
        return;
    }
    let size = (galley.size() + margin.sum()).min(screen.size());
    // A chart already supplies its hit rectangle. Prefer that horizontal
    // extent when the text fits so its tooltip leaves the neighbouring pane
    // readable at the shared edge.
    let target = pane.unwrap_or(response.interact_rect).intersect(screen);
    let horizontal = if size.x <= target.width() {
        target
    } else {
        screen
    };
    let position = Pos2::new(
        place_axis(pointer.x, horizontal.left(), horizontal.right(), size.x),
        place_axis(pointer.y, screen.top(), screen.bottom(), size.y),
    );
    let card = Rect::from_min_size(position, size);
    let text_rect = card - margin;
    let layer = egui::LayerId::new(egui::Order::Tooltip, state_id);
    let painter = ctx.layer_painter(layer);
    painter.add(frame.paint(text_rect));
    painter
        .with_clip_rect(text_rect)
        .galley(text_rect.min, galley, color);
    state.open = true;
    ctx.data_mut(|data| data.insert_temp(state_id, state));
}

fn place_axis(pointer: f32, min: f32, max: f32, length: f32) -> f32 {
    let after = pointer + POINTER_GAP;
    let before = pointer - POINTER_GAP - length;
    let desired = if after + length <= max {
        after
    } else if before >= min {
        before
    } else if pointer - min > max - pointer {
        before
    } else {
        after
    };
    desired.clamp(min, (max - length).max(min))
}

#[cfg(test)]
mod tests {
    use std::{cell::Cell, sync::Arc};

    use super::*;

    const BUCKET: &str = "2026-11-18 16:47:17.288088000\n16:47:17.538088000（左闭右开）\nARP: 2\nICMPv6: 5\nTCP: 8\n合计: 15\n平均 60.000 包/秒";

    fn text_shape<'a>(
        output: &'a egui::FullOutput,
        value: &str,
    ) -> Option<(&'a egui::epaint::TextShape, Rect)> {
        output.shapes.iter().find_map(|shape| match &shape.shape {
            egui::Shape::Text(text) if text.galley.text() == value => {
                let bounds = Rect::from_min_size(text.pos, text.galley.size());
                assert!(shape.clip_rect.contains_rect(bounds));
                Some((text, bounds))
            }
            _ => None,
        })
    }

    #[test]
    fn measured_card_flips_at_window_edges_and_keeps_clock_and_count_rows_intact() {
        for scale in [1.0, 2.0] {
            let ctx = egui::Context::default();
            let mut style = (*ctx.style()).clone();
            crate::theme::configure(&mut style);
            crate::platform::configure_fonts(
                &eframe::CreationContext::_new_kittest(ctx.clone()),
                &mut style,
            );
            ctx.set_style(style);
            ctx.set_pixels_per_point(scale);
            let screen = Rect::from_min_size(Pos2::ZERO, egui::vec2(780.0, 560.0));
            let source = Rect::from_min_max(egui::pos2(730.0, 485.0), screen.max);
            let near_edge = egui::pos2(777.0, 557.0);
            let moved = near_edge - egui::vec2(3.0, 4.0);
            let evaluations = Cell::new(0);
            let render = |time, events| {
                ctx.run(
                    egui::RawInput {
                        screen_rect: Some(screen),
                        time: Some(time),
                        events,
                        ..Default::default()
                    },
                    |ctx| {
                        egui::CentralPanel::default()
                            .frame(egui::Frame::new())
                            .show(ctx, |ui| {
                                let response =
                                    ui.interact(source, ui.id().with("lane"), egui::Sense::hover());
                                show(&response, || {
                                    evaluations.set(evaluations.get() + 1);
                                    Some(BUCKET.into())
                                });
                            });
                    },
                )
            };
            render(0.0, Vec::new());
            assert!(text_shape(
                &render(0.1, vec![egui::Event::PointerMoved(near_edge)]),
                BUCKET,
            )
            .is_none());
            assert_eq!(evaluations.get(), 0);
            let first = render(0.9, Vec::new());
            let (text, bounds) = text_shape(&first, BUCKET).expect("one measured card");
            assert!(screen.shrink(WINDOW_INSET).contains_rect(bounds));
            assert!(bounds.right() < near_edge.x && bounds.bottom() < near_edge.y);
            assert!(bounds.width() > source.width() * 2.0);
            assert!(!text.galley.elided);
            let rows: Vec<_> = text
                .galley
                .rows
                .iter()
                .map(|row| row.glyphs.iter().map(|glyph| glyph.chr).collect::<String>())
                .collect();
            assert_eq!(rows, BUCKET.lines().collect::<Vec<_>>());
            let next = render(0.95, vec![egui::Event::PointerMoved(moved)]);
            let (next, moved_bounds) = text_shape(&next, BUCKET).expect("card stays visible");
            assert!(Arc::ptr_eq(&text.galley, &next.galley));
            assert!((bounds.size() - moved_bounds.size()).length() < f32::EPSILON);
            assert_eq!(ctx.pixels_per_point(), scale);
            eprintln!(
                "hover {scale:.0}x: pointer {near_edge:?}, content {bounds:?}, {} intact rows",
                rows.len()
            );
        }
    }

    #[test]
    fn very_long_hover_text_stays_bounded_in_a_small_window() {
        let ctx = egui::Context::default();
        ctx.style_mut(|style| style.interaction.tooltip_delay = 0.0);
        let screen = Rect::from_min_size(Pos2::ZERO, egui::vec2(220.0, 250.0));
        let content = "很长的内容 A long field name that needs wrapping\n".repeat(90);
        let render = |events| {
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
                            let response =
                                ui.interact(screen, ui.id().with("small"), egui::Sense::hover());
                            show(&response, || Some(content.clone()));
                        });
                },
            )
        };
        render(Vec::new());
        let output = render(vec![egui::Event::PointerMoved(egui::pos2(10.0, 10.0))]);
        let (text, bounds) = text_shape(&output, &content).expect("bounded text");
        assert!(text.galley.elided);
        assert!(screen.shrink(WINDOW_INSET).contains_rect(bounds));
        assert!(bounds.height() <= screen.height() * VIEWPORT_HEIGHT_FRACTION);
        assert!(bounds.left() >= 10.0 && bounds.top() >= 10.0);
        eprintln!("220×250 hover content constrained to {bounds:?}");
    }

    #[test]
    fn v30_right_edge_chart_hover_leaves_the_packet_pane_readable() {
        let ctx = egui::Context::default();
        ctx.style_mut(|style| style.interaction.tooltip_delay = 0.0);
        let screen = Rect::from_min_size(Pos2::ZERO, egui::vec2(780.0, 560.0));
        let chart = Rect::from_min_max(egui::pos2(92.0, 209.0), egui::pos2(470.0, 251.0));
        let pointer = egui::pos2(468.0, 230.0);
        let render = |events| {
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
                            let response =
                                ui.interact(chart, ui.id().with("chart"), egui::Sense::hover());
                            show(&response, || Some(BUCKET.into()));
                        });
                },
            )
        };
        render(Vec::new());
        let output = render(vec![egui::Event::PointerMoved(pointer)]);
        let (text, bounds) = text_shape(&output, BUCKET).expect("full bucket text");
        assert!(!text.galley.elided);
        assert!(bounds.left() >= chart.left() && bounds.right() < pointer.x);
    }

    #[test]
    fn v28_dense_bucket_keeps_the_summary_in_a_short_viewport() {
        let ctx = egui::Context::default();
        let mut style = (*ctx.style()).clone();
        crate::theme::configure(&mut style);
        crate::platform::configure_fonts(
            &eframe::CreationContext::_new_kittest(ctx.clone()),
            &mut style,
        );
        style.interaction.tooltip_delay = 0.0;
        ctx.set_style(style);
        let screen = Rect::from_min_size(Pos2::ZERO, egui::vec2(390.0, 280.0));
        let content = "2026-11-18 23:59:59.998088000\n2026-11-19 00:00:00.248088000（左闭右开）\nARP: 2\nICMP: 4\nICMPv6: 5\nIPv4: 1\nIPv6: 3\nTCP: 8\nUDP: 9\n合计: 32\n平均 128.000 包/秒";
        let render = |events| {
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
                            let response = ui.interact(
                                screen,
                                ui.id().with("dense-bin"),
                                egui::Sense::hover(),
                            );
                            show(&response, || Some(content.into()));
                        });
                },
            )
        };
        render(Vec::new());
        let output = render(vec![egui::Event::PointerMoved(egui::pos2(382.0, 16.0))]);
        let (text, bounds) = text_shape(&output, content).expect("dense chart bucket");
        assert!(
            !text.galley.elided,
            "the card cut a meaningful statistics row"
        );
        assert_eq!(text.galley.rows.len(), 11);
        assert!(screen.shrink(WINDOW_INSET).contains_rect(bounds));
    }
}
