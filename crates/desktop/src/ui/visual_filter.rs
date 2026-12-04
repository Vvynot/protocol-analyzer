//! Native facet controls. The caller supplies counts for the active track and time range.
//!
//! `base_bytes` determines the stable order; `matching_frames` is computed with
//! all *other* fields applied. Zero-count options must remain in the input.
use std::collections::{HashMap, HashSet};

use eframe::egui::{self, Align, Color32, FontId, RichText, Sense, Stroke, Ui, Vec2};

use crate::theme;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Field {
    SourceAddress,
    DestinationAddress,
    SourceMac,
    DestinationMac,
    SourcePort,
    DestinationPort,
    Protocol,
    Direction,
    Length,
    ProcessName,
    ProcessId,
    Interface,
    LinkType,
    Feature,
}

impl Field {
    pub(crate) const ALL: [Self; 14] = [
        Self::SourceAddress,
        Self::DestinationAddress,
        Self::SourceMac,
        Self::DestinationMac,
        Self::SourcePort,
        Self::DestinationPort,
        Self::Protocol,
        Self::Direction,
        Self::Length,
        Self::ProcessName,
        Self::ProcessId,
        Self::Interface,
        Self::LinkType,
        Self::Feature,
    ];

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::SourceAddress => "源 IP",
            Self::DestinationAddress => "目的 IP",
            Self::SourceMac => "源 MAC",
            Self::DestinationMac => "目的 MAC",
            Self::SourcePort => "源端口",
            Self::DestinationPort => "目的端口",
            Self::Protocol => "协议",
            Self::Direction => "方向",
            Self::Length => "帧长",
            Self::ProcessName => "进程名",
            Self::ProcessId => "PID",
            Self::Interface => "接口",
            Self::LinkType => "链路",
            Self::Feature => "帧特征",
        }
    }
}

/// `value` is an opaque identifier and is returned unchanged in actions.
#[derive(Clone, Debug)]
pub(crate) struct OptionRow {
    pub value: String,
    pub label: String,
    pub base_bytes: u64,
    pub matching_frames: u64,
    pub selected: bool,
    /// The current bounded snapshot did not provide a count for this row.
    pub stale_counts: bool,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct Model {
    pub fields: HashMap<Field, Vec<OptionRow>>,
    /// Fields with an applied facet or advanced predicate, independent of the
    /// current snapshot's bounded candidate rows.
    pub active_fields: HashSet<Field>,
    pub track_filter: Option<crate::source::packet_filter::PacketFilterSet>,
    pub matching_frames: u64,
    /// Counts are from a previous snapshot while a replacement is computed.
    pub pending: bool,
    /// At least one facet snapshot has been published for this recording.
    pub has_snapshot: bool,
    /// The published snapshot omitted some facet candidates due to its bound.
    pub partial: bool,
    /// Frames in the published snapshot without a captured length.
    pub missing_lengths: u64,
    /// Short description of an independently applied advanced filter, if any.
    pub advanced: Option<String>,
    pub advanced_read_only: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Action {
    Toggle(Field, String),
    ClearFacets,
    EditAdvanced(egui::Rect, bool),
    ClearAdvanced,
    AddTrack,
    TrackFilterChanged(crate::source::packet_filter::PacketFilterSet),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Page {
    #[default]
    Endpoints,
    Protocol,
    Length,
    Source,
    Feature,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Endpoints {
    #[default]
    Address,
    Mac,
    Port,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Source {
    #[default]
    ProcessName,
    ProcessId,
    Interface,
    LinkType,
}

#[derive(Default)]
pub(crate) struct State {
    page: Page,
    endpoints: Endpoints,
    source: Source,
    queries: HashMap<Field, String>,
    limits: HashMap<Field, usize>,
    /// Keep row identity/order steady while the pointer is over an option.
    /// Counts continue updating; the owner can apply the latest rank on exit.
    pub interacting_options: bool,
}

const PAGE_SIZE: usize = 7;

/// Draw the entire right-hand filter panel. The owner applies returned actions
/// and supplies a new model on the next frame. Advanced and facet predicates
/// remain independent: clearing either never clears the other.
pub(crate) fn show(ui: &mut Ui, state: &mut State, model: &Model) -> Vec<Action> {
    let mut actions = Vec::new();
    state.interacting_options = false;
    ui.ctx()
        .data_mut(|data| data.insert_temp(egui::Id::new("facet-options-hovered"), false));
    let has_facets = model.fields.values().flatten().any(|row| row.selected);
    let has_conditions = has_facets || model.advanced.is_some();
    conditions_header(ui, has_facets, has_conditions, &mut actions);
    ui.horizontal_wrapped(|ui| {
        if !has_facets && model.advanced.is_none() {
            let empty_label = if model
                .track_filter
                .as_ref()
                .is_some_and(|filter| !filter.is_empty())
            {
                "轨道范围"
            } else {
                "全部通信"
            };
            ui.label(RichText::new(empty_label).small().color(theme::MUTED));
        }
        for field in Field::ALL {
            if let Some(rows) = model.fields.get(&field) {
                for row in rows.iter().filter(|row| row.selected) {
                    let text = format!("{}  {}  ×", field.label(), row.label);
                    if ui.small_button(&text).on_hover_text("移除此条件").clicked() {
                        actions.push(Action::Toggle(field, row.value.clone()));
                    }
                }
            }
        }
        if let Some(description) = &model.advanced {
            ui.label(
                RichText::new(format!("高级条件：{description}"))
                    .small()
                    .color(theme::MUTED),
            )
            .on_hover_text(description);
            if ui.small_button("清除高级条件 ×").clicked() {
                actions.push(Action::ClearAdvanced);
            }
        }
    });
    if let Some(filter) = &model.track_filter {
        if let Some(updated) = crate::packet_filter_ui::show_track_conditions(ui, filter, true) {
            actions.push(Action::TrackFilterChanged(updated));
        }
    }
    ui.separator();
    ui.horizontal(|ui| {
        ui.label(
            RichText::new("筛选")
                .strong()
                .size(theme::SECTION_TITLE_SIZE),
        );
        ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
            let response = ui
                .add_enabled(
                    !model.advanced_read_only,
                    egui::Button::new(if model.advanced.is_some() {
                        RichText::new("• 高级筛选…").color(theme::ACCENT)
                    } else {
                        RichText::new("高级筛选…")
                    })
                    .small(),
                )
                .on_disabled_hover_text("此筛选包含只读条件，可使用上方清除操作移除");
            actions.push(Action::EditAdvanced(response.rect, response.clicked()));
        });
    });
    ui.horizontal_wrapped(|ui| {
        for (page, label) in [
            (Page::Endpoints, "两端"),
            (Page::Protocol, "协议与方向"),
            (Page::Length, "帧长"),
            (Page::Source, "来源"),
            (Page::Feature, "帧特征"),
        ] {
            category_tab(
                ui,
                &mut state.page,
                page,
                label,
                has_any(model, &page_fields(page)),
            );
        }
    });
    ui.label(
        RichText::new("按其他筛选条件命中的帧数排序 · 字节数用于并列排序")
            .small()
            .color(theme::MUTED),
    );
    ui.add_space(3.0);
    match state.page {
        Page::Endpoints => {
            ui.horizontal(|ui| {
                category_tab(
                    ui,
                    &mut state.endpoints,
                    Endpoints::Address,
                    "IP",
                    has_any(model, &[Field::SourceAddress, Field::DestinationAddress]),
                );
                category_tab(
                    ui,
                    &mut state.endpoints,
                    Endpoints::Mac,
                    "MAC",
                    has_any(model, &[Field::SourceMac, Field::DestinationMac]),
                );
                category_tab(
                    ui,
                    &mut state.endpoints,
                    Endpoints::Port,
                    "端口",
                    has_any(model, &[Field::SourcePort, Field::DestinationPort]),
                );
            });
            let fields = match state.endpoints {
                Endpoints::Address => [Field::SourceAddress, Field::DestinationAddress],
                Endpoints::Mac => [Field::SourceMac, Field::DestinationMac],
                Endpoints::Port => [Field::SourcePort, Field::DestinationPort],
            };
            ui.columns(2, |columns| {
                for (column, field) in columns.iter_mut().zip(fields) {
                    field_list(column, state, model, field, true, &mut actions);
                }
            });
        }
        Page::Protocol => ui.columns(2, |columns| {
            field_list(
                &mut columns[0],
                state,
                model,
                Field::Protocol,
                false,
                &mut actions,
            );
            field_list(
                &mut columns[1],
                state,
                model,
                Field::Direction,
                false,
                &mut actions,
            );
        }),
        Page::Length => field_list(ui, state, model, Field::Length, false, &mut actions),
        Page::Source => {
            ui.horizontal_wrapped(|ui| {
                for (source, label) in [
                    (Source::ProcessName, "进程名"),
                    (Source::ProcessId, "PID"),
                    (Source::Interface, "接口"),
                    (Source::LinkType, "链路"),
                ] {
                    category_tab(
                        ui,
                        &mut state.source,
                        source,
                        label,
                        has_any(model, &source_fields(source)),
                    );
                }
            });
            let field = match state.source {
                Source::ProcessName => Field::ProcessName,
                Source::ProcessId => Field::ProcessId,
                Source::Interface => Field::Interface,
                Source::LinkType => Field::LinkType,
            };
            field_list(ui, state, model, field, true, &mut actions);
        }
        Page::Feature => field_list(ui, state, model, Field::Feature, false, &mut actions),
    }
    state.interacting_options = ui.ctx().data(|data| {
        data.get_temp::<bool>(egui::Id::new("facet-options-hovered"))
            .unwrap_or(false)
    });
    ui.add_space(7.0);
    ui.separator();
    ui.horizontal(|ui| {
        let count_label = if model.pending && !model.has_snapshot {
            "正在计算…".to_owned()
        } else {
            format!("{} 帧匹配", grouped(model.matching_frames))
        };
        let summary = ui.label(RichText::new(count_label).strong());
        let mut summary_notes = Vec::new();
        if model.pending && !model.has_snapshot {
            summary_notes.push("正在计算首个筛选快照，当前尚无统计结果".to_owned());
        } else if model.pending {
            summary_notes.push("匹配数来自上一快照，当前筛选统计仍在更新".to_owned());
        }
        if model.has_snapshot && model.matching_frames == 0 {
            summary_notes.push("该快照没有匹配帧，可调整筛选条件或时间范围".to_owned());
        }
        if !summary_notes.is_empty() {
            summary.on_hover_text(summary_notes.join("\n"));
        }
        let mut caveat_notes = Vec::new();
        if model.partial {
            caveat_notes
                .push("部分字段的候选值过多，仅显示部分结果；可用高级筛选精确查找".to_owned());
        }
        if model.missing_lengths != 0 {
            caveat_notes.push("部分帧缺少捕获长度，字节统计及排序不完整".to_owned());
        }
        if !caveat_notes.is_empty() {
            ui.label(RichText::new("部分").small().color(theme::MUTED))
                .on_hover_text(caveat_notes.join("\n"));
        }
        if model.pending && model.has_snapshot {
            ui.label(RichText::new("更新中").small().color(theme::MUTED));
        }
    });
    actions
}

fn conditions_header(
    ui: &mut Ui,
    has_facets: bool,
    has_conditions: bool,
    actions: &mut Vec<Action>,
) {
    let title = || {
        RichText::new("当前条件")
            .strong()
            .size(theme::SECTION_TITLE_SIZE)
    };
    if ui.available_width() < 300.0 {
        ui.label(title());
        ui.horizontal(|ui| {
            ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                condition_actions(ui, has_facets, has_conditions, actions);
            });
        });
    } else {
        ui.horizontal(|ui| {
            ui.label(title());
            ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                condition_actions(ui, has_facets, has_conditions, actions);
            });
        });
    }
}

fn condition_actions(
    ui: &mut Ui,
    has_facets: bool,
    has_conditions: bool,
    actions: &mut Vec<Action>,
) {
    if ui
        .add_enabled(has_facets, egui::Button::new("清除条件").small())
        .on_hover_text("清除可视化筛选条件")
        .clicked()
    {
        actions.push(Action::ClearFacets);
    }
    if ui
        .add_enabled(has_conditions, egui::Button::new("添加为轨道").small())
        .clicked()
    {
        actions.push(Action::AddTrack);
    }
}

fn field_list(
    ui: &mut Ui,
    state: &mut State,
    model: &Model,
    field: Field,
    searchable: bool,
    actions: &mut Vec<Action>,
) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(field.label()).small().color(theme::MUTED));
        ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
            ui.label(RichText::new("帧数").small().color(theme::MUTED));
        });
    });
    if searchable {
        let query = state.queries.entry(field).or_default();
        let response = ui.add_sized(
            [ui.available_width(), theme::CONTROL_HEIGHT],
            egui::TextEdit::singleline(query).hint_text(format!("搜索{}", field.label())),
        );
        if response.changed() {
            state.limits.insert(field, PAGE_SIZE);
        }
    }
    let query = state
        .queries
        .get(&field)
        .map(|s| s.trim().to_lowercase())
        .unwrap_or_default();
    let rows: Vec<_> = model
        .fields
        .get(&field)
        .into_iter()
        .flatten()
        .filter(|row| query.is_empty() || row.label.to_lowercase().contains(&query))
        .collect();
    // The model is ranked at snapshot publication and when interaction ends.
    let limit = *state.limits.get(&field).unwrap_or(&PAGE_SIZE);
    let max_bytes = rows.iter().map(|row| row.base_bytes).max().unwrap_or(0);
    if rows.is_empty() {
        ui.label(RichText::new("无匹配选项").small().color(theme::MUTED));
    }
    let count_width = rows
        .iter()
        .map(|row| {
            ui.fonts(|fonts| {
                fonts
                    .layout_no_wrap(
                        grouped(row.matching_frames),
                        theme::numeric(13.0),
                        theme::INK,
                    )
                    .size()
                    .x
            })
        })
        .fold(42.0_f32, f32::max)
        + 14.0;
    let visible: Vec<_> = rows
        .iter()
        .take(limit)
        .copied()
        .chain(rows.iter().skip(limit).filter(|row| row.selected).copied())
        .collect();
    for row in visible {
        ui.push_id(&row.value, |ui| {
            option_row(ui, field, row, max_bytes, count_width, actions);
        });
    }
    if rows.len() > limit {
        let remaining = rows.iter().skip(limit).filter(|row| !row.selected).count();
        if remaining > 0 && ui.small_button(format!("更多（{}）", remaining)).clicked() {
            state.limits.insert(field, limit.saturating_add(PAGE_SIZE));
        }
    }
}

fn category_tab<T: Copy + PartialEq>(
    ui: &mut Ui,
    selected: &mut T,
    value: T,
    label: &str,
    active: bool,
) {
    let text = RichText::new(label).color(if active { theme::ACCENT } else { theme::INK });
    let response = ui.selectable_label(*selected == value, text);
    if response.clicked() {
        *selected = value;
    }
    if active {
        ui.painter().circle_filled(
            egui::pos2(response.rect.right() - 4.0, response.rect.top() + 4.0),
            2.2,
            theme::ACCENT,
        );
        response.on_hover_text(format!("{label}：已应用筛选条件"));
    }
}

fn has_any(model: &Model, fields: &[Field]) -> bool {
    fields
        .iter()
        .any(|field| model.active_fields.contains(field))
}

fn page_fields(page: Page) -> Vec<Field> {
    match page {
        Page::Endpoints => vec![
            Field::SourceAddress,
            Field::DestinationAddress,
            Field::SourceMac,
            Field::DestinationMac,
            Field::SourcePort,
            Field::DestinationPort,
        ],
        Page::Protocol => vec![Field::Protocol, Field::Direction],
        Page::Length => vec![Field::Length],
        Page::Source => vec![
            Field::ProcessName,
            Field::ProcessId,
            Field::Interface,
            Field::LinkType,
        ],
        Page::Feature => vec![Field::Feature],
    }
}

fn source_fields(source: Source) -> [Field; 1] {
    [match source {
        Source::ProcessName => Field::ProcessName,
        Source::ProcessId => Field::ProcessId,
        Source::Interface => Field::Interface,
        Source::LinkType => Field::LinkType,
    }]
}

fn option_row(
    ui: &mut Ui,
    field: Field,
    row: &OptionRow,
    max_bytes: u64,
    count_width: f32,
    actions: &mut Vec<Action>,
) {
    let width = ui.available_width().max(0.0);
    let (rect, response) = ui.allocate_exact_size(Vec2::new(width, 38.0), Sense::click());
    if ui.is_rect_visible(rect) {
        let fill = if row.selected {
            theme::SELECTION
        } else if response.hovered() {
            theme::ROLL_OVER
        } else {
            Color32::TRANSPARENT
        };
        ui.painter().rect_filled(rect, 4, fill);
        if row.selected {
            ui.painter().rect_stroke(
                rect,
                4,
                Stroke::new(1.0, theme::ACCENT),
                egui::StrokeKind::Inside,
            );
        }
        let count_width = count_width.min(width);
        let label_rect = egui::Rect::from_min_max(
            rect.min + egui::vec2(7.0, 2.0),
            egui::pos2(
                (rect.right() - count_width - 5.0).max(rect.left() + 7.0),
                rect.top() + 21.0,
            ),
        );
        theme::line(
            ui.painter(),
            label_rect,
            &row.label,
            FontId::proportional(13.0),
            theme::INK,
            Align::Min,
        );
        let count_rect = egui::Rect::from_min_max(
            egui::pos2(rect.right() - count_width, rect.top() + 2.0),
            rect.max - egui::vec2(7.0, 14.0),
        );
        let count_label = if row.stale_counts {
            "—".to_owned()
        } else {
            grouped(row.matching_frames)
        };
        theme::line(
            ui.painter(),
            count_rect,
            &count_label,
            theme::numeric(13.0),
            theme::INK,
            Align::Max,
        );
        let rail = egui::Rect::from_min_max(
            egui::pos2(label_rect.left(), rect.bottom() - 9.0),
            egui::pos2(label_rect.right(), rect.bottom() - 6.0),
        );
        ui.painter().rect_filled(rail, 1, theme::HAIRLINE);
        if max_bytes > 0 && !row.stale_counts {
            let fraction = (row.base_bytes as f64 / max_bytes as f64).clamp(0.0, 1.0) as f32;
            ui.painter().rect_filled(
                egui::Rect::from_min_size(
                    rail.min,
                    egui::vec2(rail.width() * fraction, rail.height()),
                ),
                1,
                theme::ACCENT,
            );
        }
    }
    if response.hovered() || response.has_focus() {
        // Captured by the owning state through the UI context below.
        ui.ctx()
            .data_mut(|data| data.insert_temp(egui::Id::new("facet-options-hovered"), true));
    }
    if response.clicked() {
        actions.push(Action::Toggle(field, row.value.clone()));
    }
    response.on_hover_text(if row.stale_counts {
        format!("{}\n当前快照暂未提供该项统计", row.label)
    } else {
        format!(
            "{}\n基准 {} 字节 · 符合其他条件 {} 帧",
            row.label,
            grouped(row.base_bytes),
            grouped(row.matching_frames)
        )
    });
}

fn grouped(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(
        ctx: &egui::Context,
        state: &mut State,
        model: &Model,
        events: Vec<egui::Event>,
    ) -> (egui::FullOutput, Vec<Action>) {
        let mut actions = Vec::new();
        let output = ctx.run(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(900.0, 800.0),
                )),
                events,
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| actions = show(ui, state, model));
            },
        );
        (output, actions)
    }

    fn text_position(output: &egui::FullOutput, expected: &str) -> egui::Pos2 {
        output
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == expected => {
                    Some(text.galley.rect.translate(text.pos.to_vec2()).center())
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing {expected}"))
    }

    fn text_rect(output: &egui::FullOutput, expected: &str) -> egui::Rect {
        output
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == expected => {
                    Some(text.galley.rect.translate(text.pos.to_vec2()))
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing {expected}"))
    }

    #[test]
    fn category_indicators_follow_applied_fields_even_without_rows() {
        let ctx = egui::Context::default();
        theme::install_numeric_font(&ctx);
        let mut state = State::default();
        let mut model = Model::default();
        model.active_fields.insert(Field::SourceMac);
        assert!(has_any(&model, &page_fields(Page::Endpoints)));
        assert!(has_any(&model, &[Field::SourceMac, Field::DestinationMac]));
        assert!(!has_any(
            &model,
            &[Field::SourceAddress, Field::DestinationAddress]
        ));
        assert!(!has_any(&model, &page_fields(Page::Protocol)));
        let (output, _) = frame(&ctx, &mut state, &model, vec![]);
        assert!(output.shapes.iter().any(|shape| {
            matches!(&shape.shape, egui::Shape::Circle(circle) if circle.fill == theme::ACCENT)
        }));
    }

    #[test]
    fn narrow_conditions_header_wraps_controls_without_overlap_or_overflow() {
        let ctx = egui::Context::default();
        theme::install_numeric_font(&ctx);
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(210.0, 300.0));
        let output = ctx.run(
            egui::RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    conditions_header(ui, false, false, &mut Vec::new());
                });
            },
        );
        let title = text_rect(&output, "当前条件");
        let add = text_rect(&output, "添加为轨道");
        let clear = text_rect(&output, "清除条件");
        let actions_top = add.top().min(clear.top());
        assert!(!title.intersects(add));
        assert!(!title.intersects(clear));
        assert!((0.0..50.0).contains(&(actions_top - title.bottom())));
        assert!(screen.contains(add.min) && screen.contains(add.max));
        assert!(screen.contains(clear.min) && screen.contains(clear.max));
    }

    #[test]
    fn keyboard_focus_keeps_row_interaction_locked() {
        let ctx = egui::Context::default();
        theme::install_numeric_font(&ctx);
        let mut state = State::default();
        let mut model = Model::default();
        model.fields.insert(
            Field::SourceAddress,
            vec![OptionRow {
                value: "source".into(),
                label: "192.0.2.1".into(),
                base_bytes: 200,
                matching_frames: 5,
                selected: false,
                stale_counts: false,
            }],
        );
        let tab = |pressed| egui::Event::Key {
            key: egui::Key::Tab,
            physical_key: Some(egui::Key::Tab),
            pressed,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        };
        for _ in 0..40 {
            frame(&ctx, &mut state, &model, vec![tab(true)]);
            frame(&ctx, &mut state, &model, vec![tab(false)]);
            if state.interacting_options {
                break;
            }
        }
        assert!(state.interacting_options);
    }

    #[test]
    fn fixed_track_filter_uses_scope_label_when_temporary_filters_are_empty() {
        let ctx = egui::Context::default();
        theme::install_numeric_font(&ctx);
        let mut state = State::default();
        let filter = crate::source::packet_filter::PacketFilterSet::new(
            crate::source::packet_filter::FilterMode::All,
            vec![crate::source::packet_filter::FilterCondition {
                relation: crate::source::packet_filter::FilterRelation::Is,
                predicate: crate::source::packet_filter::FilterPredicate::Protocol("tcp".into()),
            }],
        )
        .unwrap();
        let model = Model {
            track_filter: Some(filter),
            ..Default::default()
        };
        let (output, _) = frame(&ctx, &mut state, &model, vec![]);
        text_position(&output, "轨道范围");
    }

    #[test]
    fn pending_preserves_snapshot_rows_and_summary_geometry() {
        let ctx = egui::Context::default();
        theme::install_numeric_font(&ctx);
        let mut state = State::default();
        let mut model = Model {
            matching_frames: 9,
            pending: true,
            has_snapshot: true,
            ..Default::default()
        };
        model.fields.insert(
            Field::SourceAddress,
            vec![OptionRow {
                value: "source".into(),
                label: "192.0.2.1".into(),
                base_bytes: 200,
                matching_frames: 9,
                selected: true,
                stale_counts: false,
            }],
        );
        let (output, _) = frame(&ctx, &mut state, &model, vec![]);
        let option = text_rect(&output, "192.0.2.1");
        let stale_count = text_rect(&output, "9 帧匹配");
        text_position(&output, "更新中");
        let pending_conditions = text_rect(&output, "当前条件");
        assert!(model.fields[&Field::SourceAddress][0].selected);
        model.pending = false;
        let (output, _) = frame(&ctx, &mut state, &model, vec![]);
        assert_eq!(text_rect(&output, "192.0.2.1").min, option.min);
        assert_eq!(text_rect(&output, "9 帧匹配").min, stale_count.min);
        assert_eq!(text_rect(&output, "当前条件").min, pending_conditions.min);
        text_position(&output, "9 帧匹配");
    }

    #[test]
    fn initial_pending_has_compact_status_in_the_count_row() {
        let ctx = egui::Context::default();
        theme::install_numeric_font(&ctx);
        let mut state = State::default();
        let model = Model {
            pending: true,
            ..Default::default()
        };
        let (output, _) = frame(&ctx, &mut state, &model, vec![]);
        let status = text_rect(&output, "正在计算…");
        let conditions = text_rect(&output, "当前条件");
        assert!(status.center().y > conditions.center().y);
        let finished = Model {
            has_snapshot: true,
            ..Default::default()
        };
        let (output, _) = frame(&ctx, &mut state, &finished, vec![]);
        assert_eq!(status.min, text_rect(&output, "0 帧匹配").min);
        assert!(!output.shapes.iter().any(|shape| matches!(
            &shape.shape, egui::Shape::Text(text) if text.galley.text() == "请调整筛选条件或时间范围"
        )));
    }

    #[test]
    fn caveat_marker_and_zero_result_help_keep_summary_geometry_stable() {
        let ctx = egui::Context::default();
        theme::install_numeric_font(&ctx);
        let mut state = State::default();
        let mut model = Model {
            has_snapshot: true,
            partial: true,
            missing_lengths: 1,
            ..Default::default()
        };
        let (fresh, _) = frame(&ctx, &mut state, &model, vec![]);
        let count = text_rect(&fresh, "0 帧匹配");
        let marker = text_rect(&fresh, "部分");
        let conditions = text_rect(&fresh, "当前条件");
        assert!(count.top() <= marker.center().y && marker.center().y <= count.bottom());
        assert!(marker.left() >= count.right());
        assert!(!fresh.shapes.iter().any(|shape| matches!(
            &shape.shape, egui::Shape::Text(text) if text.galley.text() == "请调整筛选条件或时间范围"
        )));

        model.pending = true;
        let (pending, _) = frame(&ctx, &mut state, &model, vec![]);
        assert_eq!(text_rect(&pending, "0 帧匹配").min, count.min);
        assert_eq!(text_rect(&pending, "部分").min, marker.min);
        assert_eq!(text_rect(&pending, "当前条件").min, conditions.min);
        assert!(!pending.shapes.iter().any(|shape| matches!(
            &shape.shape, egui::Shape::Text(text) if text.galley.text() == "请调整筛选条件或时间范围"
        )));
    }

    #[test]
    fn condition_actions_follow_current_selections_even_while_pending() {
        let ctx = egui::Context::default();
        theme::install_numeric_font(&ctx);
        let mut state = State::default();
        let mut model = Model {
            pending: true,
            ..Default::default()
        };
        fn click(
            ctx: &egui::Context,
            state: &mut State,
            model: &Model,
            label: &str,
        ) -> Vec<Action> {
            let (output, _) = frame(ctx, state, model, vec![]);
            let pos = text_position(&output, label);
            let pointer = |pressed| egui::Event::PointerButton {
                pos,
                pressed,
                button: egui::PointerButton::Primary,
                modifiers: egui::Modifiers::NONE,
            };
            frame(
                ctx,
                state,
                model,
                vec![egui::Event::PointerMoved(pos), pointer(true)],
            );
            frame(ctx, state, model, vec![pointer(false)]).1
        }
        assert!(!click(&ctx, &mut state, &model, "清除条件").contains(&Action::ClearFacets));
        assert!(!click(&ctx, &mut state, &model, "添加为轨道").contains(&Action::AddTrack));
        model.advanced = Some("内容包含 dns".into());
        assert!(!click(&ctx, &mut state, &model, "清除条件").contains(&Action::ClearFacets));
        assert!(click(&ctx, &mut state, &model, "添加为轨道").contains(&Action::AddTrack));
        model.advanced = None;
        model.fields.insert(
            Field::SourceAddress,
            vec![OptionRow {
                value: "ip".into(),
                label: "192.0.2.1".into(),
                base_bytes: 1,
                matching_frames: 0,
                selected: true,
                stale_counts: false,
            }],
        );
        assert!(click(&ctx, &mut state, &model, "清除条件").contains(&Action::ClearFacets));
        assert!(click(&ctx, &mut state, &model, "添加为轨道").contains(&Action::AddTrack));
    }
}
