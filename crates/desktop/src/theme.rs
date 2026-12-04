//! Shared desktop palette and numeric typography.
use eframe::egui::{self, Color32, FontFamily, FontId, Stroke};

pub(crate) const PAPER: Color32 = Color32::from_rgb(250, 251, 253);
pub(crate) const PANEL: Color32 = Color32::from_rgb(240, 243, 246);
pub(crate) const CANVAS: Color32 = Color32::WHITE;
pub(crate) const INK: Color32 = Color32::from_rgb(32, 48, 63);
pub(crate) const MUTED: Color32 = Color32::from_rgb(80, 97, 114);
pub(crate) const HAIRLINE: Color32 = Color32::from_rgb(215, 223, 230);
pub(crate) const ROLL_OVER: Color32 = Color32::from_rgb(237, 241, 245);
pub(crate) const SELECTION: Color32 = Color32::from_rgb(227, 238, 249);
pub(crate) const BYTE_SELECTION: Color32 = Color32::from_rgb(204, 229, 238);
pub(crate) const ACCENT: Color32 = Color32::from_rgb(39, 100, 157);
pub(crate) const ERROR: Color32 = Color32::from_rgb(160, 48, 52);
pub(crate) const ERROR_SURFACE: Color32 = Color32::from_rgb(254, 239, 235);
pub(crate) const ALERT: Color32 = Color32::from_rgb(127, 79, 16);
pub(crate) const ACTIVE: Color32 = Color32::from_rgb(19, 105, 75);

pub(crate) const TOOLBAR: Color32 = Color32::from_rgb(242, 244, 246);
pub(crate) const CONTROL_HEIGHT: f32 = 28.0;
pub(crate) const CONTROL_TEXT_SIZE: f32 = 14.0;
pub(crate) const CAPTION_TEXT_SIZE: f32 = 13.0;
pub(crate) const SECTION_TITLE_SIZE: f32 = 16.0;

pub(crate) fn control_row(ui: &mut egui::Ui) {
    ui.spacing_mut().interact_size.y = CONTROL_HEIGHT;
}

pub(crate) fn control_button(label: impl Into<egui::WidgetText>) -> egui::Button<'static> {
    egui::Button::new(label).min_size(egui::vec2(0.0, CONTROL_HEIGHT))
}

pub(crate) fn prominent_action(
    ui: &mut egui::Ui,
    label: impl Into<String>,
    enabled: bool,
    color: Color32,
) -> egui::Response {
    let response = ui
        .scope(|ui| {
            let widgets = &mut ui.visuals_mut().widgets;
            widgets.inactive.weak_bg_fill = color;
            widgets.hovered.weak_bg_fill = color.lerp_to_gamma(Color32::BLACK, 0.10);
            widgets.active.weak_bg_fill = color.lerp_to_gamma(Color32::BLACK, 0.20);
            ui.add_enabled(
                enabled,
                control_button(egui::RichText::new(label.into()).color(Color32::WHITE))
                    .stroke(Stroke::NONE),
            )
        })
        .inner;
    if response.has_focus() {
        ui.painter().rect_stroke(
            response.rect.shrink(2.0),
            3,
            Stroke::new(1.0_f32, Color32::WHITE),
            egui::StrokeKind::Inside,
        );
    }
    response
}

pub(crate) fn setting_row(ui: &mut egui::Ui, name: &str, controls: impl FnOnce(&mut egui::Ui)) {
    if ui.available_width() < 350.0 {
        ui.label(name);
        controls(ui);
    } else {
        ui.horizontal_top(|ui| {
            ui.allocate_ui_with_layout(
                egui::Vec2::new(112.0, CONTROL_HEIGHT),
                egui::Layout::left_to_right(egui::Align::Center),
                |ui| {
                    ui.set_min_width(112.0);
                    ui.label(name);
                },
            );
            ui.vertical(controls);
        });
    }
}

pub(crate) fn section_title(ui: &mut egui::Ui, label: &str) -> egui::Response {
    ui.label(
        egui::RichText::new(label)
            .size(SECTION_TITLE_SIZE)
            .strong()
            .color(INK),
    )
}

pub(crate) fn caption(ui: &mut egui::Ui, label: &str) -> egui::Response {
    ui.label(
        egui::RichText::new(label)
            .size(CAPTION_TEXT_SIZE)
            .color(MUTED),
    )
}

pub(crate) fn control_width(ui: &egui::Ui, label: &str) -> f32 {
    let font = egui::TextStyle::Button.resolve(ui.style());
    let text_width = ui.fonts(|fonts| fonts.layout_no_wrap(label.to_owned(), font, INK).size().x);
    text_width.ceil() + ui.spacing().button_padding.x * 2.0
}

pub(crate) fn header_action(ui: &mut egui::Ui, label: &str, selected: bool) -> egui::Response {
    let response = ui
        .scope(|ui| {
            let inactive = &mut ui.visuals_mut().widgets.inactive;
            inactive.weak_bg_fill = Color32::TRANSPARENT;
            inactive.bg_stroke = Stroke::NONE;
            ui.add(control_button(label).selected(selected).corner_radius(4))
        })
        .inner;
    if response.has_focus() {
        focus(ui.painter(), response.rect);
    }
    response
}

pub(crate) fn configure(style: &mut egui::Style) {
    style.spacing.item_spacing = egui::vec2(8.0, 4.0);
    style.spacing.button_padding = egui::vec2(8.0, 3.0);
    style.spacing.interact_size.y = CONTROL_HEIGHT;
    style.spacing.slider_width = 88.0;
    style.text_styles.insert(
        egui::TextStyle::Body,
        FontId::proportional(CONTROL_TEXT_SIZE),
    );
    style.text_styles.insert(
        egui::TextStyle::Button,
        FontId::proportional(CONTROL_TEXT_SIZE),
    );
    let visuals = &mut style.visuals;
    visuals.panel_fill = CANVAS;
    visuals.window_fill = CANVAS;
    visuals.window_highlight_topmost = false;
    visuals.window_shadow = egui::epaint::Shadow {
        offset: [0, 4],
        blur: 16,
        spread: 0,
        color: Color32::from_black_alpha(32),
    };
    visuals.window_stroke = Stroke::new(1.0_f32, HAIRLINE);
    visuals.extreme_bg_color = CANVAS;
    visuals.code_bg_color = PANEL;
    visuals.faint_bg_color = PANEL;
    visuals.hyperlink_color = ACCENT;
    visuals.warn_fg_color = ALERT;
    visuals.error_fg_color = ERROR;
    visuals.selection.bg_fill = SELECTION;
    visuals.selection.stroke = Stroke::new(1.0_f32, ACCENT);
    visuals.widgets.noninteractive.fg_stroke.color = INK;
    visuals.widgets.noninteractive.bg_stroke.color = HAIRLINE;
    for (widget, fill, border, foreground) in [
        (&mut visuals.widgets.inactive, PANEL, HAIRLINE, INK),
        (&mut visuals.widgets.hovered, ROLL_OVER, MUTED, INK),
        (&mut visuals.widgets.active, SELECTION, ACCENT, INK),
        (&mut visuals.widgets.open, SELECTION, ACCENT, ACCENT),
    ] {
        widget.bg_fill = fill;
        widget.weak_bg_fill = fill;
        widget.bg_stroke = Stroke::new(1.0_f32, border);
        widget.fg_stroke = Stroke::new(1.0_f32, foreground);
        widget.corner_radius = 4.into();
        widget.expansion = 0.0;
    }
}

pub(crate) fn focus(painter: &egui::Painter, rect: egui::Rect) {
    painter.rect_stroke(
        rect,
        4,
        Stroke::new(2.0_f32, ACCENT),
        egui::StrokeKind::Inside,
    );
}

const NUMERALS: &str = "source-serif-4";

fn numeric_family() -> FontFamily {
    FontFamily::Name(NUMERALS.into())
}

/// Register after the platform has requested its prose and CJK families.
pub(crate) fn install_numeric_font(ctx: &egui::Context) {
    use egui::epaint::text::{FontInsert, FontPriority, InsertFontFamily};

    ctx.add_font(FontInsert::new(
        NUMERALS,
        egui::FontData::from_static(include_bytes!(
            "../assets/source-serif-4/SourceSerif4-Regular.ttf"
        )),
        vec![InsertFontFamily {
            family: numeric_family(),
            priority: FontPriority::Highest,
        }],
    ));
}

pub(crate) fn numeric(size: f32) -> FontId {
    FontId::new(size, numeric_family())
}

/// Paint one line with an ellipsis and keep the original value available to callers.
pub(crate) fn line(
    painter: &egui::Painter,
    rect: egui::Rect,
    value: &str,
    font: FontId,
    color: Color32,
    align: egui::Align,
) {
    if rect.width() <= 0.0 {
        return;
    }
    let mut job = egui::text::LayoutJob::simple_singleline(value.to_owned(), font, color);
    job.wrap.max_width = rect.width();
    job.wrap.max_rows = 1;
    let galley = painter.layout_job(job);
    let x = match align {
        egui::Align::Min => rect.left(),
        egui::Align::Center => rect.center().x - galley.size().x * 0.5,
        egui::Align::Max => rect.right() - galley.size().x,
    };
    let p = egui::pos2(x, rect.center().y - galley.size().y * 0.5);
    painter.with_clip_rect(rect).galley(p, galley, color);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interface_zoom_respects_native_pixel_density() {
        let ctx = egui::Context::default();
        let mut input = egui::RawInput::default();
        input
            .viewports
            .get_mut(&egui::ViewportId::ROOT)
            .unwrap()
            .native_pixels_per_point = Some(2.0);
        ctx.set_zoom_factor(1.3);
        let _ = ctx.run(input, |_| {});
        assert!((ctx.zoom_factor() - 1.3).abs() < 0.001);
        assert!((ctx.pixels_per_point() - 2.6).abs() < 0.001);
    }
}
