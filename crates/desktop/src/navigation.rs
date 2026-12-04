//! Small shared time navigation math; input comes from egui events.
pub type Range = (f64, f64);
pub const MIN_SPAN: f64 = 0.001;
pub const MAX_SPAN: f64 = 300.0;

/// Preserve the span when leaving live follow, but do not show future time.
pub fn end_at_most(view: Range, end: f64) -> Range {
    if view.1 > end {
        let shift = view.1 - end;
        (view.0 - shift, end)
    } else {
        view
    }
}

pub fn clamp(view: Range, end: f64) -> Range {
    clamp_in(view, (0.0, end))
}

fn clamp_in(view: Range, (left, right): Range) -> Range {
    let extent = (right - left).max(MIN_SPAN);
    let span = (view.1 - view.0).clamp(MIN_SPAN, extent);
    let max_start = left + (extent - span);
    let start = view.0.clamp(left, max_start);
    // Preserve the exact bound rather than reconstructing it with arithmetic:
    // rounding can otherwise put the newest packet one ULP outside the view.
    let end = if view.0 >= max_start && right - left >= MIN_SPAN {
        right
    } else {
        start + span
    };
    (start, end)
}

pub fn zoom(view: Range, anchor: f64, factor: f64, bounds: Range) -> Range {
    if !factor.is_finite() || factor <= 0.0 {
        return view;
    }
    let fraction = ((anchor - view.0) / (view.1 - view.0)).clamp(0.0, 1.0);
    let extent = (bounds.1 - bounds.0).max(MIN_SPAN);
    let span = ((view.1 - view.0) * factor).clamp(MIN_SPAN, extent);
    let start = anchor - fraction * span;
    clamp_in((start, start + span), bounds)
}

pub fn pan_in(view: Range, delta: f64, bounds: Range) -> Range {
    if !delta.is_finite() {
        return view;
    }
    clamp_in((view.0 + delta, view.1 + delta), bounds)
}

/// Place the newest data at a stable point in the viewport. The small tail of
/// blank time keeps live arrivals from forcing continuous rightward motion.
pub fn latest(data_end: f64, span: f64, tail_fraction: f64) -> Range {
    let span = if span.is_finite() {
        span.max(MIN_SPAN)
    } else {
        MAX_SPAN
    };
    let tail = tail_fraction.clamp(0.0, 0.45);
    let right = data_end.max(0.0) + span * tail;
    // The timeline clips empty space before its first indexed timestamp
    // while keeping the nominal time-to-pixel mapping.
    (right - span, right)
}

pub fn focus(selection: Range, bounds: Range) -> Option<Range> {
    let (a, b) = (selection.0.min(selection.1), selection.0.max(selection.1));
    (b > a).then(|| clamp_in((a, b), bounds))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn leaving_follow_keeps_span_but_removes_future_tail() {
        assert_eq!(end_at_most(latest(40.0, 20.0, 0.2), 40.0), (20.0, 40.0));
        assert_eq!(end_at_most((-24.0, 6.0), 0.0), (-30.0, 0.0));
        assert_eq!(end_at_most((3.0, 8.0), 10.0), (3.0, 8.0));
    }
    #[test]
    fn right_clamp_keeps_the_exact_packet_timestamp() {
        let right = 29.976223055331122;
        let left = -47.09664278343243;
        let span = 72.70726233059047;
        let view = pan_in((left, left + span), 1000.0, (left, right));
        assert_eq!(view.1, right);
    }
    #[test]
    fn zoom_preserves_anchor_until_boundary() {
        let x = zoom((10.0, 30.0), 15.0, 0.5, (0.0, 100.0));
        assert_eq!(x, (12.5, 22.5));
        assert_eq!(zoom((0.0, 10.0), 2.5, 3.0, (0.0, 100.0)), (0.0, 30.0));
    }
    #[test]
    fn pinch_in_and_reverse_are_stable() {
        let original = (20.0, 60.0);
        let a = 27.0;
        let inward = zoom(original, a, 1.0 / 1.25, (0.0, 100.0));
        let back = zoom(inward, a, 1.25, (0.0, 100.0));
        assert!((back.0 - original.0).abs() < 1e-10 && (back.1 - original.1).abs() < 1e-10);
    }
    #[test]
    fn edge_anchored_zoom_reverses_without_crossing_bounds() {
        let inner = zoom((0.0, 10.0), 0.0, 0.5, (0.0, 100.0));
        assert_eq!(inner, (0.0, 5.0));
        assert_eq!(zoom(inner, 0.0, 2.0, (0.0, 100.0)), (0.0, 10.0));
        let edge = zoom((90.0, 100.0), 100.0, 0.5, (0.0, 100.0));
        assert_eq!(edge, (95.0, 100.0));
        assert_eq!(zoom(edge, 100.0, 2.0, (0.0, 100.0)), (90.0, 100.0));
    }
    #[test]
    fn pan_and_focus_keep_bounds() {
        assert_eq!(pan_in((10.0, 20.0), -100.0, (0.0, 100.0)), (0.0, 10.0));
        assert_eq!(pan_in((10.0, 20.0), 100.0, (0.0, 100.0)), (90.0, 100.0));
        assert_eq!(focus((25.0, 20.0), (0.0, 100.0)), Some((20.0, 25.0)));
        assert_eq!(focus((1.0, 1.0), (0.0, 100.0)), None);
    }
    #[test]
    fn latest_anchor_is_stable_from_the_first_packet() {
        for end in [0.0, 0.001, 0.5, 10.0, 23.999, 24.0, 30.0, 300.0] {
            let range = latest(end, 30.0, 0.20);
            assert!((range.1 - range.0 - 30.0).abs() < 1e-9);
            assert!(((end - range.0) / 30.0 - 0.8).abs() < 1e-9);
        }
        assert_eq!(latest(0.0, 30.0, 0.20), (-24.0, 6.0));
        assert_eq!(latest(24.0, 30.0, 0.20), (0.0, 30.0));
        assert_eq!(latest(4200.0, 3600.0, 0.20), (1320.0, 4920.0));
    }

    #[test]
    fn gesture_can_leave_follow_without_immediately_snapping_to_zero() {
        let view = latest(0.0, 30.0, 0.20);
        let zoomed = zoom(view, 0.0, 0.5, (view.0, 3.0));
        assert_eq!(zoomed, (-12.0, 3.0));
        assert_eq!(pan_in(zoomed, 2.0, (view.0, 10.0)), (-10.0, 5.0));
        assert_eq!(pan_in(zoomed, -50.0, (zoomed.0, 10.0)), zoomed);
    }
}
