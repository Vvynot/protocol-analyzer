//! macOS-only presentation of an eframe-owned, initially hidden detail viewport.
//! The host owns viewport creation and content. All calls here must be on the
//! AppKit main thread. The temporary title is a lookup token, never displayed.
use objc2::{rc::Retained, MainThreadMarker};
use objc2_app_kit::{NSApplication, NSView, NSWindow, NSWindowOrderingMode, NSWorkspace};
use objc2_foundation::{NSRect, NSString};
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

const GAP: f64 = 8.0;
const OPEN_TIME: Duration = Duration::from_millis(210);
const CLOSE_TIME: Duration = Duration::from_millis(150);
static NEXT: AtomicU64 = AtomicU64::new(0);

/// The caller must keep the hidden child viewport alive until `Closed`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DrawerStatus {
    Waiting,
    Animating,
    Open,
    Closed,
    Fallback(String),
    Unavailable(String),
}
struct Native {
    parent: Retained<NSWindow>,
    child: Retained<NSWindow>,
    start: NSRect,
    target: NSRect,
    fallback: Option<String>,
    parent_frame: NSRect,
    attached: bool,
}
struct Transition {
    start_time: Instant,
    from: f64,
    target: f64,
    duration: Duration,
}

pub struct NativeDrawer {
    title: String,
    native: Option<Native>,
    progress: f64,
    transition: Option<Transition>,
    prepared_at: Option<Instant>,
    search_since: Option<Instant>,
    last_trace: Option<Instant>,
}
impl NativeDrawer {
    pub fn new() -> Self {
        Self {
            title: format!(
                "pa-detail-hidden-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ),
            native: None,
            progress: 0.0,
            transition: None,
            prepared_at: None,
            search_since: None,
            last_trace: None,
        }
    }
    /// Close immediately when the main window exits; call from the AppKit main thread.
    pub fn shutdown(&mut self) -> Result<(), String> {
        if MainThreadMarker::new().is_none() {
            return Err("AppKit requires the main thread".into());
        }
        if let Some(native) = self.native.take() {
            trace(&native, "shutdown");
            if native.attached {
                native.parent.removeChildWindow(&native.child);
            }
            native.child.orderOut(None);
        }
        self.progress = 0.0;
        self.transition = None;
        self.prepared_at = None;
        self.search_since = None;
        self.last_trace = None;
        Ok(())
    }
    /// Use only as the initially hidden viewport's title and keep the builder
    /// unchanged while it exists. Never show this title to the user.
    pub fn creation_title(&self) -> &str {
        &self.title
    }
    /// Call once per parent frame, and keep the child viewport alive while
    /// opening/closing. `content_ready` must come from the child's UI callback.
    /// Request another frame while Waiting or Animating. Returns Closed only
    /// after detaching and ordering out the child.
    pub fn update(
        &mut self,
        frame: &eframe::Frame,
        open: bool,
        content_ready: bool,
    ) -> DrawerStatus {
        let Some(mtm) = MainThreadMarker::new() else {
            return DrawerStatus::Unavailable("AppKit requires the main thread".into());
        };
        if self.native.is_none() {
            if !open {
                self.search_since = None;
                return DrawerStatus::Closed;
            }
            let search_since = *self.search_since.get_or_insert_with(Instant::now);
            if search_since.elapsed() > Duration::from_secs(2) {
                self.search_since = None;
                return DrawerStatus::Unavailable(
                    "Hidden detail viewport was not created in time".into(),
                );
            }
            match self.prepare(frame, mtm) {
                Ok(Some(native)) => {
                    self.native = Some(native);
                    self.search_since = None;
                    self.prepared_at = Some(Instant::now());
                }
                Ok(None) => return DrawerStatus::Waiting,
                Err(e) => return DrawerStatus::Unavailable(e),
            }
        }
        let native = self.native.as_mut().unwrap();
        // A hidden viewport can render once we order it behind the parent at
        // alpha=0. Do not expose it until the child callback has run and at
        // least one parent frame elapsed; this is not a GPU presentation fence.
        if open
            && (!content_ready
                || self
                    .prepared_at
                    .is_some_and(|t| t.elapsed() < Duration::from_millis(16)))
        {
            if self
                .prepared_at
                .is_some_and(|t| t.elapsed() > Duration::from_secs(2))
            {
                if native.attached {
                    native.parent.removeChildWindow(&native.child);
                }
                native.child.orderOut(None);
                self.native = None;
                self.prepared_at = None;
                return DrawerStatus::Unavailable("Detail viewport did not render in time".into());
            }
            return DrawerStatus::Waiting;
        }
        let parent_frame = native.parent.frame();
        let old_parent_frame = native.parent_frame;
        let anchor_dx = (parent_frame.origin.x + parent_frame.size.width)
            - (old_parent_frame.origin.x + old_parent_frame.size.width);
        let anchor_dy = (parent_frame.origin.y + parent_frame.size.height)
            - (old_parent_frame.origin.y + old_parent_frame.size.height);
        native.parent_frame = parent_frame;
        if native.attached {
            native.start.origin.x += anchor_dx;
            native.target.origin.x += anchor_dx;
            native.start.origin.y += anchor_dy;
            native.target.origin.y += anchor_dy;
            if let Some(screen) = native.parent.screen() {
                let bounds = screen.visibleFrame();
                if !fits(native.target, bounds) {
                    native.parent.removeChildWindow(&native.child);
                    native.attached = false;
                    native.target = fallback_rect(parent_frame, native.child.frame(), bounds);
                    native.start = native.target;
                    native.fallback =
                        Some("Insufficient visible space at right of main window".into());
                    self.transition = None;
                    native.child.setFrame_display(native.target, true);
                    trace(native, "detach_no_space");
                }
            }
            // AppKit already translates an attached child when the parent moves.
            // Only an actual resize needs a one-time correction after settling.
            if native.attached && self.transition.is_none() && self.progress >= 1.0 {
                let resize_dx = parent_frame.size.width - old_parent_frame.size.width;
                let resize_dy = parent_frame.size.height - old_parent_frame.size.height;
                if resize_dx != 0.0 || resize_dy != 0.0 {
                    let mut actual = native.child.frame();
                    actual.origin.x += resize_dx;
                    actual.origin.y += resize_dy;
                    native.child.setFrame_display(actual, true);
                    trace(native, "parent_resize");
                }
            }
        }
        let reduce_motion = NSWorkspace::sharedWorkspace().accessibilityDisplayShouldReduceMotion();
        let desired = if open { 1.0 } else { 0.0 };
        let now = Instant::now();
        if self.transition.as_ref().is_none_or(|t| t.target != desired)
            && (self.progress - desired).abs() > f64::EPSILON
        {
            let base = if open { OPEN_TIME } else { CLOSE_TIME };
            if !open && native.attached && self.progress >= 1.0 {
                native.target = native.child.frame();
                native.start = native.target;
                native.start.origin.x =
                    parent_frame.origin.x + parent_frame.size.width - native.target.size.width;
            }
            self.last_trace = None;
            trace(native, if open { "opening" } else { "closing" });
            self.transition = Some(Transition {
                start_time: now,
                from: self.progress,
                target: desired,
                duration: base.mul_f64((self.progress - desired).abs()),
            });
        }
        let previous_progress = self.progress;
        if reduce_motion || native.fallback.is_some() {
            self.progress = desired;
            self.transition = None;
        } else if let Some(t) = &self.transition {
            let fraction = (now.duration_since(t.start_time).as_secs_f64()
                / t.duration.as_secs_f64())
            .clamp(0.0, 1.0);
            let eased = 1.0 - (1.0 - fraction).powi(3);
            self.progress = t.from + (t.target - t.from) * eased;
            if fraction >= 1.0 {
                self.transition = None;
            }
        }
        if self.progress != previous_progress {
            // Detached fallback is deliberately draggable: do not restore its frame.
            if native.attached {
                let mut rect = native.target;
                rect.origin.x = native.start.origin.x
                    + (native.target.origin.x - native.start.origin.x) * self.progress;
                native.child.setFrame_display(rect, true);
            }
            native.child.setAlphaValue(self.progress);
            if self.transition.is_some()
                && self
                    .last_trace
                    .is_none_or(|t| t.elapsed() >= Duration::from_millis(50))
            {
                trace(native, "frame");
                self.last_trace = Some(now);
            }
            if self.transition.is_none() {
                trace(native, if open { "open" } else { "closed" });
            }
        }
        if !open && self.progress <= 0.0 {
            if native.attached {
                native.parent.removeChildWindow(&native.child);
            }
            native.child.orderOut(None);
            self.native = None;
            self.transition = None;
            self.prepared_at = None;
            return DrawerStatus::Closed;
        }
        if let Some(reason) = &native.fallback {
            return DrawerStatus::Fallback(reason.clone());
        }
        if self.transition.is_some() {
            DrawerStatus::Animating
        } else {
            DrawerStatus::Open
        }
    }
    fn prepare(
        &self,
        frame: &eframe::Frame,
        mtm: MainThreadMarker,
    ) -> Result<Option<Native>, String> {
        let handle = frame
            .window_handle()
            .map_err(|e| format!("Main window handle unavailable: {e}"))?;
        let RawWindowHandle::AppKit(raw) = handle.as_raw() else {
            return Err("Main window is not an AppKit window".into());
        };
        // SAFETY: eframe owns this NSView for the duration of the borrowed
        // window handle; this method runs on the AppKit main thread.
        let view = unsafe { raw.ns_view.cast::<NSView>().as_ref() };
        let parent = view.window().ok_or("Main NSWindow is not available")?;
        let app = NSApplication::sharedApplication(mtm);
        let windows = app.windows();
        let matches: Vec<_> = windows
            .iter()
            .filter(|w| w.title().to_string() == self.title)
            .collect();
        if matches.is_empty() {
            return Ok(None);
        }
        if matches.len() != 1 {
            return Err("Temporary viewport title is not unique".into());
        }
        let child = matches.into_iter().next().expect("one match");
        if child.isVisible() || child.windowNumber() == parent.windowNumber() {
            return Err("Child viewport was not hidden or equals parent".into());
        }
        let parent_frame = parent.frame();
        let child_frame = child.frame();
        let mut target = child_frame;
        target.origin.x = parent_frame.origin.x + parent_frame.size.width + GAP;
        target.origin.y =
            parent_frame.origin.y + parent_frame.size.height - child_frame.size.height;
        let mut start = target;
        start.origin.x = parent_frame.origin.x + parent_frame.size.width - child_frame.size.width;
        let screen = parent
            .screen()
            .ok_or("Cannot determine main window screen")?;
        let bounds = screen.visibleFrame();
        let fallback = if !fits(target, bounds) {
            target = fallback_rect(parent_frame, child_frame, bounds);
            start = target;
            Some("Insufficient visible space at right of main window".into())
        } else {
            None
        };
        // SAFETY: both windows belong to this process, are distinct, and no
        // pre-existing parent relationship is allowed.
        if child.parentWindow().is_some() {
            return Err("Detail window already has a parent".into());
        }
        child.setTitle(&NSString::from_str("详情"));
        child.setHasShadow(true);
        child.setAlphaValue(0.0);
        child.setFrame_display(start, true);
        let attached = fallback.is_none();
        if attached {
            unsafe {
                parent.addChildWindow_ordered(&child, NSWindowOrderingMode::Below);
            }
        }
        child.orderWindow_relativeTo(NSWindowOrderingMode::Below, parent.windowNumber());
        let native = Native {
            parent,
            child,
            start,
            target,
            fallback,
            parent_frame,
            attached,
        };
        trace(
            &native,
            if native.attached {
                "prepared"
            } else {
                "prepared_fallback"
            },
        );
        Ok(Some(native))
    }
}

impl Drop for NativeDrawer {
    fn drop(&mut self) {
        if MainThreadMarker::new().is_some() {
            let _ = self.shutdown();
        }
    }
}

fn fits(r: NSRect, bounds: NSRect) -> bool {
    r.origin.x >= bounds.origin.x
        && r.origin.y >= bounds.origin.y
        && r.origin.x + r.size.width <= bounds.origin.x + bounds.size.width
        && r.origin.y + r.size.height <= bounds.origin.y + bounds.size.height
}
fn fallback_rect(parent: NSRect, mut child: NSRect, bounds: NSRect) -> NSRect {
    child.size.width = child.size.width.min(bounds.size.width);
    child.size.height = child.size.height.min(bounds.size.height);
    let right = parent.origin.x + parent.size.width + GAP;
    let left = parent.origin.x - GAP - child.size.width;
    child.origin.x = if right + child.size.width <= bounds.origin.x + bounds.size.width {
        right
    } else if left >= bounds.origin.x {
        left
    } else {
        right.clamp(
            bounds.origin.x,
            bounds.origin.x + bounds.size.width - child.size.width,
        )
    };
    child.origin.y = (parent.origin.y + parent.size.height - child.size.height).clamp(
        bounds.origin.y,
        bounds.origin.y + bounds.size.height - child.size.height,
    );
    child
}
fn trace(native: &Native, phase: &str) {
    use std::sync::OnceLock;
    static ENABLED: OnceLock<bool> = OnceLock::new();
    if !*ENABLED.get_or_init(|| std::env::var_os("PA_DRAWER_TRACE").is_some()) {
        return;
    }
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |t| t.as_millis());
    let p = native.parent.frame();
    let c = native.child.frame();
    eprintln!("drawer t_ms={ts} phase={phase} parent=({:.1},{:.1},{:.1},{:.1}) child=({:.1},{:.1},{:.1},{:.1}) alpha={:.3} parent_key={} child_key={} attached={}", p.origin.x, p.origin.y, p.size.width, p.size.height, c.origin.x, c.origin.y, c.size.width, c.size.height, native.child.alphaValue(), native.parent.isKeyWindow(), native.child.isKeyWindow(), native.attached);
}

#[cfg(test)]
mod tests {
    use super::*;
    use objc2_foundation::{NSPoint, NSSize};
    fn rect(x: f64, y: f64, w: f64, h: f64) -> NSRect {
        NSRect::new(NSPoint::new(x, y), NSSize::new(w, h))
    }
    #[test]
    fn fallback_prefers_outside_then_limits_overlap_to_right() {
        let screen = rect(0.0, 0.0, 1200.0, 800.0);
        let child = rect(0.0, 0.0, 250.0, 400.0);
        let left = fallback_rect(rect(850.0, 100.0, 300.0, 600.0), child, screen);
        assert_eq!(left.origin.x, 592.0);
        assert!(fits(left, screen));
        let overlap = fallback_rect(rect(20.0, 100.0, 1160.0, 600.0), child, screen);
        assert_eq!(overlap.origin.x, 950.0);
        assert!(fits(overlap, screen));
        let large = fallback_rect(
            rect(0.0, 0.0, 1200.0, 800.0),
            rect(0.0, 0.0, 1600.0, 1200.0),
            screen,
        );
        assert!(fits(large, screen));
    }
}
