//! Opt-in, process-local measurement harness. Normal launches do not use it.
use super::*;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const WARMUP: Duration = Duration::from_secs(3);
const STEADY: Duration = Duration::from_secs(20);
const OPEN_TIMEOUT: Duration = Duration::from_secs(180);
const READY_TIMEOUT: Duration = Duration::from_secs(120);
const EXPECTED_FRAMES: usize = 500_000;
const NO_CONTENT_ID: &str = "memory-probe-no-workspace-content";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode { Empty, Loaded, Displayed }
impl Mode {
    fn name(self) -> &'static str {
        match self { Self::Empty => "empty", Self::Loaded => "loaded", Self::Displayed => "displayed" }
    }
    fn drawing(self) -> &'static str {
        match self { Self::Empty | Self::Loaded => "blank-workspace", Self::Displayed => "timeline+packet-list" }
    }
}

pub(super) struct Probe {
    mode: Mode,
    fixture: PathBuf,
    started: Instant,
    loaded_at: Option<Instant>,
    ready_at: Option<Instant>,
    display_configured: bool,
    painted_frames: u32,
    failed: bool,
}

fn unix_ms() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |t| t.as_millis())
}

impl Probe {
    pub(super) fn from_env() -> Result<Option<Self>, String> {
        let Some(mode) = std::env::var_os("PROTOCOL_ANALYZER_PROBE_MEMORY_MODE") else { return Ok(None); };
        let mode = match mode.to_str() {
            Some("empty") => Mode::Empty,
            Some("loaded") => Mode::Loaded,
            Some("displayed") => Mode::Displayed,
            _ => return Err("invalid memory probe mode".into()),
        };
        let fixture = PathBuf::from(std::env::var_os("PROTOCOL_ANALYZER_PROBE_MEMORY_FIXTURE")
            .ok_or("memory probe fixture path is required")?);
        if !fixture.is_absolute() { return Err("memory probe fixture path must be absolute".into()); }
        if std::env::args_os().skip(1).next().is_some() { return Err("memory probe does not accept command-line input paths".into()); }
        for name in ["PROTOCOL_ANALYZER_PROBE_PPM", "PROTOCOL_ANALYZER_NATIVE_PROBE", "PROTOCOL_ANALYZER_PROBE_REMOTE", "PROTOCOL_ANALYZER_PROBE_DETAIL", "PROTOCOL_ANALYZER_PROBE_NARROW", "PROTOCOL_ANALYZER_PROBE_FIXTURE", "PROTOCOL_ANALYZER_PROBE_SCALE", "PROTOCOL_ANALYZER_PROBE_DENIED", "PROTOCOL_ANALYZER_PROBE_COMPARISON", "PROTOCOL_ANALYZER_PROBE_JOURNEY", "PROTOCOL_ANALYZER_PROBE_DRAWER", "PROTOCOL_ANALYZER_PROBE_SETTINGS"] {
            if std::env::var_os(name).is_some() { return Err(format!("memory probe cannot be combined with {name}")); }
        }
        Ok(Some(Self { mode, fixture, started: Instant::now(), loaded_at: None, ready_at: None,
            display_configured: false, painted_frames: 0, failed: false }))
    }
    pub(super) fn start(&mut self, app: &mut Analyzer, ctx: &egui::Context) {
        // Keep the same user preferences but do not persist changes during a probe.
        ctx.data_mut(|data| {
            let id = egui::Id::new("workbench-preferences");
            if let Some(mut state) = data.get_temp::<WorkbenchPreferenceState>(id) {
                state.writable = false;
                data.insert_temp(id, state);
            }
            data.insert_temp(egui::Id::new(NO_CONTENT_ID), self.mode != Mode::Displayed);
        });
        let metadata = protocol_analyzer_core::SourceMetadata { backend: "empty workbench".into(), interface: None, clock: None };
        match Session::new_live(metadata) {
            Ok(session) => app.load_source(session, "空工作台".into(), ViewedSource::Example("空工作台")),
            Err(error) => { self.fail(ctx, &format!("cannot create empty session: {error}")); return; }
        }
        eprintln!("MEMORY_PROBE_BEGIN mode={} unix_ms={}", self.mode.name(), unix_ms());
        if self.mode == Mode::Empty {
            self.loaded_at = Some(Instant::now());
            eprintln!("MEMORY_PROBE_LOADED mode=empty frames=0 elapsed_ms={} unix_ms={}", self.started.elapsed().as_millis(), unix_ms());
        } else {
            app.start_open(self.fixture.clone(), OpenKind::Capture, ctx);
        }
    }
    pub(super) fn before_update(&mut self, app: &mut Analyzer, ctx: &egui::Context) {
        if self.failed { return; }
        if self.mode == Mode::Displayed && self.loaded_at.is_some() && !self.display_configured {
            workbench_integration::set_packets(ctx, app.session_generation, true);
            ctx.data_mut(|data| data.insert_temp(egui::Id::new(("workbench-initial-page", app.session_generation)), true));
            self.display_configured = true;
        }
    }
    pub(super) fn after_update(&mut self, app: &Analyzer, ctx: &egui::Context) {
        if self.failed { return; }
        if self.started.elapsed() >= OPEN_TIMEOUT && self.loaded_at.is_none() {
            self.fail(ctx, "opening fixture timed out"); return;
        }
        if self.loaded_at.is_none() && app.open_rx.is_none() {
            if app.open_issue.is_some() || !matches!(&app.viewed_source, ViewedSource::File(path) if path == &self.fixture) {
                self.fail(ctx, "fixture opening failed or was superseded"); return;
            }
            if app.session.packets.len() != EXPECTED_FRAMES {
                self.fail(ctx, &format!("fixture frame count mismatch: expected {EXPECTED_FRAMES}, received {}", app.session.packets.len())); return;
            }
            self.loaded_at = Some(Instant::now());
            eprintln!("MEMORY_PROBE_LOADED mode={} frames={} elapsed_ms={} unix_ms={}", self.mode.name(), app.session.packets.len(), self.started.elapsed().as_millis(), unix_ms());
        }
        if let Some(loaded_at) = self.loaded_at {
            if self.ready_at.is_none() && loaded_at.elapsed() >= READY_TIMEOUT {
                self.fail(ctx, "workbench did not reach the requested drawing state"); return;
            }
            let expected = if self.mode == Mode::Empty { 0 } else { EXPECTED_FRAMES };
            if app.session.packets.len() != expected {
                self.fail(ctx, "workbench session changed during measurement"); return;
            }
            let viewport = ctx.input(|input| input.viewport().inner_rect);
            let display_ready = self.mode != Mode::Displayed || (self.display_configured
                && workbench_integration::packets(ctx, app.session_generation)
                && app.filtered_len() > 0
                && !app.packet_query_pending());
            if viewport.is_some_and(|rect| rect.is_positive()) && display_ready {
                self.painted_frames = self.painted_frames.saturating_add(1);
            }
            if self.ready_at.is_none() && loaded_at.elapsed() >= WARMUP && self.painted_frames >= 3 {
                let rect = viewport.expect("positive viewport checked");
                self.ready_at = Some(Instant::now());
                eprintln!("MEMORY_PROBE_READY mode={} frames={} drawing={} viewport_points={:.1}x{:.1} pixels_per_point={:.3} elapsed_ms={} steady_ms={} unix_ms={}",
                    self.mode.name(), app.session.packets.len(), self.mode.drawing(), rect.width(), rect.height(), ctx.pixels_per_point(),
                    self.started.elapsed().as_millis(), STEADY.as_millis(), unix_ms());
            }
        }
        if self.ready_at.is_some_and(|ready| ready.elapsed() >= STEADY) {
            eprintln!("MEMORY_PROBE_DONE mode={} elapsed_ms={} unix_ms={}", self.mode.name(), self.started.elapsed().as_millis(), unix_ms());
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        } else {
            request_paced_repaint(ctx, 100);
        }
    }
    fn fail(&mut self, ctx: &egui::Context, reason: &str) {
        self.failed = true;
        eprintln!("MEMORY_PROBE_ERROR mode={} reason={reason}", self.mode.name());
        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
    }
}

pub(super) fn suppress_workspace_content(ctx: &egui::Context) -> bool {
    ctx.data(|data| data.get_temp::<bool>(egui::Id::new(NO_CONTENT_ID))).unwrap_or(false)
}
