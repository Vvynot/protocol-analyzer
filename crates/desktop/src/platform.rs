//! Operating-system capture and typography adapter. The shared UI uses decoded sessions.
use eframe::egui;

/// Load a known system font without copying its whole file into the process heap.
/// The mmap is intentionally process-lifetime because egui stores FontData with a
/// `'static` byte slice. Callers pass only fixed OS font paths, never user paths.
#[cfg(target_os = "macos")]
fn system_font_data(path: &str) -> Option<egui::FontData> {
    use std::{fs::File, os::fd::AsRawFd};

    const MAX_SYSTEM_FONT_BYTES: u64 = 256 * 1024 * 1024;
    let file = File::open(path).ok()?;
    let metadata = file.metadata().ok()?;
    let length = usize::try_from(metadata.len()).ok()?;
    if !metadata.file_type().is_file() || length == 0 || metadata.len() > MAX_SYSTEM_FONT_BYTES {
        return None;
    }

    // SAFETY: the path is a fixed, read-only system font; the mapping is kept
    // alive until process exit, matching egui's required `'static` font bytes.
    // The file descriptor remains open through mmap and is then safely closed.
    let mapped = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            length,
            libc::PROT_READ,
            libc::MAP_PRIVATE,
            file.as_raw_fd(),
            0,
        )
    };
    if mapped == libc::MAP_FAILED {
        return None;
    }
    let bytes: &'static [u8] = unsafe { std::slice::from_raw_parts(mapped.cast::<u8>(), length) };
    Some(egui::FontData::from_static(bytes))
}

#[cfg(target_os = "macos")]
fn load_system_font(path: &str) -> Option<egui::FontData> {
    system_font_data(path).or_else(|| std::fs::read(path).ok().map(egui::FontData::from_owned))
}
#[cfg(target_os = "macos")]
#[path = "platform_pktap.rs"]
pub(super) mod pktap;

pub(super) fn configure_fonts(
    cc: &eframe::CreationContext<'_>,
    style: &mut egui::Style,
) -> egui::FontFamily {
    let mut heading_family = egui::FontFamily::Proportional;
    #[cfg(target_os = "macos")]
    {
        let mut fonts = egui::FontDefinitions::default();
        if let Some(mut data) = load_system_font("/System/Library/Fonts/Avenir Next.ttc") {
            data.index = 7; // AvenirNext-Regular
            fonts
                .font_data
                .insert("mac-sans".into(), std::sync::Arc::new(data));
            fonts
                .families
                .entry(egui::FontFamily::Proportional)
                .or_default()
                .insert(0, "mac-sans".into());
        }
        if let Some(mut data) = load_system_font("/System/Library/Fonts/Supplemental/Songti.ttc") {
            data.index = 6; // STSongti-SC-Regular (CoreText face index)
            fonts
                .font_data
                .insert("mac-serif-cjk".into(), std::sync::Arc::new(data));
        }
        if let Some(mut data) = load_system_font("/System/Library/Fonts/STHeiti Light.ttc") {
            data.index = 1; // STHeitiSC-Light
            fonts
                .font_data
                .insert("mac-cjk".into(), std::sync::Arc::new(data));
            for family in [egui::FontFamily::Proportional, egui::FontFamily::Monospace] {
                fonts
                    .families
                    .entry(family)
                    .or_default()
                    .push("mac-cjk".into());
            }
        }
        if let Some(data) = load_system_font("/System/Library/Fonts/Supplemental/Georgia.ttf") {
            fonts
                .font_data
                .insert("mac-serif".into(), std::sync::Arc::new(data));
            let mut fallback = vec!["mac-serif".into()];
            if fonts.font_data.contains_key("mac-serif-cjk") {
                fallback.push("mac-serif-cjk".into());
            }
            if let Some(default) = fonts.families.get(&egui::FontFamily::Proportional) {
                fallback.extend(
                    default
                        .iter()
                        .filter(|name| *name != "mac-serif" && *name != "mac-serif-cjk")
                        .cloned(),
                );
            }
            fonts
                .families
                .insert(egui::FontFamily::Proportional, fallback);
            heading_family = egui::FontFamily::Proportional;
            style.text_styles.insert(
                egui::TextStyle::Heading,
                egui::FontId::new(21.0, heading_family.clone()),
            );
        }
        cc.egui_ctx.set_fonts(fonts);
    }
    #[cfg(target_os = "linux")]
    {
        // Prefer installed serif faces for prose, while retaining CJK sans
        // fallbacks for systems without a CJK serif collection.
        let serif_candidates = [
            (
                "/usr/share/fonts/truetype/liberation/LiberationSerif-Regular.ttf",
                0,
            ),
            (
                "/usr/share/fonts/truetype/liberation2/LiberationSerif-Regular.ttf",
                0,
            ),
            ("/usr/share/fonts/truetype/dejavu/DejaVuSerif.ttf", 0),
            ("/usr/share/fonts/opentype/noto/NotoSerif-Regular.ttf", 0),
            ("/usr/share/fonts/truetype/noto/NotoSerif-Regular.ttf", 0),
        ];
        let cjk_serif_candidates = [
            ("/usr/share/fonts/opentype/noto/NotoSerifCJK-Regular.ttc", 2),
            (
                "/usr/share/fonts/opentype/noto/NotoSerifCJKsc-Regular.otf",
                0,
            ),
        ];
        let cjk_candidates = [
            ("/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc", 2),
            (
                "/usr/share/fonts/opentype/noto/NotoSansCJKsc-Regular.otf",
                0,
            ),
            ("/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc", 0),
            ("/usr/share/fonts/truetype/arphic/uming.ttc", 0),
        ];
        let serif = serif_candidates
            .iter()
            .find_map(|(path, index)| std::fs::read(path).ok().map(|bytes| (bytes, *index)));
        let cjk_serif = cjk_serif_candidates
            .iter()
            .find_map(|(path, index)| std::fs::read(path).ok().map(|bytes| (bytes, *index)));
        let cjk = cjk_candidates
            .iter()
            .find_map(|(path, index)| std::fs::read(path).ok().map(|bytes| (bytes, *index)));
        let has_serif = serif.is_some();
        if serif.is_some() || cjk_serif.is_some() || cjk.is_some() {
            let mut fonts = egui::FontDefinitions::default();
            let mut proportional = if has_serif {
                Vec::new()
            } else {
                fonts
                    .families
                    .get(&egui::FontFamily::Proportional)
                    .cloned()
                    .unwrap_or_default()
            };
            if let Some((bytes, index)) = serif {
                let mut data = egui::FontData::from_owned(bytes);
                data.index = index;
                fonts
                    .font_data
                    .insert("linux-serif".into(), std::sync::Arc::new(data));
                proportional.push("linux-serif".into());
            }
            if let Some((bytes, index)) = cjk_serif {
                let mut data = egui::FontData::from_owned(bytes);
                data.index = index;
                fonts
                    .font_data
                    .insert("linux-serif-cjk".into(), std::sync::Arc::new(data));
                proportional.push("linux-serif-cjk".into());
            }
            if let Some((bytes, index)) = cjk {
                let mut data = egui::FontData::from_owned(bytes);
                data.index = index;
                fonts
                    .font_data
                    .insert("linux-cjk".into(), std::sync::Arc::new(data));
                proportional.push("linux-cjk".into());
                fonts
                    .families
                    .entry(egui::FontFamily::Monospace)
                    .or_default()
                    .push("linux-cjk".into());
            }
            if let Some(default) = fonts.families.get(&egui::FontFamily::Proportional) {
                if has_serif {
                    proportional.extend(default.iter().cloned());
                }
            }
            fonts
                .families
                .insert(egui::FontFamily::Proportional, proportional);
            if has_serif {
                heading_family = egui::FontFamily::Proportional;
                style.text_styles.insert(
                    egui::TextStyle::Heading,
                    egui::FontId::new(21.0, heading_family.clone()),
                );
            }
            cc.egui_ctx.set_fonts(fonts);
        }
    }
    let _ = (cc, style);
    heading_family
}

/// Portable capabilities and events; no UI or session state crosses this boundary.
pub(super) struct CaptureController {
    pub interfaces: Vec<String>,
    pub interface: String,
    pub filter: String,
    pub permission_denied: bool,
    /// Include process attribution where the platform supports it.
    pub process_capture: bool,
    #[cfg(target_os = "macos")]
    live: Option<LiveRun>,
    #[cfg(target_os = "macos")]
    pktap: Option<pktap::Run>,
    #[cfg(target_os = "macos")]
    pktap_start_cancelled: bool,
}
impl Default for CaptureController {
    fn default() -> Self {
        Self {
            interfaces: Vec::new(),
            interface: String::new(),
            filter: String::new(),
            permission_denied: false,
            process_capture: cfg!(target_os = "macos"),
            #[cfg(target_os = "macos")]
            live: None,
            #[cfg(target_os = "macos")]
            pktap: None,
            #[cfg(target_os = "macos")]
            pktap_start_cancelled: false,
        }
    }
}
#[cfg(target_os = "macos")]
struct LiveRun {
    capture: protocol_analyzer_core::macos::MacCapture,
    count: usize,
    authorized: bool,
    stopping: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CapturePhase {
    Idle,
    Starting,
    Capturing,
    Stopping,
}
impl CapturePhase {
    pub fn active(self) -> bool {
        self != Self::Idle
    }
    pub fn button(self) -> &'static str {
        match self {
            Self::Idle => "开始采集",
            Self::Starting => "取消",
            Self::Capturing => "停止",
            Self::Stopping => "正在停止…",
        }
    }
    #[cfg(target_os = "macos")]
    pub(super) fn from_pktap(stopping: bool, ready: bool) -> Self {
        if stopping {
            Self::Stopping
        } else if ready {
            Self::Capturing
        } else {
            Self::Starting
        }
    }
}
pub(super) struct CaptureCapabilities {
    pub available: bool,
    pub active: bool,
}
pub(super) enum CaptureEvent {
    Batch {
        source: protocol_analyzer_core::SourceMetadata,
        observations: Vec<protocol_analyzer_core::Observation>,
    },
    Finished {
        reason: protocol_analyzer_core::StopReason,
        kernel_dropped: protocol_analyzer_core::Knowledge<u64>,
        queue_dropped: u64,
    },
    BatchWithEvidence {
        source: protocol_analyzer_core::SourceMetadata,
        frames: Vec<protocol_analyzer_core::ObservedFrame>,
    },
    FinishedRecording {
        reason: protocol_analyzer_core::StopReason,
        kernel_dropped: protocol_analyzer_core::Knowledge<u64>,
        queue_dropped: u64,
        recording: Result<Option<std::fs::File>, String>,
    },
    Status(String),
}

impl CaptureController {
    pub fn phase(&self) -> CapturePhase {
        #[cfg(target_os = "macos")]
        {
            use protocol_analyzer_core::macos::State;
            if let Some(run) = &self.pktap {
                return CapturePhase::from_pktap(run.stopping, run.ready());
            }
            if let Some(live) = &self.live {
                return if live.stopping {
                    CapturePhase::Stopping
                } else {
                    match live.capture.state() {
                        State::Starting => CapturePhase::Starting,
                        State::Running => CapturePhase::Capturing,
                        State::Stopping | State::Finished(_) => CapturePhase::Stopping,
                    }
                };
            }
        }
        CapturePhase::Idle
    }
    pub fn capabilities(&self) -> CaptureCapabilities {
        #[cfg(target_os = "macos")]
        {
            CaptureCapabilities {
                available: true,
                active: self.phase().active(),
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            CaptureCapabilities {
                available: false,
                active: false,
            }
        }
    }
    pub fn refresh(&mut self) -> Result<(), String> {
        #[cfg(target_os = "macos")]
        {
            self.interfaces =
                protocol_analyzer_core::macos::list_interfaces().map_err(|e| e.to_string())?;
            if !self.interfaces.contains(&self.interface) {
                self.interface = self.interfaces.first().cloned().unwrap_or_default();
            }
            Ok(())
        }
        #[cfg(not(target_os = "macos"))]
        {
            Err("此平台暂不支持实时采集".into())
        }
    }
    pub fn start(&mut self, authorized: bool) -> Result<String, String> {
        #[cfg(target_os = "macos")]
        {
            use protocol_analyzer_core::macos::{ErrorKind, MacCapture};
            if self.capabilities().active {
                return Err("采集正在进行".into());
            }
            if !authorized {
                self.permission_denied = false;
            }
            let result = if authorized {
                MacCapture::start_authorized(&self.interface, &self.filter)
            } else {
                MacCapture::start(&self.interface, &self.filter)
            };
            match result {
                Ok(capture) => {
                    self.live = Some(LiveRun {
                        capture,
                        count: 0,
                        authorized,
                        stopping: false,
                    });
                    Ok(if authorized {
                        "正在等待系统认证，可取消"
                    } else {
                        "正在启动采集"
                    }
                    .into())
                }
                Err(e) => {
                    self.permission_denied = authorized || e.kind == ErrorKind::PermissionDenied;
                    Err(format!(
                        "无法启动采集：{e}。可打开 PCAP 文件；不会自动申请管理员权限。"
                    ))
                }
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = authorized;
            Err("此平台暂不支持实时采集".into())
        }
    }
    pub fn start_pktap(&mut self) -> Result<String, String> {
        #[cfg(target_os = "macos")]
        {
            if self.capabilities().active {
                return Err("采集正在进行".into());
            }
            self.pktap_start_cancelled = false;
            self.pktap = Some(pktap::Run::start(
                &self.interface,
                &self.filter,
                &self.interfaces,
            )?);
            Ok("正在启动采集，可能需要系统授权".into())
        }
        #[cfg(not(target_os = "macos"))]
        {
            Err("此平台暂不支持按进程采集".into())
        }
    }
    /// Reserve the user-owned staging directory before invoking the capture
    /// backend or its authorization flow. Errors after reservation retain the
    /// directory and report its path; no alternate destination is selected.
    #[cfg(target_os = "macos")]
    pub fn start_managed(
        &mut self,
        config: &crate::recording_staging::RecordingStorageConfig,
    ) -> Result<(crate::recording_staging::ReservedCapture, String), String> {
        use crate::recording_staging::ManagedCaptureKind;
        let kind = if self.process_capture {
            ManagedCaptureKind::Pktap
        } else {
            ManagedCaptureKind::Bpf
        };
        let reserved = config
            .reserve(kind)
            .map_err(|e| format!("无法创建录制目录：{e}"))?;
        let result = if self.process_capture {
            self.start_pktap_managed(&reserved)
        } else {
            self.start(true)
        };
        match result {
            Ok(status) => Ok((reserved, status)),
            Err(error) => Err(format!(
                "{error}；未完成录制保留在 {}",
                reserved.directory.display()
            )),
        }
    }
    #[cfg(target_os = "macos")]
    pub fn start_pktap_managed(
        &mut self,
        reserved: &crate::recording_staging::ReservedCapture,
    ) -> Result<String, String> {
        if self.capabilities().active {
            return Err("采集正在进行".into());
        }
        self.pktap_start_cancelled = false;
        self.pktap = Some(pktap::Run::start_managed(
            &self.interface,
            &self.filter,
            &self.interfaces,
            reserved,
        )?);
        Ok("正在启动采集，可能需要系统授权".into())
    }
    pub fn stop(&mut self) {
        #[cfg(target_os = "macos")]
        {
            if let Some(live) = &mut self.live {
                live.stopping = true;
                live.capture.stop();
            }
            if let Some(run) = &mut self.pktap {
                self.pktap_start_cancelled = !run.ready();
                run.stop();
            }
        }
    }
    pub fn poll(&mut self) -> Vec<CaptureEvent> {
        #[cfg(target_os = "macos")]
        {
            use protocol_analyzer_core::macos::{ErrorKind, Outcome, State};
            use protocol_analyzer_core::{Knowledge, StopReason};
            let phase = self.phase();
            if let Some(run) = &mut self.pktap {
                let (frames, finished, dropped) = run.poll();
                let mut events = Vec::new();
                if !frames.is_empty() {
                    events.push(CaptureEvent::BatchWithEvidence {
                        source: run.source.clone(),
                        frames,
                    });
                }
                events.push(CaptureEvent::Status(format!(
                    "{} | {} 帧 | 队列丢弃 {} | 内核丢弃未知",
                    match phase {
                        CapturePhase::Stopping => "正在停止",
                        CapturePhase::Starting => "等待系统授权或采集启动",
                        CapturePhase::Capturing => "采集中",
                        CapturePhase::Idle => unreachable!(),
                    },
                    run.count,
                    dropped
                )));
                if let Some(result) = finished {
                    // The tee records before queue admission: UI queue drops do
                    // not remove packets from the complete original stream.
                    let recording = if result.is_ok() {
                        std::fs::File::open(&run.recording.path)
                            .map(Some)
                            .map_err(|error| format!("无法读取原始录制：{error}"))
                    } else {
                        Ok(None)
                    };
                    let reason = match result {
                        _ if self.pktap_start_cancelled => {
                            StopReason::Failed("已取消授权或采集启动".into())
                        }
                        Ok(()) if run.stopping => StopReason::UserStopped,
                        Ok(()) => StopReason::Completed,
                        Err(e) => StopReason::Failed(e),
                    };
                    events.push(CaptureEvent::FinishedRecording {
                        reason,
                        kernel_dropped: Knowledge::Unknown,
                        queue_dropped: dropped,
                        recording,
                    });
                    self.pktap = None;
                }
                return events;
            }
            let Some(live) = &mut self.live else {
                return Vec::new();
            };
            let mut events = Vec::new();
            let mut batch = live.capture.drain(4096);
            let state = live.capture.state();
            if matches!(state, State::Finished(_)) {
                batch.extend(live.capture.drain(usize::MAX));
            }
            live.count = live.count.saturating_add(batch.len());
            if !batch.is_empty() {
                events.push(CaptureEvent::Batch {
                    source: live.capture.source(),
                    observations: batch,
                });
            }
            let stats = live.capture.stats();
            let label = match phase {
                CapturePhase::Starting if live.authorized => "等待系统授权",
                CapturePhase::Starting => "正在启动",
                CapturePhase::Capturing => "采集中",
                CapturePhase::Stopping => "正在停止",
                CapturePhase::Idle => unreachable!(),
            };
            let mut detail = format!(
                "{label} | {} 帧 | 队列丢弃 {} | 内核丢弃 {}{}",
                live.count,
                stats.queue_dropped,
                stats
                    .kernel_dropped
                    .map_or("未知".into(), |n| n.to_string()),
                ""
            );
            if let State::Finished(outcome) = state {
                let denied = matches!(&outcome, Outcome::Failed(e) if e.kind == ErrorKind::PermissionDenied)
                    || (live.authorized && live.count == 0);
                let reason = match outcome {
                    Outcome::UserStopped => StopReason::UserStopped,
                    Outcome::Completed => StopReason::Completed,
                    Outcome::Failed(e) => {
                        detail = format!(
                            "采集失败：{e} | {detail}；可打开 PCAP，程序不会自动申请管理员权限。"
                        );
                        StopReason::Failed(e.to_string())
                    }
                };
                self.permission_denied = denied;
                events.push(CaptureEvent::Finished {
                    reason,
                    kernel_dropped: stats
                        .kernel_dropped
                        .map_or(Knowledge::Unknown, Knowledge::Known),
                    queue_dropped: stats.queue_dropped,
                });
                self.live = None;
            }
            if self.live.is_some() {
                events.push(CaptureEvent::Status(detail));
            }
            events
        }
        #[cfg(not(target_os = "macos"))]
        {
            Vec::new()
        }
    }
}

/// Serialize child creation with macOS descriptor handoff to avoid FD inheritance.
pub(super) fn spawn_child(
    command: &mut std::process::Command,
) -> std::io::Result<std::process::Child> {
    #[cfg(target_os = "macos")]
    {
        protocol_analyzer_core::macos::with_descriptor_spawn_guard(|| command.spawn())
    }
    #[cfg(not(target_os = "macos"))]
    {
        command.spawn()
    }
}
