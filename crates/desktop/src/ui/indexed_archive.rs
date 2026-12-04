use crate::{capture_clock, source};
use eframe::egui;
use std::{
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc,
    },
};

const PREVIEW_BYTES: usize = 256;

pub(super) struct IndexedArchive {
    recording: Arc<source::IndexedRecording>,
    number: usize,
    frame: Option<FramePreview>,
    error: Option<String>,
    pub(super) workbench: bool,
    page: Option<source::IndexedPage>,
    page_error: Option<String>,
    range: Option<source::IndexedTimeRange>,
    reader: Option<ArchiveReader>,
    reset_page_scroll: bool,
    export: WorkbenchExport,
}

#[derive(Clone, Copy)]
struct ExportBound {
    number: usize,
    section: u32,
    timestamp_ns: i128,
}

#[derive(Default)]
struct WorkbenchExport {
    start: Option<ExportBound>,
    end: Option<ExportBound>,
    receiver: Option<mpsc::Receiver<Result<String, String>>>,
    outcome: Option<Result<String, String>>,
}

impl WorkbenchExport {
    fn range(&self) -> Result<source::IndexedTimeRange, &'static str> {
        let (Some(start), Some(end)) = (self.start, self.end) else {
            return Err("请从报文预览设置起点和终点。");
        };
        if start.section != end.section {
            return Err("起点和终点必须属于同一采集段。");
        }
        if start.timestamp_ns >= end.timestamp_ns {
            return Err("终点时间须晚于起点。");
        }
        Ok(source::IndexedTimeRange {
            section: start.section,
            start_ns: start.timestamp_ns,
            end_ns: end.timestamp_ns,
        })
    }
}

#[derive(Clone, Copy)]
enum ReadRequest {
    Page {
        offset: usize,
        range: Option<source::IndexedTimeRange>,
    },
    Frame(usize),
}

enum ReadResult {
    Page(source::IndexedPage),
    Frame(FramePreview),
}

struct ReadCommand {
    request: ReadRequest,
    send: mpsc::SyncSender<Result<ReadResult, String>>,
    cancel: Arc<AtomicBool>,
    wake: egui::Context,
}

struct ActiveRead {
    request: ReadRequest,
    result: mpsc::Receiver<Result<ReadResult, String>>,
    cancel: Arc<AtomicBool>,
}

impl Drop for ActiveRead {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
    }
}

struct ArchiveReader {
    commands: mpsc::SyncSender<ReadCommand>,
    active: Option<ActiveRead>,
    pending: Option<(ReadRequest, egui::Context)>,
}

impl ArchiveReader {
    fn spawn(recording: Arc<source::IndexedRecording>) -> std::io::Result<Self> {
        let (commands, receive) = mpsc::sync_channel::<ReadCommand>(1);
        std::thread::Builder::new()
            .name("read-indexed-archive".into())
            .spawn(move || {
                // A reader owns exactly one recording and one completed range.
                let mut pages: Option<source::IndexedRangePages<'_>> = None;
                while let Ok(command) = receive.recv() {
                    let cancelled = || command.cancel.load(Ordering::Relaxed);
                    let result = match command.request {
                        ReadRequest::Page { offset, range } => {
                            read_page(&recording, &mut pages, offset, range, cancelled)
                                .map(ReadResult::Page)
                        }
                        ReadRequest::Frame(number) => {
                            read_preview(&recording, number).map(ReadResult::Frame)
                        }
                    };
                    if !cancelled() {
                        let _ = command.send.send(result);
                    }
                    drop(command.send);
                    command.wake.request_repaint();
                }
            })?;
        Ok(Self {
            commands,
            active: None,
            pending: None,
        })
    }

    fn request(&mut self, request: ReadRequest, ctx: egui::Context) -> Result<(), String> {
        if let Some(active) = &self.active {
            active.cancel.store(true, Ordering::Relaxed);
            self.pending = Some((request, ctx));
            return Ok(());
        }
        let (send, result) = mpsc::sync_channel(1);
        let cancel = Arc::new(AtomicBool::new(false));
        self.commands
            .try_send(ReadCommand {
                request,
                send,
                cancel: Arc::clone(&cancel),
                wake: ctx,
            })
            .map_err(|_| "索引读取已中断。")?;
        self.active = Some(ActiveRead {
            request,
            result,
            cancel,
        });
        Ok(())
    }

    fn poll(&mut self) -> Option<(ReadRequest, Result<ReadResult, String>)> {
        let active = self.active.as_ref()?;
        let result = match active.result.try_recv() {
            Ok(result) => result,
            Err(mpsc::TryRecvError::Empty) => return None,
            Err(mpsc::TryRecvError::Disconnected) => Err("索引读取已中断。".into()),
        };
        let request = active.request;
        self.active = None;
        // A result may have arrived before cancellation reached the worker.
        if let Some((next, ctx)) = self.pending.take() {
            return self
                .request(next, ctx)
                .err()
                .map(|error| (next, Err(error)));
        }
        Some((request, result))
    }

    fn requested(&self) -> Option<ReadRequest> {
        self.pending
            .as_ref()
            .map(|(request, _)| *request)
            .or_else(|| self.active.as_ref().map(|active| active.request))
    }
}

fn read_page<'a>(
    recording: &'a source::IndexedRecording,
    pages: &mut Option<source::IndexedRangePages<'a>>,
    offset: usize,
    range: Option<source::IndexedTimeRange>,
    cancelled: impl Fn() -> bool,
) -> Result<source::IndexedPage, String> {
    if pages.as_ref().map(source::IndexedRangePages::range) != range {
        *pages = None;
    }
    let Some(range) = range else {
        return recording.page(offset, None, cancelled);
    };
    if pages.is_none() {
        *pages = Some(recording.range_pages(range, cancelled)?);
    }
    pages.as_mut().unwrap().page(offset)
}

fn read_preview(
    recording: &source::IndexedRecording,
    number: usize,
) -> Result<FramePreview, String> {
    let frame = recording.read_frame_preview(number - 1, PREVIEW_BYTES)?;
    let locator = frame.locator;
    Ok(FramePreview {
        number,
        length: locator.captured_len,
        original_length: locator.original_len,
        location: (locator.section, locator.interface, locator.linktype),
        timestamp_ns: source::locator_time(locator),
        bytes: frame.bytes.into_boxed_slice(),
    })
}

pub(super) enum ArchiveAction {
    Keep,
    Close,
    OpenCapture,
    OpenWorkbench,
}

pub(super) struct FramePreview {
    pub(super) number: usize,
    pub(super) length: u32,
    original_length: u32,
    location: (u32, u32, u32),
    timestamp_ns: Option<i128>,
    pub(super) bytes: Box<[u8]>,
}

impl IndexedArchive {
    pub(super) fn new(recording: source::IndexedRecording) -> Self {
        Self {
            recording: Arc::new(recording),
            number: 1,
            frame: None,
            error: None,
            workbench: false,
            page: None,
            page_error: None,
            range: None,
            reader: None,
            reset_page_scroll: false,
            export: WorkbenchExport::default(),
        }
    }

    pub(super) fn len(&self) -> usize {
        self.recording.len()
    }

    pub(super) fn capture_path(&self) -> Option<&Path> {
        self.recording.capture_path()
    }

    /// Keep the recording lease alive while an asynchronous capture import starts.
    pub(super) fn capture_with_owner(&self) -> Option<(PathBuf, Arc<source::IndexedRecording>)> {
        Some((
            self.recording.capture_path()?.to_owned(),
            Arc::clone(&self.recording),
        ))
    }

    pub(super) fn capture_scope(&self) -> Option<source::SavedCapture> {
        self.recording.saved_capture()
    }

    pub(super) fn request_frame(&mut self, number: usize, ctx: &egui::Context) {
        if !(1..=self.len()).contains(&number) {
            return;
        }
        self.frame = None;
        self.error = self.request(ReadRequest::Frame(number), ctx).err();
    }

    fn request_page(&mut self, offset: usize, ctx: &egui::Context) {
        self.page = None;
        self.frame = None;
        self.error = None;
        self.page_error = self
            .request(
                ReadRequest::Page {
                    offset,
                    range: self.range,
                },
                ctx,
            )
            .err();
    }

    fn request(&mut self, request: ReadRequest, ctx: &egui::Context) -> Result<(), String> {
        if self.reader.is_none() {
            self.reader = Some(
                ArchiveReader::spawn(self.recording.clone())
                    .map_err(|error| format!("无法启动读取任务：{error}"))?,
            );
        }
        self.reader.as_mut().unwrap().request(request, ctx.clone())
    }

    fn requested(&self) -> Option<ReadRequest> {
        self.reader.as_ref().and_then(ArchiveReader::requested)
    }

    fn poll_read(&mut self) {
        match self.reader.as_mut().and_then(ArchiveReader::poll) {
            Some((_, Ok(ReadResult::Page(page)))) => {
                self.page = Some(page);
                self.reset_page_scroll = true;
            }
            Some((_, Ok(ReadResult::Frame(frame)))) => self.frame = Some(frame),
            Some((ReadRequest::Page { .. }, Err(error))) => {
                self.page_error = Some(error);
            }
            Some((ReadRequest::Frame(_), Err(error))) => self.error = Some(error),
            None => {}
        }
    }

    #[cfg(test)]
    pub(super) fn poll_frame(&mut self) -> Option<&FramePreview> {
        self.poll_read();
        self.frame.as_ref()
    }

    pub(super) fn show_workbench(
        &mut self,
        ctx: &egui::Context,
        can_open_capture: bool,
    ) -> ArchiveAction {
        self.show_workbench_with(ctx, can_open_capture, || {
            rfd::FileDialog::new()
                .add_filter("PCAPNG", &["pcapng"])
                .set_file_name("indexed-range.pcapng")
                .save_file()
        })
    }

    fn show_workbench_with(
        &mut self,
        ctx: &egui::Context,
        can_open_capture: bool,
        choose_destination: impl FnOnce() -> Option<PathBuf>,
    ) -> ArchiveAction {
        self.poll_read();
        self.poll_export();
        if self.page.is_none() && self.requested().is_none() && self.page_error.is_none() {
            self.request_page(0, ctx);
        }
        let mut action = ArchiveAction::Keep;
        let can_export = self.capture_scope() == Some(source::SavedCapture::DeliveredSession);
        let exporting = self.export.receiver.is_some();
        egui::SidePanel::right("indexed-workbench-preview")
            .exact_width(ctx.available_rect().width() * 0.382)
            .show(ctx, |ui| {
                ui.heading("报文预览");
                self.show_bounds(ui);
                self.preview(ui);
            });
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.heading(format!("实收报文索引 · {} 条", self.len()));
            ui.horizontal_wrapped(|ui| {
                if let Some(scope) = self.capture_scope() {
                    let label = if scope == source::SavedCapture::AuthoritativePcapng {
                        "打开完整抓包"
                    } else {
                        "打开已保存抓包"
                    };
                    if ui
                        .add_enabled(can_open_capture && !exporting, egui::Button::new(label))
                        .clicked()
                    {
                        action = ArchiveAction::OpenCapture;
                    }
                }
                if ui
                    .add_enabled(!exporting, egui::Button::new("退出索引工作台"))
                    .clicked()
                {
                    action = ArchiveAction::Close;
                }
            });
            if self.show_time_range(ui, can_export, ctx) {
                if let Some(destination) = choose_destination() {
                    self.start_range_export(destination, ctx);
                }
            }
            if let Some(error) = &self.page_error {
                ui.colored_label(crate::theme::ALERT, error);
            }
            if let Some(ReadRequest::Page { offset, range }) = self.requested() {
                ui.label(if range.is_some() && offset == 0 {
                    "正在查找时段报文…"
                } else {
                    "正在读取索引…"
                });
            }
            let Some(page) = &self.page else {
                return;
            };
            let mut next_offset = None;
            let mut read_frame = None;
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(page.offset > 0, egui::Button::new("上一页"))
                    .clicked()
                {
                    next_offset = Some(page.offset.saturating_sub(source::INDEX_PAGE_ROWS));
                }
                if ui
                    .add_enabled(
                        page.offset.saturating_add(page.rows.len()) < page.total,
                        egui::Button::new("下一页"),
                    )
                    .clicked()
                {
                    next_offset = Some(page.offset + source::INDEX_PAGE_ROWS);
                }
                ui.label(if self.range.is_some() {
                    format!("实收顺序 · 时段内 {} 条", page.total)
                } else {
                    format!("实收顺序 · 共 {} 条", page.total)
                });
            });
            if self.range.is_some() && page.total == 0 {
                ui.label("时段内没有匹配报文。");
            }
            let mut scroll = egui::ScrollArea::vertical().id_salt("indexed-workbench-rows");
            if std::mem::take(&mut self.reset_page_scroll) {
                scroll = scroll.vertical_scroll_offset(0.0);
            }
            scroll.show_rows(
                ui,
                crate::packet_list::ROW_HEIGHT,
                page.rows.len(),
                |ui, visible| {
                    for row in &page.rows[visible] {
                        let clock = capture_clock::format_local(row.timestamp_ns, 9, true)
                            .unwrap_or_else(|| "采集时间未知".to_owned());
                        let selected = self
                            .frame
                            .as_ref()
                            .is_some_and(|frame| frame.number == row.id + 1);
                        let label = format!(
                            "#{} · 段 {} · {} 字节 · {clock}",
                            row.id + 1,
                            row.section,
                            row.captured_len
                        );
                        let row_button = egui::Button::new(&label)
                            .selected(selected)
                            .wrap_mode(egui::TextWrapMode::Truncate);
                        if ui
                            .add_sized(
                                [ui.available_width(), crate::packet_list::ROW_HEIGHT],
                                row_button,
                            )
                            .on_hover_text(label)
                            .clicked()
                        {
                            read_frame = Some(row.id + 1);
                        }
                    }
                },
            );
            if let Some(offset) = next_offset {
                self.request_page(offset, ctx);
            }
            if let Some(number) = read_frame {
                self.request_frame(number, ctx);
            }
        });
        action
    }

    fn show_bounds(&mut self, ui: &mut egui::Ui) {
        let candidate = self.frame.as_ref().and_then(|frame| {
            Some(ExportBound {
                number: frame.number,
                section: frame.location.0,
                timestamp_ns: frame.timestamp_ns?,
            })
        });
        let busy = self.export.receiver.is_some();
        let (start, end) = (self.export.start, self.export.end);
        let mut changed = false;
        ui.horizontal_wrapped(|ui| {
            for (label, bound, other) in [
                ("设为起点", &mut self.export.start, end),
                ("设为终点", &mut self.export.end, start),
            ] {
                let disabled = match candidate {
                    _ if busy => Some("正在导出实收报文。"),
                    None => Some("请选择一条采集时间已知的报文。"),
                    Some(value) if other.is_some_and(|other| other.section != value.section) => {
                        Some("请选择同一采集段的报文，或清除当前边界。")
                    }
                    _ => None,
                };
                let button = ui.add_enabled(disabled.is_none(), egui::Button::new(label).small());
                if let Some(reason) = disabled {
                    button.on_disabled_hover_text(reason);
                } else if button.clicked() {
                    *bound = candidate;
                    changed = true;
                }
            }
        });
        if changed {
            self.export.outcome = None;
        }
    }

    fn show_time_range(
        &mut self,
        ui: &mut egui::Ui,
        can_export: bool,
        ctx: &egui::Context,
    ) -> bool {
        ui.separator();
        ui.label(
            egui::RichText::new("时段 · 左闭右开 · 本地时间")
                .small()
                .strong(),
        );
        ui.horizontal_wrapped(|ui| {
            for (label, bound) in [("起点", self.export.start), ("终点", self.export.end)] {
                if let Some(bound) = bound {
                    let time = capture_clock::format_local(Some(bound.timestamp_ns), 9, true)
                        .unwrap_or_else(|| format!("Unix {} ns", bound.timestamp_ns));
                    ui.label(
                        egui::RichText::new(format!(
                            "{label} #{} · 段 {} · {time}",
                            bound.number, bound.section
                        ))
                        .small(),
                    );
                } else {
                    ui.label(egui::RichText::new(format!("{label} —")).small());
                }
            }
        });
        let range = self.export.range();
        let busy = self.export.receiver.is_some();
        let has_bounds = self.export.start.is_some() || self.export.end.is_some();
        let clicked = ui
            .horizontal_wrapped(|ui| {
                let view = ui.add_enabled(
                    range.is_ok_and(|range| Some(range) != self.range || self.page_error.is_some()),
                    egui::Button::new("查看时段"),
                );
                match range {
                    Ok(range) if view.clicked() => {
                        self.range = Some(range);
                        self.request_page(0, ctx);
                    }
                    Err(reason) => {
                        view.on_disabled_hover_text(reason);
                    }
                    _ => {}
                }
                if self.range.is_some() && ui.small_button("查看全部").clicked() {
                    self.range = None;
                    self.request_page(0, ctx);
                }
                let mut export_clicked = false;
                if can_export {
                    let export =
                        ui.add_enabled(!busy && range.is_ok(), egui::Button::new("导出 PCAPNG…"));
                    export_clicked = export.clicked();
                    if let Err(reason) = range {
                        export.on_disabled_hover_text(reason);
                    }
                }
                if ui
                    .add_enabled(!busy && has_bounds, egui::Button::new("清除边界").small())
                    .clicked()
                {
                    self.export.start = None;
                    self.export.end = None;
                    self.export.outcome = None;
                    if self.range.take().is_some() {
                        self.request_page(0, ctx);
                    }
                }
                export_clicked
            })
            .inner;
        if let Some(active) = self.range.filter(|active| Some(*active) != range.ok()) {
            let clock = |time| {
                capture_clock::format_local(Some(time), 9, true)
                    .unwrap_or_else(|| format!("Unix {time} ns"))
            };
            ui.small(format!(
                "当前查看 · 段 {} · {} – {}",
                active.section,
                clock(active.start_ns),
                clock(active.end_ns),
            ));
        }
        if busy {
            ui.label("正在导出实收报文…");
        } else if let Err(reason) = range {
            if self.export.start.is_some() && self.export.end.is_some() {
                ui.colored_label(crate::theme::ALERT, reason);
            }
        }
        if let Some(outcome) = &self.export.outcome {
            let (message, color) = match outcome {
                Ok(message) => (message, crate::theme::ACTIVE),
                Err(message) => (message, crate::theme::ALERT),
            };
            let label =
                ui.add(egui::Label::new(egui::RichText::new(message).color(color)).truncate());
            crate::packet_list::hover_card::show(&label, || Some(message.clone()));
        }
        clicked
    }

    fn start_range_export(&mut self, destination: PathBuf, ctx: &egui::Context) {
        if self.capture_scope() != Some(source::SavedCapture::DeliveredSession)
            || self.export.receiver.is_some()
        {
            return;
        }
        let Ok(range) = self.export.range() else {
            return;
        };
        let destination = match destination.extension() {
            None => destination.with_extension("pcapng"),
            Some(extension) if extension.eq_ignore_ascii_case("pcapng") => destination,
            Some(_) => {
                self.export.outcome = Some(Err("请选择 .pcapng 文件名。".into()));
                return;
            }
        };
        let recording = self.recording.clone();
        let wake = ctx.clone();
        let (send, receive) = mpsc::sync_channel(1);
        self.export.outcome = None;
        match std::thread::Builder::new()
            .name("export-indexed-range".into())
            .spawn(move || {
                let result = recording
                    .export_time_range_new(&destination, range)
                    .map(|count| format!("已导出 {count} 条实收报文至 {}", destination.display()))
                    .map_err(|error| format!("无法导出时段：{error}"));
                let _ = send.send(result);
                wake.request_repaint();
            }) {
            Ok(_) => self.export.receiver = Some(receive),
            Err(error) => {
                self.export.outcome = Some(Err(format!("无法启动时段导出：{error}")));
            }
        }
    }

    fn poll_export(&mut self) {
        let Some(receive) = &self.export.receiver else {
            return;
        };
        self.export.outcome = Some(match receive.try_recv() {
            Ok(outcome) => outcome,
            Err(mpsc::TryRecvError::Empty) => return,
            Err(mpsc::TryRecvError::Disconnected) => Err("导出时段已中断。".into()),
        });
        self.export.receiver = None;
    }

    fn preview(&self, ui: &mut egui::Ui) {
        if matches!(self.requested(), Some(ReadRequest::Frame(_))) {
            ui.label("正在读取报文…");
        } else if let Some(error) = &self.error {
            ui.colored_label(crate::theme::ALERT, error);
        } else if let Some(frame) = &self.frame {
            ui.separator();
            frame.show(ui);
        }
    }

    pub(super) fn show(&mut self, ctx: &egui::Context, can_open_capture: bool) -> ArchiveAction {
        self.poll_read();
        let mut open = true;
        let mut action = ArchiveAction::Keep;
        let scope = self.capture_scope();
        egui::Window::new(if scope.is_some() {
            "索引会话"
        } else {
            "恢复索引缓存"
        })
        .id(egui::Id::new("indexed-archive"))
        .open(&mut open)
        .default_width(430.0)
        .show(ctx, |ui| {
            let len = self.len();
            let capture_button = match scope {
                Some(source::SavedCapture::AuthoritativePcapng) => {
                    ui.label(format!("实收报文索引 {len} 条"));
                    ui.label("目录另存有原始抓包");
                    Some("打开完整抓包")
                }
                Some(source::SavedCapture::DeliveredSession) => {
                    ui.label(format!("实收报文索引 {len} 条"));
                    ui.label("抓包只包含已接收的报文");
                    Some("打开已保存抓包")
                }
                None => {
                    ui.label(format!("已提交的实收报文 {len} 条"));
                    ui.label("只读缓存，每次打开显示当时已提交的范围。");
                    None
                }
            };
            ui.horizontal_wrapped(|ui| {
                let can_read = self.requested().is_none() && len > 0;
                ui.label("实收编号");
                ui.add_enabled(
                    can_read,
                    egui::DragValue::new(&mut self.number).range(1..=len.max(1)),
                );
                if ui
                    .add_enabled(can_read, egui::Button::new("读取报文"))
                    .clicked()
                {
                    self.request_frame(self.number, ctx);
                }
                if let Some(label) = capture_button {
                    if ui
                        .add_enabled(can_open_capture, egui::Button::new(label))
                        .clicked()
                    {
                        action = ArchiveAction::OpenCapture;
                    }
                }
            });
            if ui
                .add_enabled(can_open_capture, egui::Button::new("在工作台分页查看"))
                .clicked()
            {
                action = ArchiveAction::OpenWorkbench;
            }
            self.preview(ui);
        });
        if open {
            action
        } else {
            ArchiveAction::Close
        }
    }
}

impl FramePreview {
    fn show(&self, ui: &mut egui::Ui) {
        ui.label(format!(
            "实收 #{} · {} / {} 字节",
            self.number, self.length, self.original_length
        ));
        ui.label(
            capture_clock::format_local(self.timestamp_ns, 9, true)
                .unwrap_or_else(|| "采集时间未知".into()),
        );
        let (section, interface, linktype) = self.location;
        ui.label(format!(
            "段 {section} · 接口 {interface} · 链路类型 {linktype}"
        ));
        ui.label(format!("前 {} 字节", self.bytes.len()));
        egui::ScrollArea::both().max_height(180.0).show(ui, |ui| {
            let mut text = String::new();
            use std::fmt::Write as _;
            for (row, bytes) in self.bytes.chunks(16).enumerate() {
                let _ = write!(text, "{:04X}", row * 16);
                for byte in bytes {
                    let _ = write!(text, " {byte:02X}");
                }
                text.push('\n');
            }
            ui.monospace(text.trim_end());
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use protocol_analyzer_core::{Capture, Knowledge, Observation, SourceMetadata, StopReason};
    use std::{
        cell::Cell,
        time::{Duration, Instant, SystemTime},
    };

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new() -> Self {
            let unique = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir()
                .join(format!("pa-v31-workbench-{}-{unique}", std::process::id()));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn wait(mut ready: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !ready() {
            assert!(
                Instant::now() < deadline,
                "the background task did not finish"
            );
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    fn label(frame: &egui::FullOutput, expected: &str) -> egui::Rect {
        frame
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text().starts_with(expected) => {
                    let bounds = text.galley.rect.translate(text.pos.to_vec2());
                    shape
                        .clip_rect
                        .expand(0.5)
                        .contains_rect(bounds)
                        .then_some(bounds)
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing visible label {expected:?}"))
    }

    #[test]
    fn v31_workbench_picks_both_bounds_across_pages_and_exports_asynchronously() {
        const ORIGIN_MS: u64 = 1_700_000_000_321;
        let raw = source::sample().raw(0).unwrap();
        let mut session = source::Session::new_live_indexed(SourceMetadata {
            backend: "synthetic index workbench".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session
            .append_live(
                (0..66)
                    .map(|index| {
                        let mut data = raw.clone();
                        *data.last_mut().unwrap() = index;
                        Observation {
                            timestamp_ticks: Some(ORIGIN_MS + u64::from(index)),
                            ticks_per_second: Some(1000),
                            timestamp_offset_seconds: Some(0),
                            section: 0,
                            interface_id: 0,
                            linktype: 1,
                            original_len: data.len() as u32,
                            data,
                        }
                    })
                    .collect(),
            )
            .unwrap();
        session.finish_live(
            StopReason::UserStopped,
            Knowledge::Unknown,
            Knowledge::Known(0),
            Knowledge::Unknown,
        );
        wait(|| session.indexed_checkpoint_status() == source::IndexedCheckpointStatus::Ready);
        let files = TestDirectory::new();
        let snapshot = files.0.join("fixture.paindex");
        session.save_indexed_snapshot_new(&snapshot).unwrap();
        drop(session);
        let mut archive = IndexedArchive::new(source::IndexedRecording::open(&snapshot).unwrap());
        let ctx = egui::Context::default();
        let mut style = (*ctx.style()).clone();
        crate::theme::configure(&mut style);
        crate::platform::configure_fonts(
            &eframe::CreationContext::_new_kittest(ctx.clone()),
            &mut style,
        );
        ctx.set_style(style);
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(780.0, 560.0));
        let destination = files.0.join("export");
        let chooser_calls = Cell::new(0);
        let render = |archive: &mut IndexedArchive, events| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(screen),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    archive.show_workbench_with(ctx, true, || {
                        chooser_calls.set(chooser_calls.get() + 1);
                        Some(destination.clone())
                    });
                },
            )
        };
        let click = |archive: &mut IndexedArchive, pos| {
            let button = |pressed| egui::Event::PointerButton {
                pos,
                pressed,
                button: egui::PointerButton::Primary,
                modifiers: egui::Modifiers::NONE,
            };
            render(archive, vec![egui::Event::PointerMoved(pos), button(true)]);
            render(archive, vec![button(false)])
        };
        render(&mut archive, Vec::new());
        wait(|| {
            archive.poll_read();
            archive.page.is_some()
        });
        let first = render(&mut archive, Vec::new());
        click(&mut archive, label(&first, "设为起点").center());
        assert!(
            archive.export.start.is_none(),
            "unknown preview cannot set a bound"
        );
        click(&mut archive, label(&first, "导出 PCAPNG…").center());
        assert_eq!(chooser_calls.get(), 0);
        click(&mut archive, label(&first, "#1 · 段 0").center());
        wait(|| {
            archive.poll_read();
            archive.frame.is_some()
        });
        let preview = render(&mut archive, Vec::new());
        click(&mut archive, label(&preview, "设为起点").center());
        let start = archive.export.start.unwrap();
        assert_eq!(start.number, 1);
        let preview = render(&mut archive, Vec::new());
        click(&mut archive, label(&preview, "设为终点").center());
        let identical = render(&mut archive, Vec::new());
        label(&identical, "终点时间须晚于起点。");
        click(&mut archive, label(&identical, "导出 PCAPNG…").center());
        assert_eq!(chooser_calls.get(), 0);

        click(&mut archive, label(&identical, "下一页").center());
        wait(|| {
            archive.poll_read();
            archive
                .page
                .as_ref()
                .is_some_and(|page| page.offset == source::INDEX_PAGE_ROWS)
        });
        let second = render(&mut archive, Vec::new());
        assert!(screen.contains_rect(label(&second, "起点 #1")));
        click(&mut archive, label(&second, "#65 · 段 0").center());
        wait(|| {
            archive.poll_read();
            archive
                .frame
                .as_ref()
                .is_some_and(|frame| frame.number == 65)
        });
        let preview = render(&mut archive, Vec::new());
        click(&mut archive, label(&preview, "设为终点").center());
        let selected = render(&mut archive, Vec::new());
        let clock =
            |ms| capture_clock::format_local(Some(i128::from(ms) * 1_000_000), 9, true).unwrap();
        for expected in [
            "时段 · 左闭右开 · 本地时间".to_owned(),
            format!("起点 #1 · 段 0 · {}", clock(ORIGIN_MS)),
            format!("终点 #65 · 段 0 · {}", clock(ORIGIN_MS + 64)),
        ] {
            assert!(screen.contains_rect(label(&selected, &expected)));
        }

        let (send, receive) = mpsc::sync_channel(1);
        archive.export.receiver = Some(receive);
        let exporting = render(&mut archive, Vec::new());
        label(&exporting, "正在导出实收报文…");
        click(&mut archive, label(&exporting, "导出 PCAPNG…").center());
        assert_eq!(chooser_calls.get(), 0);
        send.send(Ok("synthetic pending status finished".into()))
            .unwrap();
        archive.poll_export();
        let selected = render(&mut archive, Vec::new());
        click(&mut archive, label(&selected, "导出 PCAPNG…").center());
        assert_eq!(chooser_calls.get(), 1);
        assert!(
            archive.export.receiver.is_some(),
            "the action starts a worker"
        );
        wait(|| {
            archive.poll_export();
            archive.export.receiver.is_none()
        });
        assert!(
            matches!(&archive.export.outcome, Some(Ok(message)) if message.starts_with("已导出 64 条实收报文"))
        );
        let finished = render(&mut archive, Vec::new());
        assert!(screen.contains_rect(label(&finished, "已导出 64 条实收报文")));
        assert_eq!(archive.page.as_ref().unwrap().offset, 64);
        let result = Capture::open(&destination.with_extension("pcapng")).unwrap();
        assert_eq!(result.packets.len(), 64);
        for (index, packet) in result.packets.iter().enumerate() {
            assert_eq!(
                packet.timestamp_ns,
                Some((i128::from(ORIGIN_MS) + index as i128) * 1_000_000)
            );
            assert_eq!(packet.data.last().copied(), Some(index as u8));
        }
        eprintln!("780×560 indexed workbench: clicked #1 → #65 across pages, worker saved 64 frames; right-bound #65 excluded.");

        let second = render(&mut archive, Vec::new());
        click(&mut archive, label(&second, "#66 · 段 0").center());
        wait(|| archive.poll_frame().is_some_and(|frame| frame.number == 66));
        let frame = render(&mut archive, Vec::new());
        click(&mut archive, label(&frame, "设为终点").center());
        let selected = render(&mut archive, Vec::new());
        click(&mut archive, label(&selected, "查看时段").center());
        wait(|| {
            archive.poll_read();
            archive
                .page
                .as_ref()
                .is_some_and(|page| page.total == 65 && page.offset == 0)
        });
        let first = render(&mut archive, Vec::new());
        label(&first, "实收顺序 · 时段内 65 条");
        click(&mut archive, label(&first, "下一页").center());
        wait(|| {
            archive.poll_read();
            archive.page.as_ref().is_some_and(|page| page.offset == 64)
        });
        let filtered_tail = render(&mut archive, Vec::new());
        label(&filtered_tail, "#65 · 段 0");
        assert_eq!(archive.page.as_ref().unwrap().rows.len(), 1);
        click(&mut archive, label(&filtered_tail, "查看全部").center());
        wait(|| {
            archive.poll_read();
            archive
                .page
                .as_ref()
                .is_some_and(|page| page.total == 66 && page.offset == 0)
        });
        assert!(archive.range.is_none());
        assert_eq!(chooser_calls.get(), 1);

        let selection = archive.export.range().unwrap();
        // Supersede two requests before polling. A ready result is stale too.
        archive.range = Some(selection);
        archive.request_page(0, &ctx);
        archive.range = Some(source::IndexedTimeRange {
            section: 7,
            ..selection
        });
        archive.request_page(0, &ctx);
        assert!(archive.page.is_none());
        wait(|| {
            archive.poll_read();
            assert!(archive.page.as_ref().is_none_or(|page| page.total == 0));
            archive.page.is_some()
        });
        label(&render(&mut archive, Vec::new()), "时段内没有匹配报文。");

        // Reopening creates a new worker bound to a new descriptor set.
        archive.range = Some(selection);
        archive.request_page(0, &ctx);
        let previous_recording = Arc::downgrade(&archive.recording);
        drop(archive);
        let mut reopened = IndexedArchive::new(source::IndexedRecording::open(&snapshot).unwrap());
        reopened.request_page(64, &ctx);
        wait(|| {
            reopened.poll_read();
            reopened.page.is_some() && previous_recording.upgrade().is_none()
        });
        assert_eq!(reopened.page.as_ref().unwrap().total, 66);
        assert_eq!(reopened.page.as_ref().unwrap().rows[1].id, 65);
        eprintln!("780×560 indexed workbench: applied 65-row range, paged exact half-open tail, cleared it, rejected a stale result, reopened without a stale page.");
    }

    #[test]
    fn v31_workbench_range_rejects_empty_cross_section_and_reverse_bounds() {
        let mut export = WorkbenchExport::default();
        assert!(export.range().is_err());
        export.start = Some(ExportBound {
            number: 1,
            section: 1,
            timestamp_ns: 2,
        });
        export.end = Some(ExportBound {
            number: 2,
            section: 2,
            timestamp_ns: 3,
        });
        assert!(export.range().is_err());
        export.end = Some(ExportBound {
            number: 2,
            section: 1,
            timestamp_ns: 1,
        });
        assert!(export.range().is_err());
    }
}
