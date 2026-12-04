//! Local recording storage settings UI.
//! Storage work is delegated through intents and background inventory jobs.
use super::recording_staging::{RecordingStorageConfig, RetentionPolicy};
use eframe::egui;
use std::{
    num::{NonZeroU32, NonZeroU64},
    path::PathBuf,
    sync::mpsc::{self, Receiver},
};

const BYTES_PER_GB: f64 = 1_000_000_000.0;
const MAX_VISIBLE_RECORDINGS: usize = 12;

#[derive(Clone, Debug)]
pub(super) struct ManagedRecordingRow {
    /// Exact backend inventory snapshot. Never reconstructed from displayed labels.
    pub record: crate::recording_library::SealedRecord,
    pub closed_local: String,
    pub frames: u64,
    pub bytes: u64,
}

#[derive(Clone, Debug, Default)]
pub(super) struct RecordingStorageDraft {
    /// None means use the existing temporary recording workflow.
    pub enabled: bool,
    pub selected_parent: Option<PathBuf>,
    pub retain_days_enabled: bool,
    pub retain_days_text: String,
    pub max_bytes_enabled: bool,
    pub max_gb_text: String,
    pub automatic_retention: bool,
    pub automatic_confirmation_pending: bool,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub(super) struct RecordingStorageStatus {
    /// Config path used to produce this inventory snapshot.
    pub source_parent: Option<PathBuf>,
    /// Recognized managed-record bytes; absent means not queried.
    pub recognized_bytes: Option<u64>,
    /// False means the inventory cannot claim complete directory usage.
    pub total_usage_known: bool,
    /// Formatted by the caller to avoid exposing internal timestamp formats.
    pub earliest_available_label: Option<String>,
    pub note: Option<String>,
    /// Most recently completed, fully recognized records, newest first.
    pub recordings: Vec<ManagedRecordingRow>,
    pub hidden_recording_count: usize,
}

#[derive(Clone, Debug, Default)]
pub(super) struct ReclaimPreviewSummary {
    pub candidate_count: usize,
    pub candidate_bytes: u64,
    pub oldest_before_label: Option<String>,
    pub oldest_after_label: Option<String>,
    pub completeness_note: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub(super) struct RecordingStorageCapabilities {
    /// False until a read-only preview API is wired. In that state no preview
    /// button or pretend result is shown.
    pub preview_available: bool,
}

pub(super) type InspectionReceiver =
    Receiver<Result<(RecordingStorageStatus, Option<ReclaimPreviewSummary>), String>>;
pub(super) type ReleaseReviewReceiver =
    Receiver<Result<crate::recording_library::release::ReviewedRecord, String>>;
pub(super) type ReleaseExecutionReceiver =
    Receiver<Result<crate::recording_library::release::ReleaseOutcome, String>>;
pub(super) type KeepUpdateReceiver = Receiver<Result<(), String>>;

/// Inventory and advisory planning can touch many historical files, so it
/// always runs away from the egui update thread.
pub(super) fn inspect_async(
    ctx: egui::Context,
    config: RecordingStorageConfig,
    include_preview: bool,
) -> InspectionReceiver {
    let (tx, rx) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let result = (|| {
            let inventory = crate::recording_library::inventory(&config.selected_parent)
                .map_err(|error| error.to_string())?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|error| error.to_string())?
                .as_secs();
            let oldest = inventory
                .records
                .first()
                .map(|record| age_label(now, record.closed_unix_seconds));
            let status = RecordingStorageStatus {
                source_parent: Some(config.selected_parent.clone()),
                recognized_bytes: Some(inventory.recognized_bytes),
                total_usage_known: inventory.unrecognized_entries == 0,
                earliest_available_label: oldest,
                note: (inventory.unrecognized_entries > 0).then(|| {
                    format!(
                        "有 {} 项内容无法识别，未计入上述用量。",
                        inventory.unrecognized_entries
                    )
                }),
                recordings: inventory
                    .records
                    .iter()
                    .rev()
                    .take(MAX_VISIBLE_RECORDINGS)
                    .map(|record| {
                        let timestamp_ns = i128::from(record.closed_unix_seconds) * 1_000_000_000;
                        ManagedRecordingRow {
                            record: record.clone(),
                            closed_local: crate::capture_clock::format_local(
                                Some(timestamp_ns),
                                0,
                                true,
                            )
                            .unwrap_or_else(|| "本地时间不可用".into()),
                            frames: record.frames,
                            bytes: record.bytes,
                        }
                    })
                    .collect(),
                hidden_recording_count: inventory
                    .records
                    .len()
                    .saturating_sub(MAX_VISIBLE_RECORDINGS),
            };
            let preview = if include_preview {
                let retain_seconds = config
                    .retention
                    .retain_days
                    .map(|days| u64::from(days.get()).saturating_mul(86_400));
                let plan = crate::recording_library::plan_reclaim(
                    &inventory,
                    crate::recording_library::RetentionPolicy {
                        retain_seconds,
                        max_recognized_bytes: config.retention.max_bytes.map(|bytes| bytes.get()),
                    },
                    now,
                    &std::collections::BTreeSet::new(),
                );
                let candidate_ids: std::collections::BTreeSet<&str> = plan
                    .candidates
                    .iter()
                    .map(|candidate| candidate.id.as_str())
                    .collect();
                let oldest_after = inventory
                    .records
                    .iter()
                    .find(|record| !candidate_ids.contains(record.id.as_str()))
                    .map(|record| age_label(now, record.closed_unix_seconds));
                let candidate_bytes = plan
                    .candidates
                    .iter()
                    .fold(0u64, |sum, item| sum.saturating_add(item.bytes));
                Some(ReclaimPreviewSummary {
                    candidate_count: plan.candidates.len(),
                    candidate_bytes,
                    oldest_before_label: status.earliest_available_label.clone(),
                    oldest_after_label: oldest_after,
                    completeness_note: Some(
                        "仅根据已识别的已完成记录计算；使用锁尚未接入。".into(),
                    ),
                })
            } else {
                None
            };
            Ok((status, preview))
        })();
        let _ = tx.send(result);
        ctx.request_repaint();
    });
    rx
}

fn age_label(now: u64, timestamp: u64) -> String {
    let days = now.saturating_sub(timestamp) / 86_400;
    if days == 0 {
        "不到 1 天前".into()
    } else {
        format!("{days} 天前")
    }
}

#[derive(Clone, Debug)]
pub(super) enum RecordingStorageIntent {
    ChooseParent,
    ClearParent,
    Apply(Option<RecordingStorageConfig>),
    ConfirmAutomaticRetention,
    CancelAutomaticRetention,
    Preview,
    /// Open only a fully inventoried, sealed record. The backend identity and
    /// path are carried to the controller; neither is displayed in the UI.
    Open {
        id: String,
        directory: PathBuf,
    },
    ReviewRelease(crate::recording_library::SealedRecord),
    SetKept {
        parent: PathBuf,
        record: crate::recording_library::SealedRecord,
        desired: bool,
    },
    ConfirmRelease,
    CancelRelease,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum InputError {
    DaysMustBePositiveInteger,
    GigabytesMustBePositiveFiniteNumber,
    GigabytesOutOfRange,
    GigabytesBelowByteResolution,
    ParentRequired,
    AutomaticNeedsRule,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KeepRowAction {
    Keep,
    Unkeep,
    Repair,
    None,
}

fn keep_row_action(record: &crate::recording_library::SealedRecord) -> KeepRowAction {
    if record.keep_needs_attention {
        KeepRowAction::Repair
    } else if record.kept {
        KeepRowAction::Unkeep
    } else if record.release_eligible {
        KeepRowAction::Keep
    } else {
        KeepRowAction::None
    }
}

fn release_row_enabled(
    record: &crate::recording_library::SealedRecord,
    snapshot_current: bool,
    controls_locked: bool,
) -> bool {
    snapshot_current
        && !controls_locked
        && record.release_eligible
        && !record.kept
        && !record.keep_needs_attention
}

pub(super) fn current_inventory_contains_record(
    applied: Option<&RecordingStorageConfig>,
    status: Option<&RecordingStorageStatus>,
    parent: &std::path::Path,
    record: &crate::recording_library::SealedRecord,
) -> bool {
    applied.is_some_and(|config| config.selected_parent == parent)
        && status.is_some_and(|status| {
            status.source_parent.as_deref() == Some(parent)
                && status.recordings.iter().any(|row| row.record == *record)
        })
}

impl RecordingStorageDraft {
    /// Build an explicit configuration only after validating all enabled
    /// optional bounds. Unchecked/blank values never become invented defaults.
    pub(super) fn configuration(&self) -> Result<Option<RecordingStorageConfig>, InputError> {
        if !self.enabled {
            return Ok(None);
        }
        let selected_parent = self
            .selected_parent
            .clone()
            .ok_or(InputError::ParentRequired)?;
        let retain_days = if self.retain_days_enabled {
            let days = self
                .retain_days_text
                .trim()
                .parse::<u32>()
                .ok()
                .and_then(NonZeroU32::new)
                .ok_or(InputError::DaysMustBePositiveInteger)?;
            Some(days)
        } else {
            None
        };
        let max_bytes = if self.max_bytes_enabled {
            Some(parse_max_bytes_gb(&self.max_gb_text)?)
        } else {
            None
        };
        if self.automatic_retention && retain_days.is_none() && max_bytes.is_none() {
            return Err(InputError::AutomaticNeedsRule);
        }
        Ok(Some(RecordingStorageConfig {
            selected_parent,
            retention: RetentionPolicy {
                retain_days,
                max_bytes,
            },
            automatic_retention: self.automatic_retention,
        }))
    }
}

fn parse_max_bytes_gb(value: &str) -> Result<NonZeroU64, InputError> {
    let gigabytes = value
        .trim()
        .parse::<f64>()
        .ok()
        .filter(|value| value.is_finite() && *value > 0.0)
        .ok_or(InputError::GigabytesMustBePositiveFiniteNumber)?;
    let bytes = gigabytes * BYTES_PER_GB;
    // Reject values that round at or beyond u64::MAX as f64 (2^64).
    if !bytes.is_finite() || bytes >= u64::MAX as f64 {
        return Err(InputError::GigabytesOutOfRange);
    }
    NonZeroU64::new(bytes.round() as u64).ok_or(InputError::GigabytesBelowByteResolution)
}

/// Render the storage section and emit at most one intent. Folder picking,
/// configuration persistence, preview IO and capture changes belong to caller.
pub(super) fn show_recording_storage(
    ui: &mut egui::Ui,
    draft: &mut RecordingStorageDraft,
    status: Option<&RecordingStorageStatus>,
    preview: Option<&ReclaimPreviewSummary>,
    capabilities: &RecordingStorageCapabilities,
    capture_busy: bool,
    release_busy: bool,
    pending_release: Option<&crate::recording_library::release::ReviewedRecord>,
    release_notice: Option<&str>,
    release_allowed: bool,
    keep_busy_record: Option<&str>,
    has_saved_location_or_error: bool,
) -> Option<RecordingStorageIntent> {
    let mut intent = None;
    let controls_locked = capture_busy
        || release_busy
        || pending_release.is_some()
        || draft.automatic_confirmation_pending;
    if let Some(notice) = release_notice {
        ui.colored_label(crate::theme::MUTED, notice);
    }
    crate::theme::section_title(ui, "录制存储");

    crate::theme::setting_row(ui, "保存方式", |ui| {
        let toggle = ui.add_enabled(
            !controls_locked,
            egui::Checkbox::new(&mut draft.enabled, "保存到所选位置"),
        );
        toggle.widget_info(|| {
            egui::WidgetInfo::selected(
                egui::WidgetType::Checkbox,
                !controls_locked,
                draft.enabled,
                "保存到所选位置",
            )
        });
        crate::theme::caption(
            ui,
            if draft.enabled {
                "设置用于之后开始的本机录制。"
            } else {
                "目前使用临时存储。"
            },
        );
    });
    if draft.enabled {
        crate::theme::setting_row(ui, "保存位置", |ui| {
            let value = draft
                .selected_parent
                .as_deref()
                .map(|path| path.display().to_string())
                .unwrap_or_else(|| "尚未选择".to_owned());
            let path_response = ui.add(egui::Label::new(&value).wrap());
            path_response.widget_info(|| {
                egui::WidgetInfo::labeled(egui::WidgetType::Label, true, "录制保存位置")
            });
            ui.horizontal_wrapped(|ui| {
                let choose =
                    ui.add_enabled(!controls_locked, crate::theme::control_button("选择文件夹"));
                choose.widget_info(|| {
                    egui::WidgetInfo::labeled(
                        egui::WidgetType::Button,
                        !controls_locked,
                        "选择录制保存文件夹",
                    )
                });
                if choose.clicked() {
                    intent = Some(RecordingStorageIntent::ChooseParent);
                }
                if draft.selected_parent.is_some() {
                    let clear =
                        ui.add_enabled(!controls_locked, crate::theme::control_button("清除位置"));
                    clear.widget_info(|| {
                        egui::WidgetInfo::labeled(
                            egui::WidgetType::Button,
                            !controls_locked,
                            "清除录制保存位置",
                        )
                    });
                    if clear.clicked() {
                        intent = Some(RecordingStorageIntent::ClearParent);
                    }
                }
            });
        });

        if let Some(status) = status {
            if let Some(used) = status.recognized_bytes {
                ui.label(format!("可识别记录已用 {}", format_bytes(used)));
            }
            if !status.total_usage_known {
                let note = if status.recognized_bytes.is_some() {
                    "部分内容无法识别；以上用量不代表该目录全部占用。"
                } else {
                    "尚不能确认该目录的完整占用。"
                };
                ui.colored_label(crate::theme::ALERT, note);
            }
            if let Some(oldest) = &status.earliest_available_label {
                ui.label(format!("最早可用记录 {oldest}"));
            }
            if status.recordings.is_empty() {
                ui.label("暂无已完成的本机录制。");
            } else {
                ui.label("最近完成的本机录制");
                egui::ScrollArea::vertical()
                    .id_salt("recording-storage-library")
                    .max_height(180.0)
                    .show(ui, |ui| {
                        for record in &status.recordings {
                            ui.horizontal_wrapped(|ui| {
                                ui.label(format!(
                                    "{} · {} 帧 · {}",
                                    record.closed_local,
                                    record.frames,
                                    format_bytes(record.bytes),
                                ));
                                let open = ui.add_enabled(
                                    !controls_locked,
                                    crate::theme::control_button("打开"),
                                );
                                open.widget_info(|| {
                                    egui::WidgetInfo::labeled(
                                        egui::WidgetType::Button,
                                        !controls_locked,
                                        "打开这条已完成的本机录制",
                                    )
                                });
                                if open.clicked() {
                                    intent = Some(RecordingStorageIntent::Open {
                                        id: record.record.id.clone(),
                                        directory: record.record.directory.clone(),
                                    });
                                }
                                if keep_busy_record == Some(record.record.id.as_str()) {
                                    ui.label("正在更新保留状态…");
                                } else {
                                    let keep_action = keep_row_action(&record.record);
                                    if record.record.keep_needs_attention {
                                        ui.colored_label(crate::theme::ALERT, "保留状态待恢复");
                                    } else if record.record.kept {
                                        ui.label("已保留");
                                    } else if !record.record.release_eligible {
                                        ui.colored_label(crate::theme::MUTED, "记录尚未封存完成");
                                    }
                                    let (label, desired) = match keep_action {
                                        KeepRowAction::Keep => (Some("保留"), Some(true)),
                                        KeepRowAction::Unkeep => (Some("取消保留"), Some(false)),
                                        KeepRowAction::Repair => (Some("重试保留"), Some(true)),
                                        KeepRowAction::None => (None, None),
                                    };
                                    if let (Some(label), Some(desired)) = (label, desired) {
                                        let keep_enabled = release_allowed && !controls_locked;
                                        let keep = ui.add_enabled(
                                            keep_enabled,
                                            crate::theme::control_button(label),
                                        );
                                        keep.widget_info(|| {
                                            egui::WidgetInfo::labeled(
                                                egui::WidgetType::Button,
                                                keep_enabled,
                                                label,
                                            )
                                        });
                                        if keep.clicked() {
                                            if let Some(parent) = status.source_parent.clone() {
                                                intent = Some(RecordingStorageIntent::SetKept {
                                                    parent,
                                                    record: record.record.clone(),
                                                    desired,
                                                });
                                            }
                                        }
                                    }
                                }
                                let release_enabled = release_row_enabled(
                                    &record.record,
                                    release_allowed,
                                    controls_locked,
                                );
                                let release = ui.add_enabled(
                                    release_enabled,
                                    crate::theme::control_button("释放空间"),
                                );
                                release.widget_info(|| {
                                    egui::WidgetInfo::labeled(
                                        egui::WidgetType::Button,
                                        release_enabled,
                                        "释放这条已完成的本机录制空间",
                                    )
                                });
                                if release.clicked() {
                                    intent = Some(RecordingStorageIntent::ReviewRelease(
                                        record.record.clone(),
                                    ));
                                }
                            });
                        }
                    });
                if status.hidden_recording_count > 0 {
                    ui.label(format!(
                        "另有 {} 条较早的已完成录制未显示。",
                        status.hidden_recording_count
                    ));
                }
            }
            if let Some(note) = &status.note {
                ui.colored_label(crate::theme::MUTED, note);
            }
        } else {
            ui.colored_label(crate::theme::MUTED, "尚无可用的存储状态");
        }

        ui.add_space(8.0);
        crate::theme::section_title(ui, "清理条件");
        ui.add_enabled_ui(!controls_locked, |ui| {
            for (title, enabled, input, unit, id, example, accessible) in [
                (
                    "最大占用",
                    &mut draft.max_bytes_enabled,
                    &mut draft.max_gb_text,
                    "GB",
                    "recording-storage-max-gb",
                    "100",
                    "最大占用，单位 GB",
                ),
                (
                    "保留时长",
                    &mut draft.retain_days_enabled,
                    &mut draft.retain_days_text,
                    "天",
                    "recording-storage-retain-days",
                    "30",
                    "保留天数",
                ),
            ] {
                ui.push_id(id, |ui| {
                    crate::theme::setting_row(ui, title, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            let toggle = ui.checkbox(enabled, "限制");
                            toggle.widget_info(|| {
                                egui::WidgetInfo::selected(
                                    egui::WidgetType::Checkbox,
                                    ui.is_enabled(),
                                    *enabled,
                                    format!("限制{title}"),
                                )
                            });
                            let edit = ui.add_enabled(
                                *enabled,
                                egui::TextEdit::singleline(input)
                                    .id_source(id)
                                    .desired_width(68.0)
                                    .hint_text(example),
                            );
                            edit.widget_info(|| {
                                egui::WidgetInfo::labeled(
                                    egui::WidgetType::TextEdit,
                                    *enabled && ui.is_enabled(),
                                    accessible,
                                )
                            });
                            ui.label(unit);
                        });
                    });
                });
            }
        });

        let has_retention_rule = draft.max_bytes_enabled || draft.retain_days_enabled;
        crate::theme::setting_row(ui, "清理方式", |ui| {
            let auto = ui.add_enabled(
                !controls_locked && (has_retention_rule || draft.automatic_retention),
                egui::Checkbox::new(&mut draft.automatic_retention, "每次录制完成后自动清理"),
            );
            auto.widget_info(|| {
                egui::WidgetInfo::selected(
                    egui::WidgetType::Checkbox,
                    !controls_locked && (has_retention_rule || draft.automatic_retention),
                    draft.automatic_retention,
                    "录制完成后自动清理",
                )
            });
            if draft.automatic_retention {
                ui.label("仅作用于之后开始的本机录制，并按已设置的期限或占用上限清理已完成记录。应用时需确认。持有中的记录会跳过。" );
            } else if has_retention_rule {
                ui.colored_label(
                    crate::theme::ALERT,
                    "期限和占用上限目前仅用于预览；自动清理默认关闭。",
                );
            } else {
                ui.label("未设置限制时由你手动管理录制。");
            }
        });
        draft.error = if draft.enabled {
            match draft.configuration() {
                Ok(_) => None,
                Err(error) => Some(error_label(&error).to_owned()),
            }
        } else {
            None
        };
        if let Some(error) = &draft.error {
            ui.colored_label(crate::theme::ERROR, error);
        }
        if capabilities.preview_available {
            let preview_enabled =
                !controls_locked && draft.enabled && draft.configuration().is_ok();
            let preview_button = ui.add_enabled(
                preview_enabled,
                crate::theme::control_button("预览可清理记录"),
            );
            preview_button.widget_info(|| {
                egui::WidgetInfo::labeled(
                    egui::WidgetType::Button,
                    preview_enabled,
                    "只读预览可清理记录",
                )
            });
            if preview_button.clicked() {
                intent = Some(RecordingStorageIntent::Preview);
            }
            if let Some(preview) = preview {
                ui.label(format!(
                    "预计可清理 {} 条，释放约 {}",
                    preview.candidate_count,
                    format_bytes(preview.candidate_bytes),
                ));
                if preview.oldest_before_label.is_some() || preview.oldest_after_label.is_some() {
                    ui.label(format!(
                        "最早可用记录：{} → {}",
                        preview.oldest_before_label.as_deref().unwrap_or("无"),
                        preview.oldest_after_label.as_deref().unwrap_or("无")
                    ));
                }
                if let Some(note) = &preview.completeness_note {
                    ui.colored_label(crate::theme::MUTED, note);
                }
                ui.colored_label(crate::theme::ALERT, "这是只读预览，不会删除文件。");
                ui.colored_label(
                    crate::theme::MUTED,
                    "预览只检查已识别的历史记录；尚未与跨进程使用锁联动，不能据此执行删除。",
                );
            }
        }
    }
    if draft.enabled || has_saved_location_or_error {
        let can_apply = !controls_locked && draft.configuration().is_ok();
        let apply =
            crate::theme::prominent_action(ui, "应用到之后的录制", can_apply, crate::theme::ACCENT);
        apply.widget_info(|| {
            egui::WidgetInfo::labeled(egui::WidgetType::Button, can_apply, "应用录制存储设置")
        });
        if apply.clicked() {
            intent = Some(RecordingStorageIntent::Apply(
                draft.configuration().ok().flatten(),
            ));
        }
    }
    intent
}

pub(super) fn show_confirmations(
    ctx: &egui::Context,
    draft: &RecordingStorageDraft,
    pending_release: Option<&crate::recording_library::release::ReviewedRecord>,
    capture_busy: bool,
    release_busy: bool,
) -> Option<RecordingStorageIntent> {
    let mut intent = None;
    if let Some(reviewed) = pending_release {
        egui::Window::new("确认释放录制空间")
            .id(egui::Id::new("recording-release-confirmation"))
            .collapsible(false)
            .resizable(false)
            .show(ctx, |ui| {
                let record = reviewed.record();
                ui.label(format!(
                    "将释放于 {} 关闭的录制。",
                    crate::capture_clock::format_local(
                        Some(i128::from(record.closed_unix_seconds) * 1_000_000_000),
                        0,
                        true
                    )
                    .unwrap_or_else(|| "本地时间不可用".into())
                ));
                ui.label(format!(
                    "记录大小：{} 字节（{} 帧）。此操作只针对这一条已完成录制。",
                    record.bytes, record.frames
                ));
                ui.colored_label(
                    crate::theme::ALERT,
                    "释放后不能从应用内恢复。请确认这是要移除的记录。",
                );
                ui.horizontal(|ui| {
                    if ui.button("取消").clicked() {
                        intent = Some(RecordingStorageIntent::CancelRelease);
                    }
                    if ui
                        .add_enabled(
                            !capture_busy && !release_busy,
                            egui::Button::new("确认释放这条录制"),
                        )
                        .clicked()
                    {
                        intent = Some(RecordingStorageIntent::ConfirmRelease);
                    }
                });
            });
    }
    if draft.automatic_confirmation_pending {
        egui::Window::new("确认启用自动清理")
            .id(egui::Id::new("recording-auto-confirmation"))
            .collapsible(false)
            .resizable(false)
            .show(ctx, |ui| {
                ui.label("之后每次本机录制成功封存时，会按下列规则检查已完成记录：");
                if draft.retain_days_enabled {
                    ui.label(format!("保留天数：{} 天", draft.retain_days_text.trim()));
                }
                if draft.max_bytes_enabled {
                    ui.label(format!("最大占用：{} GB", draft.max_gb_text.trim()));
                }
                ui.label("只处理可识别且未保留的已完成记录；持有中、变化中的记录会跳过。每次处理有数量上限。");
                ui.colored_label(crate::theme::ALERT, "这会在后续录制结束后实际释放符合规则的旧记录。当前录制不受影响。");
                ui.horizontal(|ui| {
                    if ui.button("取消").clicked() {
                        intent = Some(RecordingStorageIntent::CancelAutomaticRetention);
                    }
                    if ui
                        .add_enabled(!capture_busy && !release_busy, egui::Button::new("确认并应用"))
                        .clicked()
                    {
                        intent = Some(RecordingStorageIntent::ConfirmAutomaticRetention);
                    }
                });
            });
    }
    intent
}

fn format_bytes(bytes: u64) -> String {
    const GB: f64 = 1_000_000_000.0;
    if bytes < 1_000_000_000 {
        format!("{bytes} B")
    } else {
        format!("{:.2} GB", bytes as f64 / GB)
    }
}

fn error_label(error: &InputError) -> &'static str {
    match error {
        InputError::DaysMustBePositiveInteger => "保留天数必须是大于 0 的整数。",
        InputError::GigabytesMustBePositiveFiniteNumber => "最大占用必须是有限且大于 0 的 GB 数。",
        InputError::GigabytesOutOfRange => "最大占用超出可表示范围。",
        InputError::GigabytesBelowByteResolution => "最大占用至少需要 1 字节。",
        InputError::ParentRequired => "请先选择保存文件夹，或关闭“保存到所选位置”。",
        InputError::AutomaticNeedsRule => "启用自动清理前，请先设置保留天数或占用上限。",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabling_a_saved_location_can_apply_temporary_storage() {
        let ctx = egui::Context::default();
        let mut draft = RecordingStorageDraft::default();
        let mut intent = None;
        let mut draw = |events| {
            ctx.run(
                egui::RawInput {
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        intent = show_recording_storage(
                            ui,
                            &mut draft,
                            None,
                            None,
                            &RecordingStorageCapabilities::default(),
                            false,
                            false,
                            None,
                            None,
                            false,
                            None,
                            true,
                        );
                    });
                },
            )
        };
        let output = draw(vec![]);
        let point = output
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == "应用到之后的录制" => {
                    Some(egui::Rect::from_min_size(text.pos, text.galley.size()).center())
                }
                _ => None,
            })
            .expect("pending switch to temporary storage has an apply action");
        for pressed in [true, false] {
            let _ = draw(vec![
                egui::Event::PointerMoved(point),
                egui::Event::PointerButton {
                    pos: point,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: egui::Modifiers::NONE,
                },
            ]);
        }
        assert!(matches!(intent, Some(RecordingStorageIntent::Apply(None))));
    }

    #[test]
    fn automatic_retention_requires_a_rule_and_keeps_limits_independent() {
        let mut draft = RecordingStorageDraft {
            enabled: true,
            selected_parent: Some(PathBuf::from("/tmp/recordings")),
            automatic_retention: true,
            ..Default::default()
        };
        assert!(matches!(
            draft.configuration(),
            Err(InputError::AutomaticNeedsRule)
        ));

        draft.retain_days_enabled = true;
        draft.retain_days_text = "14".into();
        let config = draft.configuration().unwrap().unwrap();
        assert!(config.automatic_retention);
        assert_eq!(config.retention.retain_days.unwrap().get(), 14);
        assert!(config.retention.max_bytes.is_none());

        draft.retain_days_enabled = false;
        draft.max_bytes_enabled = true;
        draft.max_gb_text = "3.5".into();
        let config = draft.configuration().unwrap().unwrap();
        assert!(config.retention.retain_days.is_none());
        assert_eq!(config.retention.max_bytes.unwrap().get(), 3_500_000_000);
    }

    fn row(
        release_eligible: bool,
        kept: bool,
        attention: bool,
    ) -> crate::recording_library::SealedRecord {
        crate::recording_library::SealedRecord {
            id: "capture-test".into(),
            directory: PathBuf::from("/tmp/library/capture-test"),
            closed_unix_seconds: 1,
            bytes: 42,
            frames: 1,
            authoritative_capture: false,
            release_eligible,
            kept,
            keep_needs_attention: attention,
        }
    }

    #[test]
    fn keep_actions_and_release_enablement_fail_closed_for_held_or_incomplete_rows() {
        let unkept = row(true, false, false);
        assert_eq!(keep_row_action(&unkept), KeepRowAction::Keep);
        assert!(release_row_enabled(&unkept, true, false));
        assert!(!release_row_enabled(&unkept, false, false));
        assert!(!release_row_enabled(&unkept, true, true));

        let kept = row(false, true, false);
        assert_eq!(keep_row_action(&kept), KeepRowAction::Unkeep);
        assert!(!release_row_enabled(&kept, true, false));

        let interrupted = row(false, true, true);
        assert_eq!(keep_row_action(&interrupted), KeepRowAction::Repair);
        assert!(!release_row_enabled(&interrupted, true, false));

        let incomplete = row(false, false, false);
        assert_eq!(keep_row_action(&incomplete), KeepRowAction::None);
        assert!(!release_row_enabled(&incomplete, true, false));
    }

    #[test]
    fn keep_intent_must_match_applied_folder_and_full_current_record_snapshot() {
        let parent = PathBuf::from("/tmp/recordings");
        let config = RecordingStorageConfig {
            selected_parent: parent.clone(),
            retention: RetentionPolicy::default(),
            automatic_retention: false,
        };
        let record = row(true, false, false);
        let status = RecordingStorageStatus {
            source_parent: Some(parent.clone()),
            recordings: vec![ManagedRecordingRow {
                record: record.clone(),
                closed_local: "local time".into(),
                frames: record.frames,
                bytes: record.bytes,
            }],
            ..Default::default()
        };
        assert!(current_inventory_contains_record(
            Some(&config),
            Some(&status),
            &parent,
            &record
        ));
        assert!(!current_inventory_contains_record(
            Some(&config),
            Some(&status),
            std::path::Path::new("/tmp/another-folder"),
            &record
        ));
        let changed_record = row(false, false, false);
        assert!(!current_inventory_contains_record(
            Some(&config),
            Some(&status),
            &parent,
            &changed_record
        ));
    }

    #[test]
    fn input_validation_requires_explicit_directory_and_positive_independent_limits() {
        let mut draft = RecordingStorageDraft {
            enabled: true,
            ..Default::default()
        };
        assert_eq!(
            draft.configuration().unwrap_err(),
            InputError::ParentRequired
        );
        draft.selected_parent = Some(PathBuf::from("/tmp/recordings"));
        assert!(draft
            .configuration()
            .unwrap()
            .unwrap()
            .retention
            .retain_days
            .is_none());
        draft.retain_days_enabled = true;
        draft.retain_days_text = "0".into();
        assert_eq!(
            draft.configuration().unwrap_err(),
            InputError::DaysMustBePositiveInteger
        );
        draft.retain_days_text = "7".into();
        draft.max_bytes_enabled = true;
        draft.max_gb_text = "NaN".into();
        assert_eq!(
            draft.configuration().unwrap_err(),
            InputError::GigabytesMustBePositiveFiniteNumber
        );
        draft.max_gb_text = "2.5".into();
        let config = draft.configuration().unwrap().unwrap();
        assert_eq!(config.retention.retain_days.unwrap().get(), 7);
        assert_eq!(config.retention.max_bytes.unwrap().get(), 2_500_000_000);
        draft.enabled = false;
        assert!(draft.configuration().unwrap().is_none());
    }
}
