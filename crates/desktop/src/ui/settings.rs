//! Preferences share a single reading surface. Navigation stays visible while each page scrolls.
use super::{
    reduce_workbench_motion, theme, workbench_preferences, Analyzer, ChartStyle,
    WorkbenchPreferenceState,
};
use eframe::egui::{self, Id, RichText, Stroke, Vec2};

#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub(super) enum Topic {
    #[default]
    Appearance,
    Timeline,
    Recording,
    Diagnostics,
}

pub(super) fn show_window(
    ctx: &egui::Context,
    open: &mut bool,
    contents: impl FnOnce(&mut egui::Ui, Topic),
) {
    let screen = ctx.screen_rect();
    let width = (screen.width() - 64.0).clamp(180.0, 470.0);
    let page_height = (screen.height() - 144.0).clamp(100.0, 280.0);
    let topic_id = Id::new("settings-topic");
    let mut topic = ctx
        .data(|data| data.get_temp::<Topic>(topic_id))
        .unwrap_or_default();
    let frame = egui::Frame::window(&ctx.style()).inner_margin(egui::Margin::symmetric(16, 12));
    let reduced = reduce_workbench_motion(ctx);
    egui::Window::new(RichText::new("设置").size(18.0))
        .id(Id::new("workbench-settings"))
        .open(open)
        .collapsible(false)
        .resizable(false)
        .fade_in(!reduced)
        .fade_out(!reduced)
        .default_pos(screen.center() - egui::vec2(width + 32.0, page_height + 100.0) * 0.5)
        .frame(frame)
        .show(ctx, |ui| {
            ui.set_width(width);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                for (value, label) in [
                    (Topic::Appearance, "外观"),
                    (Topic::Timeline, "时间轴"),
                    (Topic::Recording, "采集与存储"),
                    (Topic::Diagnostics, "高级诊断"),
                ] {
                    let active = topic == value;
                    let response = ui
                        .scope(|ui| {
                            ui.visuals_mut().selection.bg_fill = egui::Color32::TRANSPARENT;
                            ui.visuals_mut().widgets.inactive.bg_stroke = Stroke::NONE;
                            let text = RichText::new(label).color(if active {
                                theme::ACCENT
                            } else {
                                theme::MUTED
                            });
                            ui.selectable_label(active, text)
                        })
                        .inner;
                    if active {
                        let y = response.rect.bottom() - 1.0;
                        ui.painter().line_segment(
                            [
                                egui::pos2(response.rect.left() + 6.0, y),
                                egui::pos2(response.rect.right() - 6.0, y),
                            ],
                            Stroke::new(2.0_f32, theme::ACCENT),
                        );
                    }
                    if response.has_focus() {
                        theme::focus(ui.painter(), response.rect);
                    }
                    if response.clicked() {
                        topic = value;
                    }
                }
            });
            ui.separator();
            ui.add_space(4.0);
            egui::ScrollArea::vertical()
                .id_salt(("settings-page", topic))
                .auto_shrink([false, false])
                .max_height(page_height)
                .show(ui, |ui| {
                    ui.set_min_height(page_height);
                    ui.spacing_mut().item_spacing.y = 4.0;
                    contents(ui, topic);
                    // The navigation and scroller share a window layer. Scroll only for
                    // newly keyboard-focused controls inside this page, never its tabs.
                    if let Some(control) = ctx
                        .memory(|m| m.focused())
                        .and_then(|id| ctx.read_response(id))
                    {
                        if control.gained_focus()
                            && control.layer_id == ui.layer_id()
                            && ui.min_rect().contains(control.rect.center())
                            && !ui.clip_rect().contains_rect(control.rect)
                        {
                            let animation = if reduced {
                                egui::style::ScrollAnimation::none()
                            } else {
                                ui.style().scroll_animation
                            };
                            control.scroll_to_me_animation(None, animation);
                        }
                    }
                });
        });
    ctx.data_mut(|data| data.insert_temp(topic_id, topic));
}

fn choices<T: Copy + PartialEq>(ui: &mut egui::Ui, selected: &mut T, choices: &[(T, &str)]) {
    egui::Frame::new()
        .fill(theme::PANEL)
        .corner_radius(5)
        .inner_margin(2)
        .show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 0.0;
                ui.spacing_mut().button_padding.x = 7.0;
                ui.visuals_mut().widgets.inactive.bg_stroke = Stroke::NONE;
                for &(value, label) in choices {
                    let response = ui.selectable_value(selected, value, label);
                    if response.has_focus() {
                        theme::focus(ui.painter(), response.rect);
                    }
                }
            });
        });
}

fn section(ui: &mut egui::Ui, label: &str) {
    ui.add_space(8.0);
    theme::section_title(ui, label);
}

impl Analyzer {
    pub(super) fn appearance_settings(&mut self, ui: &mut egui::Ui) {
        let id = Id::new("workbench-preferences");
        let mut state = ui
            .ctx()
            .data(|data| data.get_temp::<WorkbenchPreferenceState>(id));
        let old = state.as_ref().map(|p| p.value.clone());
        theme::section_title(ui, "界面");
        if let Some(prefs) = state.as_mut() {
            theme::setting_row(ui, "界面和文字大小", |ui| {
                ui.horizontal_wrapped(|ui| {
                    choices(
                        ui,
                        &mut prefs.value.interface_scale,
                        &[
                            (90, "90%"),
                            (100, "100%"),
                            (110, "110%"),
                            (120, "120%"),
                            (130, "130%"),
                        ],
                    );
                    let reset = ui
                        .add_enabled(
                            prefs.value.interface_scale
                                != workbench_preferences::DEFAULT_INTERFACE_SCALE,
                            egui::Button::new("恢复默认").frame(false),
                        )
                        .on_hover_text("恢复到 110%");
                    if reset.clicked() {
                        prefs.value.interface_scale =
                            workbench_preferences::DEFAULT_INTERFACE_SCALE;
                    }
                });
            });
        }
        theme::setting_row(ui, "窗口大小", |ui| {
            if ui
                .add(theme::control_button("使用紧凑窗口"))
                .on_hover_text("将主窗口调整为 780 × 560")
                .clicked()
            {
                ui.ctx()
                    .send_viewport_cmd(egui::ViewportCommand::InnerSize(Vec2::new(780.0, 560.0)));
            }
        });
        if let (Some(mut state), Some(previous)) = (state, old) {
            section(ui, "新会话默认显示");
            theme::setting_row(ui, "右侧面板", |ui| {
                let mut packets = state.value.right_page == "packets";
                choices(ui, &mut packets, &[(false, "筛选"), (true, "报文")]);
                state.value.right_page = if packets { "packets" } else { "filter" }.into();
            });
            if state.value != previous {
                if state.value.interface_scale != previous.interface_scale {
                    ui.ctx()
                        .set_zoom_factor(f32::from(state.value.interface_scale) / 100.0);
                }
                self.persist_ui_preferences(ui.ctx(), state);
            }
        }
    }

    fn persist_ui_preferences(&mut self, ctx: &egui::Context, mut state: WorkbenchPreferenceState) {
        let id = Id::new("workbench-preferences");
        if state.writable {
            if let Err(error) = workbench_preferences::application_path()
                .and_then(|path| workbench_preferences::store(&path, &state.value))
            {
                state.writable = false;
                self.status = format!("工作台设置已生效，保存失败：{error}");
            }
        } else {
            self.status = "工作台设置已在本次运行生效，未写入偏好文件。".into();
        }
        ctx.data_mut(|data| data.insert_temp(id, state));
    }

    pub(super) fn timeline_settings(&mut self, ui: &mut egui::Ui) -> bool {
        theme::section_title(ui, "时间图").on_hover_text(super::plot_ui::RATE_AXIS_TOOLTIP);
        theme::setting_row(ui, "图形样式", |ui| {
            choices(
                ui,
                &mut self.chart_style,
                &[
                    (ChartStyle::Bars, "柱状"),
                    (ChartStyle::Line, "折线"),
                    (ChartStyle::Smooth, "平滑"),
                ],
            );
        });
        theme::setting_row(ui, "轨道显示", |ui| {
            ui.checkbox(&mut self.show_comparison_guides, "跨轨标记选区两端");
            ui.checkbox(&mut self.show_idle_tracks, "显示无活动轨道");
        });
        section(ui, "自动轨道");
        let (mut apps, mut processes) = self.session_track_visibility(ui.ctx());
        let previous = (apps, processes);
        theme::setting_row(ui, "当前会话", |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.checkbox(&mut apps, "应用汇总")
                    .on_hover_text("按记录的进程名称汇总；不代表已确认应用身份。");
                ui.checkbox(&mut processes, "进程明细");
            });
        });
        if (apps, processes) != previous {
            let id = Id::new(("session-track-visibility", self.session_generation));
            ui.ctx()
                .data_mut(|data| data.insert_temp(id, (apps, processes)));
            if (!processes && matches!(self.track_scope, super::TrackScope::App(_)))
                || (!apps && matches!(self.track_scope, super::TrackScope::RecordedName(_, _)))
            {
                self.track_scope = super::TrackScope::Overall;
                self.cancel_pending_frame_query();
                self.packet_list_request = None;
                self.rebuild_filter();
            }
        }
        if let Some(mut preferences) = ui
            .ctx()
            .data(|d| d.get_temp::<WorkbenchPreferenceState>(Id::new("workbench-preferences")))
        {
            let old_defaults = (
                preferences.value.auto_apps,
                preferences.value.auto_processes,
            );
            theme::setting_row(ui, "新会话默认", |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.checkbox(&mut preferences.value.auto_apps, "应用汇总");
                    ui.checkbox(&mut preferences.value.auto_processes, "进程明细");
                });
            });
            if old_defaults
                != (
                    preferences.value.auto_apps,
                    preferences.value.auto_processes,
                )
            {
                self.persist_ui_preferences(ui.ctx(), preferences);
            }
        }
        section(ui, "实时跟随");
        theme::setting_row(ui, "新采集的默认视窗", |ui| {
            ui.add(egui::Slider::new(&mut self.live_window_seconds, 1.0..=300.0).suffix(" 秒"))
                .on_hover_text("跟随时，最新报文固定在视窗宽度的 80% 处");
        });
        let mut follow = false;
        if self.session.format() == "live" {
            theme::setting_row(ui, "当前视窗", |ui| {
                follow = ui
                    .add_enabled(
                        !self.follow_live || self.overview_context.is_some(),
                        theme::control_button("回到最新"),
                    )
                    .clicked();
            });
        }
        follow
    }

    pub(super) fn capture_settings(&mut self, ui: &mut egui::Ui) {
        if self.capture.capabilities().available {
            theme::section_title(ui, "本机采集");
            ui.add_enabled_ui(!self.capture_busy(), |ui| {
                theme::setting_row(ui, "网卡", |ui| {
                    ui.horizontal_wrapped(|ui| {
                        egui::ComboBox::from_id_salt("capture-interface")
                            .width(136.0)
                            .truncate()
                            .selected_text(if self.capture.interface.is_empty() {
                                "选择网卡"
                            } else {
                                &self.capture.interface
                            })
                            .show_ui(ui, |ui| {
                                for interface in &self.capture.interfaces {
                                    ui.selectable_value(
                                        &mut self.capture.interface,
                                        interface.clone(),
                                        interface,
                                    );
                                }
                            });
                        if ui.add(theme::control_button("刷新网卡")).clicked() {
                            self.status = match self.capture.refresh() {
                                Err(error) => format!("无法获取网卡：{error}。"),
                                Ok(()) if self.capture.interfaces.is_empty() => {
                                    "未发现可用网卡，请检查网络连接。".into()
                                }
                                Ok(()) => {
                                    format!("已刷新网卡，当前选择 {}。", self.capture.interface)
                                }
                            };
                        }
                    });
                });
                theme::setting_row(ui, "采集条件", |ui| {
                    let field = ui.add(
                        egui::TextEdit::singleline(&mut self.capture.filter)
                            .id_source("capture-bpf")
                            .hint_text("留空采集全部报文")
                            .desired_width(ui.available_width().min(300.0)),
                    );
                    field.widget_info(|| {
                        egui::WidgetInfo::labeled(
                            egui::WidgetType::TextEdit,
                            ui.is_enabled(),
                            "BPF 采集条件",
                        )
                    });
                    field.on_hover_text("下次采集使用此 BPF 条件，例如 udp port 53。");
                });
            });
            theme::setting_row(ui, "下次采集", |ui| {
                ui.add_enabled(
                    !self.capture_busy(),
                    egui::Checkbox::new(&mut self.capture.process_capture, "采集进程归属（macOS）"),
                );
                ui.checkbox(&mut self.index_next_capture, "实时保存索引")
                    .on_hover_text(
                        "下次采集开始后实时写入实收报文的索引。停止后可另存为索引会话。",
                    );
            });
            ui.add_space(8.0);
        } else {
            theme::caption(ui, "当前平台没有可用的本机采集后端。");
        }
    }

    #[cfg(target_os = "macos")]
    pub(super) fn recording_settings(
        &mut self,
        ui: &mut egui::Ui,
    ) -> Option<crate::recording_storage_view::RecordingStorageIntent> {
        if let Some(error) = &self.storage_preferences_error {
            ui.colored_label(theme::ERROR, error);
        }
        let available = self.storage_draft.enabled && self.storage_draft.selected_parent.is_some();
        let current = self.managed_config.as_ref().is_some_and(|config| {
            self.storage_status.as_ref().is_some_and(|status| {
                status.source_parent.as_ref() == Some(&config.selected_parent)
            })
        });
        let busy = self.capture_busy();
        crate::recording_storage_view::show_recording_storage(
            ui,
            &mut self.storage_draft,
            self.storage_status.as_ref(),
            self.storage_preview.as_ref(),
            &crate::recording_storage_view::RecordingStorageCapabilities {
                preview_available: available,
            },
            busy,
            self.storage_release_review_rx.is_some()
                || self.storage_release_exec_rx.is_some()
                || self.storage_keep_rx.is_some(),
            self.storage_reviewed_release.as_ref(),
            self.storage_release_notice.as_deref(),
            current,
            self.storage_keep_target
                .as_ref()
                .map(|(_, id, _)| id.as_str()),
            self.managed_config.is_some() || self.storage_preferences_error.is_some(),
        )
    }
}
