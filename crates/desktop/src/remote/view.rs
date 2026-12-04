use super::*;
use eframe::egui::{self, Button, Color32, Key, RichText, TextEdit, Ui};

impl Remote {
    /// Top toolbar controls, designed for a 190 px budget.
    pub fn show_listen_action(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        let width = ui.available_width().min(190.0);
        ui.allocate_ui_with_layout(
            egui::vec2(width, ui.spacing().interact_size.y),
            egui::Layout::left_to_right(egui::Align::Center),
            |ui| {
                ui.horizontal_wrapped(|ui| {
                    let active = is_active(&self.recording);
                    if active {
                        ui.label(s(&self.recording["interface"]));
                        let id = string(&self.recording["session_id"]).unwrap_or_default();
                        if ui
                            .add_enabled(
                                self.ready()
                                    && self.recording_status_is_current()
                                    && self.recording["state"] == "running",
                                Button::new("停止监听"),
                            )
                            .clicked()
                        {
                            self.request(Op::Stop, json!({"session_id": id}), ctx);
                        }
                    } else {
                        let enabled = self.link == Link::Available
                            && self.pending.is_none()
                            && self.pending_start.is_none()
                            && self.profile == Profile::Official
                            && !self.one_click;
                        ui.add_enabled_ui(enabled, |ui| {
                            egui::ComboBox::from_id_salt("remote_top_interface")
                                .selected_text(if self.interface.is_empty() {
                                    "选择网卡"
                                } else {
                                    &self.interface
                                })
                                .width(78.0)
                                .show_ui(ui, |ui| {
                                    for item in &self.interfaces {
                                        if let Some(name) = item["name"].as_str() {
                                            ui.add_enabled_ui(item["supported"] == true, |ui| {
                                                ui.selectable_value(
                                                    &mut self.interface,
                                                    name.to_owned(),
                                                    format!("{} · {}", name, s(&item["state"])),
                                                );
                                            });
                                        }
                                    }
                                });
                        });
                        let preparing = self.one_click || self.pending.is_some();
                        if ui
                            .add_enabled(
                                enabled && !self.interface.is_empty(),
                                primary_button(if preparing {
                                    "正在准备…"
                                } else {
                                    "开始监听"
                                }),
                            )
                            .clicked()
                        {
                            self.begin_listening(ctx);
                        }
                    }
                });
            },
        );
    }
    pub fn show(&mut self, ctx: &egui::Context) {
        self.poll(ctx);
        self.schedule(ctx);
    }

    /// Idempotent entry for the remote tab; only reads the existing service.
    pub fn enter_view(&mut self, ctx: &egui::Context) {
        if !self.entered {
            self.entered = true;
            if self.link == Link::Disconnected
                && self.pending.is_none()
                && !self.host.trim().is_empty()
            {
                self.connect(ctx);
            }
        }
    }

    /// Connection, capture control and session chooser for the shared analyzer.
    pub fn show_controls(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        self.enter_view(ctx);
        self.connection_bar(
            ui,
            ctx,
            self.profile == super::transport::Profile::PreviewV4,
        );
        self.recording_bar(ui, ctx);
        let mut chosen = None;
        ui.horizontal_wrapped(|ui| {
            ui.strong("远端会话");
            ui.add_enabled_ui(self.ready(), |ui| {
                egui::ComboBox::from_id_salt("remote_analyzer_session")
                    .selected_text(if self.session.is_empty() {
                        "选择会话".to_owned()
                    } else {
                        session_caption(&self.status)
                    })
                    .width(230.0_f32.min(ui.available_width().max(150.0)))
                    .show_ui(ui, |ui| {
                        for item in &self.sessions {
                            if let Some(id) = item["session_id"].as_str() {
                                if ui
                                    .selectable_label(
                                        self.session == id,
                                        format!(
                                            "{} · {}",
                                            session_state(item),
                                            session_caption(item)
                                        ),
                                    )
                                    .clicked()
                                {
                                    chosen = Some(id.to_owned());
                                }
                            }
                        }
                    });
                if ui.button("刷新会话").clicked() {
                    self.discover(ctx);
                }
                if let Some(cursor) = self.sessions_next.clone() {
                    if ui.button("更多会话").clicked() {
                        self.request(
                            Op::Sessions { append: true },
                            json!({"after_session_id":cursor,"limit":32}),
                            ctx,
                        );
                    }
                }
            });
        });
        if let Some(id) = chosen {
            self.select_session(&id);
        }
        if let Some((_, message)) = &self.error {
            ui.colored_label(ui.visuals().error_fg_color, message);
        }
        if let Some(message) = &self.notice {
            ui.label(message);
        }
    }

    /// Render the remote workspace in the application's main content area.
    /// First entry reads the existing service only; subsequent entries preserve state.
    pub fn show_content(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        self.enter_view(ctx);
        if self.ready()
            && self.page.snapshot.is_some()
            && self.buckets.snapshot.is_none()
            && !self.auto_buckets_attempted
            && !self.bucket_start.is_empty()
            && !self.bucket_end.is_empty()
            && !self.bucket_width.is_empty()
        {
            self.auto_buckets_attempted = true;
            self.query_buckets(false, ctx);
        }
        let preview = self.profile == super::transport::Profile::PreviewV4;
        self.connection_bar(ui, ctx, preview);
        ui.separator();
        self.recording_bar(ui, ctx);
        if self.session.is_empty() && self.sessions.is_empty() && self.link != Link::Available {
            return;
        }
        ui.separator();
        egui::ScrollArea::vertical()
            .id_salt("remote_workbench_body")
            .auto_shrink([false, true])
            .show(ui, |ui| self.workbench(ui, ctx));
    }

    fn connection_bar(&mut self, ui: &mut Ui, ctx: &egui::Context, preview: bool) {
        let now = Instant::now();
        let available = self.link == Link::Available;
        let connecting = self.link == Link::Connecting;
        let recent = self
            .last_rx
            .is_some_and(|seen| now.duration_since(seen) < STALE_INTERVAL);
        let (state, color) = match self.link {
            Link::Connecting => ("正在连接", ui.visuals().weak_text_color()),
            Link::Available if recent => ("可访问", active_color(ui)),
            Link::Available => ("上次可访问", ui.visuals().weak_text_color()),
            Link::Disconnected if self.last_rx.is_none() => {
                ("尚未连接", ui.visuals().weak_text_color())
            }
            Link::Disconnected => ("查看已断开", ui.visuals().weak_text_color()),
            Link::Lost => ("连接失效", ui.visuals().error_fg_color),
        };
        ui.horizontal_wrapped(|ui| {
            ui.strong("SSH 主机");
            let editable = (!available || self.source.is_empty()) && self.pending.is_none();
            let host = if available && !self.source.is_empty() {
                ui.label(RichText::new(&self.source).strong())
            } else {
                ui.add_enabled(
                    editable,
                    TextEdit::singleline(&mut self.host)
                        .desired_width(120.0)
                        .char_limit(255),
                )
            };
            if preview {
                ui.label(RichText::new("v4 预览").strong().color(metadata_color(ui)))
                    .on_hover_text("当前查看预览服务。");
            }
            let enter = submitted(ui, &host);
            if !available
                && !connecting
                && (ui
                    .add_enabled(
                        self.pending.is_none(),
                        primary_button(if self.last_rx.is_some() || self.error.is_some() {
                            "重试"
                        } else {
                            "连接"
                        }),
                    )
                    .clicked()
                    || editable && enter)
            {
                self.connect(ctx);
            }
            if (available || connecting)
                && ui
                    .button(if available {
                        "断开查看"
                    } else {
                        "取消连接"
                    })
                    .on_hover_text("断开本机查看。远端会话由采集服务继续管理。")
                    .clicked()
            {
                self.disconnect();
            }
            if self
                .pending
                .as_ref()
                .is_some_and(|request| request.op == Op::Hello)
            {
                ui.label("正在连接");
            } else {
                ui.colored_label(color, state).on_hover_text(
                    "每次操作通过 SSH 联系采集主机。若采集接口能观测到这些连接，录制会包含相应的报文。",
                );
            }
            if let Some(last_rx) = self.last_rx {
                let when = format!("最近响应 {}", elapsed(now.duration_since(last_rx)));
                if !recent || !available {
                    ui.label(RichText::new(&when).small().color(metadata_color(ui)));
                }
                if !self.server.is_empty() && self.server != self.source {
                    ui.label(
                        RichText::new(&self.server)
                            .small()
                            .color(metadata_color(ui)),
                    )
                    .on_hover_text(format!("采集主机 {} · {when}", self.server));
                } else if recent && available {
                    host.clone().on_hover_text(when);
                }
            }
        });
    }

    fn recording_status_is_current(&self) -> bool {
        self.link == Link::Available
            && self
                .recording_checked
                .is_some_and(|t| t.elapsed() < STALE_INTERVAL)
    }

    fn recording_bar(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        let ready = self.ready();
        let link_available = self.link == Link::Available;
        let active = is_active(&self.recording);
        let known = self.recording_status_is_current();
        let idle = link_available
            && self
                .idle_checked
                .is_some_and(|t| t.elapsed() < STALE_INTERVAL);
        let running = self.recording["state"] == "running";
        let report = if active && known {
            format!(
                "{} · {} · {}",
                session_state(&self.recording),
                s(&self.recording["interface"]),
                committed_frames(&self.recording)
            )
        } else if active {
            format!(
                "状态待确认 · {} 上次{} · {} · {}",
                self.source,
                session_state(&self.recording),
                s(&self.recording["interface"]),
                committed_frames(&self.recording)
            )
        } else if idle {
            "当前无录制".into()
        } else if !self.recording.is_null() {
            format!("状态待确认 · 上次{}", session_state(&self.recording))
        } else {
            "录制状态待确认".into()
        };
        let recording_id = self.recording["session_id"]
            .as_str()
            .unwrap_or_default()
            .to_owned();

        if link_available || !self.recording.is_null() || self.pending_start.is_some() {
            ui.horizontal_wrapped(|ui| {
                ui.strong("远端录制");
                let color = if active && known {
                    active_color(ui)
                } else if active {
                    ui.visuals().warn_fg_color
                } else {
                    ui.visuals().text_color()
                };
                ui.colored_label(color, report).on_hover_text(if active {
                    recording_id.as_str()
                } else {
                    "状态来自最近一次远端采集查询"
                });
                if active {
                    if self.session != recording_id
                        && ui.add_enabled(ready, Button::new("查看当前录制")).clicked()
                    {
                        self.select_session(&recording_id);
                        self.query_rows(RowNav::First, ctx);
                    }
                    if ui
                        .add_enabled(
                            ready && known && running,
                            Button::new(
                                RichText::new("停止录制").color(ui.visuals().error_fg_color),
                            ),
                        )
                        .on_hover_text(format!("结束远端录制 {recording_id}"))
                        .clicked()
                    {
                        self.request(Op::Stop, json!({"session_id":recording_id}), ctx);
                    }
                    if known {
                        kernel_drops(ui, &self.recording);
                    }
                }
            });
        }
        if let Some((interface, id)) = self.pending_start.clone() {
            ui.horizontal_wrapped(|ui| {
                ui.colored_label(ui.visuals().warn_fg_color, "开始请求待确认");
                if ui.add_enabled(ready, Button::new("重试同一请求")).clicked() {
                    self.request(
                        Op::Start,
                        json!({"interface":interface,"session_id":id}),
                        ctx,
                    );
                }
                if ui.add_enabled(ready, Button::new("查询请求状态")).clicked() {
                    self.request_status(&id, ctx);
                }
                if ui
                    .add_enabled(self.pending.is_none(), Button::new("结束核对"))
                    .on_hover_text("结束本机对该开始请求的跟踪。远端继续管理已创建的会话。")
                    .clicked()
                {
                    self.pending_start = None;
                }
            });
        }
        if let Some(request) = &self.pending {
            if request.op != Op::Status || self.discovery {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(
                        if self.link == Link::Disconnected && request.op != Op::Hello {
                            "正在结束上次请求"
                        } else {
                            operation_label(request.op)
                        },
                    );
                });
            }
        }
        if let Some(download) = &self.download {
            let written = download.written.load(std::sync::atomic::Ordering::Acquire);
            ui.add(
                egui::ProgressBar::new((written as f64 / download.total as f64) as f32).text(
                    format!(
                        "{} / {}",
                        byte_size(&json!(written)),
                        byte_size(&json!(download.total))
                    ),
                ),
            );
        }
        if let Some((_, error)) = &self.error {
            ui.colored_label(ui.visuals().error_fg_color, error);
        }
        if let Some(notice) = &self.notice {
            ui.weak(notice);
        }
    }

    fn workbench(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        let ready = self.ready();
        let mut chosen = None;
        ui.horizontal_wrapped(|ui| {
            ui.strong("查看会话");
            ui.add_enabled_ui(ready, |ui| {
                let label = if self.session.is_empty() {
                    "选择会话".into()
                } else {
                    session_caption(&self.status)
                };
                let picker = egui::ComboBox::from_id_salt("remote_session")
                    .selected_text(label)
                    .width(230.0_f32.min(ui.available_width().max(150.0)))
                    .show_ui(ui, |ui| {
                        for entry in &self.sessions {
                            if let Some(id) = entry["session_id"].as_str() {
                                if ui
                                    .selectable_label(
                                        self.session == id,
                                        format!(
                                            "{} · {}",
                                            session_state(entry),
                                            session_caption(entry)
                                        ),
                                    )
                                    .on_hover_text(format!("会话编号 {id}"))
                                    .clicked()
                                {
                                    chosen = Some(id.to_owned());
                                }
                            }
                        }
                    });
                if !self.session.is_empty() {
                    picker
                        .response
                        .on_hover_text(format!("会话编号 {}", self.session));
                }
            });
            if ui
                .add_enabled(ready, Button::new("刷新会话"))
                .on_hover_text("重新读取接口和会话目录")
                .clicked()
            {
                self.discover(ctx);
            }
            if let Some(cursor) = self.sessions_next.clone() {
                if ui.add_enabled(ready, Button::new("更多会话")).clicked() {
                    self.request(
                        Op::Sessions { append: true },
                        json!({"after_session_id":cursor,"limit":32}),
                        ctx,
                    );
                }
            }
        });
        if let Some(id) = chosen {
            if self.session != id && self.ready() {
                self.notice = None;
                ui.data_mut(|d| {
                    d.remove::<String>(egui::Id::new(("remote-detail-route", &self.source, &id)))
                });
                self.select_session(&id);
                self.query_rows(RowNav::First, ctx);
            }
        }
        if self.session.is_empty() {
            ui.add_space(18.0);
            if self.pending.is_none() {
                if self.link == Link::Available {
                    ui.label("选择已有会话，或从采集接口开始录制。");
                } else {
                    ui.label("连接采集主机后，即可查看远端会话。");
                }
            }
            return;
        }
        let narrow = ui.available_width() < 790.0;
        let detail_route = egui::Id::new(("remote-detail-route", &self.source, &self.session));
        let has_detail = !self.packet.is_null()
            || self
                .pending
                .as_ref()
                .is_some_and(|job| job.op == Op::Packet);
        let requested = ui.data(|d| d.get_temp::<String>(detail_route));
        if let Some(id) = requested.filter(|_| narrow) {
            ui.separator();
            if ui.button("← 返回报文").clicked() {
                ui.data_mut(|d| d.remove::<String>(detail_route));
                self.focus_row = self
                    .page
                    .rows
                    .iter()
                    .position(|row| row["packet_id"].as_str() == Some(&id))
                    .map(|index| (index, true));
                ui.ctx().request_repaint();
            }
            if self
                .pending
                .as_ref()
                .is_some_and(|job| job.op == Op::Packet)
            {
                ui.label(format!("正在读取帧 #{id}…"));
            } else if self.packet["row"]["packet_id"].as_str() == Some(&id) {
                self.inspector(ui);
            } else {
                ui.label(format!("尚未取得帧 #{id} 的详情。"));
            }
            return;
        }
        self.session_summary(ui);
        ui.add_space(5.0);
        if ui
            .collapsing("报文筛选", |ui| self.filter_editor(ui))
            .body_returned
            == Some(true)
        {
            self.query_rows(RowNav::First, ctx);
        }
        egui::CollapsingHeader::new("时间分布")
            .default_open(true)
            .show(ui, |ui| self.bucket_view(ui, ctx));
        ui.collapsing("封存片段", |ui| self.archive_view(ui, ctx));
        ui.separator();
        self.row_tools(ui, ctx);
        if !narrow && has_detail {
            ui.columns(2, |columns| {
                self.row_list(&mut columns[0], ctx, 335.0);
                self.inspector(&mut columns[1]);
            });
        } else if let Some(id) = self.row_list(ui, ctx, if narrow { 225.0 } else { 335.0 }) {
            if narrow {
                ui.data_mut(|d| d.insert_temp(detail_route, id));
                ui.ctx().request_repaint();
            }
        }
    }

    fn session_summary(&self, ui: &mut Ui) {
        if self.link != Link::Available {
            ui.colored_label(
                ui.visuals().warn_fg_color,
                format!("{} · 断开前的会话数据", self.source),
            );
        }
        if self.status.is_null() {
            return;
        }
        ui.horizontal_wrapped(|ui| {
            let in_recording_header = self.recording_status_is_current()
                && is_active(&self.recording)
                && self.status["session_id"]
                    .as_str()
                    .is_some_and(|id| Some(id) == self.recording["session_id"].as_str())
                && self.status["state"] == self.recording["state"]
                && self.status["packets"] == self.recording["packets"];
            if !in_recording_header {
                let prefix = if self.link != Link::Available || is_active(&self.status) {
                    "上次"
                } else {
                    "会话"
                };
                ui.label(
                    RichText::new(format!(
                        "{prefix}{} · {}",
                        session_state(&self.status),
                        committed_frames(&self.status)
                    ))
                    .color(metadata_color(ui)),
                );
            }
            if !in_recording_header
                || self.status["kernel_dropped"] != self.recording["kernel_dropped"]
            {
                kernel_drops(ui, &self.status);
            }
            ui.colored_label(
                metadata_color(ui),
                format!("截断 {}", s(&self.status["truncated"])),
            );
            if let Some(count) = unsigned(&self.status["observed_uncommitted"]).filter(|&n| n > 0) {
                ui.colored_label(
                    ui.visuals().warn_fg_color,
                    format!("观测到 {count} 帧未提交"),
                );
            } else if self.status["observed_uncommitted"].is_null()
                && matches!(
                    self.status["state"].as_str(),
                    Some("failed" | "interrupted")
                )
            {
                ui.colored_label(metadata_color(ui), "未提交帧数未知");
            }
            if let Some(reason) = self.status["stop_reason"].as_str() {
                ui.colored_label(metadata_color(ui), format!("结束原因 {reason}"))
                    .on_hover_text(self.status["message"].as_str().unwrap_or(reason));
            }
            let used = byte_size(&self.status["project_used_bytes"]);
            let quota = byte_size(&self.status["project_quota_bytes"]);
            ui.colored_label(metadata_color(ui), format!("项目录制配额 {used} / {quota}"))
                .on_hover_text("远端物理盘的剩余空间未上报");
        });
    }

    fn filter_editor(&mut self, ui: &mut Ui) -> bool {
        let mut apply = false;
        ui.add_enabled_ui(self.ready(), |ui| {
            ui.horizontal_wrapped(|ui| {
                apply |= input(ui, "协议", &mut self.filter_protocol, 78.0);
                apply |= input(ui, "源 IP", &mut self.source_ip, 106.0);
                apply |= input(ui, "目的 IP", &mut self.destination_ip, 106.0);
            });
            ui.horizontal_wrapped(|ui| {
                apply |= input(ui, "源 MAC", &mut self.source_mac, 126.0);
                apply |= input(ui, "目的 MAC", &mut self.destination_mac, 126.0);
            });
            ui.horizontal_wrapped(|ui| {
                let mut relative_enter = input(ui, "首帧后起始秒", &mut self.relative_start, 80.0);
                relative_enter |= input(ui, "结束秒（不含）", &mut self.relative_end, 80.0);
                if ui.button("应用相对时段").clicked() || relative_enter {
                    match self.set_relative_range() {
                        Ok(()) => {
                            self.notice = None;
                            apply = true;
                        }
                        Err(error) => self.notice = Some(error),
                    }
                }
            });
            ui.horizontal_wrapped(|ui| {
                apply |= input(ui, "起始 ns", &mut self.row_start, 147.0);
                apply |= input(ui, "结束 ns（不含）", &mut self.row_end, 147.0);
            });
            ui.horizontal_wrapped(|ui| {
                apply |= ui.button("应用筛选").clicked();
                if ui.button("清空筛选").clicked() {
                    self.filter_protocol.clear();
                    self.source_ip.clear();
                    self.destination_ip.clear();
                    self.source_mac.clear();
                    self.destination_mac.clear();
                    self.row_start.clear();
                    self.row_end.clear();
                    self.relative_start.clear();
                    self.relative_end.clear();
                    apply = true;
                }
                if self.page.snapshot.is_some() && self.page.signature != self.row_signature() {
                    self.follow_rows = false;
                    ui.weak("筛选已更改，应用后更新报文");
                }
            });
        });
        apply
    }

    fn row_tools(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        let browse = self.ready();
        let same_query = self.page.signature == self.row_signature();
        ui.horizontal_wrapped(|ui| {
            ui.strong("报文");
            if ui.add_enabled(browse, Button::new("首页")).clicked() {
                self.query_rows(RowNav::First, ctx);
            }
            if ui
                .add_enabled(
                    browse && same_query && !self.page.previous.is_empty(),
                    Button::new("上一页"),
                )
                .clicked()
            {
                self.query_rows(RowNav::Previous, ctx);
            }
            if ui
                .add_enabled(
                    browse && same_query && self.page.next.is_some(),
                    Button::new("下一页"),
                )
                .clicked()
            {
                self.query_rows(RowNav::Next, ctx);
            }
            if ui
                .add_enabled(
                    browse && unsigned(&self.status["packets"]).is_some(),
                    Button::new("最新帧"),
                )
                .on_hover_text("在会话最近 128 个已提交帧中应用当前筛选")
                .clicked()
            {
                self.query_rows(RowNav::Latest, ctx);
            }
            let follows_active = self.recording["state"] == "running"
                && self.recording["session_id"].as_str() == Some(self.session.as_str());
            if ui
                .add_enabled(
                    browse && follows_active,
                    egui::Checkbox::new(&mut self.follow_rows, "跟随最新帧"),
                )
                .on_hover_text("跟随时定期更新最近 128 帧。翻页或选择报文时暂停。")
                .changed()
                && self.follow_rows
            {
                self.query_rows(RowNav::Latest, ctx);
            }
        });
        if let Some(snapshot) = &self.page.snapshot {
            ui.colored_label(
                metadata_color(ui),
                format!(
                    "{} · {} 条",
                    if self.page.latest {
                        "最近 128 帧内"
                    } else {
                        "采集顺序"
                    },
                    self.page.rows.len()
                ),
            )
            .on_hover_text(format!("本页数据截至帧 {snapshot}"));
        }
    }

    fn row_list(&mut self, ui: &mut Ui, ctx: &egui::Context, height: f32) -> Option<String> {
        if self.page.rows.is_empty() {
            let message = if self
                .pending
                .as_ref()
                .is_some_and(|request| matches!(request.op, Op::Rows(_)))
            {
                "正在查询报文…"
            } else if self.page.snapshot.is_none() {
                "选择首页或最新帧，读取会话报文。"
            } else if self.page.next.is_some() {
                "本批扫描没有命中。下一页可继续扫描同一快照。"
            } else {
                "此范围内没有匹配报文。"
            };
            ui.weak(message);
            return None;
        }
        let can_select = self.ready();
        let mut chosen = None;
        let mut focus_row = None;
        let selected = &self.packet["row"]["packet_id"];
        let mut area = egui::ScrollArea::vertical()
            .id_salt(("remote_rows", &self.session, &self.page.cursor))
            .max_height(height)
            .auto_shrink([false, true]);
        let focus_target = if can_select {
            self.focus_row.take()
        } else {
            None
        };
        if let Some((index, true)) = focus_target {
            area = area.vertical_scroll_offset(
                index.saturating_sub(2) as f32 * (24.0 + ui.spacing().item_spacing.y),
            );
        }
        area.show_rows(ui, 24.0, self.page.rows.len(), |ui, range| {
            let visible = range.clone();
            for index in range {
                let row = &self.page.rows[index];
                let label = format!(
                    "#{:<6}  {:>14}  {:<6}  {}",
                    s(&row["packet_id"]),
                    relative_label(&self.status["first_ns"], &row["time_ns"]),
                    s(&row["protocol"]),
                    s(&row["summary"]),
                );
                ui.push_id(index, |ui| {
                    let response = ui
                        .add_enabled_ui(can_select, |ui| {
                            ui.add_sized(
                                [ui.available_width(), 24.0],
                                Button::new(RichText::new(label.clone()).monospace())
                                    .selected(row["packet_id"] == *selected)
                                    .frame(false)
                                    .truncate(),
                            )
                            .on_hover_text(label)
                        })
                        .inner;
                    if response.clicked() {
                        chosen = Some(index);
                    }
                    if focus_target.is_some_and(|(target, _)| target == index) {
                        response.request_focus();
                    }
                    if response.has_focus() {
                        crate::theme::focus(ui.painter(), response.rect);
                        let adjacent = if ui.input_mut(|input| {
                            input.consume_key(egui::Modifiers::NONE, Key::ArrowDown)
                        }) {
                            Some((index + 1).min(self.page.rows.len() - 1))
                        } else if ui.input_mut(|input| {
                            input.consume_key(egui::Modifiers::NONE, Key::ArrowUp)
                        }) {
                            Some(index.saturating_sub(1))
                        } else {
                            None
                        };
                        if let Some(adjacent) = adjacent.filter(|next| *next != index) {
                            focus_row = Some((adjacent, !visible.contains(&adjacent)));
                        }
                    }
                });
            }
        });
        // Tab traverses packet buttons, Enter opens the focused packet. Up/Down
        // also opens the adjacent packet while the list owns keyboard focus.
        self.focus_row = focus_row.or(self.focus_row);
        if let Some(index) = chosen.or(focus_row.map(|(index, _)| index)) {
            if let Some(id) = string(&self.page.rows[index]["packet_id"]) {
                if selected.as_str() != Some(&id) {
                    self.follow_rows = false;
                    if !self.request(
                        Op::Packet,
                        json!({"session_id":self.session,"packet_id":id}),
                        ctx,
                    ) {
                        return None;
                    }
                }
                return chosen.map(|_| id);
            }
        }
        None
    }

    fn inspector(&mut self, ui: &mut Ui) {
        if self.packet.is_null() {
            ui.weak("正在读取报文详情…");
            return;
        }
        let row = &self.packet["row"];
        ui.horizontal_wrapped(|ui| {
            ui.strong(format!("帧 #{}", s(&row["packet_id"])));
            ui.colored_label(
                metadata_color(ui),
                format!(
                    "{} · 捕获 {} / 原始 {} B",
                    s(&row["protocol"]),
                    s(&row["captured_len"]),
                    s(&row["original_len"])
                ),
            );
            if ui.button("复制 Hex").clicked() {
                ui.ctx().copy_text(s(&self.packet["raw_hex"]));
            }
        });
        let mut jump = None;
        if let Some(fields) = self.packet["fields"].as_array() {
            ui.small("协议字段 · 字节偏移");
            egui::ScrollArea::vertical()
                .id_salt(("remote_packet_fields", &self.session, s(&row["packet_id"])))
                .max_height(145.0)
                .auto_shrink([false, true])
                .show_rows(ui, 22.0, fields.len(), |ui, range| {
                    for index in range {
                        let field = &fields[index];
                        let label = format!(
                            "{}   [{} +{}]   {}",
                            s(&field["name"]),
                            s(&field["offset"]),
                            s(&field["len"]),
                            s(&field["hex"])
                        );
                        ui.push_id(index, |ui| {
                            let response = ui
                                .add_sized(
                                    [ui.available_width(), 22.0],
                                    Button::new(RichText::new(label.clone()).monospace())
                                        .selected(self.field == Some(index))
                                        .frame(false)
                                        .truncate(),
                                )
                                .on_hover_text(label);
                            if response.clicked() {
                                self.field = Some(index);
                                jump = byte_range(field, self.raw_bytes.len())
                                    .map(|range| range.start / HEX_COLUMNS);
                            }
                            response.context_menu(|ui| {
                                if ui.button("复制字段 Hex").clicked() {
                                    ui.ctx().copy_text(s(&field["hex"]));
                                    ui.close_menu();
                                }
                            });
                        });
                    }
                });
        }
        if self.packet["truncated_fields"] == true {
            ui.weak("远端响应仅包含前 256 个字段。");
        }
        ui.small("原始字节 · ASCII");
        self.hex_view(ui, jump);
    }

    fn hex_view(&self, ui: &mut Ui, jump: Option<usize>) {
        let selected = self
            .field
            .and_then(|index| self.packet["fields"].get(index))
            .and_then(|field| byte_range(field, self.raw_bytes.len()));
        let id = (
            "remote_packet_hex",
            &self.session,
            s(&self.packet["row"]["packet_id"]),
        );
        let mut area = egui::ScrollArea::both()
            .auto_shrink([false, true])
            .id_salt(id)
            .max_height(145.0);
        let line_height = ui.text_style_height(&egui::TextStyle::Monospace);
        if let Some(line) = jump {
            area = area
                .vertical_scroll_offset(line as f32 * (line_height + ui.spacing().item_spacing.y));
        }
        let font = egui::TextStyle::Monospace.resolve(ui.style());
        let fg = ui.visuals().text_color();
        let muted = ui.visuals().weak_text_color();
        let highlight = ui.visuals().selection.bg_fill;
        area.show_rows(
            ui,
            line_height,
            self.raw_bytes.len().div_ceil(HEX_COLUMNS),
            |ui, rows| {
                for row in rows {
                    let start = row * HEX_COLUMNS;
                    let bytes =
                        &self.raw_bytes[start..(start + HEX_COLUMNS).min(self.raw_bytes.len())];
                    let mut job = egui::text::LayoutJob::default();
                    job.wrap.max_width = f32::INFINITY;
                    let format = |color, bg| egui::TextFormat {
                        font_id: font.clone(),
                        color,
                        background: bg,
                        ..Default::default()
                    };
                    job.append(
                        &format!("{start:04x}  "),
                        0.0,
                        format(muted, Color32::TRANSPARENT),
                    );
                    for (idx, byte) in bytes.iter().enumerate() {
                        let bg = if selected
                            .as_ref()
                            .is_some_and(|r| r.contains(&(start + idx)))
                        {
                            highlight
                        } else {
                            Color32::TRANSPARENT
                        };
                        job.append(&format!("{byte:02x}"), 0.0, format(fg, bg));
                        job.append(" ", 0.0, format(fg, Color32::TRANSPARENT));
                    }
                    job.append(
                        &" ".repeat((HEX_COLUMNS - bytes.len()) * 3 + 1),
                        0.0,
                        format(muted, Color32::TRANSPARENT),
                    );
                    for (idx, byte) in bytes.iter().enumerate() {
                        let bg = if selected
                            .as_ref()
                            .is_some_and(|r| r.contains(&(start + idx)))
                        {
                            highlight
                        } else {
                            Color32::TRANSPARENT
                        };
                        let text = if (32..=126).contains(byte) {
                            char::from(*byte)
                        } else {
                            '.'
                        };
                        job.append(&text.to_string(), 0.0, format(fg, bg));
                    }
                    ui.label(job);
                }
            },
        );
    }

    fn archive_view(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        let ready = self.ready();
        let mut choose = None;
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(
                    ready,
                    Button::new(if self.archive.loaded {
                        "刷新目录"
                    } else {
                        "读取目录"
                    }),
                )
                .clicked()
            {
                self.request(
                    Op::Segments,
                    json!({"session_id":self.session,"limit":32}),
                    ctx,
                );
            }
            if let Some(after) = self.archive.next {
                if ui.add_enabled(ready, Button::new("下一批")).clicked() {
                    self.request(
                        Op::Segments,
                        json!({"session_id":self.session,"limit":32,"after_segment":after}),
                        ctx,
                    );
                }
            }
        });
        if self.archive.loaded && self.archive.segments.is_empty() {
            ui.weak("当前目录中没有已封存的 PCAP 片段。");
        } else if !self.archive.segments.is_empty() {
            ui.weak("仅保存所选片段中已提交的报文。");
            egui::ScrollArea::vertical()
                .id_salt(("remote_archive_list", &self.session))
                .max_height(144.0)
                .show(ui, |ui| {
                    for &segment in &self.archive.segments {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(format!(
                                "片段 {} · {}",
                                segment.number,
                                byte_size(&json!(segment.bytes))
                            ));
                            if ui
                                .add_enabled(
                                    ready && self.save_dialog.is_none(),
                                    Button::new("保存 PCAP…"),
                                )
                                .clicked()
                            {
                                choose = Some(segment);
                            }
                        });
                    }
                });
        }
        if let Some(segment) = choose {
            self.save_intent = Some(segment);
        }
        if self.save_dialog.is_some() {
            ui.weak("在系统面板选择保存位置");
        }
    }

    fn bucket_view(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        let ready = self.ready();
        let same_query = self.buckets.signature == self.bucket_signature();
        ui.add_enabled_ui(ready, |ui| {
            ui.horizontal_wrapped(|ui| {
                let mut search = input(ui, "起始 ns", &mut self.bucket_start, 140.0);
                search |= input(ui, "结束 ns（不含）", &mut self.bucket_end, 140.0);
                search |= input(ui, "桶宽 ns", &mut self.bucket_width, 92.0);
                if ui.button("查询时间桶").clicked() || search {
                    self.query_buckets(false, ctx);
                }
                if ui
                    .add_enabled(
                        same_query && self.buckets.next.is_some(),
                        Button::new("继续扫描"),
                    )
                    .clicked()
                {
                    self.query_buckets(true, ctx);
                }
            });
        });
        if same_query && self.buckets.snapshot.is_some() {
            ui.weak(format!(
                "{} · 峰值 {} 帧/桶",
                if self.buckets.next.is_some() {
                    "部分扫描"
                } else {
                    "扫描完成"
                },
                self.buckets
                    .counts
                    .iter()
                    .map(|item| number(&item["count"]))
                    .max()
                    .unwrap_or(0)
            ));
            let (rect, _) = ui
                .allocate_exact_size(egui::vec2(ui.available_width(), 64.0), egui::Sense::hover());
            let painter = ui.painter_at(rect);
            painter.rect_filled(rect, 3, ui.visuals().faint_bg_color);
            let start = self.bucket_start.parse::<u64>().unwrap_or(0);
            let end = self
                .bucket_end
                .parse::<u128>()
                .unwrap_or(u128::from(start) + 1);
            let width = self.bucket_width.parse::<u64>().unwrap_or(1).max(1);
            let span = end.saturating_sub(u128::from(start)).max(1) as f64;
            let peak = self
                .buckets
                .counts
                .iter()
                .map(|b| number(&b["count"]))
                .max()
                .unwrap_or(1)
                .max(1) as f32;
            for bucket in &self.buckets.counts {
                let time = unsigned(&bucket["start_ns"]).unwrap_or(start);
                let x =
                    rect.left() + (time.saturating_sub(start) as f64 / span) as f32 * rect.width();
                let bar_width = (width as f64 / span * f64::from(rect.width())).max(1.0) as f32;
                let bar_height = number(&bucket["count"]) as f32 / peak * rect.height();
                painter.rect_filled(
                    egui::Rect::from_min_max(
                        egui::pos2(x, rect.bottom() - bar_height),
                        egui::pos2((x + bar_width).min(rect.right()), rect.bottom()),
                    ),
                    0,
                    ui.visuals().selection.stroke.color,
                );
            }
        } else if self.buckets.snapshot.is_some() {
            ui.weak("范围已更改，查询后更新时间分布。");
        }
    }
}

const HEX_COLUMNS: usize = 16;

pub(super) fn byte_range(field: &Value, raw_size: usize) -> Option<std::ops::Range<usize>> {
    let start = usize::try_from(unsigned(&field["offset"])?).ok()?;
    let len = usize::try_from(unsigned(&field["len"])?).ok()?;
    let end = start.checked_add(len)?;
    (start < end && end <= raw_size).then_some(start..end)
}

fn input(ui: &mut Ui, label: &str, value: &mut String, width: f32) -> bool {
    ui.horizontal(|ui| {
        let label = ui.label(label);
        let response = ui
            .add(
                TextEdit::singleline(value)
                    .desired_width(width)
                    .char_limit(128),
            )
            .labelled_by(label.id);
        submitted(ui, &response)
    })
    .inner
}

fn submitted(ui: &Ui, response: &egui::Response) -> bool {
    response.lost_focus() && ui.input(|input| input.key_pressed(Key::Enter))
}

fn session_caption(status: &Value) -> String {
    let interface = status["interface"].as_str().unwrap_or("网卡未知");
    let started = status["started_ns"]
        .as_str()
        .and_then(|s| s.parse::<i128>().ok());
    if let Some(clock) = crate::capture_clock::format_local(started, 3, true) {
        format!("{interface} · {clock}")
    } else {
        format!("{interface} · 开始时间未知")
    }
}

fn metadata_color(ui: &Ui) -> Color32 {
    if ui.visuals().dark_mode {
        Color32::from_rgb(188, 204, 211)
    } else {
        crate::theme::MUTED
    }
}

fn active_color(ui: &Ui) -> Color32 {
    if ui.visuals().dark_mode {
        Color32::from_rgb(132, 215, 174)
    } else {
        crate::theme::ACTIVE
    }
}

fn committed_frames(status: &Value) -> String {
    unsigned(&status["packets"])
        .map_or_else(|| "已提交帧数未知".into(), |n| format!("已提交 {n} 帧"))
}

fn kernel_drops(ui: &mut Ui, status: &Value) {
    let dropped = unsigned(&status["kernel_dropped"]);
    let text = dropped.map_or_else(|| "内核丢包未知".into(), |n| format!("内核报告丢包 {n}"));
    let mut label = RichText::new(text).color(metadata_color(ui));
    if dropped.is_some_and(|n| n > 0) {
        label = label.strong().color(ui.visuals().warn_fg_color);
    }
    ui.label(label)
        .on_hover_text("远端采集接口报告的丢包计数。未知表示当前会话快照没有该计数。");
}

fn primary_button(label: &'static str) -> Button<'static> {
    Button::new(RichText::new(label).color(Color32::WHITE)).fill(crate::theme::ACCENT)
}

fn elapsed(d: Duration) -> String {
    let seconds = d.as_secs();
    match seconds {
        0 => "刚刚".into(),
        1..=59 => format!("{seconds} 秒前"),
        60..=3599 => format!("{} 分钟前", seconds / 60),
        _ => format!("{} 小时前", seconds / 3600),
    }
}

fn session_state(v: &Value) -> &'static str {
    match v["state"].as_str() {
        Some("running") => "录制中",
        Some("stopping") => "正在停止",
        Some("stopped") => "已停止",
        Some("failed") => "采集失败",
        Some("interrupted") => "已中断",
        _ => "状态未知",
    }
}

fn byte_size(v: &Value) -> String {
    let Some(bytes) = unsigned(v) else {
        return "未知".into();
    };
    match bytes {
        0..=1023 => format!("{bytes} B"),
        1024..=1_048_575 => format!("{:.1} KiB", bytes as f64 / 1024.0),
        1_048_576..=1_073_741_823 => format!("{:.1} MiB", bytes as f64 / 1_048_576.0),
        _ => format!("{:.1} GiB", bytes as f64 / 1_073_741_824.0),
    }
}

fn operation_label(op: Op) -> &'static str {
    match op {
        Op::Hello => "正在联系采集服务",
        Op::ServiceStart => "正在启动隔离服务",
        Op::HostInterfaces => "正在读取远端网卡",
        Op::Interfaces => "正在读取采集接口",
        Op::Sessions { .. } => "正在读取会话目录",
        Op::Start => "正在开始录制",
        Op::Status => "正在核实会话",
        Op::Stop => "正在请求停止录制",
        Op::Rows(_) => "正在查询报文",
        Op::Packet => "正在读取报文字段和字节",
        Op::Segments => "正在读取封存目录",
        Op::Download => "正在保存封存片段",
        Op::Buckets { .. } => "正在统计时间桶",
    }
}

#[cfg(test)]
mod presentation_tests {
    use super::*;

    #[test]
    fn listen_controls_keep_left_to_right_order_inside_right_to_left_header() {
        let ctx = egui::Context::default();
        let mut remote = Remote::default();
        let run = |remote: &mut Remote| {
            ctx.run(egui::RawInput::default(), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        remote.show_listen_action(ui, ctx);
                    });
                });
            })
        };
        let _ = run(&mut remote);
        let out = run(&mut remote);
        let position = |label: &str| {
            out.shapes.iter().find_map(|shape| {
                if let egui::Shape::Text(text) = &shape.shape {
                    (text.galley.text() == label).then_some(text.pos.x)
                } else {
                    None
                }
            })
        };
        assert!(position("选择网卡").unwrap() < position("开始监听").unwrap());
    }

    #[test]
    fn disconnected_remote_shows_actionable_connection_and_errors() {
        let ctx = egui::Context::default();
        let mut remote = Remote {
            open: true,
            entered: true,
            ..Remote::default()
        };
        let render = |remote: &mut Remote| {
            ctx.run(egui::RawInput::default(), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| remote.show_content(ui, ctx));
            })
        };
        let labels = |out: &egui::FullOutput| {
            out.shapes
                .iter()
                .filter_map(|s| {
                    if let egui::Shape::Text(t) = &s.shape {
                        Some(t.galley.text().to_owned())
                    } else {
                        None
                    }
                })
                .collect::<Vec<_>>()
        };
        render(&mut remote);
        let initial = labels(&render(&mut remote));
        assert!(initial.iter().any(|t| t == "连接"));
        assert!(!initial.iter().any(|t| t == "开始远端录制"));
        assert!(!initial
            .iter()
            .any(|t| ["远端录制", "查看会话", "报文筛选", "封存片段"].contains(&t.as_str())));
        remote.error = Some((Op::Hello, "主机不可达".into()));
        assert!(labels(&render(&mut remote))
            .iter()
            .any(|t| t == "主机不可达"));
        assert!(!labels(&render(&mut remote))
            .iter()
            .any(|t| t == "启动隔离服务"));
        let unavailable = labels(&render(&mut remote));
        assert!(!unavailable.iter().any(|t| t == "开始远端录制"));
        assert!(unavailable.iter().any(|t| t == "重试"));
        remote.host = "other".into();
        assert!(!labels(&render(&mut remote))
            .iter()
            .any(|t| t == "开始远端录制"));
        let session = json!({"interface":"en0","started_ns":"1750000000100000000"});
        let title = session_caption(&session);
        assert!(title.contains("en0") && !title.contains("gui-"));
    }

    #[test]
    fn first_entry_reads_once_and_return_preserves_selection() {
        fn fixture(_: &str, request: Value) -> Reply {
            Ok(request)
        }
        let ctx = egui::Context::default();
        let mut remote = Remote {
            open: true,
            fixture_bridge: Some(fixture),
            host: "capture-host".into(),
            ..Remote::default()
        };
        let render = |remote: &mut Remote| {
            let _ = ctx.run(egui::RawInput::default(), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| remote.show_content(ui, ctx));
            });
        };
        render(&mut remote);
        assert_eq!(remote.pending.as_ref().map(|p| p.op), Some(Op::Hello));
        assert!(!remote.one_click);
        remote.open = false;
        remote.show(&ctx);
        assert_eq!(remote.pending.as_ref().map(|p| p.op), Some(Op::Interfaces));
        remote.session = "preserved".into();
        remote.row_start = "123".into();
        remote.open = true;
        render(&mut remote);
        assert_eq!(remote.pending.as_ref().map(|p| p.op), Some(Op::Interfaces));
        assert_eq!(remote.session, "preserved");
        assert_eq!(remote.row_start, "123");
    }

    #[test]
    fn unavailable_service_is_not_reconnected_on_return() {
        fn unavailable(_: &str, _: Value) -> Reply {
            Err(Error::ServiceUnavailable)
        }
        for profile in [Profile::Official, Profile::PreviewV4] {
            let ctx = egui::Context::default();
            let mut remote = Remote {
                open: true,
                profile,
                fixture_bridge: Some(unavailable),
                host: "capture-host".into(),
                ..Remote::default()
            };
            let render = |remote: &mut Remote| {
                let _ = ctx.run(egui::RawInput::default(), |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| remote.show_content(ui, ctx));
                });
            };
            render(&mut remote);
            assert_eq!(remote.pending.as_ref().map(|p| p.op), Some(Op::Hello));
            remote.show(&ctx);
            assert!(remote.link == Link::Lost);
            if profile == Profile::Official {
                assert_eq!(
                    remote.pending.as_ref().map(|p| p.op),
                    Some(Op::HostInterfaces)
                );
                remote.show(&ctx);
            }
            assert!(remote.pending.is_none());
            assert_eq!(remote.profile, profile);
            remote.open = false;
            remote.open = true;
            render(&mut remote);
            assert!(remote.pending.is_none());
            assert!(remote.link == Link::Lost);
            assert_eq!(remote.profile, profile);
        }
    }

    #[test]
    fn connection_only_marks_explicit_v4_preview_and_keeps_link_status() {
        let ctx = egui::Context::default();
        let mut style = (*ctx.style()).clone();
        crate::theme::configure(&mut style);
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        crate::platform::configure_fonts(&cc, &mut style);
        ctx.set_style(style);
        let render = |remote: &mut Remote, preview, width| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(width, 560.0),
                    )),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default()
                        .show(ctx, |ui| remote.connection_bar(ui, ctx, preview));
                },
            )
        };
        let text_geometry = |out: &egui::FullOutput, label| {
            out.shapes.iter().find_map(|shape| {
                let egui::Shape::Text(text) = &shape.shape else {
                    return None;
                };
                if text.galley.text() != label || text.galley.rows.len() != 1 {
                    return None;
                }
                // Wrapping horizontal labels include the previous widgets' indent in their galley rect.
                let visible = text.galley.mesh_bounds.translate(text.pos.to_vec2());
                let baseline = text.pos.y + text.galley.rows[0].glyphs.first()?.pos.y;
                (visible.is_positive() && shape.clip_rect.contains_rect(visible))
                    .then_some((visible, baseline))
            })
        };
        for width in [440.0, 900.0] {
            let mut remote = Remote::default();
            let preconnect = render(&mut remote, true, width);
            assert!(text_geometry(&preconnect, "v4 预览").is_some());
            assert!(text_geometry(&preconnect, "尚未连接").is_some());
            remote.source = "capture-host".into();
            remote.link = Link::Available;
            remote.last_rx = Some(Instant::now());
            let normal = render(&mut remote, false, width);
            assert!(text_geometry(&normal, "capture-host").is_some());
            assert!(text_geometry(&normal, "v4 预览").is_none());
            assert!(text_geometry(&normal, "可访问").is_some());
            let preview = render(&mut remote, true, width);
            let (host, host_baseline) = text_geometry(&preview, "capture-host").unwrap();
            let (marker, marker_baseline) = text_geometry(&preview, "v4 预览").unwrap();
            eprintln!("{width}pt host={host:?} baseline={host_baseline}, preview={marker:?} baseline={marker_baseline}");
            assert!(host.right() < marker.left() && (host_baseline - marker_baseline).abs() < 1.0);
            assert!(text_geometry(&preview, "可访问").is_some());
        }
    }

    #[test]
    fn remote_recording_quality_distinguishes_committed_loss_and_cached_state() {
        let ctx = egui::Context::default();
        let mut style = (*ctx.style()).clone();
        crate::theme::configure(&mut style);
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        crate::platform::configure_fonts(&cc, &mut style);
        let warning = style.visuals.warn_fg_color;
        ctx.set_style(style);
        let render = |remote: &mut Remote, width| {
            let output = ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(width, 560.0),
                    )),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        remote.recording_bar(ui, ctx);
                        remote.session_summary(ui);
                        if remote.archive.loaded {
                            remote.archive_view(ui, ctx);
                        }
                    });
                },
            );
            output
                .shapes
                .into_iter()
                .filter_map(|shape| {
                    let egui::Shape::Text(text) = shape.shape else {
                        return None;
                    };
                    let rect = text.galley.rect.translate(text.pos.to_vec2());
                    let visible = shape.clip_rect.contains_rect(rect);
                    let alert = text
                        .galley
                        .job
                        .sections
                        .iter()
                        .any(|section| section.format.color == warning);
                    Some((text.galley.text().to_owned(), visible, alert))
                })
                .collect::<Vec<_>>()
        };
        for width in [440.0, 900.0] {
            let running = json!({"session_id":"run", "interface":"pa21a", "state":"running",
                "packets":"20", "truncated":"0", "kernel_dropped":null});
            let mut remote = Remote {
                source: "fixture-host".into(),
                link: Link::Available,
                recording_checked: Some(Instant::now()),
                recording: running.clone(),
                status: running,
                session: "run".into(),
                ..Default::default()
            };
            let active = render(&mut remote, width);
            remote.link = Link::Disconnected;
            let disconnected = render(&mut remote, width);
            remote.link = Link::Available;
            remote.recording = Value::Null;
            remote.idle_checked = Some(Instant::now());
            remote.status = json!({"session_id":"run", "state":"stopped", "packets":"654963",
                "kernel_dropped":"85068", "observed_uncommitted":"0", "truncated":"0"});
            remote.archive = Archive {
                loaded: true,
                segments: vec![Segment {
                    number: 1,
                    bytes: 1024,
                }],
                next: None,
            };
            let stopped = render(&mut remote, width);
            remote.status["kernel_dropped"] = json!(0);
            let zero = render(&mut remote, width);
            remote.status["state"] = json!("failed");
            remote.status["observed_uncommitted"] = json!("2");
            let failed = render(&mut remote, width);

            let assert_label = |labels: &[(String, bool, bool)], text: &str, alert| {
                assert_eq!(
                    labels
                        .iter()
                        .filter(|(label, visible, is_alert)| label == text
                            && *visible
                            && *is_alert == alert)
                        .count(),
                    1,
                    "{width}pt expected one visible {text:?} (alert={alert}), labels: {labels:?}"
                );
            };
            eprintln!("{width}pt active={active:?} disconnected={disconnected:?} stopped={stopped:?} zero={zero:?} failed={failed:?}");
            assert_label(&active, "录制中 · pa21a · 已提交 20 帧", false);
            assert_label(&active, "内核丢包未知", false);
            assert_label(&active, "停止录制", false);
            assert_label(&disconnected, "上次录制中 · 已提交 20 帧", false);
            assert_label(&disconnected, "内核丢包未知", false);
            assert_label(&stopped, "会话已停止 · 已提交 654963 帧", false);
            assert_label(&stopped, "内核报告丢包 85068", true);
            assert_label(&stopped, "仅保存所选片段中已提交的报文。", false);
            assert_label(&stopped, "保存 PCAP…", false);
            assert_label(&zero, "内核报告丢包 0", false);
            assert_label(&failed, "观测到 2 帧未提交", true);
        }
    }

    #[test]
    fn narrow_evidence_route_keeps_the_page_and_uses_the_requested_frame() {
        let ctx = egui::Context::default();
        let mut remote = Remote {
            session: "existing".into(),
            source: "local-fixture".into(),
            link: Link::Available,
            packet: json!({"row":{"packet_id":"7", "protocol":"UDP","captured_len":2,"original_len":2},"raw_hex":"0102","fields":[]}),
            raw_bytes: vec![1, 2],
            ..Default::default()
        };
        remote.page.snapshot = Some("7".into());
        remote.page.rows = vec![
            json!({"packet_id":"7","time_ns":"100","protocol":"UDP","summary":"fixture endpoints"}),
        ];
        let render = |remote: &mut Remote, width, events| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(width, 560.0),
                    )),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| remote.workbench(ui, ctx));
                },
            )
        };
        let point = |out: &egui::FullOutput, needle: &str| {
            out.shapes.iter().find_map(|shape| {
                let egui::Shape::Text(t) = &shape.shape else {
                    return None;
                };
                t.galley
                    .text()
                    .contains(needle)
                    .then(|| t.galley.rect.translate(t.pos.to_vec2()).center())
            })
        };
        let click = |p: egui::Pos2, pressed| {
            vec![
                egui::Event::PointerMoved(p),
                egui::Event::PointerButton {
                    pos: p,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: egui::Modifiers::NONE,
                },
            ]
        };
        let rows = render(&mut remote, 740.0, vec![]);
        let pick = point(&rows, "fixture endpoints").unwrap();
        assert!(point(&rows, "原始字节").is_none());
        render(&mut remote, 740.0, click(pick, true));
        render(&mut remote, 740.0, click(pick, false));
        let view = render(&mut remote, 740.0, vec![]);
        assert!(point(&view, "帧 #7").is_some());
        assert!(point(&view, "原始字节").unwrap().y < 400.0);
        assert!(point(&view, "fixture endpoints").is_none());
        let back = point(&view, "返回报文").unwrap();
        render(&mut remote, 740.0, click(back, true));
        render(&mut remote, 740.0, click(back, false));
        let rows = render(&mut remote, 740.0, vec![]);
        assert!(point(&rows, "fixture endpoints").is_some());
        assert_eq!(remote.page.snapshot.as_deref(), Some("7"));
        assert!(remote.pending.is_none());
        let wide = render(&mut remote, 1100.0, vec![]);
        assert!(point(&wide, "原始字节").is_some() && point(&wide, "fixture endpoints").is_some());
        assert!(point(&wide, "返回报文").is_none());
        ctx.data_mut(|d| {
            d.insert_temp(
                egui::Id::new(("remote-detail-route", &remote.source, &remote.session)),
                "8".to_owned(),
            )
        });
        let unavailable = render(&mut remote, 740.0, vec![]);
        assert!(
            point(&unavailable, "尚未取得帧 #8").is_some()
                && point(&unavailable, "帧 #7").is_none()
        );
    }
}
