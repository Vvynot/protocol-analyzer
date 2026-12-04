use eframe::egui::{self, Align2, Id, Pos2, Rect, Ui, Vec2};

use crate::{
    packet_list::hover_card,
    source::{
        packet_filter::{
            AddressKind, FilterCondition, FilterPredicate, FilterRelation, PacketFilterSet,
            UnknownField,
        },
        Address, AddressDirection, AddressMatcher,
    },
    theme,
};
use protocol_analyzer_core::{Icmpv4Kind, PacketDirection};
use std::ops::RangeInclusive;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Field {
    #[default]
    Text,
    Protocol,
    Icmpv4,
    Direction,
    SourceAddress,
    DestinationAddress,
    EitherAddress,
    SourcePort,
    DestinationPort,
    EitherPort,
    CapturedLength,
    App,
    Pid,
}

const FIELDS: [Field; 13] = [
    Field::Text,
    Field::Protocol,
    Field::EitherPort,
    Field::SourcePort,
    Field::DestinationPort,
    Field::EitherAddress,
    Field::SourceAddress,
    Field::DestinationAddress,
    Field::Direction,
    Field::Icmpv4,
    Field::CapturedLength,
    Field::App,
    Field::Pid,
];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Relation {
    #[default]
    Contains,
    Equals,
    Network,
    Range,
    AtLeast,
    AtMost,
    Unknown,
    UnknownMac,
}

impl Relation {
    fn label(self, field: Field, negated: bool) -> &'static str {
        match (self, negated) {
            (Self::Contains, false) => "包含",
            (Self::Contains, true) => "不包含",
            (Self::Equals, false) => "等于",
            (Self::Equals, true) => "不等于",
            (Self::Network, false) => "属于网段",
            (Self::Network, true) => "不在网段",
            (Self::Range, false) => "介于",
            (Self::Range, true) => "不在范围内",
            (Self::AtLeast, false) => "至少",
            (Self::AtLeast, true) => "小于",
            (Self::AtMost, false) => "至多",
            (Self::AtMost, true) => "大于",
            (Self::Unknown, false) if field.is_address() => "IP 未知",
            (Self::Unknown, true) if field.is_address() => "IP 已知",
            (Self::Unknown, false) => "未知",
            (Self::Unknown, true) => "已知",
            (Self::UnknownMac, false) => "MAC 未知",
            (Self::UnknownMac, true) => "MAC 已知",
        }
    }

    fn needs_value(self) -> bool {
        !matches!(self, Self::Unknown | Self::UnknownMac)
    }
}

impl Field {
    fn label(self) -> &'static str {
        match self {
            Self::Text => "内容",
            Self::Protocol => "协议",
            Self::Icmpv4 => "ICMPv4 类型",
            Self::Direction => "方向",
            Self::SourceAddress => "源地址",
            Self::DestinationAddress => "目的地址",
            Self::EitherAddress => "任一端地址",
            Self::SourcePort => "源端口",
            Self::DestinationPort => "目的端口",
            Self::EitherPort => "任一端口",
            Self::CapturedLength => "捕获长度",
            Self::App => "进程名",
            Self::Pid => "PID",
        }
    }

    fn is_address(self) -> bool {
        matches!(
            self,
            Self::SourceAddress | Self::DestinationAddress | Self::EitherAddress
        )
    }

    fn direction(self) -> AddressDirection {
        match self {
            Self::SourceAddress | Self::SourcePort => AddressDirection::Source,
            Self::DestinationAddress | Self::DestinationPort => AddressDirection::Destination,
            _ => AddressDirection::Either,
        }
    }

    fn address(direction: AddressDirection) -> Self {
        match direction {
            AddressDirection::Source => Self::SourceAddress,
            AddressDirection::Destination => Self::DestinationAddress,
            AddressDirection::Either => Self::EitherAddress,
        }
    }

    fn port(direction: AddressDirection) -> Self {
        match direction {
            AddressDirection::Source => Self::SourcePort,
            AddressDirection::Destination => Self::DestinationPort,
            AddressDirection::Either => Self::EitherPort,
        }
    }

    fn relations(self) -> &'static [Relation] {
        use Relation::*;
        match self {
            Self::Text => &[Contains],
            Self::SourceAddress | Self::DestinationAddress | Self::EitherAddress => {
                &[Equals, Network, Unknown, UnknownMac]
            }
            Self::SourcePort | Self::DestinationPort | Self::EitherPort => {
                &[Equals, Range, Unknown]
            }
            Self::CapturedLength => &[Equals, AtLeast, AtMost, Range],
            _ => &[Equals, Unknown],
        }
    }

    fn placeholder(self, relation: Relation) -> &'static str {
        match (self, relation) {
            (Self::Text, _) => "输入要匹配的地址、协议或摘要",
            (
                Self::SourceAddress | Self::DestinationAddress | Self::EitherAddress,
                Relation::Network,
            ) => "例如 192.0.2.0/24 或 2001:db8::/32",
            (Self::SourceAddress | Self::DestinationAddress | Self::EitherAddress, _) => {
                "例如 192.0.2.10 或 2001:db8::1"
            }
            (Self::SourcePort | Self::DestinationPort | Self::EitherPort, Relation::Range) => {
                "例如 443-445（含两端）"
            }
            (Self::SourcePort | Self::DestinationPort | Self::EitherPort, _) => "例如 443",
            (Self::CapturedLength, Relation::Range) => "例如 64-1500（字节，含两端）",
            (Self::CapturedLength, _) => "例如 64（字节）",
            (Self::App, _) => "输入完整进程名",
            (Self::Pid, _) => "例如 12345",
            (Self::Protocol, _) => "请选择协议",
            (Self::Icmpv4, _) => "例如 8（回显请求）",
            (Self::Direction, _) => "请选择方向",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Rule {
    field: Field,
    relation: Relation,
    negated: bool,
    value: String,
}

impl Rule {
    fn summary(&self) -> String {
        let field = match (self.field, self.negated) {
            (Field::EitherAddress, true) => "两端地址",
            (Field::EitherPort, true) => "两端端口",
            _ => self.field.label(),
        };
        let label = format!("{field} {}", self.relation.label(self.field, self.negated));
        if self.relation.needs_value() {
            format!("{label} {}", self.value)
        } else {
            label
        }
    }
}

#[derive(Clone)]
struct DraftTag {
    id: u64,
    rule: Rule,
}

#[derive(Clone)]
struct DraftGroup {
    id: u64,
    tags: Vec<DraftTag>,
}

#[derive(Clone)]
enum EditorError {
    Name,
    NamedCriteria,
    Rule { tag: u64, message: String },
    General(String),
}

#[derive(Clone)]
struct PopupDraft {
    groups: Vec<DraftGroup>,
    name: Option<String>,
    next_id: u64,
    editing: Option<u64>,
    focus: bool,
    focus_name: bool,
    error: Option<EditorError>,
    bounds: Rect,
}

impl PopupDraft {
    fn try_new(applied: &PacketFilterSet, name: Option<&str>) -> Option<Self> {
        // The editor represents one OR-of-ANDs group only. Do not silently
        // discard independent groups produced by intersection.
        if applied.groups().count() > 1 {
            return None;
        }
        let mut draft = Self {
            groups: Vec::new(),
            next_id: 0,
            name: name.map(str::to_owned),
            editing: None,
            focus: false,
            focus_name: name == Some(""),
            error: None,
            bounds: Rect::NOTHING,
        };
        for group in applied.rows() {
            let id = draft.next_id();
            let tags = group
                .iter()
                .map(|condition| {
                    Some(DraftTag {
                        id: draft.next_id(),
                        rule: Rule::from_condition(condition)?,
                    })
                })
                .collect::<Option<Vec<_>>>()?;
            draft.groups.push(DraftGroup { id, tags });
        }
        if draft.groups.is_empty() {
            draft.add_group();
        }
        if draft.focus_name {
            draft.focus = false;
        }
        Some(draft)
    }

    fn next_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    fn add_group(&mut self) {
        let id = self.next_id();
        self.groups.push(DraftGroup {
            id,
            tags: Vec::new(),
        });
        self.add_tag(id);
    }

    fn add_tag(&mut self, group: u64) {
        let id = self.next_id();
        if let Some(group) = self.groups.iter_mut().find(|row| row.id == group) {
            group.tags.push(DraftTag {
                id,
                rule: Rule::default(),
            });
            self.edit(id);
        }
    }

    fn edit(&mut self, tag: u64) {
        self.editing = Some(tag);
        self.focus = true;
        self.error = None;
    }

    fn remove(&mut self, id: u64) {
        for group in &mut self.groups {
            group.tags.retain(|tag| tag.id != id);
        }
        self.groups.retain(|group| !group.tags.is_empty());
        if self.editing == Some(id) {
            self.editing = None;
            self.focus = false;
        }
        self.error = None;
    }

    fn clear(&mut self) {
        self.groups.clear();
        self.editing = None;
        self.focus = false;
        self.error = None;
    }

    fn focus_existing(&mut self) {
        if self.editing.is_some() {
            self.focus = true;
        } else if let Some(tag) = self
            .groups
            .iter()
            .flat_map(|group| &group.tags)
            .find(|tag| tag.rule.field == Field::Text)
        {
            self.edit(tag.id);
        } else if let Some(first) = self.groups.first() {
            self.edit(first.tags[0].id);
        } else {
            self.add_group();
        }
    }
}

fn compile(groups: &[DraftGroup]) -> Result<PacketFilterSet, EditorError> {
    let groups = groups
        .iter()
        .map(|group| {
            group
                .tags
                .iter()
                .map(|tag| {
                    parse_rule(&tag.rule).map_err(|message| EditorError::Rule {
                        tag: tag.id,
                        message,
                    })
                })
                .collect::<Result<Vec<_>, _>>()
        })
        .collect::<Result<Vec<_>, _>>()?;
    PacketFilterSet::from_rows(groups).map_err(EditorError::General)
}

fn parse_rule(rule: &Rule) -> Result<FilterCondition, String> {
    let value = rule.value.trim();
    let field = rule.field;
    let relation = if rule.negated {
        FilterRelation::IsNot
    } else {
        FilterRelation::Is
    };
    let predicate = if !rule.relation.needs_value() {
        FilterPredicate::Unknown(match field {
            Field::Protocol => UnknownField::Protocol,
            Field::Icmpv4 => UnknownField::Icmpv4,
            Field::Direction => UnknownField::Direction,
            Field::App => UnknownField::ProcessName,
            Field::Pid => UnknownField::ProcessId,
            Field::SourceAddress | Field::DestinationAddress | Field::EitherAddress => {
                UnknownField::Address {
                    direction: field.direction(),
                    kind: if rule.relation == Relation::UnknownMac {
                        AddressKind::Mac
                    } else {
                        AddressKind::Ip
                    },
                }
            }
            Field::SourcePort | Field::DestinationPort | Field::EitherPort => {
                UnknownField::Port(field.direction())
            }
            Field::Text | Field::CapturedLength => return Err("此字段没有未知条件".into()),
        })
    } else {
        if value.is_empty() {
            return Err(rule.field.placeholder(rule.relation).into());
        }
        match field {
            Field::Text => FilterPredicate::TextContains(value.into()),
            Field::Protocol => FilterPredicate::Protocol(value.into()),
            Field::Icmpv4 => FilterPredicate::Icmpv4(Icmpv4Kind::from_type_number(
                value
                    .parse()
                    .map_err(|_| "ICMPv4 类型必须是 0–255 的整数")?,
            )),
            Field::Direction => FilterPredicate::Direction(match value {
                "入站" => PacketDirection::Inbound,
                "出站" => PacketDirection::Outbound,
                _ => return Err("请选择入站或出站".into()),
            }),
            Field::SourceAddress | Field::DestinationAddress | Field::EitherAddress => {
                let matcher = if rule.relation == Relation::Network {
                    match value.parse() {
                        Ok(matcher @ AddressMatcher::Cidr { .. }) if value.contains('/') => matcher,
                        _ => return Err("请输入有效的 CIDR 网段，例如 2001:db8::/32".into()),
                    }
                } else {
                    AddressMatcher::Exact(
                        value
                            .parse()
                            .map_err(|_| "请输入有效的 IPv4、IPv6 或 MAC 地址")?,
                    )
                };
                FilterPredicate::Address {
                    direction: field.direction(),
                    matcher,
                }
            }
            Field::SourcePort | Field::DestinationPort | Field::EitherPort => {
                FilterPredicate::Port {
                    direction: field.direction(),
                    range: parse_range(
                        value,
                        rule.relation,
                        0u16,
                        u16::MAX,
                        "端口必须是 0–65535 的整数",
                    )?,
                }
            }
            Field::CapturedLength => FilterPredicate::CapturedLength(parse_range(
                value,
                rule.relation,
                0u32,
                u32::MAX,
                "请输入有效的非负字节数",
            )?),
            Field::App => FilterPredicate::ProcessName(rule.value.clone()),
            Field::Pid => FilterPredicate::ProcessId(
                value
                    .parse::<i32>()
                    .ok()
                    .filter(|&pid| pid > 0)
                    .ok_or("PID 必须是正整数")?,
            ),
        }
    };
    Ok(FilterCondition {
        relation,
        predicate,
    })
}

fn parse_range<T: Copy + Ord + std::str::FromStr>(
    value: &str,
    relation: Relation,
    min: T,
    max: T,
    error: &'static str,
) -> Result<RangeInclusive<T>, String> {
    let parse = |value: &str| value.trim().parse::<T>().map_err(|_| error.to_owned());
    match relation {
        Relation::Range => {
            let (start, end) = value
                .split_once(['-', '–'])
                .ok_or("请输入范围，例如 64-1500")?;
            let (start, end) = (parse(start)?, parse(end)?);
            if start > end {
                return Err("起点必须小于或等于终点".into());
            }
            Ok(start..=end)
        }
        Relation::AtLeast => Ok(parse(value)?..=max),
        Relation::AtMost => Ok(min..=parse(value)?),
        _ => {
            let value = parse(value)?;
            Ok(value..=value)
        }
    }
}

fn range_draft<T: Copy + Ord + std::fmt::Display>(
    range: &RangeInclusive<T>,
    min: T,
    max: T,
    inequalities: bool,
) -> (Relation, String) {
    let (start, end) = (*range.start(), *range.end());
    if start == end {
        return (Relation::Equals, start.to_string());
    }
    if inequalities {
        if start == min {
            return (Relation::AtMost, end.to_string());
        }
        if end == max {
            return (Relation::AtLeast, start.to_string());
        }
    }
    (Relation::Range, format!("{start}-{end}"))
}

impl Rule {
    fn from_condition(condition: &FilterCondition) -> Option<Self> {
        let negated = condition.relation == FilterRelation::IsNot;
        let (field, relation, value) = match &condition.predicate {
            FilterPredicate::TransportFlow(_)
            | FilterPredicate::Application(_)
            | FilterPredicate::Interface { .. }
            | FilterPredicate::LinkType(_)
            | FilterPredicate::Truncated(_) => return None,
            FilterPredicate::TextContains(text) => (Field::Text, Relation::Contains, text.clone()),
            FilterPredicate::Protocol(protocol) => {
                (Field::Protocol, Relation::Equals, protocol.clone())
            }
            FilterPredicate::Icmpv4(kind) => (
                Field::Icmpv4,
                Relation::Equals,
                kind.type_number().to_string(),
            ),
            FilterPredicate::Direction(direction) => (
                Field::Direction,
                Relation::Equals,
                match direction {
                    PacketDirection::Inbound => "入站",
                    PacketDirection::Outbound => "出站",
                }
                .into(),
            ),
            FilterPredicate::Address { direction, matcher } => match matcher {
                AddressMatcher::Cidr { network, prefix } => (
                    Field::address(*direction),
                    Relation::Network,
                    format!("{network}/{prefix}"),
                ),
                AddressMatcher::Exact(Address::Ip(ip)) => {
                    (Field::address(*direction), Relation::Equals, ip.to_string())
                }
                AddressMatcher::Exact(Address::Mac(mac)) => (
                    Field::address(*direction),
                    Relation::Equals,
                    mac.iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect::<Vec<_>>()
                        .join(":"),
                ),
            },
            FilterPredicate::Port { direction, range } => {
                let (relation, value) = range_draft(range, 0, u16::MAX, false);
                (Field::port(*direction), relation, value)
            }
            FilterPredicate::CapturedLength(range) => {
                let (relation, value) = range_draft(range, 0, u32::MAX, true);
                (Field::CapturedLength, relation, value)
            }
            FilterPredicate::ProcessName(name) => (Field::App, Relation::Equals, name.clone()),
            FilterPredicate::ProcessId(pid) => (Field::Pid, Relation::Equals, pid.to_string()),
            FilterPredicate::Unknown(field) => {
                let (field, kind) = match *field {
                    UnknownField::Protocol => (Field::Protocol, AddressKind::Ip),
                    UnknownField::Icmpv4 => (Field::Icmpv4, AddressKind::Ip),
                    UnknownField::Address { direction, kind } => (Field::address(direction), kind),
                    UnknownField::Port(direction) => (Field::port(direction), AddressKind::Ip),
                    UnknownField::ProcessName => (Field::App, AddressKind::Ip),
                    UnknownField::ProcessId => (Field::Pid, AddressKind::Ip),
                    UnknownField::Direction => (Field::Direction, AddressKind::Ip),
                };
                let relation = match kind {
                    AddressKind::Ip => Relation::Unknown,
                    AddressKind::Mac => Relation::UnknownMac,
                };
                (field, relation, String::new())
            }
        };
        Some(Self {
            field,
            relation,
            negated,
            value,
        })
    }
}

pub(crate) fn condition_label(condition: &FilterCondition) -> String {
    let negated = condition.relation == FilterRelation::IsNot;
    let prefix = if negated { "排除" } else { "" };
    match &condition.predicate {
        FilterPredicate::TransportFlow(key) => format!(
            "{prefix}连接 {} · {} ↔ {} · 段 {} · 接口 {}",
            key.protocol.label(),
            key.a,
            key.b,
            key.section,
            key.interface
        ),
        FilterPredicate::Application(None) => format!("{prefix}归属未知"),
        FilterPredicate::Application(Some(key)) => {
            let kind = if key.effective {
                "有效进程归属"
            } else {
                "进程归属"
            };
            let name = key.name.as_deref().unwrap_or("名称未知");
            let pid = key
                .pid
                .map_or_else(|| "PID 未知".to_owned(), |pid| format!("PID {pid}"));
            format!("{prefix}{kind} {name} · {pid}")
        }
        FilterPredicate::Interface { section, interface } => {
            format!("{prefix}段 {section} · 接口 {interface}")
        }
        FilterPredicate::LinkType(link_type) => format!("{prefix}链路类型 {link_type}"),
        FilterPredicate::Truncated(true) => format!("{prefix}截断帧"),
        FilterPredicate::Truncated(false) => format!("{prefix}完整帧"),
        _ => Rule::from_condition(condition)
            .map(|rule| rule.summary())
            .unwrap_or_else(|| "只读条件".to_owned()),
    }
}

/// The readable expression used in an export confirmation and other summaries.
pub(crate) fn filter_label(filter: &PacketFilterSet) -> String {
    let groups: Vec<_> = filter.groups().filter(|group| !group.is_empty()).collect();
    if groups.is_empty() {
        return "无筛选条件".into();
    }
    let multiple_groups = groups.len() > 1;
    groups
        .iter()
        .map(|group| {
            let multiple_rows = group.len() > 1;
            let text = group
                .iter()
                .map(|row| {
                    let text = row
                        .iter()
                        .map(condition_label)
                        .collect::<Vec<_>>()
                        .join(" 且 ");
                    if row.len() > 1 && multiple_rows {
                        format!("（{text}）")
                    } else {
                        text
                    }
                })
                .collect::<Vec<_>>()
                .join(" 或 ");
            if multiple_groups && multiple_rows {
                format!("（{text}）")
            } else {
                text
            }
        })
        .collect::<Vec<_>>()
        .join(" 且 ")
}

pub(crate) struct TrackPickerItem<'a> {
    pub id: u64,
    pub name: &'a str,
    pub visible: bool,
}

pub(crate) struct QuickTrackOption<'a> {
    pub label: &'a str,
    pub name: &'a str,
    pub filter: &'a PacketFilterSet,
}

pub(crate) enum TrackPickerAction {
    SelectOverall,
    Select {
        id: u64,
        reveal: bool,
    },
    CreateQuick {
        name: String,
        filter: PacketFilterSet,
    },
    CreateAdvanced,
    Manage,
}

/// Compact entry point for selecting a track or starting a common creation path.
/// The caller owns track state and handles the returned action.
pub(crate) fn show_track_picker(
    ui: &mut Ui,
    selected: Option<u64>,
    tracks: &[TrackPickerItem<'_>],
    quick_options: &[QuickTrackOption<'_>],
) -> Option<TrackPickerAction> {
    let selected_name = selected
        .and_then(|id| tracks.iter().find(|track| track.id == id))
        .map_or("总体", |track| track.name);
    let mut action = None;
    let mut create_advanced = false;
    ui.menu_button(
        egui::RichText::new(format!("自定义轨道 · {selected_name}")).small(),
        |ui| {
            ui.set_min_width(212.0);
            ui.set_max_width(320.0);
            ui.label(egui::RichText::new("选择轨道").small().color(theme::MUTED));
            ui.separator();
            if ui.selectable_label(selected.is_none(), "总体").clicked() {
                action = Some(TrackPickerAction::SelectOverall);
            }
            for track in tracks {
                let label = if track.visible {
                    track.name.to_owned()
                } else {
                    format!("{} · 隐藏", track.name)
                };
                if ui
                    .selectable_label(selected == Some(track.id), label)
                    .clicked()
                {
                    action = Some(TrackPickerAction::Select {
                        id: track.id,
                        reveal: !track.visible,
                    });
                }
            }
            if !quick_options.is_empty() {
                ui.separator();
                ui.label(egui::RichText::new("快速新建").small().color(theme::MUTED));
                for option in quick_options {
                    if ui.button(option.label).clicked() {
                        action = Some(TrackPickerAction::CreateQuick {
                            name: option.name.to_owned(),
                            filter: option.filter.clone(),
                        });
                    }
                }
            }
            ui.separator();
            ui.horizontal_wrapped(|ui| {
                if ui.small_button("分组条件…").clicked() {
                    create_advanced = true;
                }
                if ui.small_button("管理轨道").clicked() {
                    action = Some(TrackPickerAction::Manage);
                }
            });
        },
    );
    if create_advanced {
        action = Some(TrackPickerAction::CreateAdvanced);
    }
    action
}

pub(crate) fn show(ui: &mut Ui, applied: &PacketFilterSet) -> Option<PacketFilterSet> {
    editor(ui, applied, "筛选", None, None, true).map(|result| result.filter)
}

pub(crate) fn can_edit(applied: &PacketFilterSet) -> bool {
    applied.groups().count() <= 1
        && applied
            .groups()
            .flatten()
            .flatten()
            .all(|condition| Rule::from_condition(&condition).is_some())
}

/// Replace one intersected block without distributing or modifying its peers.
pub(crate) fn replace_track_filter_group(
    filter: &PacketFilterSet,
    index: usize,
    replacement: &PacketFilterSet,
) -> Option<PacketFilterSet> {
    if replacement.groups().count() > 1 {
        return None;
    }
    let groups: Vec<_> = filter.groups().collect();
    if index >= groups.len() {
        return None;
    }
    let mut result = PacketFilterSet::default();
    for (i, rows) in groups.into_iter().enumerate() {
        let group = if i == index {
            replacement.clone()
        } else {
            PacketFilterSet::from_rows(rows).ok()?
        };
        result = result.intersect(&group);
    }
    Some(result)
}

/// Remove exactly one visible tag, preserving all other AND/OR blocks.
/// Exact inherited connection and attribution scopes cannot be removed here.
pub(crate) fn remove_track_filter_term(
    filter: &PacketFilterSet,
    block: usize,
    row: usize,
    term: usize,
) -> Option<PacketFilterSet> {
    let mut groups: Vec<_> = filter.groups().collect();
    let rows = groups.get_mut(block)?;
    let conditions = rows.get_mut(row)?;
    let condition = conditions.get(term)?;
    if matches!(
        condition.predicate,
        FilterPredicate::TransportFlow(_) | FilterPredicate::Application(_)
    ) {
        return None;
    }
    conditions.remove(term);
    if conditions.is_empty() {
        rows.remove(row);
    }
    let replacement = PacketFilterSet::from_rows(rows.clone()).ok()?;
    let result = replace_track_filter_group(filter, block, &replacement)?;
    (!result.is_empty()).then_some(result)
}

/// Show a pinned track's own rules separately from the temporary list filter.
/// Unsupported exact constraints are displayed intact and remain read-only.
pub(crate) fn show_track_conditions(
    ui: &mut Ui,
    filter: &PacketFilterSet,
    editable: bool,
) -> Option<PacketFilterSet> {
    let groups: Vec<_> = filter.groups().collect();
    let term_count: usize = groups.iter().flatten().map(Vec::len).sum();
    let mut changed = None;
    ui.label(
        egui::RichText::new("轨道条件")
            .strong()
            .size(theme::SECTION_TITLE_SIZE),
    );
    egui::ScrollArea::vertical()
        .id_salt("pinned-track-conditions")
        .max_height(100.0)
        .auto_shrink([false, true])
        .show(ui, |ui| {
            for (index, rows) in groups.iter().enumerate() {
                let Ok(group) = PacketFilterSet::from_rows(rows.clone()) else {
                    continue;
                };
                ui.push_id(("track-condition", index), |ui| {
                    let supported = editable && can_edit(&group);
                    ui.horizontal_wrapped(|ui| {
                        let mut requested = None;
                        if groups.len() > 1 {
                            ui.label(
                                egui::RichText::new(if index == 0 { "条件" } else { "且" })
                                    .small()
                                    .color(theme::MUTED),
                            );
                        }
                        if rows.len() > 1 {
                            ui.label(egui::RichText::new("(").small());
                        }
                        for (row_index, row) in rows.iter().enumerate() {
                            if row_index > 0 {
                                ui.label(egui::RichText::new("或").small());
                            }
                            for (term_index, term) in row.iter().enumerate() {
                                if term_index > 0 {
                                    ui.label(egui::RichText::new("且").small());
                                }
                                let label = condition_label(term);
                                let remaining = |ui: &Ui| {
                                    ui.available_rect_before_wrap()
                                        .intersect(ui.clip_rect())
                                        .width()
                                };
                                if remaining(ui) < 80.0 {
                                    ui.end_row();
                                }
                                let wanted = ui
                                    .painter()
                                    .layout_no_wrap(
                                        label.clone(),
                                        egui::TextStyle::Small.resolve(ui.style()),
                                        theme::INK,
                                    )
                                    .size()
                                    .x
                                    + 2.0 * ui.spacing().button_padding.x;
                                let width = wanted.min(remaining(ui) - 30.0).clamp(20.0, 160.0);
                                let tag = ui
                                    .add_enabled_ui(supported, |ui| {
                                        ui.add_sized(
                                            [width, 20.0],
                                            egui::Button::new(label.clone()).small().truncate(),
                                        )
                                    })
                                    .inner
                                    .on_hover_text(if supported {
                                        format!("{label} · 编辑此条件组")
                                    } else {
                                        format!("{label} · 此精确条件保留原样")
                                    });
                                if tag.clicked() {
                                    requested = Some(tag.rect);
                                }
                                let removable = editable
                                    && term_count > 1
                                    && !matches!(
                                        term.predicate,
                                        FilterPredicate::TransportFlow(_)
                                            | FilterPredicate::Application(_)
                                    );
                                if ui
                                    .add_enabled(removable, egui::Button::new("×").small())
                                    .on_disabled_hover_text("保留轨道的最后一个条件或固定归属")
                                    .on_hover_text("移除此轨道条件")
                                    .clicked()
                                {
                                    changed = remove_track_filter_term(
                                        filter, index, row_index, term_index,
                                    );
                                }
                            }
                        }
                        if rows.len() > 1 {
                            ui.label(egui::RichText::new(")").small());
                        }
                        let edit = ui.add_enabled(supported, egui::Button::new("编辑").small());
                        let anchor = edit.rect;
                        if let Some(replacement) = editor(
                            ui,
                            &group,
                            "筛选",
                            None,
                            Some((anchor, edit.clicked() || requested.is_some())),
                            false,
                        )
                        .map(|result| result.filter)
                        {
                            let candidate = replace_track_filter_group(filter, index, &replacement);
                            if candidate.as_ref().is_some_and(PacketFilterSet::is_empty) {
                                ui.weak("轨道至少保留一个条件");
                            } else {
                                changed = candidate;
                            }
                        }
                    });
                });
            }
        });
    changed
}

/// Draw the same editor at an externally owned control, without another entry or chip list.
pub(crate) fn show_anchored(
    ui: &mut Ui,
    applied: &PacketFilterSet,
    anchor: Rect,
    open: bool,
) -> Option<PacketFilterSet> {
    editor(ui, applied, "筛选", None, Some((anchor, open)), true).map(|result| result.filter)
}

pub(crate) fn show_named(
    ui: &mut Ui,
    button_label: &str,
    current_name: &str,
    applied: &PacketFilterSet,
) -> Option<(String, PacketFilterSet)> {
    editor(ui, applied, button_label, Some(current_name), None, false)
        .and_then(|result| Some((result.name?, result.filter)))
}

pub(crate) fn show_named_popup(
    ui: &mut Ui,
    anchor: Rect,
    open: bool,
    current_name: &str,
    applied: &PacketFilterSet,
) -> Option<(String, PacketFilterSet)> {
    editor(
        ui,
        applied,
        "new-track",
        Some(current_name),
        Some((anchor, open)),
        false,
    )
    .and_then(|result| Some((result.name?, result.filter)))
}

struct Submission {
    name: Option<String>,
    filter: PacketFilterSet,
}

fn editor(
    ui: &mut Ui,
    applied: &PacketFilterSet,
    button_label: &str,
    name: Option<&str>,
    external_anchor: Option<(Rect, bool)>,
    shortcuts: bool,
) -> Option<Submission> {
    // Some exact scopes and intersections cannot be represented by this editor.
    // Keep the complete expression intact and offer only an explicit clear.
    let locked = !can_edit(applied);
    if locked {
        if external_anchor.is_none() {
            ui.add_enabled(false, theme::control_button(button_label.to_owned()))
                .on_disabled_hover_text("此筛选包含只读条件，不能在高级编辑器中修改");
            if name.is_none() {
                ui.label(
                    egui::RichText::new(filter_label(applied))
                        .small()
                        .color(theme::MUTED),
                )
                .on_hover_text("包含只读条件；清除会移除整个筛选");
                if ui.small_button("清除筛选").clicked() {
                    return Some(Submission {
                        name: None,
                        filter: PacketFilterSet::default(),
                    });
                }
            }
        }
        return None;
    }
    let id = ui.make_persistent_id(("structured-filter-editor", button_label));
    let open_id = id.with("open");
    let mut popup = ui.data(|data| data.get_temp::<PopupDraft>(id));
    let mut popup_open = ui.data(|data| data.get_temp::<bool>(open_id).unwrap_or(popup.is_some()));
    let right_pane = name.is_none();
    let shortcut = right_pane
        && shortcuts
        && ui.input_mut(|input| {
            input.consume_key(egui::Modifiers::COMMAND, egui::Key::K)
                || input.consume_key(egui::Modifiers::COMMAND, egui::Key::F)
        });
    let count: usize = applied.rows().map(|group| group.len()).sum();
    let button = if right_pane && count > 0 {
        format!("{button_label} {count}")
    } else {
        button_label.to_owned()
    };
    let mut return_focus = None;
    let (anchor, clicked, open) = if let Some((anchor, open)) = external_anchor {
        (anchor, false, open)
    } else {
        let entry = if ui.spacing().interact_size.y >= theme::CONTROL_HEIGHT {
            ui.add(
                theme::control_button(egui::RichText::new(button).size(theme::CONTROL_TEXT_SIZE))
                    .selected(popup_open)
                    .corner_radius(ui.visuals().widgets.inactive.corner_radius),
            )
        } else {
            ui.add(egui::Button::new(button).small().selected(popup.is_some()))
        };
        return_focus = Some(entry.id);
        (entry.rect, entry.clicked(), false)
    };
    let should_focus_existing = open || shortcut || (clicked && !popup_open);
    if open || shortcut {
        popup_open = true;
    } else if clicked {
        popup_open = !popup_open;
    }
    if popup_open {
        if popup.is_none() {
            popup = PopupDraft::try_new(applied, name);
        }
        if let Some(draft) = popup
            .as_mut()
            .filter(|_| right_pane && should_focus_existing)
        {
            draft.focus_existing();
        }
    }
    let mut result = None;
    if right_pane && external_anchor.is_none() {
        match applied_chips(ui, applied) {
            Some(ChipAction::Edit(group, rule)) => {
                let mut draft = PopupDraft::try_new(applied, None)?;
                if let Some(tag) = draft.groups.get(group).and_then(|row| row.tags.get(rule)) {
                    draft.edit(tag.id);
                    popup = Some(draft);
                    popup_open = true;
                }
            }
            Some(ChipAction::Remove(group, rule)) => {
                result = remove_condition(applied, group, rule)
                    .map(|filter| Submission { name: None, filter });
                popup = None;
            }
            Some(ChipAction::Clear) => {
                result = Some(Submission {
                    name: None,
                    filter: PacketFilterSet::default(),
                });
                popup = None;
            }
            None => {}
        }
    }
    if popup_open {
        if let Some(mut draft) = popup.take() {
            let nested = ui.memory(|memory| memory.any_popup_open());
            let escape = ui.input(|input| input.key_pressed(egui::Key::Escape));
            let outside_click = draft.bounds.is_positive()
                && ui.input(|input| {
                    input.pointer.any_pressed()
                        && input
                            .pointer
                            .interact_pos()
                            .is_some_and(|pos| !draft.bounds.contains(pos) && !anchor.contains(pos))
                });
            let dismiss = !nested && (escape || outside_click);
            if !dismiss {
                match draw_popup(
                    ui,
                    id,
                    anchor,
                    &mut draft,
                    right_pane && !applied.is_empty(),
                    (right_pane && external_anchor.is_some()).then_some(ui.clip_rect()),
                ) {
                    PopupAction::Apply => match submit(&draft) {
                        Ok(submission) => result = Some(submission),
                        Err(error) => {
                            if let EditorError::Rule { tag, .. } = &error {
                                draft.editing = Some(*tag);
                                draft.focus = true;
                            } else if matches!(error, EditorError::Name) {
                                draft.focus_name = true;
                            }
                            draft.error = Some(error);
                            popup = Some(draft);
                        }
                    },
                    PopupAction::Clear => {
                        result = Some(Submission {
                            name: None,
                            filter: PacketFilterSet::default(),
                        })
                    }
                    PopupAction::None => popup = Some(draft),
                }
            } else {
                popup_open = false;
                if escape {
                    if let Some(focus_id) = return_focus {
                        ui.memory_mut(|memory| memory.request_focus(focus_id));
                    }
                }
                // Escape and outside clicks close the editor without throwing
                // away the user's in-progress conditions. Reopening resumes
                // the draft.
                popup = Some(draft);
            }
        }
    }
    if result.is_some() {
        popup_open = false;
    }
    ui.data_mut(|data| {
        if let Some(popup) = popup {
            data.insert_temp(id, popup);
        } else {
            data.remove::<PopupDraft>(id);
        }
        data.insert_temp(open_id, popup_open);
    });
    result
}

fn submit(draft: &PopupDraft) -> Result<Submission, EditorError> {
    let name = draft.name.as_deref().map(str::trim);
    if name == Some("") {
        return Err(EditorError::Name);
    }
    let filter = compile(&draft.groups)?;
    if name.is_some() && filter.is_empty() {
        return Err(EditorError::NamedCriteria);
    }
    Ok(Submission {
        name: name.map(str::to_owned),
        filter,
    })
}

#[derive(Clone, Copy)]
enum ChipAction {
    Edit(usize, usize),
    Remove(usize, usize),
    Clear,
}

fn remove_condition(
    applied: &PacketFilterSet,
    group: usize,
    rule: usize,
) -> Option<PacketFilterSet> {
    let mut groups: Vec<_> = applied.rows().map(|group| group.to_vec()).collect();
    let rules = groups.get_mut(group)?;
    if rule >= rules.len() {
        return None;
    }
    rules.remove(rule);
    if rules.is_empty() {
        groups.remove(group);
    }
    PacketFilterSet::from_rows(groups).ok()
}

fn applied_chips(ui: &mut Ui, filter: &PacketFilterSet) -> Option<ChipAction> {
    if filter.is_empty() {
        return None;
    }
    let mut action = None;
    egui::ScrollArea::vertical()
        .id_salt("applied-filter-chips")
        .max_height(75.0)
        .auto_shrink([false, true])
        .show(ui, |ui| {
            for (group, rules) in filter.rows().enumerate() {
                ui.horizontal_wrapped(|ui| {
                    for (rule, condition) in rules.iter().enumerate() {
                        let (edit, remove) = tag(
                            ui,
                            (group, rule),
                            &condition_label(condition),
                            tag_join(group, rule),
                            true,
                            false,
                        );
                        if remove {
                            action = Some(ChipAction::Remove(group, rule));
                        } else if edit {
                            action = Some(ChipAction::Edit(group, rule));
                        }
                    }
                });
            }
            if ui.small_button("清除筛选").clicked() {
                action = Some(ChipAction::Clear);
            }
        });
    action
}

fn tag_join(group: usize, term: usize) -> Option<&'static str> {
    match (group, term) {
        (_, 1..) => Some("且"),
        (1.., 0) => Some("或"),
        (0, 0) => None,
    }
}

fn tag(
    ui: &mut Ui,
    id: impl std::hash::Hash,
    label: &str,
    join: Option<&str>,
    active: bool,
    in_editor: bool,
) -> (bool, bool) {
    let measure = |text: &str, style: egui::TextStyle| {
        ui.painter()
            .layout_no_wrap(text.to_owned(), style.resolve(ui.style()), theme::INK)
            .size()
            .x
            .ceil()
            + 2.0
    };
    let text_width = measure(label, egui::TextStyle::Small).min(160.0);
    let join_width = join.map_or(0.0, |word| {
        measure(word, egui::TextStyle::Small) + ui.spacing().item_spacing.x
    });
    // Reserve the frame, label spacing and close button before assigning the
    // text width. The wrapping layout's available_width is the whole row.
    let chrome = 15.0 + measure("×", egui::TextStyle::Button) + 2.0 * ui.spacing().button_padding.x;
    let remaining = |ui: &Ui| {
        ui.available_rect_before_wrap()
            .intersect(ui.clip_rect())
            .width()
    };
    if remaining(ui) < join_width + chrome + text_width.min(64.0) {
        ui.end_row();
    }
    if let Some(word) = join {
        ui.label(egui::RichText::new(word).small().color(theme::MUTED));
    }
    let label_width = (remaining(ui) - chrome).clamp(0.0, text_width);
    ui.push_id(id, |ui| {
        egui::Frame::new()
            .fill(if active {
                theme::SELECTION
            } else {
                theme::PANEL
            })
            .corner_radius(5)
            .inner_margin(egui::Margin::symmetric(5, 1))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 5.0;
                    let text = egui::Label::new(egui::RichText::new(label).small())
                        .truncate()
                        .sense(egui::Sense::click());
                    let response = ui
                        .add_sized([label_width, 18.0], text)
                        .on_hover_cursor(egui::CursorIcon::PointingHand);
                    hover_card::show(&response, || Some(label.to_owned()));
                    let remove = if in_editor {
                        quiet_button(ui, egui::Button::new("×").small())
                    } else {
                        ui.small_button("×")
                    }
                    .on_hover_text("移除此条件");
                    (response.clicked(), remove.clicked())
                })
                .inner
            })
            .inner
    })
    .inner
}

#[derive(Clone, Copy)]
enum PopupAction {
    None,
    Apply,
    Clear,
}

#[derive(Clone, Copy)]
enum DraftAction {
    Edit(u64),
    Remove(u64),
    Add(u64),
}

const FORM_CONTROL_HEIGHT: f32 = theme::CONTROL_HEIGHT;

fn draw_popup(
    ui: &Ui,
    id: Id,
    anchor: Rect,
    draft: &mut PopupDraft,
    clear_applied: bool,
    pane: Option<Rect>,
) -> PopupAction {
    let mut screen = ui.ctx().screen_rect().shrink(6.0);
    if let Some(pane) = pane {
        screen.min.x = screen.min.x.max(pane.left());
        screen.max.x = screen.max.x.min(pane.right());
    }
    // The trigger can be in the small space left at the end of a toolbar.
    // The floating editor has the full window in which to lay out its form.
    let width = screen.width().min(344.0);
    let right = if draft.name.is_none() {
        ui.max_rect().right()
    } else {
        anchor.left() + width
    }
    .clamp(screen.left() + width, screen.right());
    let top = (anchor.bottom() + 6.0).min((screen.bottom() - 248.0).max(screen.top()));
    let output = egui::Area::new(id.with("popup"))
        .order(egui::Order::Foreground)
        .pivot(Align2::RIGHT_TOP)
        .fixed_pos(Pos2::new(right, top))
        .constrain_to(screen)
        .show(ui.ctx(), |ui| {
            let frame = egui::Frame::popup(ui.style())
                .fill(theme::CANVAS)
                .corner_radius(9)
                .inner_margin(egui::Margin::same(13))
                .shadow(egui::epaint::Shadow {
                    offset: [0, 5],
                    blur: 16,
                    spread: 0,
                    color: theme::INK.gamma_multiply(0.15),
                });
            let inner_width = (width - frame.total_margin().sum().x).max(0.0);
            frame
                .show(ui, |ui| {
                    ui.set_width(inner_width);
                    ui.spacing_mut().item_spacing.y = 6.0;
                    ui.spacing_mut().interact_size.y = FORM_CONTROL_HEIGHT;
                    ui.visuals_mut().widgets.inactive.weak_bg_fill = theme::CANVAS;
                    let title = if draft.name.is_some() {
                        "自定义轨道"
                    } else {
                        "筛选数据包"
                    };
                    ui.label(
                        egui::RichText::new(title)
                            .size(theme::SECTION_TITLE_SIZE)
                            .strong()
                            .color(theme::INK),
                    );
                    ui.add_space(2.0);
                    if let Some(name) = &mut draft.name {
                        let name_id = ui.make_persistent_id("track-name");
                        if std::mem::take(&mut draft.focus_name) {
                            ui.memory_mut(|memory| memory.request_focus(name_id));
                        }
                        let name_field = ui.add(
                            form_text_edit(name, "轨道名称")
                                .id(name_id)
                                .desired_width(ui.available_width()),
                        );
                        if name_field.changed() && matches!(draft.error, Some(EditorError::Name)) {
                            draft.error = None;
                        }
                        if matches!(draft.error, Some(EditorError::Name)) {
                            error_text(ui, "请输入轨道名称");
                        }
                        ui.add_space(4.0);
                    }
                    let compact_footer = inner_width < 200.0;
                    let footer_height = if compact_footer { 84.0 } else { 52.0 };
                    let body_height =
                        (screen.bottom() - ui.next_widget_position().y - footer_height)
                            .clamp(48.0, 330.0);
                    let mut action = egui::ScrollArea::vertical()
                        .id_salt("condition-groups")
                        .max_height(body_height)
                        .auto_shrink([false, true])
                        .show(ui, |ui| draw_groups(ui, draft))
                        .inner;
                    ui.add_space(3.0);
                    ui.separator();
                    let add_group = |ui: &mut Ui, draft: &mut PopupDraft| {
                        if quiet_action(
                            ui,
                            if draft.groups.is_empty() {
                                "＋ 条件"
                            } else {
                                "＋ 或"
                            },
                            theme::ACCENT,
                        )
                        .on_hover_text("添加另一组可匹配条件")
                        .clicked()
                        {
                            draft.add_group();
                        }
                    };
                    if compact_footer {
                        add_group(ui, draft);
                    }
                    ui.horizontal(|ui| {
                        if !compact_footer {
                            add_group(ui, draft);
                        }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if apply_button(ui).clicked() {
                                action = PopupAction::Apply;
                            }
                            if clear_applied && quiet_action(ui, "清除筛选", theme::MUTED).clicked()
                            {
                                action = PopupAction::Clear;
                            }
                            if !clear_applied
                                && !draft.groups.is_empty()
                                && quiet_action(ui, "清除条件", theme::MUTED).clicked()
                            {
                                draft.clear();
                            }
                        });
                    });
                    action
                })
                .inner
        });
    draft.bounds = output.response.rect;
    output.inner
}

fn form_text_edit<'a>(value: &'a mut String, hint: &str) -> egui::TextEdit<'a> {
    egui::TextEdit::singleline(value)
        .font(egui::TextStyle::Button)
        .min_size(Vec2::new(0.0, FORM_CONTROL_HEIGHT))
        .margin(egui::Margin::symmetric(8, 4))
        .hint_text(egui::RichText::new(hint).color(theme::MUTED))
}

fn quiet_action(ui: &mut Ui, label: &str, color: egui::Color32) -> egui::Response {
    quiet_button(
        ui,
        theme::control_button(egui::RichText::new(label).color(color)),
    )
}

fn quiet_button(ui: &mut Ui, button: egui::Button<'_>) -> egui::Response {
    ui.scope(|ui| {
        let inactive = &mut ui.visuals_mut().widgets.inactive;
        inactive.weak_bg_fill = egui::Color32::TRANSPARENT;
        inactive.bg_stroke = egui::Stroke::NONE;
        ui.add(button)
    })
    .inner
}

fn apply_button(ui: &mut Ui) -> egui::Response {
    ui.scope(|ui| {
        let widgets = &mut ui.visuals_mut().widgets;
        for (visuals, fill) in [
            (&mut widgets.inactive, theme::ACCENT),
            (
                &mut widgets.hovered,
                theme::ACCENT.lerp_to_gamma(theme::CANVAS, 0.09),
            ),
            (
                &mut widgets.active,
                theme::ACCENT.lerp_to_gamma(theme::INK, 0.24),
            ),
        ] {
            visuals.weak_bg_fill = fill;
            visuals.bg_stroke = egui::Stroke::new(1.0_f32, fill);
        }
        ui.add(
            theme::control_button(egui::RichText::new("应用").color(egui::Color32::WHITE))
                .min_size(Vec2::new(54.0, FORM_CONTROL_HEIGHT)),
        )
    })
    .inner
}

fn draw_groups(ui: &mut Ui, draft: &mut PopupDraft) -> PopupAction {
    let mut action = None;
    let mut submit = false;
    for (index, group) in draft.groups.iter_mut().enumerate() {
        ui.push_id(group.id, |ui| {
            if index > 0 {
                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new("或").small().color(theme::MUTED));
                    let (_, line) = ui.allocate_space(Vec2::new(ui.available_width(), 1.0));
                    ui.painter().hline(
                        line.x_range(),
                        line.center().y,
                        egui::Stroke::new(1.0_f32, theme::HAIRLINE),
                    );
                });
            }
            ui.horizontal_wrapped(|ui| {
                for (term, item) in group.tags.iter().enumerate() {
                    let label =
                        if item.rule.relation.needs_value() && item.rule.value.trim().is_empty() {
                            "新条件".to_owned()
                        } else {
                            item.rule.summary()
                        };
                    let (edit, remove) = tag(
                        ui,
                        item.id,
                        &label,
                        (term > 0).then_some("且"),
                        draft.editing == Some(item.id),
                        true,
                    );
                    if remove {
                        action = Some(DraftAction::Remove(item.id));
                    } else if edit {
                        action = Some(DraftAction::Edit(item.id));
                    }
                }
                if ui.available_size_before_wrap().x < theme::control_width(ui, "＋ 且") {
                    ui.end_row();
                }
                let add =
                    quiet_action(ui, "＋ 且", theme::ACCENT).on_hover_text("在本组添加且条件");
                if add.clicked() {
                    action = Some(DraftAction::Add(group.id));
                }
            });
            if let Some(editing) = group
                .tags
                .iter_mut()
                .find(|tag| Some(tag.id) == draft.editing)
            {
                let focus = std::mem::take(&mut draft.focus);
                let response = ui.push_id(("value", editing.id), |ui| {
                    let form = egui::Frame::new()
                        .inner_margin(egui::Margin::symmetric(8, 3))
                        .show(ui, |ui| draw_rule(ui, &mut editing.rule, focus));
                    let rect = form.response.rect;
                    ui.painter().vline(
                        rect.left() + 0.5,
                        rect.y_range().shrink(3.0),
                        egui::Stroke::new(2.0_f32, theme::BYTE_SELECTION),
                    );
                    form.inner
                });
                let (changed, enter) = response.inner;
                if focus {
                    response.response.scroll_to_me(None);
                }
                if changed {
                    draft.error = None;
                }
                submit |= enter;
                if let Some(EditorError::Rule { tag, message }) = &draft.error {
                    if *tag == editing.id {
                        error_text(ui, message);
                    }
                }
            }
        });
    }
    match action {
        Some(DraftAction::Edit(tag)) if draft.editing == Some(tag) => {
            draft.editing = None;
            draft.focus = false;
        }
        Some(DraftAction::Edit(tag)) => draft.edit(tag),
        Some(DraftAction::Remove(tag)) => draft.remove(tag),
        Some(DraftAction::Add(group)) => draft.add_tag(group),
        None => {}
    }
    match &draft.error {
        Some(EditorError::NamedCriteria) => error_text(ui, "请为自定义轨添加至少一个条件"),
        Some(EditorError::General(message)) => error_text(ui, message),
        _ => {}
    }
    if submit {
        PopupAction::Apply
    } else {
        PopupAction::None
    }
}

fn error_text(ui: &mut Ui, text: &str) {
    ui.add(egui::Label::new(egui::RichText::new(text).small().color(theme::ERROR)).wrap());
}

fn draw_rule(ui: &mut Ui, rule: &mut Rule, focus_text: bool) -> (bool, bool) {
    let previous = rule.clone();
    ui.horizontal_wrapped(|ui| {
        egui::ComboBox::from_id_salt("field")
            // Fit complete rows for the common address fields; the list remains
            // scrollable when the viewport cannot show the full menu.
            .height((ui.ctx().screen_rect().height() - 24.0).min(280.0))
            .width(112.0_f32.min(ui.available_width()))
            .truncate()
            .selected_text(rule.field.label())
            .show_ui(ui, |ui| {
                for field in FIELDS {
                    ui.selectable_value(&mut rule.field, field, field.label());
                }
            });
        if rule.field != previous.field {
            rule.relation = rule.field.relations()[0];
            rule.negated = false;
            rule.value.clear();
        }
        if rule.field != Field::Text {
            let relation_width = 92.0_f32.min(ui.available_width());
            if ui.available_size_before_wrap().x < relation_width {
                ui.end_row();
            }
            egui::ComboBox::from_id_salt("relation")
                .width(relation_width)
                .truncate()
                .selected_text(rule.relation.label(rule.field, false))
                .show_ui(ui, |ui| {
                    for &relation in rule.field.relations() {
                        ui.selectable_value(
                            &mut rule.relation,
                            relation,
                            relation.label(rule.field, false),
                        );
                    }
                });
        }
        exclude_checkbox(ui, rule);
    });
    if !rule.relation.needs_value() {
        return (*rule != previous, false);
    }
    let mut submit = false;
    if matches!(rule.field, Field::Protocol | Field::Direction) {
        let options: &[&str] = if rule.field == Field::Protocol {
            &[
                "TCP", "UDP", "ICMP", "ICMPv6", "ARP", "IPv4", "IPv6", "Ethernet",
            ]
        } else {
            &["入站", "出站"]
        };
        egui::ComboBox::from_id_salt("value")
            .width(ui.available_width())
            .truncate()
            .selected_text(if rule.value.is_empty() {
                rule.field.placeholder(rule.relation)
            } else {
                &rule.value
            })
            .show_ui(ui, |ui| {
                for &option in options {
                    ui.selectable_value(&mut rule.value, option.to_owned(), option);
                }
            });
    } else {
        let hint = if rule.field == Field::Text && ui.available_width() < 200.0 {
            "地址、协议、摘要"
        } else {
            rule.field.placeholder(rule.relation)
        };
        let response = ui.add(
            form_text_edit(&mut rule.value, hint)
                .id_salt("value")
                .desired_width(ui.available_width()),
        );
        if focus_text {
            response.request_focus();
        }
        submit = response.lost_focus() && ui.input(|input| input.key_pressed(egui::Key::Enter));
    }
    (*rule != previous, submit)
}

fn exclude_checkbox(ui: &mut Ui, rule: &mut Rule) {
    let label = if rule.field == Field::Text {
        "不包含"
    } else {
        "排除"
    };
    let spacing = ui.spacing();
    let width = theme::control_width(ui, label) - 2.0 * spacing.button_padding.x
        + spacing.icon_width
        + spacing.icon_spacing;
    if ui.available_size_before_wrap().x < width.max(spacing.interact_size.x) {
        ui.end_row();
    }
    let response = ui.checkbox(&mut rule.negated, label);
    hover_card::show(&response, || {
        let mut inverted = rule.clone();
        inverted.negated = true;
        let mut text = inverted.summary();
        if rule.field != Field::Text && rule.relation.needs_value() {
            text.push_str("\n缺失或未知的值不会匹配。");
        }
        Some(text)
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture {
        ctx: egui::Context,
        applied: PacketFilterSet,
        track_name: Option<String>,
        focused_widget: Option<Id>,
    }
    impl Fixture {
        fn new() -> Self {
            let ctx = egui::Context::default();
            let mut style = (*ctx.style()).clone();
            theme::configure(&mut style);
            crate::platform::configure_fonts(
                &eframe::CreationContext::_new_kittest(ctx.clone()),
                &mut style,
            );
            ctx.set_style(style);
            Self {
                ctx,
                applied: PacketFilterSet::default(),
                track_name: None,
                focused_widget: None,
            }
        }

        fn frame(&mut self, events: Vec<egui::Event>) -> egui::FullOutput {
            let mut next = None;
            let modifiers = events
                .iter()
                .find_map(|event| match event {
                    egui::Event::Key { modifiers, .. } => Some(*modifiers),
                    _ => None,
                })
                .unwrap_or_default();
            let result = self.ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(274.0, 500.0))),
                    events,
                    modifiers,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default()
                        .frame(egui::Frame::new())
                        .show(ctx, |ui| {
                            next = if let Some(name) = &self.track_name {
                                show_named(ui, "新增自定义轨", name, &self.applied).map(
                                    |(name, filter)| Submission {
                                        name: Some(name),
                                        filter,
                                    },
                                )
                            } else {
                                show(ui, &self.applied)
                                    .map(|filter| Submission { name: None, filter })
                            };
                        });
                },
            );
            if let Some(submission) = next {
                self.applied = submission.filter;
                self.track_name = submission.name;
            }
            self.focused_widget = self.ctx.memory(|memory| memory.focused());
            result
        }

        fn click(&mut self, pos: Pos2) -> egui::FullOutput {
            let event = |pressed| egui::Event::PointerButton {
                pos,
                pressed,
                button: egui::PointerButton::Primary,
                modifiers: egui::Modifiers::NONE,
            };
            self.frame(vec![egui::Event::PointerMoved(pos), event(true)]);
            self.frame(vec![event(false)]);
            self.frame(Vec::new())
        }
    }

    fn key(key: egui::Key, modifiers: egui::Modifiers) -> egui::Event {
        egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers,
        }
    }

    fn text_bounds(frame: &egui::FullOutput, label: &str) -> Vec<Rect> {
        frame
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == label && !text.galley.elided => {
                    let rect = text.galley.rect.translate(text.pos.to_vec2());
                    shape
                        .clip_rect
                        .expand(1.0)
                        .contains_rect(rect)
                        .then_some(rect)
                }
                _ => None,
            })
            .collect()
    }

    fn point(frame: &egui::FullOutput, label: &str) -> Pos2 {
        text_bounds(frame, label)
            .first()
            .unwrap_or_else(|| {
                let texts = frame
                    .shapes
                    .iter()
                    .filter_map(|shape| match &shape.shape {
                        egui::Shape::Text(text) => Some(text.galley.text()),
                        _ => None,
                    })
                    .collect::<Vec<_>>();
                panic!("missing complete {label:?}: {texts:?}")
            })
            .center()
    }

    fn popup_control(frame: &egui::FullOutput, label: &str) -> (Rect, Rect) {
        let center = point(frame, label);
        let button_rect = frame
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::Shape::Rect(rect)
                    if rect.rect.contains(center)
                        && shape.clip_rect.expand(0.5).contains_rect(rect.rect) =>
                {
                    Some(rect.rect)
                }
                _ => None,
            })
            .min_by(|a, b| a.area().total_cmp(&b.area()))
            .unwrap_or_else(|| panic!("missing filter button frame for {label:?}"));
        let glyphs = frame
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == label => {
                    Some(text.visual_bounding_rect())
                }
                _ => None,
            })
            .unwrap();
        (button_rect, glyphs)
    }

    #[test]
    fn anchored_filter_editor_stays_in_right_pane_at_both_window_sizes() {
        for (width, height, scale) in [(780.0, 560.0, 1.3), (1280.0, 800.0, 1.0)] {
            let ctx = egui::Context::default();
            ctx.set_pixels_per_point(scale);
            let screen = Rect::from_min_size(Pos2::ZERO, Vec2::new(width, height));
            let pane = Rect::from_min_max(
                Pos2::new(width * 0.62, 40.0),
                Pos2::new(width - 12.0, height - 30.0),
            );
            let anchor =
                Rect::from_min_size(Pos2::new(pane.right() - 96.0, 70.0), Vec2::new(88.0, 24.0));
            let mut bounds = Rect::NOTHING;
            let mut output = None;
            for _ in 0..3 {
                output = Some(ctx.run(
                    egui::RawInput {
                        screen_rect: Some(screen),
                        ..Default::default()
                    },
                    |ctx| {
                        egui::CentralPanel::default().show(ctx, |ui| {
                            let mut right = ui.new_child(
                                egui::UiBuilder::new().max_rect(pane).id_salt("right-pane"),
                            );
                            right.set_clip_rect(pane);
                            let id = right.make_persistent_id(("structured-filter-editor", "筛选"));
                            let _ = show_anchored(
                                &mut right,
                                &PacketFilterSet::default(),
                                anchor,
                                true,
                            );
                            bounds =
                                right.data(|data| data.get_temp::<PopupDraft>(id).unwrap().bounds);
                        });
                    },
                ));
            }
            assert!(bounds.left() >= pane.left() - 0.5, "{width}: {bounds:?}");
            assert!(bounds.right() <= pane.right() + 0.5, "{width}: {bounds:?}");
            assert!(bounds.width() > 100.0);
            let output = output.unwrap();
            for label in ["筛选数据包", "应用", "＋ 且"] {
                let glyph = output
                    .shapes
                    .iter()
                    .find_map(|shape| match &shape.shape {
                        egui::Shape::Text(text) if text.galley.text() == label => {
                            Some(text.visual_bounding_rect())
                        }
                        _ => None,
                    })
                    .unwrap_or_else(|| panic!("missing {label} at {width}"));
                assert!(
                    pane.expand(0.5).contains_rect(glyph),
                    "{width} {label}: {glyph:?}"
                );
            }
        }
    }

    #[test]
    fn popup_form_uses_viewport_space_when_the_toolbar_anchor_is_narrow() {
        for width in [184.0, 440.0, 780.0, 1440.0] {
            let view = Fixture::new();
            let screen = Rect::from_min_size(Pos2::ZERO, Vec2::new(width, 560.0));
            let toolbar = Rect::from_min_size(
                Pos2::new(width - 104.0, 20.0),
                Vec2::new(92.0, theme::CONTROL_HEIGHT),
            );
            let mut draft = PopupDraft::try_new(&PacketFilterSet::default(), None).unwrap();
            let render = |draft: &mut PopupDraft, clear_applied| {
                let mut frame = None;
                for _ in 0..3 {
                    frame = Some(view.ctx.run(
                        egui::RawInput {
                            screen_rect: Some(screen),
                            ..Default::default()
                        },
                        |ctx| {
                            egui::CentralPanel::default().show(ctx, |ui| {
                                ui.scope_builder(egui::UiBuilder::new().max_rect(toolbar), |ui| {
                                    draw_popup(
                                        ui,
                                        Id::new("filter-popup"),
                                        toolbar,
                                        draft,
                                        clear_applied,
                                        None,
                                    );
                                });
                            });
                        },
                    ));
                }
                frame.unwrap()
            };
            let quick = render(&mut draft, true);
            let hint = if width == 184.0 {
                "地址、协议、摘要"
            } else {
                Field::Text.placeholder(Relation::Contains)
            };
            assert!(draft.bounds.contains(point(&quick, hint)));
            assert!(screen.contains_rect(draft.bounds));
            assert!((draft.bounds.width() - 344.0_f32.min(width - 12.0)).abs() <= 2.0);
            let and = point(&quick, "＋ 且");
            let or = point(&quick, "＋ 或");
            let title = point(&quick, "筛选数据包");
            let condition = point(&quick, "新条件");
            let (value_rect, _) = popup_control(&quick, hint);
            let (apply_rect, _) = popup_control(&quick, "应用");
            let (clear_rect, _) = popup_control(&quick, "清除筛选");
            assert!(title.y < condition.y && condition.y < value_rect.top());
            assert!((and.y - condition.y).abs() <= 2.0);
            assert!(or.y > value_rect.bottom());
            assert!(clear_rect.right() < apply_rect.left());
            assert!((apply_rect.center().y - clear_rect.center().y).abs() <= 1.0);
            assert!(draft.bounds.contains_rect(apply_rect));
            assert!((draft.bounds.right() - apply_rect.right() - 14.0).abs() <= 1.0);
            assert!((value_rect.height() - FORM_CONTROL_HEIGHT).abs() <= 1.0);
            if width == 184.0 {
                assert!(or.y < apply_rect.top());
            } else {
                assert!((or.y - apply_rect.center().y).abs() <= 2.0);
            }
            let no_applied_filter = render(&mut draft, false);
            let controls = [
                ("＋ 且", &quick),
                ("＋ 或", &quick),
                ("清除筛选", &quick),
                ("应用", &quick),
                ("清除条件", &no_applied_filter),
            ];
            let metrics = controls.map(|(label, frame)| {
                let (button, glyphs) = popup_control(frame, label);
                let clearance = (glyphs.top() - button.top()).min(button.bottom() - glyphs.bottom());
                eprintln!(
                    "{width}pt viewport, {label}: height {:.1}pt, minimum glyph inset {clearance:.1}pt",
                    button.height()
                );
                (label, button.height(), clearance)
            });
            for (label, height, clearance) in metrics {
                assert!(
                    height >= theme::CONTROL_HEIGHT && clearance >= 3.0,
                    "{label}: height {height}, glyph inset {clearance}"
                );
            }
            if width == 184.0 {
                continue;
            }

            let mut named_draft =
                PopupDraft::try_new(&PacketFilterSet::default(), Some("")).unwrap();
            let named = render(&mut named_draft, false);
            let title = point(&named, "自定义轨道");
            let (name_rect, _) = popup_control(&named, "轨道名称");
            let (value_rect, _) = popup_control(&named, hint);
            assert!(title.y < name_rect.top() && name_rect.bottom() < value_rect.top());
            assert!((name_rect.height() - value_rect.height()).abs() <= 1.0);
            assert!(named_draft.bounds.contains_rect(name_rect));
            assert!(named_draft.bounds.contains_rect(value_rect));

            draft.add_group();
            let grouped = render(&mut draft, true);
            let first_group = text_bounds(&grouped, "新条件")[0];
            let next_group = text_bounds(&grouped, "新条件")[1];
            let group_join = point(&grouped, "或");
            assert!(first_group.bottom() < group_join.y && group_join.y < next_group.top());
            draft.remove(draft.editing.unwrap());
            draft.edit(draft.groups[0].tags[0].id);

            draft.groups[0].tags[0].rule.field = Field::EitherAddress;
            draft.groups[0].tags[0].rule.relation = Relation::Network;
            let structured = render(&mut draft, true);
            let field = point(&structured, "任一端地址");
            let relation = point(&structured, "属于网段");
            let excludes = point(&structured, "排除");
            let value = point(
                &structured,
                Field::EitherAddress.placeholder(Relation::Network),
            );
            assert!(field.x < relation.x && relation.x < excludes.x);
            assert!((field.y - relation.y).abs() < 2.0);
            assert!((relation.y - excludes.y).abs() < 2.0);
            assert!(value.y > excludes.y && draft.bounds.contains(value));
        }
    }

    #[test]
    fn track_picker_uses_pointer_events_for_existing_and_quick_create_paths() {
        let ctx = egui::Context::default();
        let tracks = [TrackPickerItem {
            id: 7,
            name: "DNS requests",
            visible: false,
        }];
        let filter = PacketFilterSet::from_rows(vec![vec![FilterCondition {
            relation: FilterRelation::Is,
            predicate: FilterPredicate::Protocol("UDP".into()),
        }]])
        .unwrap();
        let quick = [QuickTrackOption {
            label: "UDP 协议",
            name: "UDP",
            filter: &filter,
        }];
        let mut frame = |events: Vec<egui::Event>| {
            let mut action = None;
            let output = ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(780.0, 560.0))),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        action = show_track_picker(ui, None, &tracks, &quick);
                    });
                },
            );
            (output, action)
        };
        let click = |frame: &mut dyn FnMut(
            Vec<egui::Event>,
        )
            -> (egui::FullOutput, Option<TrackPickerAction>),
                     point: Pos2| {
            let pointer = |pressed| egui::Event::PointerButton {
                pos: point,
                pressed,
                button: egui::PointerButton::Primary,
                modifiers: egui::Modifiers::NONE,
            };
            frame(vec![egui::Event::PointerMoved(point), pointer(true)]);
            let (_, action) = frame(vec![pointer(false)]);
            let (idle, idle_action) = frame(Vec::new());
            (idle, idle_action.or(action))
        };

        let closed = frame(Vec::new()).0;
        let (opened, _) = click(&mut frame, point(&closed, "自定义轨道 · 总体"));
        assert!(point(&opened, "DNS requests · 隐藏").x < 780.0);
        let (selected, action) = click(&mut frame, point(&opened, "DNS requests · 隐藏"));
        assert!(matches!(
            action,
            Some(TrackPickerAction::Select {
                id: 7,
                reveal: true
            })
        ));
        assert!(point(&selected, "自定义轨道 · 总体").x < 780.0);

        let quick_ctx = egui::Context::default();
        let mut quick_frame = |events: Vec<egui::Event>| {
            let mut action = None;
            let output = quick_ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(780.0, 560.0))),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        action = show_track_picker(ui, None, &[], &quick);
                    });
                },
            );
            (output, action)
        };
        let closed = quick_frame(Vec::new()).0;
        let (opened, _) = click(&mut quick_frame, point(&closed, "自定义轨道 · 总体"));
        let (created, action) = click(&mut quick_frame, point(&opened, "UDP 协议"));
        let Some(TrackPickerAction::CreateQuick {
            name,
            filter: created_filter,
        }) = action
        else {
            panic!("quick create should return a typed filter action");
        };
        assert_eq!(name, "UDP");
        assert_eq!(created_filter, filter);
        assert!(point(&created, "分组条件…").x < 780.0);
    }

    #[test]
    fn track_picker_opens_advanced_editor_at_its_menu_anchor() {
        let ctx = egui::Context::default();
        let empty_filter = PacketFilterSet::default();
        let anchor = Rect::from_min_size(Pos2::new(8.0, 8.0), Vec2::new(160.0, 24.0));
        let mut open = false;
        let mut frame = |events: Vec<egui::Event>| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(780.0, 560.0))),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        if matches!(
                            show_track_picker(ui, None, &[], &[]),
                            Some(TrackPickerAction::CreateAdvanced)
                        ) {
                            open = true;
                        }
                        if open {
                            let _ = show_named_popup(ui, anchor, true, "", &empty_filter);
                        }
                    });
                },
            )
        };
        let click = |frame: &mut dyn FnMut(Vec<egui::Event>) -> egui::FullOutput, point: Pos2| {
            let pointer = |pressed| egui::Event::PointerButton {
                pos: point,
                pressed,
                button: egui::PointerButton::Primary,
                modifiers: egui::Modifiers::NONE,
            };
            frame(vec![egui::Event::PointerMoved(point), pointer(true)]);
            frame(vec![pointer(false)]);
            frame(Vec::new())
        };

        let closed = frame(Vec::new());
        let menu = click(&mut frame, point(&closed, "自定义轨道 · 总体"));
        let popup = click(&mut frame, point(&menu, "分组条件…"));
        assert!(open);
        assert!(point(&popup, "轨道名称").x < 780.0);
    }

    #[test]
    fn typed_draft_roundtrips_network_ranges_and_unknown_values() {
        let rule = |field, relation, negated, value: &str| Rule {
            field,
            relation,
            negated,
            value: value.into(),
        };
        let rules = [
            rule(
                Field::EitherAddress,
                Relation::Network,
                false,
                "2001:db8:1::42/48",
            ),
            rule(
                Field::EitherAddress,
                Relation::Network,
                true,
                "2001:db8:1::/48",
            ),
            rule(Field::DestinationPort, Relation::Range, true, "443–445"),
            rule(Field::CapturedLength, Relation::AtLeast, true, "128"),
            rule(Field::SourceAddress, Relation::UnknownMac, false, ""),
            rule(Field::App, Relation::Equals, false, "Browser Helper"),
            rule(Field::Pid, Relation::Unknown, true, ""),
        ];
        for input in rules {
            let condition = parse_rule(&input).unwrap();
            assert_eq!(
                parse_rule(&Rule::from_condition(&condition).unwrap()).unwrap(),
                condition
            );
        }
        assert_eq!(
            rule(Field::EitherPort, Relation::Equals, true, "443").summary(),
            "两端端口 不等于 443"
        );
        assert_eq!(
            rule(Field::EitherAddress, Relation::Unknown, true, "").summary(),
            "两端地址 IP 已知"
        );
        assert_eq!(
            rule(Field::CapturedLength, Relation::AtLeast, true, "128").summary(),
            "捕获长度 小于 128"
        );
        for invalid in [
            rule(
                Field::SourceAddress,
                Relation::Network,
                false,
                "2001:db8::/129",
            ),
            rule(Field::EitherPort, Relation::Range, true, "445-443"),
            rule(Field::CapturedLength, Relation::AtLeast, false, "-1"),
            rule(Field::Pid, Relation::Equals, false, "0"),
        ] {
            assert!(parse_rule(&invalid).is_err(), "{invalid:?}");
        }
    }

    #[test]
    fn narrow_filter_edits_and_and_or_groups_and_checks_typed_negation() {
        let mut view = Fixture::new();
        let initial = view.frame(Vec::new());
        assert!(text_bounds(&initial, "筛选")[0].right() <= 274.0);
        let outside_button = Pos2::new(260.0, point(&initial, "筛选").y);
        assert!(text_bounds(&view.click(outside_button), "应用").is_empty());
        view.frame(vec![key(egui::Key::K, egui::Modifiers::COMMAND)]);
        view.frame(Vec::new());
        view.frame(vec![egui::Event::Text("dns".into())]);
        view.frame(vec![key(egui::Key::Enter, egui::Modifiers::NONE)]);
        assert_eq!(view.applied.rows().nth(0).unwrap().len(), 1);
        assert_eq!(
            condition_label(&view.applied.rows().nth(0).unwrap()[0]),
            "内容 包含 dns"
        );

        let applied = view.frame(Vec::new());
        let popup = view.click(point(&applied, "筛选 1"));
        assert!(point(&popup, "＋ 或").y > point(&applied, "筛选 1").y);
        let (and_button, _) = popup_control(&popup, "＋ 且");
        let popup = view.click(Pos2::new(and_button.center().x, and_button.top() + 2.0));
        let popup = view.click(point(&popup, "不包含"));
        view.click(point(&popup, "输入要匹配的地址、协议或摘要"));
        let popup = view.frame(vec![egui::Event::Text("old".into())]);
        assert!(point(&popup, "且").x < 274.0);
        let popup = view.click(point(&popup, "＋ 或"));
        let menu = view.click(point(&popup, "内容"));
        let popup = view.click(point(&menu, "源地址"));
        view.click(point(&popup, "例如 192.0.2.10 或 2001:db8::1"));
        let popup = view.frame(vec![egui::Event::Text("bad-ip".into())]);
        let invalid = view.click(point(&popup, "应用"));
        assert!(point(&invalid, "请输入有效的 IPv4、IPv6 或 MAC 地址").x < 274.0);
        assert_eq!(view.applied.rows().len(), 1);
        view.click(point(&invalid, "bad-ip"));
        let corrected = view.frame(vec![
            key(egui::Key::A, egui::Modifiers::COMMAND),
            egui::Event::Text("2001:db8::1".into()),
        ]);
        let applied = view.click(point(&corrected, "应用"));
        assert_eq!(
            view.applied
                .rows()
                .map(|group| group.len())
                .collect::<Vec<_>>(),
            [2, 1]
        );
        assert_eq!(
            view.applied.rows().nth(0).unwrap()[1].relation,
            FilterRelation::IsNot
        );
        assert_eq!(
            filter_label(&view.applied),
            "（内容 包含 dns 且 内容 不包含 old） 或 源地址 等于 2001:db8::1"
        );
        assert!(point(&applied, "或").x < 274.0);

        let edit = view.click(point(&applied, "源地址 等于 2001:db8::1"));
        assert!(point(&edit, "2001:db8::1").x < 274.0);
        let draft = view.click(point(&edit, "排除"));
        assert_eq!(
            view.applied.rows().nth(1).unwrap()[0].relation,
            FilterRelation::Is
        );
        let revised = view.click(point(&draft, "应用"));
        assert_eq!(
            condition_label(&view.applied.rows().nth(1).unwrap()[0]),
            "源地址 不等于 2001:db8::1"
        );

        let removed = view.click(point(&revised, "×"));
        assert_eq!(
            view.applied
                .rows()
                .map(|group| group.len())
                .collect::<Vec<_>>(),
            [1, 1]
        );
        view.click(point(&removed, "清除筛选"));
        assert!(view.applied.is_empty());
    }

    #[test]
    fn escape_closes_filter_editor_and_keeps_the_unapplied_draft() {
        let mut view = Fixture::new();
        let initial = view.frame(Vec::new());
        let opened = view.click(point(&initial, "筛选"));
        view.click(point(&opened, "输入要匹配的地址、协议或摘要"));
        let typed = view.frame(vec![egui::Event::Text(
            "2001:db8:1111:2222:3333:4444:5555:6666".into(),
        )]);
        assert!(point(&typed, "应用").x < 274.0);
        let editor_focus = view.focused_widget;

        let closed = view.frame(vec![key(egui::Key::Escape, egui::Modifiers::NONE)]);
        assert!(text_bounds(&closed, "应用").is_empty());
        assert!(view.applied.is_empty(), "Escape must not apply the draft");
        assert!(
            view.focused_widget.is_some(),
            "Escape returns keyboard focus"
        );
        assert_ne!(
            view.focused_widget, editor_focus,
            "focus moves out of the address input when the popup closes"
        );

        let resumed = view.click(point(&closed, "筛选"));
        assert!(point(&resumed, "应用").x < 274.0, "editor reopens");
        let applied = view.click(point(&resumed, "应用"));
        assert_eq!(
            condition_label(&view.applied.rows().next().unwrap()[0]),
            "内容 包含 2001:db8:1111:2222:3333:4444:5555:6666"
        );
        assert!(text_bounds(&applied, "应用").is_empty());
    }

    #[test]
    fn v30_narrow_grouped_ipv6_tag_keeps_its_own_delete_button() {
        let mut view = Fixture::new();
        view.ctx
            .style_mut(|style| style.interaction.tooltip_delay = 0.0);
        let protocol = FilterCondition {
            relation: FilterRelation::Is,
            predicate: FilterPredicate::Protocol("UDP".into()),
        };
        view.applied = PacketFilterSet::from_rows(
            (1..=12)
                .map(|n| {
                    vec![
                        protocol.clone(),
                        FilterCondition {
                            relation: FilterRelation::Is,
                            predicate: FilterPredicate::Address {
                                direction: AddressDirection::Source,
                                matcher: format!("2001:db8:1111:2222:3333:4444:5555:{n:04x}")
                                    .parse()
                                    .unwrap(),
                            },
                        },
                    ]
                })
                .collect(),
        )
        .unwrap();
        let caption = condition_label(&view.applied.rows().next().unwrap()[1]);
        let initial = view.frame(Vec::new());
        let label = initial
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == caption && text.galley.elided => {
                    Some(text.galley.rect.translate(text.pos.to_vec2()))
                }
                _ => None,
            })
            .expect("the long IPv6 label is shortened");
        let remove = text_bounds(&initial, "×")
            .into_iter()
            .find(|rect| {
                rect.left() > label.right() && (rect.center().y - label.center().y).abs() < 4.0
            })
            .expect("the long IPv6 condition's own close button is visible");
        assert!(remove.right() <= 274.0);
        assert!(point(&initial, "且").x < label.left());
        assert!(point(&initial, "或").x < 274.0);

        let hovered = view.frame(vec![egui::Event::PointerMoved(label.center())]);
        assert!(
            !text_bounds(&hovered, &caption).is_empty(),
            "hover shows the full value"
        );
        let updated = view.click(remove.center());
        assert_eq!(view.applied.rows().len(), 12);
        assert_eq!(view.applied.rows().next().unwrap(), &[protocol]);
        assert!(view.applied.rows().skip(1).all(|group| group.len() == 2));
        assert!(point(&updated, "筛选 23").x < 274.0);
        eprintln!("274pt right pane: long tag {label:?}, clicked own close {remove:?}; 24 → 23 conditions");
    }

    #[test]
    fn exact_connection_is_described_and_cannot_enter_the_editable_draft() {
        use protocol_analyzer_core::{TransportFlowKey, TransportProtocol};

        let flow_key = TransportFlowKey {
            section: 2,
            interface: 3,
            protocol: TransportProtocol::Tcp,
            a: "192.0.2.10:443".parse().unwrap(),
            b: "[2001:db8::1]:51514".parse().unwrap(),
        };
        let filter = PacketFilterSet::for_transport_flow(flow_key);
        assert_eq!(
            filter_label(&filter),
            "连接 TCP · 192.0.2.10:443 ↔ [2001:db8::1]:51514 · 段 2 · 接口 3"
        );
        assert!(PopupDraft::try_new(&filter, Some("固定连接")).is_none());

        let mut view = Fixture::new();
        view.applied = filter.clone();
        view.track_name = Some("固定连接".into());
        let named = view.frame(Vec::new());
        let blocked = view.click(point(&named, "新增自定义轨"));
        assert!(text_bounds(&blocked, "应用").is_empty());

        view.track_name = None;
        let blocked = view.frame(vec![key(egui::Key::K, egui::Modifiers::COMMAND)]);
        assert!(text_bounds(&blocked, "应用").is_empty());
        assert_eq!(view.applied, filter);
    }

    #[test]
    fn named_editor_reuses_group_validation_and_keeps_its_name_separate() {
        let source = PacketFilterSet::from_rows(vec![vec![FilterCondition {
            relation: FilterRelation::Is,
            predicate: FilterPredicate::Protocol("UDP".into()),
        }]])
        .unwrap();
        let mut draft = PopupDraft::try_new(&source, Some("")).unwrap();
        assert!(matches!(submit(&draft), Err(EditorError::Name)));
        draft.name = Some("  DNS 自检  ".into());
        let mut empty_track = draft.clone();
        empty_track.clear();
        assert!(matches!(
            submit(&empty_track),
            Err(EditorError::NamedCriteria)
        ));
        let mut empty_list = PopupDraft::try_new(&source, None).unwrap();
        empty_list.clear();
        assert!(submit(&empty_list)
            .unwrap_or_else(|_| panic!("unrestricted list is valid"))
            .filter
            .is_empty());
        draft.add_group();
        assert!(matches!(submit(&draft), Err(EditorError::Rule { .. })));
        let group = draft.groups.last_mut().unwrap();
        group.tags[0].rule.value = "dns".into();
        let result = submit(&draft).unwrap_or_else(|_| panic!("named filter is valid"));
        assert_eq!(result.name.as_deref(), Some("DNS 自检"));
        assert_eq!(
            result.filter.rows().nth(0).unwrap(),
            source.rows().nth(0).unwrap()
        );
        assert_eq!(
            condition_label(&result.filter.rows().nth(1).unwrap()[0]),
            "内容 包含 dns"
        );
    }

    #[test]
    fn named_track_button_uses_the_same_narrow_editor_and_returns_committed_values() {
        let mut view = Fixture::new();
        view.track_name = Some(String::new());
        let initial = view.frame(Vec::new());
        let popup = view.click(point(&initial, "新增自定义轨"));
        let invalid = view.click(point(&popup, "应用"));
        assert!(text_bounds(&invalid, "请输入轨道名称")[0].right() <= 274.0);
        assert!(view.applied.is_empty());
        let named = view.frame(vec![egui::Event::Text("DNS".into())]);
        assert!(point(&named, "DNS").x < 274.0);
        let cleared = view.click(point(&named, "×"));
        let invalid = view.click(point(&cleared, "应用"));
        assert!(text_bounds(&invalid, "请为自定义轨添加至少一个条件")[0].right() <= 274.0);
        view.click(point(&invalid, "＋ 条件"));
        view.frame(Vec::new());
        let draft = view.frame(vec![egui::Event::Text("server".into())]);
        assert!(point(&draft, "server").x < 274.0);
        view.click(point(&draft, "应用"));
        assert_eq!(view.track_name.as_deref(), Some("DNS"));
        assert_eq!(filter_label(&view.applied), "内容 包含 server");
    }

    #[test]
    fn exact_metadata_conditions_are_labeled_and_never_opened_as_editable_rules() {
        use crate::source::AppKey;
        let predicates = vec![
            (FilterPredicate::Application(None), "归属未知"),
            (
                FilterPredicate::Application(Some(AppKey {
                    effective: true,
                    pid: Some(42),
                    name: Some("browser".into()),
                })),
                "有效进程归属 browser · PID 42",
            ),
            (
                FilterPredicate::Interface {
                    section: 2,
                    interface: 7,
                },
                "段 2 · 接口 7",
            ),
            (FilterPredicate::LinkType(1), "链路类型 1"),
            (FilterPredicate::Truncated(true), "截断帧"),
            (FilterPredicate::Truncated(false), "完整帧"),
        ];
        for (predicate, expected) in predicates {
            let condition = FilterCondition {
                relation: FilterRelation::Is,
                predicate,
            };
            assert_eq!(condition_label(&condition), expected);
            assert!(Rule::from_condition(&condition).is_none());
            let filter = PacketFilterSet::from_rows(vec![vec![condition]]).unwrap();
            assert!(PopupDraft::try_new(&filter, None).is_none());
        }
    }

    #[test]
    fn intersected_groups_stay_visible_and_cannot_be_silently_dropped() {
        let term = |name: &str| FilterCondition {
            relation: FilterRelation::Is,
            predicate: FilterPredicate::Protocol(name.into()),
        };
        let either =
            PacketFilterSet::from_rows(vec![vec![term("TCP")], vec![term("UDP")]]).unwrap();
        let another = PacketFilterSet::from_rows(vec![vec![FilterCondition {
            relation: FilterRelation::Is,
            predicate: FilterPredicate::Truncated(true),
        }]])
        .unwrap();
        let combined = either.intersect(&another);
        assert_eq!(
            filter_label(&combined),
            "（协议 等于 TCP 或 协议 等于 UDP） 且 截断帧"
        );
        assert!(PopupDraft::try_new(&combined, None).is_none());
        let mut view = Fixture::new();
        view.applied = combined.clone();
        view.frame(vec![key(egui::Key::K, egui::Modifiers::COMMAND)]);
        assert_eq!(view.applied, combined);
    }

    #[test]
    fn editing_one_pinned_block_preserves_or_rows_and_exact_scope() {
        use crate::source::packet_filter::FilterMode;
        let condition = |predicate| FilterCondition {
            relation: FilterRelation::Is,
            predicate,
        };
        let exact = PacketFilterSet::new(
            FilterMode::All,
            vec![condition(FilterPredicate::Application(None))],
        )
        .unwrap();
        let either = PacketFilterSet::from_rows(vec![
            vec![condition(FilterPredicate::Protocol("TCP".into()))],
            vec![condition(FilterPredicate::Protocol("UDP".into()))],
        ])
        .unwrap();
        let tail = PacketFilterSet::new(
            FilterMode::All,
            vec![condition(FilterPredicate::ProcessName("browser".into()))],
        )
        .unwrap();
        let combined = exact.intersect(&either).intersect(&tail);
        let ctx = egui::Context::default();
        let output = ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(600.0, 600.0))),
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    assert!(show_track_conditions(ui, &combined, true).is_none());
                });
            },
        );
        for text in [
            "归属未知",
            "协议 等于 TCP",
            "协议 等于 UDP",
            "进程名 等于 browser",
        ] {
            assert!(
                output.shapes.iter().any(|shape| matches!(&shape.shape,
                egui::Shape::Text(text_shape) if text_shape.galley.text() == text)),
                "missing {text}"
            );
        }
        let revised = PacketFilterSet::from_rows(vec![
            vec![
                condition(FilterPredicate::Protocol("UDP".into())),
                condition(FilterPredicate::TextContains("dns".into())),
            ],
            vec![condition(FilterPredicate::Protocol("ICMP".into()))],
        ])
        .unwrap();
        let result = replace_track_filter_group(&combined, 1, &revised).unwrap();
        assert_eq!(result, exact.intersect(&revised).intersect(&tail));
        assert!(replace_track_filter_group(&combined, 10, &revised).is_none());
        assert!(replace_track_filter_group(&combined, 1, &revised.intersect(&tail)).is_none());
        let removed = replace_track_filter_group(&result, 1, &PacketFilterSet::default()).unwrap();
        assert_eq!(removed, exact.intersect(&tail));
        assert!(remove_track_filter_term(&combined, 0, 0, 0).is_none());
        let one_branch = remove_track_filter_term(&combined, 1, 0, 0).unwrap();
        let only_udp = PacketFilterSet::from_rows(vec![vec![condition(
            FilterPredicate::Protocol("UDP".into()),
        )]])
        .unwrap();
        assert_eq!(one_branch, exact.intersect(&only_udp).intersect(&tail));
        assert!(remove_track_filter_term(&tail, 0, 0, 0).is_none());
        let unsupported = PacketFilterSet::new(
            FilterMode::All,
            vec![condition(FilterPredicate::LinkType(1))],
        )
        .unwrap();
        assert_eq!(
            remove_track_filter_term(&tail.intersect(&unsupported), 1, 0, 0),
            Some(tail)
        );
    }
}
