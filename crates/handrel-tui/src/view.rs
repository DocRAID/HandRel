use super::{permanent, Action, App, Dialog, Direction, Page, Prompt, Question, Record, Status};
use chrono::{DateTime, Local};
use crossterm::event::KeyCode;
use handrel_ui::{RetentionConfig, RetentionPolicy, Summary, TrashItem, TrashReport, TrashSide};
use ratatui::{
    layout::{
        Constraint::{Length, Min, Percentage},
        Layout, Margin, Rect,
    },
    style::{Color, Style, Stylize},
    text::{Line, Span},
    widgets::{Block, BorderType, Gauge, Paragraph, Wrap},
    Frame,
};
use std::borrow::Cow;
use std::collections::HashMap;
use unicode_width::UnicodeWidthChar;

const BG: Color = Color::Rgb(15, 21, 33);
const PANEL: Color = Color::Rgb(23, 32, 48);
const RULE: Color = Color::Rgb(54, 70, 91);
const TEXT: Color = Color::Rgb(230, 237, 247);
const MUTED: Color = Color::Rgb(154, 174, 198);
const MINT: Color = Color::Rgb(90, 224, 191);
const BLUE: Color = Color::Rgb(133, 181, 255);
const GOLD: Color = Color::Rgb(255, 202, 114);
const RED: Color = Color::Rgb(255, 134, 140);

fn clean(s: &str) -> Cow<'_, str> {
    let unsafe_char = |ch: char| {
        ch.is_control()
            || matches!(ch, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    };
    if !s.chars().any(unsafe_char) {
        return Cow::Borrowed(s);
    }
    let mut text = String::with_capacity(s.len());
    for ch in s.chars() {
        if unsafe_char(ch) {
            text.extend(ch.escape_unicode());
        } else {
            text.push(ch);
        }
    }
    Cow::Owned(text)
}

fn inset(area: Rect, horizontal: u16, vertical: u16) -> Rect {
    area.inner(Margin {
        horizontal,
        vertical,
    })
}

fn row(area: Rect, i: u16) -> Rect {
    Rect::new(area.x, area.y + i, area.width, u16::from(i < area.height))
}

fn box_area(f: &mut Frame, area: Rect, title: &str, color: Color) -> Rect {
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(RULE)
        .style(Style::new().bg(PANEL).fg(TEXT))
        .title(format!("  {title}  ").fg(color).bold());
    let body = inset(block.inner(area), 1, 0);
    f.render_widget(block, area);
    body
}

fn hotkeys(f: &mut Frame, area: Rect, items: &[(&str, &str)]) {
    let mut spans = Vec::with_capacity(items.len() * 2);
    for (key, label) in items {
        spans.push(format!(" {key} ").bg(RULE).fg(MINT).bold());
        spans.push(format!(" {label}  ").fg(TEXT));
    }
    f.render_widget(Line::from(spans), area);
}

pub(super) fn draw(f: &mut Frame, app: &mut App) {
    let area = f.area();
    f.render_widget(Block::default().bg(BG).fg(TEXT), area);
    if area.width < 64 || area.height < 20 {
        f.render_widget(
            Paragraph::new("HandRel · resize to at least 64 × 20\nQ quit · Ctrl+C cancel")
                .fg(GOLD)
                .wrap(Wrap { trim: true }),
            area,
        );
        return;
    }
    let [top, tabs, body, footer] =
        Layout::vertical([Length(2), Length(2), Min(0), Length(2)]).areas(inset(area, 2, 0));
    let [brand, profile] = Layout::horizontal([Length(24), Min(0)]).areas(row(top, 1));
    f.render_widget(
        Line::from(vec![
            " HR ".bg(MINT).fg(BG).bold(),
            "  HandRel".bold(),
            format!("  {}", env!("CARGO_PKG_VERSION")).fg(MUTED),
        ]),
        brand,
    );
    let status = if let Some(task) = &app.active {
        task.label
    } else {
        "Idle"
    };
    f.render_widget(
        Line::from(vec![
            format!("{}  /  ", clean(app.profile.label())).fg(MUTED),
            status.fg(MINT),
        ])
        .right_aligned(),
        profile,
    );
    let labels = ["Dashboard", "Profiles", "Activity", "Settings", "Trash"];
    let spans: Vec<Span> = labels
        .iter()
        .enumerate()
        .map(|(i, label)| {
            let text = format!("  {label}  ");
            if i == app.page as usize {
                text.bg(RULE).fg(MINT).bold()
            } else {
                text.fg(MUTED)
            }
        })
        .collect();
    f.render_widget(Line::from(spans), row(tabs, 1));
    let body = if body.height >= 17 {
        inset(body, 0, 1)
    } else {
        body
    };
    if let Some(dialog) = &app.dialog {
        show_dialog(f, body, &app.summary, dialog, &mut app.scroll);
    } else {
        match app.page {
            Page::Dashboard => dashboard(f, body, app),
            Page::Profiles => profiles(f, body, app),
            Page::Activity => activity(f, body, app, false),
            Page::Settings => settings(f, body, app),
            Page::Trash => trash(f, body, app),
        }
    }
    let footer = row(footer, 0);
    if let Some(notice) = &app.notice {
        f.render_widget(Line::raw(clean(notice)).fg(GOLD), footer);
    } else if app.dialog.is_some() {
        hotkeys(f, footer, &[("Esc", "Cancel"), ("↑↓", "Navigate")]);
    } else if app.active.is_some() {
        hotkeys(
            f,
            footer,
            &[("C", "Cancel"), ("Tab", "Pages"), ("Q", "Cancel & quit")],
        );
    } else {
        hotkeys(
            f,
            footer,
            &[("Tab", "Pages"), ("F5", "Reload"), ("Q", "Quit")],
        );
    }
}

fn dashboard(f: &mut Frame, area: Rect, app: &App) {
    let [cards, controls, content] = Layout::vertical([Length(5), Length(4), Min(0)]).areas(area);
    let [left, right] = Layout::horizontal([Percentage(50), Percentage(50)]).areas(cards);
    let local = box_area(f, left, "LOCAL", MINT);
    let remote = box_area(f, right, "REMOTE", BLUE);
    let summary = &app.summary;
    f.render_widget(
        Line::raw(std::env::consts::OS.to_uppercase()).bold(),
        row(local, 0),
    );
    f.render_widget(Line::raw(clean(&summary.local)).fg(MUTED), row(local, 1));
    f.render_widget(
        Line::raw(if app.wait {
            "Retry offline · on"
        } else {
            "Retry offline · off"
        })
        .fg(if app.wait { MINT } else { MUTED }),
        row(local, 2),
    );
    f.render_widget(
        Line::raw(clean(
            summary.endpoint.as_deref().unwrap_or("Not configured"),
        ))
        .bold(),
        row(remote, 0),
    );
    f.render_widget(
        Line::raw(clean(summary.remote.as_deref().unwrap_or("See Settings"))).fg(MUTED),
        row(remote, 1),
    );
    f.render_widget(
        Line::raw(if summary.reflect_delete {
            "Sync deletes · on"
        } else {
            "Sync deletes · off"
        })
        .fg(if summary.reflect_delete { GOLD } else { MUTED }),
        row(remote, 2),
    );
    if let Some(active) = &app.active {
        let progress = active.task.progress();
        let elapsed = active.since.elapsed().as_secs();
        let phase = if active.stopping {
            "Stopping safely…"
        } else {
            progress.phase
        };
        f.render_widget(
            Line::from(vec![
                format!("{}  /  ", active.label).fg(MUTED),
                phase.fg(MINT).bold(),
                format!("    {:02}:{:02}", elapsed / 60, elapsed % 60).fg(MUTED),
            ]),
            row(controls, 1),
        );
        let mut metrics = Vec::new();
        if let Some(rate) = progress.bytes_per_second() {
            metrics.push(format!("{}/s · current file", size(rate)));
        }
        if let Some(seconds) = progress.remaining_seconds() {
            metrics.push(format!("ETA ~{}m {:02}s by item", seconds / 60, seconds % 60));
        }
        f.render_widget(Line::raw(metrics.join("  ·  ")).fg(BLUE), row(controls, 3));
        if progress.total > 0 {
            f.render_widget(
                Gauge::default()
                    .gauge_style(Style::new().fg(MINT).bg(RULE))
                    .ratio((progress.completed as f64 / progress.total as f64).min(1.0))
                    .label(format!("{} / {}", progress.completed, progress.total)),
                row(controls, 2),
            );
        } else {
            let text = if progress.phase == "Copying" {
                format!("{} copied · current file", size(progress.file_bytes))
            } else {
                format!("{} operations applied", progress.completed)
            };
            f.render_widget(Line::raw(text).fg(MUTED), row(controls, 2));
        }
        let body = box_area(f, content, "JOB DETAILS", BLUE);
        let mut lines = Vec::new();
        if let Some(warning) = progress.warnings.last() {
            lines.push(Line::raw(format!("Warning: {}", clean(warning))).fg(GOLD));
        }
        if let Some(detail) = &progress.detail {
            lines.push(Line::raw(clean(detail)).fg(GOLD));
        }
        lines.push(Line::raw(clean(&progress.path.to_string_lossy()).into_owned()));
        f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), body);
    } else {
        hotkeys(
            f,
            row(controls, 1),
            &[
                ("H", "Handoff"),
                ("P", "Pull"),
                ("S", "Sync"),
                ("A", "Compare"),
            ],
        );
        hotkeys(
            f,
            row(controls, 2),
            &[("B", "Backup"), ("R", "Restore"), ("W", "Toggle wait")],
        );
        if app.config_error.is_some() && app.history.is_empty() {
            let body = box_area(f, content, "SETUP", GOLD);
            f.render_widget(
                Paragraph::new(vec![
                    Line::raw("Local backup & restore are available without a profile."),
                    Line::raw("For SSH, configure the file below and press F5.").fg(MUTED),
                    Line::raw(clean(&app.path.to_string_lossy()).into_owned()).fg(BLUE),
                ])
                .wrap(Wrap { trim: true }),
                body,
            );
        } else {
            activity(f, content, app, true);
        }
    }
}

fn profiles(f: &mut Frame, area: Rect, app: &App) {
    let body = box_area(f, area, "PROFILES  /  Enter to select", MINT);
    let count = body.height.saturating_sub(3) as usize;
    let start = (app.selected + 1).saturating_sub(count);
    for (i, profile) in app.profiles.iter().enumerate().skip(start).take(count) {
        let marker = if *profile == app.profile {
            "active"
        } else {
            ""
        };
        let text = format!("  {:<24} {marker}", clean(profile.label()));
        let line = if i == app.selected {
            text.bg(RULE).fg(MINT).bold()
        } else {
            text.fg(TEXT)
        };
        f.render_widget(line, row(body, (i - start) as u16));
    }
    let path = app.profiles[app.selected]
        .path()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|e| e.to_string());
    f.render_widget(
        Line::raw(clean(&path)).fg(MUTED),
        row(body, body.height - 2),
    );
    f.render_widget(
        Line::raw("Add profiles under profiles/<name>/config.toml · F5 refresh").fg(MUTED),
        row(body, body.height - 1),
    );
}

fn activity(f: &mut Frame, area: Rect, app: &App, compact: bool) {
    let body = box_area(
        f,
        area,
        if compact {
            "RECENT  /  this session"
        } else {
            "ACTIVITY  /  this session · Enter for details"
        },
        BLUE,
    );
    if app.history.is_empty() {
        f.render_widget(
            Line::raw("No jobs yet. Choose an action on the dashboard.").fg(MUTED),
            row(body, 0),
        );
        return;
    }
    let start = if compact {
        0
    } else {
        (app.selected + 1).saturating_sub(body.height as usize)
    };
    for (
        i,
        Record {
            time,
            label,
            profile,
            state,
            ..
        },
    ) in app
        .history
        .iter()
        .enumerate()
        .skip(start)
        .take(body.height as usize)
    {
        let (state, color) = match state {
            Status::Done => ("Done", MINT),
            Status::Warning => ("Warning", GOLD),
            Status::Cancelled => ("Cancelled", GOLD),
            Status::Failed => ("Failed", RED),
        };
        let marker = if !compact && i == app.selected {
            "› "
        } else {
            "  "
        };
        f.render_widget(
            Line::from(vec![
                marker.fg(MINT),
                time.as_str().fg(MUTED),
                format!("  {label:<16}").fg(TEXT),
                format!("{state:<12}").fg(color),
                clean(profile).into_owned().fg(MUTED),
            ]),
            row(body, (i - start) as u16),
        );
    }
}

fn settings(f: &mut Frame, area: Rect, app: &App) {
    let body = box_area(f, area, "SETTINGS  /  current profile", MINT);
    let mut lines = vec![
        Line::raw("Configuration file").fg(BLUE),
        Line::raw(clean(&app.path.to_string_lossy()).into_owned()),
        Line::raw(""),
    ];
    if let Some(error) = &app.config_error {
        lines.push(Line::raw(clean(error)).fg(GOLD));
    } else {
        lines.push(Line::raw(format!("Local    {}", clean(&app.summary.local))));
        if let Some(root) = &app.summary.remote {
            lines.push(Line::raw(format!("Remote   {}", clean(root))));
        }
    }
    lines.extend([
        Line::raw(""),
        Line::raw(if app.wait {
            "[W] Wait for connection: ON"
        } else {
            "[W] Wait for connection: OFF"
        })
        .fg(MINT),
        Line::raw("Applies to handoff and pull until profile change or exit.").fg(MUTED),
        Line::raw("F5 reloads settings from disk. Shutdown is never requested.").fg(MUTED),
    ]);
    f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), body);
}

fn size(bytes: u64) -> String {
    let mut amount = bytes as f64;
    for unit in ["B", "KiB", "MiB", "GiB", "TiB", "PiB"] {
        if amount < 1024.0 {
            return if unit == "B" {
                format!("{bytes} B")
            } else {
                format!("{amount:.1} {unit}")
            };
        }
        amount /= 1024.0;
    }
    format!("{amount:.1} EiB")
}

fn deleted(item: &TrashItem) -> String {
    i64::try_from(item.deleted_at)
        .ok()
        .and_then(|secs| DateTime::from_timestamp(secs, 0))
        .map(|time| time.with_timezone(&Local).format("%Y-%m-%d %H:%M").to_string())
        .unwrap_or_else(|| format!("Unix {}", item.deleted_at))
}

fn policy(config: &RetentionConfig) -> String {
    if !config.enabled {
        return "Off".into();
    }
    let age = clean(&config.retention_time);
    let mode = match config.policy {
        RetentionPolicy::Time => format!("Time · expire after {age}"),
        RetentionPolicy::OnDemand => format!("On demand · minimum {}", clean(&config.minimum_retention_time)),
        RetentionPolicy::Threshold => format!(
            "Threshold · minimum {age} · disk {}% → {}%",
            config.disk_usage_limit, config.disk_usage_target
        ),
        RetentionPolicy::Hybrid => format!(
            "Hybrid · expire after {age} · minimum {} · disk {}% → {}% or on demand",
            clean(&config.minimum_retention_time),
            config.disk_usage_limit,
            config.disk_usage_target,
        ),
    };
    format!(
        "{mode} · reserve {} · heartbeat {}",
        clean(&config.reserve_space),
        clean(&config.heartbeat_interval),
    )
}

fn destination(side: TrashSide, summary: &Summary) -> String {
    match side {
        TrashSide::Remote => format!(
            "Remote (sync / handoff): {}  {}",
            clean(summary.endpoint.as_deref().unwrap_or("Not configured")),
            clean(summary.remote.as_deref().unwrap_or(""))
        ),
        TrashSide::Local => format!("Local (pull): {}", clean(&summary.local)),
    }
}

fn storage(report: &TrashReport) -> String {
    match (report.available, report.total) {
        (Some(free), Some(total)) if total != 0 => format!(
            "Disk {:.1}% used · {} free / {}",
            100.0 * total.saturating_sub(free) as f64 / total as f64,
            size(free),
            size(total),
        ),
        (Some(free), _) => format!("Disk · {} free", size(free)),
        _ => "Disk space unavailable".into(),
    }
}

pub(super) fn trash_status(side: TrashSide, summary: &Summary, report: &TrashReport) -> Vec<String> {
    vec![
        destination(side, summary),
        storage(report),
        format!("Retention: {}", policy(&summary.retention)),
        format!("Pending: {} · {} bytes", report.items.len(), report.bytes),
        format!(
            "Selected by policy now: {} · {} bytes",
            report.items.iter().filter(|item| item.eligible).count(),
            report.eligible_bytes,
        ),
        "F5 refreshes both settings and trash. P previews cleanup without deleting.".into(),
        "Manual deletion still requires minimum age and safety checks.".into(),
    ]
}

pub(super) fn item_details(item: &TrashItem) -> Vec<String> {
    vec![
        format!("Path: {}", item.path),
        format!("ID: {}", item.id),
        format!("Deleted: {} (local time)", deleted(item)),
        format!("Size: {} bytes", item.bytes),
        format!("State: {}", item.state),
        format!("Selected by current policy: {}", if item.eligible { "yes" } else { "no" }),
    ]
}

pub(super) fn cleanup_lines(report: &TrashReport, ids: &[String]) -> Option<Vec<String>> {
    let mut items: HashMap<_, _> = report.items.iter().map(|i| (i.id.as_str(), i)).collect();
    if items.len() != report.items.len() {
        return None;
    }
    let mut lines = Vec::with_capacity(ids.len() + 1);
    let mut bytes = 0u64;
    for id in ids {
        let item = items.remove(id.as_str())?;
        bytes = bytes.checked_add(item.bytes)?;
        lines.push(format!("{} · {} · ID {}", item.path, size(item.bytes), item.id));
    }
    lines.push(format!("Total: {} items · {bytes} bytes", ids.len()));
    Some(lines)
}

fn trash(f: &mut Frame, area: Rect, app: &App) {
    let title = match app.trash_side {
        TrashSide::Remote => "TRASH  /  Remote · sync / handoff",
        TrashSide::Local => "TRASH  /  Local · pull",
    };
    let body = box_area(f, area, title, MINT);
    let [info, list, help] = Layout::vertical([Length(5), Min(1), Length(2)]).areas(body);
    f.render_widget(Line::raw(destination(app.trash_side, &app.summary)).fg(BLUE), row(info, 0));
    if let Some(active) = &app.active {
        let progress = active.task.progress();
        let phase = if active.stopping { "Stopping safely…" } else { progress.phase };
        f.render_widget(Line::raw(format!("{} · {phase}", active.label)).fg(GOLD), row(info, 1));
        if let Some(warning) = progress.warnings.last() {
            f.render_widget(Paragraph::new(clean(warning)).fg(GOLD).wrap(Wrap { trim: false }), list);
        }
        return;
    }
    hotkeys(f, row(help, 0), &[("T", "Switch side"), ("S", "Status"), ("Enter", "Details")]);
    hotkeys(f, row(help, 1), &[("R", "Restore"), ("D", "Delete"), ("P", "Preview cleanup")]);
    let Some(report) = &app.trash else {
        f.render_widget(Line::raw("F5 to load this side").fg(GOLD), row(info, 1));
        return;
    };
    f.render_widget(Line::raw(storage(report)).fg(MUTED), row(info, 1));
    f.render_widget(
        Line::raw(format!("Retention: {}", policy(&app.summary.retention))).fg(MUTED),
        row(info, 2),
    );
    f.render_widget(
        Line::raw(format!(
            "Pending {} · {}    Eligible {}    {}/{}",
            report.items.len(),
            size(report.bytes),
            size(report.eligible_bytes),
            if report.items.is_empty() { 0 } else { app.selected + 1 },
            report.items.len()
        )).fg(GOLD),
        row(info, 3),
    );
    if report.items.is_empty() {
        f.render_widget(Line::raw("Trash is empty.").fg(MUTED), row(list, 0));
        return;
    }
    let count = list.height as usize;
    let start = (app.selected + 1).saturating_sub(count);
    for (index, item) in report.items.iter().enumerate().skip(start).take(count) {
        let area = row(list, (index - start) as u16);
        let [path, bytes, time, state] =
            Layout::horizontal([Min(12), Length(11), Length(17), Length(11)]).areas(area);
        let selected = index == app.selected;
        let color = if selected { MINT } else { TEXT };
        if selected {
            f.render_widget(Block::default().bg(RULE), area);
        }
        let marker = if selected { "› " } else { "  " };
        f.render_widget(Line::raw(format!("{marker}{}", clean(&item.path))).fg(color), path);
        f.render_widget(Line::raw(size(item.bytes)).fg(color), bytes);
        f.render_widget(Line::raw(deleted(item)).fg(MUTED), time);
        f.render_widget(
            Line::raw(clean(&item.state)).fg(if item.eligible { GOLD } else { MUTED }),
            state,
        );
    }
}

// Clip by terminal cell width, not UTF-8 bytes. Keep the insertion point visible.
fn tail(text: &str, width: u16) -> &str {
    let mut used = 0;
    for (i, c) in text.char_indices().rev() {
        used += c.width().unwrap_or(0);
        if used > width as usize {
            return &text[i + c.len_utf8()..];
        }
    }
    text
}

/// Cumulative *rendered* rows for each logical line. Keep the index until the
/// dialog or its width changes. Ratatui's scroll offset is u16, so skip whole
/// logical lines first and scroll only inside the first visible line.
#[derive(Default)]
pub(super) struct Scroll {
    ends: Vec<usize>,
    width: u16,
    height: usize,
    offset: usize,
}

impl Scroll {
    pub(super) fn reset(&mut self) {
        self.ends.clear();
        self.width = 0;
        self.offset = 0;
    }

    fn total(&self) -> usize {
        self.ends.last().copied().unwrap_or_default()
    }

    fn limit(&self) -> usize {
        self.total().saturating_sub(self.height)
    }

    pub(super) fn at_end(&self) -> bool {
        self.width != 0 && self.offset == self.limit()
    }

    pub(super) fn key(&mut self, code: KeyCode) {
        let page = self.height.saturating_sub(1).max(1);
        self.offset = match code {
            KeyCode::Up => self.offset.saturating_sub(1),
            KeyCode::Down => self.offset + 1,
            KeyCode::PageUp => self.offset.saturating_sub(page),
            KeyCode::PageDown => self.offset + page,
            KeyCode::Home => 0,
            KeyCode::End => self.limit(),
            _ => self.offset,
        }
        .min(self.limit());
    }
}

fn scroll_text<'a>(
    f: &mut Frame,
    text: Rect,
    header: Vec<Line<'a>>,
    list: &'a [String],
    scroll: &mut Scroll,
) {
    let paragraph = |index: usize| {
        let line = if index < header.len() {
            header[index].clone()
        } else {
            Line::raw(clean(&list[index - header.len()]))
        };
        Paragraph::new(line).wrap(Wrap { trim: false })
    };
    scroll.height = text.height as usize;
    let count = header.len() + list.len();
    if scroll.width != text.width || scroll.ends.len() != count {
        scroll.width = text.width;
        scroll.ends.clear();
        scroll.ends.reserve(count);
        let mut total = 0;
        for i in 0..count {
            total += paragraph(i).line_count(text.width).max(1);
            scroll.ends.push(total);
        }
    }
    scroll.offset = scroll.offset.min(scroll.limit());
    let first = scroll.ends.partition_point(|end| *end <= scroll.offset);
    let mut start = if first == 0 { 0 } else { scroll.ends[first - 1] };
    for (i, &end) in scroll.ends.iter().enumerate().skip(first) {
        let top = start.saturating_sub(scroll.offset);
        if top >= scroll.height {
            break;
        }
        let skip = scroll.offset.saturating_sub(start);
        let height = (end - start - skip).min(scroll.height - top);
        let area = Rect::new(text.x, text.y + top as u16, text.width, height as u16);
        f.render_widget(paragraph(i).scroll((skip as u16, 0)), area);
        start = end;
    }
}

fn show_dialog(f: &mut Frame, area: Rect, summary: &Summary, dialog: &Dialog, scroll: &mut Scroll) {
    let title = match dialog {
        Dialog::Paths { restore: true, .. } => "RESTORE  /  paths",
        Dialog::Paths { .. } => "BACKUP  /  paths",
        Dialog::Decide(Prompt {
            question: Question::Approve { .. },
            ..
        }, _) => "INITIAL APPROVAL  /  review changes",
        Dialog::Decide(..) => "INITIAL SYNC  /  choose direction",
        Dialog::Details(_) => "DETAILS",
        Dialog::Confirm(action, _) => action.label(),
    };
    let body = box_area(f, area, title, GOLD);
    let [text, position, help] = Layout::vertical([Min(1), Length(1), Length(1)]).areas(body);
    match dialog {
        Dialog::Paths {
            restore,
            fields,
            focus,
        } => {
            let start = (focus + 1).saturating_sub(text.height as usize);
            for (i, field) in fields
                .iter()
                .enumerate()
                .skip(start)
                .take(text.height as usize)
            {
                let label = match (*restore, i) {
                    (true, 0) => "Backup",
                    (true, _) => "Restore to",
                    (false, 0) => "Source",
                    _ => "Target",
                };
                let style = if i == *focus { MINT } else { MUTED };
                let value = clean(field);
                let suffix = tail(&value, text.width.saturating_sub(15));
                f.render_widget(
                    Line::from(vec![
                        format!("{label:<13}").fg(style),
                        suffix.fg(TEXT),
                        if i == *focus {
                            "▏".fg(MINT)
                        } else {
                            "".into()
                        },
                    ]),
                    row(text, (i - start) as u16),
                );
            }
            if !restore {
                hotkeys(
                    f,
                    help,
                    &[
                        ("Ins", "Add"),
                        ("Del", "Remove"),
                        ("Ctrl+U", "Clear"),
                        ("Enter", "Review"),
                    ],
                );
            } else {
                hotkeys(
                    f,
                    help,
                    &[("Tab", "Field"), ("Ctrl+U", "Clear"), ("Enter", "Review")],
                );
            }
        }
        Dialog::Confirm(action, details) => {
            let mut lines = Vec::new();
            match action {
                Action::Transfer { direction, wait } => {
                    let arrow = if *direction == Direction::Pull {
                        "Remote → local"
                    } else {
                        "Local → remote"
                    };
                    lines.push(
                        Line::raw(format!(
                            "{arrow}  ·  Wait: {}",
                            if *wait { "on" } else { "off" }
                        ))
                        .fg(MINT),
                    );
                    lines.push(Line::raw(if summary.tracked_deletes {
                        "Tracked deletions will propagate to the destination."
                    } else {
                        "Deletion propagation disabled."
                    }).fg(GOLD));
                    for exclude in &summary.exclusions {
                        lines.push(Line::raw(format!("Exclude: {}", clean(exclude))));
                    }
                }
                Action::Sync { compare } => {
                    lines.push(Line::raw(if *compare {
                        "Compare both sides before starting the watcher."
                    } else {
                        "Watch local changes and send them to the remote PC."
                    }));
                    if summary.reflect_delete {
                        lines.push(
                            Line::raw("Local deletions will propagate to the remote PC.").fg(GOLD),
                        );
                    }
                }
                Action::Backup {
                    source, targets, retention, ..
                } => {
                    if let Some(config) = retention {
                        lines.push(Line::raw("Automatic pruning may permanently delete older backups.").fg(GOLD));
                        lines.push(Line::raw(format!("{} · keep last {}", policy(config), config.keep_last)));
                    } else {
                        lines.push(Line::raw("Backup pruning: off").fg(MINT));
                    }
                    lines.push(Line::raw(format!(
                        "Source: {}",
                        clean(&source.to_string_lossy())
                    )));
                    for target in targets {
                        lines.push(Line::raw(format!(
                            "Target: {}",
                            clean(&target.to_string_lossy())
                        )));
                    }
                }
                Action::Trash { side, .. } => {
                    lines.push(Line::raw(if permanent(action) {
                        "PERMANENT deletion · cannot be undone."
                    } else {
                        "Restore to the original path. Existing data must not be overwritten."
                    }).fg(if permanent(action) { RED } else { MINT }));
                    lines.push(Line::raw(destination(*side, summary)));
                }
                Action::Restore {
                    backup,
                    destination,
                } => {
                    lines.push(
                        Line::raw("Existing files in the destination may be replaced.").fg(GOLD),
                    );
                    lines.push(Line::raw(format!(
                        "Backup: {}",
                        clean(&backup.to_string_lossy())
                    )));
                    lines.push(Line::raw(format!(
                        "Restore to: {}",
                        clean(&destination.to_string_lossy())
                    )));
                }
            }
            if matches!(action, Action::Transfer { .. } | Action::Sync { .. }) {
                lines.push(Line::raw(format!("Local: {}", clean(&summary.local))));
                lines.push(Line::raw(format!(
                    "Remote: {}  {}",
                    clean(summary.endpoint.as_deref().unwrap_or("Not configured")),
                    clean(summary.remote.as_deref().unwrap_or(""))
                )));
                for root in &summary.roots {
                    lines.push(Line::raw(format!("Root: {}", clean(root))));
                }
                lines.push(Line::raw(format!("Remote hash: {}", summary.remote_hash)));
                let deletes = match action {
                    Action::Transfer { .. } => summary.tracked_deletes,
                    _ => summary.reflect_delete,
                };
                if deletes {
                    if summary.retention.safety.require_mass_delete_approval {
                        lines.push(Line::raw(
                            "Mass deletions are blocked here. Verify the roots and use CLI \
                             --approve-mass-delete only for intentional removals.",
                        ).fg(GOLD));
                    } else {
                        lines.push(Line::raw("Mass deletion protection is disabled.").fg(RED));
                    }
                }
                if !summary.retention.enabled && deletes {
                    lines.push(Line::raw("Trash off · tracked deletions are permanent.").fg(RED));
                } else {
                    lines.push(Line::raw(format!("Retention: {}", policy(&summary.retention))));
                }
            }
            scroll_text(f, text, lines, details, scroll);
            if permanent(action) {
                hotkeys(f, help, &[("X", "Permanently delete"), ("Esc", "Cancel")]);
            } else {
                hotkeys(f, help, &[("Y", "Confirm"), ("Esc", "Back")]);
            }
        }
        Dialog::Decide(prompt, warnings) => {
            let (header, list) = match &prompt.question {
                Question::Approve {
                    direction,
                    local,
                    remote,
                    changes,
                } => {
                    hotkeys(f, help, &[("Y", "Approve snapshot"), ("Esc", "Cancel")]);
                    (
                        format!(
                            "{} · {}\nRemote: {}\nLocal: {}",
                            direction.as_str(),
                            if *direction == Direction::Pull {
                                "remote → local"
                            } else {
                                "local → remote"
                            },
                            clean(remote),
                            clean(&local.to_string_lossy())
                        ),
                        changes,
                    )
                }
                Question::Sync { differences } => {
                    hotkeys(
                        f,
                        help,
                        &[("1", "Upload"), ("2", "Download"), ("3", "Skip comparison")],
                    );
                    (
                        "1 overwrites modified remote files. 2 overwrites modified local files.\n\
                         3 skips comparison changes. Live sync is then local → remote only.".into(),
                        differences,
                    )
                }
            };
            let mut lines: Vec<_> = header.lines().map(|s| Line::raw(s).fg(MINT)).collect();
            lines.extend(warnings.iter().map(|warning| {
                Line::raw(format!("Warning: {}", clean(warning))).fg(GOLD)
            }));
            lines.push(Line::raw(format!("Changes: {}", list.len())).fg(MUTED));
            scroll_text(f, text, lines, list, scroll);
        }
        Dialog::Details(message) => {
            scroll_text(f, text, Vec::new(), message, scroll);
            hotkeys(f, help, &[("Enter", "Close"), ("Esc", "Back")]);
        }
    }
    if scroll.limit() > 0 && !matches!(dialog, Dialog::Paths { .. }) {
        f.render_widget(
            Line::raw(format!(
                "↑↓ PgUp/PgDn Home/End  ·  {}–{} / {}",
                scroll.offset + 1,
                scroll.offset + scroll.height,
                scroll.total(),
            )).fg(MUTED),
            position,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::{backend::TestBackend, Terminal};

    #[test]
    fn can_read_the_middle_and_end_of_one_wrapped_path_after_a_long_header() {
        let changes = vec![format!("{}MIDDLE{}END", "가".repeat(24), "a".repeat(42))];
        let mut scroll = Scroll::default();
        let mut terminal = Terminal::new(TestBackend::new(12, 3)).unwrap();
        let mut render = |scroll: &mut Scroll| {
            terminal.draw(|frame| {
                let header = vec![Line::raw("host".repeat(12))];
                let area = frame.area();
                scroll_text(frame, area, header, &changes, scroll);
            }).unwrap();
            let buffer = terminal.backend().buffer();
            buffer.content().iter().map(|cell| cell.symbol()).collect::<String>()
        };
        assert!(render(&mut scroll).contains("host"));
        assert!(!scroll.at_end());
        for _ in 0..4 {
            scroll.key(KeyCode::PageDown);
        }
        assert!(render(&mut scroll).contains("MIDDLE"));
        scroll.key(KeyCode::End);
        assert!(render(&mut scroll).contains("END"));
        scroll.key(KeyCode::Up);
        assert!(!render(&mut scroll).contains("END"));
        scroll.key(KeyCode::Home);
        assert!(render(&mut scroll).contains("host"));
    }

    #[test]
    fn preview_rejects_an_unknown_or_repeated_deletion() {
        let report = TrashReport {
            items: vec![TrashItem {
                id: "known".into(),
                path: "one".into(),
                bytes: 1,
                deleted_at: 0,
                eligible: true,
                state: "ready".into(),
            }],
            ..TrashReport::default()
        };
        assert!(cleanup_lines(&report, &["missing".into()]).is_none());
        assert!(cleanup_lines(&report, &["known".into(), "known".into()]).is_none());
    }

    #[test]
    fn untrusted_filenames_cannot_move_the_cursor_or_reverse_text() {
        assert_eq!(clean("x\u{1b}[2J\n\u{202e}txt"), r"x\u{1b}[2J\u{a}\u{202e}txt");
    }
}
