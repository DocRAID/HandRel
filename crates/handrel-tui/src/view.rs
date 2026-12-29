use super::{Action, App, Dialog, Direction, Outcome, Page, Prompt, Question, Record};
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
    if s.chars().any(char::is_control) {
        Cow::Owned(s.replace(char::is_control, "�"))
    } else {
        Cow::Borrowed(s)
    }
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

pub(super) fn draw(f: &mut Frame, app: &App) {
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
    let labels = ["Dashboard", "Profiles", "Activity", "Settings"];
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
        show_dialog(f, body, app, dialog);
    } else {
        match app.page {
            Page::Dashboard => dashboard(f, body, app),
            Page::Profiles => profiles(f, body, app),
            Page::Activity => activity(f, body, app, false),
            Page::Settings => settings(f, body, app),
        }
    }
    let footer = row(footer, 0);
    if let Some(notice) = &app.notice {
        f.render_widget(Line::raw(clean(notice)).fg(GOLD), footer);
    } else if app.dialog.is_some() {
        hotkeys(f, footer, &[("Esc", "Dismiss"), ("↑↓", "Navigate")]);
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
        if progress.total > 0 {
            f.render_widget(
                Gauge::default()
                    .gauge_style(Style::new().fg(MINT).bg(RULE))
                    .ratio((progress.completed as f64 / progress.total as f64).min(1.0))
                    .label(format!("{} / {}", progress.completed, progress.total)),
                row(controls, 2),
            );
        } else {
            let text = if progress.file_bytes > 0 {
                format!("{} bytes copied · current file", progress.file_bytes)
            } else {
                format!("{} operations applied", progress.completed)
            };
            f.render_widget(Line::raw(text).fg(MUTED), row(controls, 2));
        }
        let body = box_area(f, content, "JOB DETAILS", BLUE);
        let mut lines = vec![Line::raw(
            clean(&progress.path.to_string_lossy()).into_owned(),
        )];
        if let Some(detail) = &progress.detail {
            lines.push(Line::raw(clean(detail)).fg(GOLD));
        }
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
            result,
        },
    ) in app
        .history
        .iter()
        .enumerate()
        .skip(start)
        .take(body.height as usize)
    {
        let (state, color) = match result {
            Outcome::Completed(_) => ("Done", MINT),
            Outcome::Cancelled => ("Cancelled", GOLD),
            Outcome::Failed(_) => ("Failed", RED),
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

fn scroll_text(f: &mut Frame, text: Rect, lines: Vec<Line<'_>>, offset: usize) {
    let paragraph = Paragraph::new(lines).wrap(Wrap { trim: false });
    let max = paragraph
        .line_count(text.width)
        .saturating_sub(text.height as usize);
    f.render_widget(
        paragraph.scroll((offset.min(max).min(u16::MAX as usize) as u16, 0)),
        text,
    );
}

fn show_dialog(f: &mut Frame, area: Rect, app: &App, dialog: &Dialog) {
    let title = match dialog {
        Dialog::Paths { restore: true, .. } => "RESTORE  /  paths",
        Dialog::Paths { .. } => "BACKUP  /  paths",
        Dialog::Decide(Prompt {
            question: Question::Approve { .. },
            ..
        }) => "INITIAL APPROVAL  /  review changes",
        Dialog::Decide(_) => "INITIAL SYNC  /  choose direction",
        Dialog::Details(_) => "DETAILS",
        Dialog::Confirm(action) => action.label(),
    };
    let body = box_area(f, area, title, GOLD);
    let [text, _, help] = Layout::vertical([Min(1), Length(1), Length(1)]).areas(body);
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
        Dialog::Confirm(action) => {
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
                    lines.push(
                        Line::raw("Tracked deletions may be applied according to your profile.")
                            .fg(GOLD),
                    );
                }
                Action::Sync { compare } => {
                    lines.push(Line::raw(if *compare {
                        "Compare both sides before starting the watcher."
                    } else {
                        "Watch local changes and send them to the remote PC."
                    }));
                    if app.summary.reflect_delete {
                        lines.push(
                            Line::raw("Local deletions will propagate to the remote PC.").fg(GOLD),
                        );
                    }
                }
                Action::Backup {
                    source, targets, ..
                } => {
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
                lines.push(Line::raw(format!("Local: {}", clean(&app.summary.local))));
                lines.push(Line::raw(format!(
                    "Remote: {}  {}",
                    clean(app.summary.endpoint.as_deref().unwrap_or("Not configured")),
                    clean(app.summary.remote.as_deref().unwrap_or(""))
                )));
            }
            scroll_text(f, text, lines, app.scroll);
            hotkeys(
                f,
                help,
                &[("Y", "Confirm"), ("↑↓", "Scroll"), ("Esc", "Back")],
            );
        }
        Dialog::Decide(prompt) => {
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
                        "After this comparison, live sync is local → remote only.".into(),
                        differences,
                    )
                }
            };
            let start = app.scroll.min(list.len().saturating_sub(1));
            let mut lines: Vec<_> = header.lines().map(|s| Line::raw(s).fg(MINT)).collect();
            lines
                .push(Line::raw(format!("Changes: {}  ·  ↑↓ / PgUp / PgDn", list.len())).fg(MUTED));
            lines.extend(
                list.iter()
                    .skip(start)
                    .take(text.height as usize)
                    .map(|s| Line::raw(clean(s))),
            );
            f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), text);
        }
        Dialog::Details(message) => {
            let lines: Vec<_> = message.lines().map(|s| Line::raw(clean(s))).collect();
            scroll_text(f, text, lines, app.scroll);
            hotkeys(f, help, &[("Enter", "Close"), ("↑↓", "Scroll")]);
        }
    }
}
