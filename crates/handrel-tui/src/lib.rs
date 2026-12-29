mod view;

use chrono::Local;
use crossterm::{
    event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use handrel_ui::{
    Action, Answer, Choice, Direction, Outcome, Profile, Prompt, Question, Running, Summary,
};
use ratatui::{backend::CrosstermBackend, Terminal};
use std::collections::VecDeque;
use std::io::{self, IsTerminal};
use std::path::PathBuf;
use std::time::{Duration, Instant};

struct Screen;
impl Drop for Screen {
    fn drop(&mut self) {
        let _ = execute!(io::stdout(), crossterm::cursor::Show, LeaveAlternateScreen);
        let _ = disable_raw_mode();
    }
}

pub fn run(config: Option<PathBuf>, profile: Option<String>) -> io::Result<()> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "handrel tui requires an interactive terminal",
        ));
    }
    let initial = match (config, profile) {
        (_, Some(name)) => Profile::Named(name),
        (Some(path), _) => Profile::File(path),
        _ => Profile::Default,
    };
    let mut app = App::new(initial)?;
    enable_raw_mode()?;
    let _screen = Screen;
    execute!(io::stdout(), EnterAlternateScreen)?;
    let mut terminal = Terminal::new(CrosstermBackend::new(io::stdout()))?;
    terminal.clear()?;
    loop {
        app.tick();
        if app.quit && app.active.is_none() {
            break;
        }
        let area = terminal.draw(|frame| view::draw(frame, &app))?.area;
        let timeout = if app.active.is_some() {
            Duration::from_millis(100)
        } else {
            Duration::from_secs(1)
        };
        if event::poll(timeout)? {
            if let Event::Key(key) = event::read()? {
                if key.kind != KeyEventKind::Release {
                    if area.width < 64 || area.height < 20 {
                        if key.code == KeyCode::Char('q') {
                            app.quit = true;
                            app.cancel();
                        }
                        if key.code == KeyCode::Char('c') {
                            app.cancel();
                        }
                    } else {
                        app.key(key);
                    }
                }
            }
        }
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Dashboard,
    Profiles,
    Activity,
    Settings,
}
const PAGES: [Page; 4] = [
    Page::Dashboard,
    Page::Profiles,
    Page::Activity,
    Page::Settings,
];

struct Active {
    task: Running,
    label: &'static str,
    since: Instant,
    stopping: bool,
}

struct Record {
    time: String,
    label: &'static str,
    profile: String,
    result: Outcome,
}

enum Dialog {
    Confirm(Action),
    Paths {
        restore: bool,
        fields: Vec<String>,
        focus: usize,
    },
    Decide(Prompt),
    Details(String),
}

struct App {
    profile: Profile,
    profiles: Vec<Profile>,
    path: PathBuf,
    summary: Summary,
    config_error: Option<String>,
    page: Page,
    selected: usize,
    wait: bool,
    dialog: Option<Dialog>,
    scroll: usize,
    active: Option<Active>,
    history: VecDeque<Record>,
    notice: Option<String>,
    quit: bool,
}

impl App {
    fn new(profile: Profile) -> io::Result<Self> {
        let path = profile.path()?;
        let mut app = Self {
            profile,
            profiles: Vec::new(),
            path,
            summary: Summary::default(),
            config_error: None,
            page: Page::Dashboard,
            selected: 0,
            wait: false,
            dialog: None,
            scroll: 0,
            active: None,
            history: VecDeque::new(),
            notice: None,
            quit: false,
        };
        app.reload();
        Ok(app)
    }

    fn reload(&mut self) {
        let custom = self
            .profiles
            .iter()
            .find(|p| matches!(p, Profile::File(_)))
            .unwrap_or(&self.profile);
        match custom.available() {
            Ok(profiles) => self.profiles = profiles,
            Err(err) => self.notice = Some(format!("Cannot list profiles: {err}")),
        }
        if !self.profiles.contains(&self.profile) {
            self.profiles.push(self.profile.clone());
        }
        self.selected = self
            .profiles
            .iter()
            .position(|p| p == &self.profile)
            .unwrap();
        match self.profile.summary() {
            Ok(summary) => {
                self.summary = summary;
                self.config_error = None;
            }
            Err(err) => {
                self.summary = Summary::default();
                self.config_error = Some(err.to_string());
            }
        }
    }

    fn tick(&mut self) {
        let Some(active) = &mut self.active else {
            return;
        };
        if !active.stopping && self.dialog.is_none() {
            if let Some(prompt) = active.task.prompt() {
                self.dialog = Some(Dialog::Decide(prompt));
                self.scroll = 0;
                self.notice = None;
            }
        }
        let Some(result) = active.task.poll() else {
            return;
        };
        self.dialog = None;
        self.scroll = 0;
        self.notice = None;
        self.history.push_front(Record {
            time: Local::now().format("%H:%M:%S").to_string(),
            label: active.label,
            profile: self.profile.label().to_owned(),
            result,
        });
        self.history.truncate(100);
        self.active = None;
        if let Outcome::Failed(message) = &self.history[0].result {
            self.dialog = Some(Dialog::Details(message.clone()));
        }
    }

    fn start(&mut self, action: Action) {
        let label = action.label();
        match Running::start(self.profile.clone(), action) {
            Ok(task) => {
                self.active = Some(Active {
                    task,
                    label,
                    since: Instant::now(),
                    stopping: false,
                });
                self.page = Page::Dashboard;
                self.notice = None;
            }
            Err(err) => self.notice = Some(err.to_string()),
        }
    }

    fn cancel(&mut self) {
        if let Some(active) = &mut self.active {
            active.stopping = true;
            active.task.cancel();
        }
        self.dialog = None;
        self.notice = None;
    }

    fn key(&mut self, key: KeyEvent) {
        let code = key.code;
        if key.modifiers.contains(KeyModifiers::CONTROL) && code == KeyCode::Char('c') {
            if self.active.is_some() || self.dialog.is_some() {
                self.cancel();
            } else {
                self.quit = true;
            }
            return;
        }
        let mut key = key;
        if !matches!(self.dialog, Some(Dialog::Paths { .. })) {
            if let KeyCode::Char(c) = key.code {
                key.code = KeyCode::Char(c.to_ascii_lowercase());
            }
        }
        let code = key.code;
        if self.dialog.is_some() {
            self.dialog_key(key);
            return;
        }
        self.notice = None;
        match code {
            KeyCode::Char('q') | KeyCode::Esc => {
                self.quit = true;
                self.cancel();
            }
            KeyCode::Char('c') if self.active.is_some() => self.cancel(),
            KeyCode::Tab | KeyCode::BackTab | KeyCode::Left | KeyCode::Right => {
                let delta = if matches!(code, KeyCode::Left | KeyCode::BackTab) {
                    PAGES.len() - 1
                } else {
                    1
                };
                self.page = PAGES[(self.page as usize + delta) % PAGES.len()];
                self.selected = 0;
                if self.page == Page::Profiles {
                    self.reload();
                }
            }
            KeyCode::Up => self.selected = self.selected.saturating_sub(1),
            KeyCode::Down => {
                let len = if self.page == Page::Profiles {
                    self.profiles.len()
                } else {
                    self.history.len()
                };
                self.selected = (self.selected + 1).min(len.saturating_sub(1));
            }
            KeyCode::Enter if self.page == Page::Activity && self.active.is_none() => {
                if let Some(record) = self.history.get(self.selected) {
                    self.scroll = 0;
                    self.dialog = Some(Dialog::Details(record.detail().into()));
                }
            }
            _ if self.active.is_some() => {
                self.notice = Some("Finish or cancel the running job first".into())
            }
            KeyCode::Enter if self.page == Page::Profiles => {
                let next = &self.profiles[self.selected];
                match next.path() {
                    Ok(path) => {
                        self.path = path;
                        self.profile = next.clone();
                        self.wait = false;
                        self.reload();
                        self.page = Page::Dashboard;
                    }
                    Err(err) => self.notice = Some(err.to_string()),
                }
            }
            KeyCode::F(5) => self.reload(),
            KeyCode::Char('w') if matches!(self.page, Page::Dashboard | Page::Settings) => {
                self.wait = !self.wait
            }
            KeyCode::Char(c) if self.page == Page::Dashboard => self.dashboard_key(c),
            _ => {}
        }
    }

    fn dashboard_key(&mut self, key: char) {
        self.scroll = 0;
        let action = match key {
            'h' | 'p' => Action::Transfer {
                direction: if key == 'h' {
                    Direction::Handoff
                } else {
                    Direction::Pull
                },
                wait: self.wait,
            },
            'a' | 's' => Action::Sync {
                compare: key == 'a',
            },
            'b' | 'r' => {
                let targets = &self.summary.backup_targets;
                let text = |p: &PathBuf| p.display().to_string();
                let fields = if key == 'r' {
                    vec![targets.first().map(text).unwrap_or_default(), String::new()]
                } else {
                    let mut fields = vec![self
                        .summary
                        .backup_source
                        .as_ref()
                        .map(text)
                        .unwrap_or_default()];
                    fields.extend(targets.iter().map(text));
                    if fields.len() == 1 {
                        fields.push(String::new());
                    }
                    fields
                };
                self.dialog = Some(Dialog::Paths {
                    restore: key == 'r',
                    fields,
                    focus: 0,
                });
                return;
            }
            _ => return,
        };
        if let Some(error) = &self.config_error {
            self.dialog = Some(Dialog::Details(error.clone()));
        } else {
            self.dialog = Some(Dialog::Confirm(action));
        }
    }

    fn dialog_key(&mut self, key: KeyEvent) {
        use KeyCode::*;
        self.notice = None;
        if key.code == Esc {
            self.cancel();
            return;
        }
        let dialog = self.dialog.take().unwrap();
        let limit;
        match dialog {
            Dialog::Paths {
                restore,
                mut fields,
                mut focus,
            } => {
                match key.code {
                    Tab | Down => focus = (focus + 1) % fields.len(),
                    BackTab | Up => focus = (focus + fields.len() - 1) % fields.len(),
                    Insert if !restore => {
                        focus = fields.len();
                        fields.push(String::new());
                    }
                    Delete if !restore && focus > 0 && fields.len() > 2 => {
                        fields.remove(focus);
                        focus = focus.min(fields.len() - 1);
                    }
                    Backspace => {
                        fields[focus].pop();
                    }
                    Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                        fields[focus].clear()
                    }
                    Char(c) if !c.is_control() => fields[focus].push(c),
                    Enter if fields.iter().any(|p| p.trim().is_empty()) => {
                        self.notice = Some("Fill in every path first".into())
                    }
                    Enter => {
                        let mut paths = fields.into_iter().map(PathBuf::from);
                        let source = paths.next().unwrap();
                        let action = if restore {
                            Action::Restore {
                                backup: source,
                                destination: paths.next().unwrap(),
                            }
                        } else {
                            Action::Backup {
                                source,
                                targets: paths.collect(),
                                threads: self.summary.threads,
                            }
                        };
                        self.dialog = Some(Dialog::Confirm(action));
                        return;
                    }
                    _ => {}
                }
                self.dialog = Some(Dialog::Paths {
                    restore,
                    fields,
                    focus,
                });
                return;
            }
            Dialog::Confirm(action) => {
                if key.code == Char('y') && key.kind == KeyEventKind::Press {
                    self.start(action);
                    return;
                }
                limit = u16::MAX as usize;
                self.dialog = Some(Dialog::Confirm(action));
            }
            Dialog::Decide(prompt) => {
                let answer = match &prompt.question {
                    Question::Approve { changes, .. } => {
                        limit = changes.len().saturating_sub(1);
                        (key.code == Char('y') && key.kind == KeyEventKind::Press)
                            .then_some(Answer::Approve)
                    }
                    Question::Sync { differences } => {
                        limit = differences.len().saturating_sub(1);
                        match key.code {
                            Char('1') => Some(Answer::Sync(Choice::Source)),
                            Char('2') => Some(Answer::Sync(Choice::Target)),
                            Char('3') => Some(Answer::Sync(Choice::Skip)),
                            _ => None,
                        }
                    }
                };
                if let Some(answer) = answer {
                    if let Err(err) = prompt.answer(answer) {
                        self.notice = Some(err.to_string());
                    }
                    return;
                }
                if key.code == Char('c') {
                    self.cancel();
                    return;
                }
                self.dialog = Some(Dialog::Decide(prompt));
            }
            Dialog::Details(message) => {
                if matches!(key.code, Enter | Char('q')) {
                    return;
                }
                limit = message.chars().count();
                self.dialog = Some(Dialog::Details(message));
            }
        }
        self.scroll = match key.code {
            Up => self.scroll.saturating_sub(1),
            Down => self.scroll + 1,
            PageUp => self.scroll.saturating_sub(5),
            PageDown => self.scroll + 5,
            Home => 0,
            End => limit,
            _ => self.scroll,
        }
        .min(limit);
    }
}

impl Record {
    fn detail(&self) -> &str {
        match &self.result {
            Outcome::Completed(message) | Outcome::Failed(message) => message,
            Outcome::Cancelled => "Cancelled",
        }
    }
}
