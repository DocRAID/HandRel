//! Terminal-independent desktop/interactive task state. Core operations run on a worker;
//! the foreground reads one latest progress snapshot and responds to explicit decisions.
use handrel_core::{self as core, Config, Event, Job, TransferOptions, TransferState};
pub use handrel_core::{Choice, Direction};
use std::io;
use std::path::PathBuf;
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Profile {
    Default,
    File(PathBuf),
    Named(String),
}

impl Profile {
    pub fn label(&self) -> &str {
        match self {
            Self::Default => "Default",
            Self::File(_) => "Custom file",
            Self::Named(name) => name,
        }
    }

    pub fn path(&self) -> io::Result<PathBuf> {
        match self {
            Self::Default => core::config_path(None),
            Self::File(path) => core::config_path(Some(path)),
            Self::Named(name) => core::profile_path(name),
        }
    }

    fn load(&self) -> io::Result<Config> {
        match self {
            Self::Named(name) => core::load_profile(name),
            _ => core::get_config(&self.path()?),
        }
    }

    pub fn available(&self) -> io::Result<Vec<Self>> {
        let mut profiles = vec![Self::Default];
        if matches!(self, Self::File(_)) {
            profiles.push(self.clone());
        }
        profiles.extend(core::list_profiles()?.into_iter().map(Self::Named));
        Ok(profiles)
    }

    /// Keep credentials out of view state, including its debug representation.
    pub fn summary(&self) -> io::Result<Summary> {
        let config = self.load()?;
        let backup = config.backup.unwrap_or_default();
        let target = config.target;
        let endpoint = match (target.target_user, target.target_ip) {
            (Some(user), Some(host)) => Some(format!(
                "{user}@{host}:{}",
                target.target_port.unwrap_or(22)
            )),
            _ => None,
        };
        Ok(Summary {
            local: config.source.working_dir.unwrap_or_else(|| ".".into()),
            endpoint,
            remote: target.target_working_dir,
            backup_source: backup.source,
            backup_targets: backup.targets,
            threads: config.system.applier_thread,
            reflect_delete: config.source.reflect_delete,
        })
    }
}

#[derive(Debug, Default)]
pub struct Summary {
    pub local: String,
    pub endpoint: Option<String>,
    pub remote: Option<String>,
    pub backup_source: Option<PathBuf>,
    pub backup_targets: Vec<PathBuf>,
    pub threads: Option<usize>,
    pub reflect_delete: bool,
}

pub enum Action {
    Transfer {
        direction: Direction,
        wait: bool,
    },
    Sync {
        compare: bool,
    },
    Backup {
        source: PathBuf,
        targets: Vec<PathBuf>,
        threads: Option<usize>,
    },
    Restore {
        backup: PathBuf,
        destination: PathBuf,
    },
}

impl Action {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Transfer {
                direction: Direction::Handoff,
                ..
            } => "Handoff",
            Self::Transfer {
                direction: Direction::Pull,
                ..
            } => "Pull",
            Self::Sync { compare: true } => "Compare & sync",
            Self::Sync { compare: false } => "Live sync",
            Self::Backup { .. } => "Backup",
            Self::Restore { .. } => "Restore",
        }
    }
}

#[derive(Debug)]
pub enum Question {
    Approve {
        direction: Direction,
        local: PathBuf,
        remote: String,
        changes: Vec<String>,
    },
    Sync {
        differences: Vec<String>,
    },
}

pub enum Answer {
    Approve,
    Sync(Choice),
}

pub struct Prompt {
    pub question: Question,
    reply: mpsc::Sender<Answer>,
}

impl Prompt {
    pub fn answer(self, answer: Answer) -> io::Result<()> {
        self.reply
            .send(answer)
            .map_err(|_| io::Error::other("job has already stopped"))
    }
}

#[derive(Debug, Default, Clone)]
pub struct Progress {
    pub phase: &'static str,
    pub path: PathBuf,
    pub completed: usize,
    pub total: usize,
    pub file_bytes: u64,
    pub detail: Option<String>,
}

impl Progress {
    fn update(&mut self, event: Event<'_>) {
        match event {
            Event::Connecting => self.phase = "Connecting",
            Event::Scanning => self.phase = "Scanning",
            Event::Comparing { local, .. } => {
                self.phase = "Comparing";
                self.path = local.to_owned();
            }
            Event::Verifying => self.phase = "Verifying",
            Event::Watching => {
                self.phase = "Watching";
                self.total = 0;
                self.completed = 0;
                self.file_bytes = 0;
            }
            Event::Retrying { error, delay } => {
                self.phase = "Retrying";
                self.detail = Some(format!("{error} · retry in {}s", delay.as_secs()));
            }
            Event::Bytes { path, transferred } => {
                self.phase = "Copying";
                if self.path != path {
                    self.path = path.to_owned();
                }
                self.file_bytes = transferred;
            }
            Event::Progress {
                path,
                completed,
                total,
            } => {
                self.phase = "Processing";
                self.path = path.to_owned();
                self.completed = completed;
                self.total = total;
                self.file_bytes = 0;
            }
            Event::Applied { path } => {
                self.phase = "Watching";
                self.completed += 1;
                self.path = path.to_owned();
                self.file_bytes = 0;
            }
            Event::Deferred { path, error } => {
                self.phase = "Queued for retry";
                self.path = path.to_owned();
                self.detail = Some(error.to_string());
            }
            _ => return,
        }
        if !matches!(self.phase, "Retrying" | "Queued for retry") {
            self.detail = None;
        }
    }
}

pub enum Outcome {
    Completed(String),
    Cancelled,
    Failed(String),
}

pub struct Running {
    job: Job,
    progress: Arc<Mutex<Progress>>,
    prompts: mpsc::Receiver<Prompt>,
    worker: Option<JoinHandle<Outcome>>,
}

impl Running {
    pub fn start(profile: Profile, action: Action) -> io::Result<Self> {
        let progress = Arc::new(Mutex::new(Progress {
            phase: "Starting",
            ..Progress::default()
        }));
        let latest = Arc::clone(&progress);
        let (send, prompts) = mpsc::channel();
        // Approval is reported before the core releases its journal lock. Capture the
        // preview, then ask the user only after run_transfer returns and releases it.
        let preview = Arc::new(Mutex::new(None));
        let pending = Arc::clone(&preview);
        let job = Job::default().with_observer(move |event| match event {
            Event::Approval {
                direction,
                local,
                user,
                host,
                remote,
                operations,
            } => {
                let changes = operations
                    .iter()
                    .map(|op| {
                        let kind = if op.new.is_none() {
                            "Delete"
                        } else if op.old.is_none() {
                            "Create"
                        } else {
                            "Replace"
                        };
                        format!(
                            "{kind:8} {}",
                            if op.path.is_empty() { "." } else { &op.path }
                        )
                    })
                    .collect();
                *pending.lock().unwrap() = Some(Question::Approve {
                    direction,
                    local: local.to_owned(),
                    remote: format!("{user}@{host}:{remote}"),
                    changes,
                });
            }
            event => latest.lock().unwrap().update(event),
        });
        let token = job.clone();
        let worker = thread::Builder::new()
            .name("handrel-job".into())
            .spawn(move || {
                let request = |question| -> io::Result<Answer> {
                    let (reply, receive) = mpsc::channel();
                    send.send(Prompt { question, reply })
                        .map_err(|_| io::Error::other("interface closed"))?;
                    loop {
                        if token.is_cancelled() {
                            return Err(io::ErrorKind::Interrupted.into());
                        }
                        match receive.recv_timeout(Duration::from_millis(100)) {
                            Ok(answer) => return Ok(answer),
                            Err(mpsc::RecvTimeoutError::Timeout) => continue,
                            Err(_) => return Err(io::ErrorKind::Interrupted.into()),
                        }
                    }
                };
                match execute(&profile, action, &token, &request, &preview) {
                    Ok(outcome) => outcome,
                    // Sync also stops its listeners on failure; a stopped token alone
                    // does not mean the user cancelled the operation.
                    Err(err)
                        if core::error_code(&err) == 130
                            || err.kind() == io::ErrorKind::Interrupted =>
                    {
                        Outcome::Cancelled
                    }
                    Err(err) => Outcome::Failed(err.to_string()),
                }
            })?;
        Ok(Self {
            job,
            progress,
            prompts,
            worker: Some(worker),
        })
    }

    pub fn cancel(&self) {
        self.job.cancel();
    }
    pub fn progress(&self) -> Progress {
        self.progress.lock().unwrap().clone()
    }
    pub fn prompt(&self) -> Option<Prompt> {
        self.prompts.try_recv().ok()
    }
    pub fn poll(&mut self) -> Option<Outcome> {
        if !self.worker.as_ref()?.is_finished() {
            return None;
        }
        Some(
            self.worker
                .take()?
                .join()
                .unwrap_or_else(|_| Outcome::Failed("worker panicked".into())),
        )
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if let Some(worker) = self.worker.take() {
            self.cancel();
            let _ = worker.join();
        }
    }
}

fn execute(
    profile: &Profile,
    action: Action,
    job: &Job,
    ask: &impl Fn(Question) -> io::Result<Answer>,
    preview: &Mutex<Option<Question>>,
) -> io::Result<Outcome> {
    match action {
        Action::Transfer { direction, wait } => {
            let path = profile.path()?;
            let mut approval = None;
            loop {
                let report = core::run_transfer(
                    &path,
                    direction,
                    TransferOptions {
                        approve_initial: approval.as_deref(),
                        wait,
                        shutdown_source: false,
                    },
                    job,
                )?;
                match report.state {
                    TransferState::NeedsApproval => {
                        let question = preview
                            .lock()
                            .unwrap()
                            .take()
                            .ok_or_else(|| io::Error::other("missing transfer preview"))?;
                        if !matches!(ask(question)?, Answer::Approve) {
                            return Ok(Outcome::Cancelled);
                        }
                        approval = Some(
                            report
                                .approval_digest
                                .ok_or_else(|| io::Error::other("missing approval digest"))?,
                        );
                    }
                    TransferState::Completed => {
                        return Ok(Outcome::Completed(format!(
                            "Verified · {} changed · {} deleted",
                            report.changed, report.deleted
                        )))
                    }
                    TransferState::Cancelled => return Ok(Outcome::Cancelled),
                    _ => {
                        return Ok(Outcome::Failed(
                            report
                                .error
                                .unwrap_or_else(|| format!("{:?}", report.state)),
                        ))
                    }
                }
            }
        }
        Action::Sync { compare } => {
            let config = profile.load()?;
            if compare {
                core::remote_sync(
                    config,
                    job,
                    Some(&mut |entries| {
                        if entries.is_empty()
                            || entries
                                .values()
                                .any(|diff| *diff == core::Difference::TypeConflict)
                        {
                            return Ok(Choice::Skip);
                        }
                        let differences = entries
                            .iter()
                            .map(|(path, diff)| {
                                let label = match diff {
                                    core::Difference::Contents => "Modified",
                                    core::Difference::SourceOnly => "Local only",
                                    core::Difference::TargetOnly => "Remote only",
                                    core::Difference::TypeConflict => "Conflict",
                                };
                                format!("{label:12} {}", path.display())
                            })
                            .collect();
                        match ask(Question::Sync { differences })? {
                            Answer::Sync(choice) => Ok(choice),
                            _ => Err(io::Error::other("invalid sync decision")),
                        }
                    }),
                )?;
            } else {
                core::remote_sync(config, job, None)?;
            }
            if job.is_cancelled() {
                return Ok(Outcome::Cancelled);
            }
        }
        Action::Backup {
            source,
            targets,
            threads,
        } => core::perform_backup(source, targets, threads, job)?,
        Action::Restore {
            backup,
            destination,
        } => core::perform_restore(backup, destination, job)?,
    }
    Ok(Outcome::Completed("Finished".into()))
}
