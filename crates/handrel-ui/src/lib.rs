//! Terminal-independent desktop/interactive task state. Core operations run on a worker;
//! the foreground reads one latest progress snapshot and responds to explicit decisions.
use handrel_core::{self as core, Config, Event, Job, TransferOptions, TransferState};
pub use handrel_core::{
    Choice, Direction, RetentionConfig, RetentionPolicy, TrashAction, TrashItem, TrashReport, TrashSide,
};
use std::collections::BTreeMap;
use std::fmt::Write;
use std::io;
use std::path::PathBuf;
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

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
        let revision = config.revision().to_owned();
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
            revision,
            local: config.source.working_dir.unwrap_or_else(|| ".".into()),
            roots: config.source.path_list.unwrap_or_default(),
            exclusions: config.handoff.exclude,
            tracked_deletes: config.handoff.delete_policy == core::DeletePolicy::TrackedOnly,
            retention: config.retention,
            backup_retention: backup.retention.enabled.then_some(backup.retention),
            remote_hash: format!("{:?}", target.remote_hash),
            endpoint,
            remote: target.target_working_dir,
            backup_source: backup.source,
            backup_targets: backup.targets,
            threads: config.system.applier_thread,
            reflect_delete: config.source.reflect_delete,
        })
    }
}

#[derive(Default)]
pub struct Summary {
    // Pin every remote operation to the exact configuration reviewed, without
    // retaining its contents or exposing a credential-derived digest in Debug.
    revision: String,
    pub local: String,
    pub roots: Vec<String>,
    pub exclusions: Vec<String>,
    pub tracked_deletes: bool,
    pub retention: RetentionConfig,
    pub backup_retention: Option<RetentionConfig>,
    pub remote_hash: String,
    pub endpoint: Option<String>,
    pub remote: Option<String>,
    pub backup_source: Option<PathBuf>,
    pub backup_targets: Vec<PathBuf>,
    pub threads: Option<usize>,
    pub reflect_delete: bool,
}

impl Summary {
    // Never apply a profile's pruning policy to an ad-hoc backup location.
    pub fn backup_policy(
        &self,
        source: &std::path::Path,
        targets: &[PathBuf],
    ) -> Option<Box<RetentionConfig>> {
        if self.backup_source.as_deref() == Some(source) && self.backup_targets == targets {
            self.backup_retention.clone().map(Box::new)
        } else {
            None
        }
    }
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
        retention: Option<Box<RetentionConfig>>,
    },
    Trash {
        side: TrashSide,
        action: TrashAction,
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
            Self::Trash { action, .. } => match action {
                TrashAction::List | TrashAction::Status => "Trash status",
                TrashAction::Restore(_) => "Trash restore",
                TrashAction::Delete(_) => "Permanent delete",
                TrashAction::Clean { dry_run: true } => "Cleanup preview",
                TrashAction::CleanApproved(_) | TrashAction::Clean { dry_run: false } => "Clean trash",
            },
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
    pub warnings: Arc<Vec<String>>,
    file_sample: Option<(Instant, u64)>,
    item_sample: Option<(Instant, usize)>,
}

impl Progress {
    /// Per-file speed, excluding previous files, retries and other workers' bytes.
    pub fn bytes_per_second(&self) -> Option<u64> {
        let (start, bytes) = self.file_sample?;
        let elapsed = start.elapsed().as_secs_f64();
        (self.phase == "Copying" && elapsed >= 0.25 && self.file_bytes > bytes)
            .then(|| ((self.file_bytes - bytes) as f64 / elapsed) as u64)
    }

    /// Item-based estimate: the byte events have no job-wide total.
    pub fn remaining_seconds(&self) -> Option<u64> {
        let (start, first) = self.item_sample?;
        if self.completed <= first || self.completed >= self.total {
            return None;
        }
        let elapsed = start.elapsed().as_secs_f64();
        (elapsed >= 1.0).then(|| {
            (elapsed * (self.total - self.completed) as f64 / (self.completed - first) as f64)
                .ceil() as u64
        })
    }

    fn update(&mut self, event: Event<'_>) {
        match event {
            Event::Warning { message } => {
                if !self.warnings.iter().any(|seen| seen == message) {
                    let warnings = Arc::make_mut(&mut self.warnings);
                    if warnings.len() == 32 {
                        warnings.remove(0);
                    }
                    warnings.push(message.to_owned());
                }
                return;
            }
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
                if self.phase != "Copying" || self.path != path || transferred <= self.file_bytes {
                    self.file_sample = Some((Instant::now(), transferred));
                }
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
                if self.item_sample.is_none() || self.total != total || self.completed > completed {
                    self.item_sample = Some((Instant::now(), completed));
                }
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
        if !matches!(self.phase, "Processing" | "Copying") {
            self.item_sample = None;
        }
        if !matches!(self.phase, "Retrying" | "Queued for retry") {
            self.detail = None;
        }
    }
}

pub enum Outcome {
    Trash {
        report: Box<TrashReport>,
        preview: bool,
    },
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
    pub fn start(profile: Profile, action: Action, approved: &Summary) -> io::Result<Self> {
        let revision = approved.revision.clone();
        let transfer = matches!(action, Action::Transfer { .. });
        let endpoint = if transfer { approved.endpoint.clone() } else { None };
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
                    remote: match &endpoint {
                        Some(address) => format!("{address}  {remote}"),
                        None => format!("{user}@{host}:{remote}"),
                    },
                    changes,
                });
            }
            event => latest.lock().unwrap().update(event),
        });
        let job = if transfer {
            job.with_config_revision(revision.clone())
        } else {
            job
        };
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
                match execute(&profile, &revision, action, &token, &request, &preview) {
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

fn choose_sync(
    entries: &BTreeMap<PathBuf, core::Difference>,
    ask: &impl Fn(Question) -> io::Result<Answer>,
) -> io::Result<Choice> {
    use core::Difference;
    if entries.is_empty() {
        return Ok(Choice::Skip);
    }
    let mut conflicts = String::new();
    for (path, diff) in entries {
        if *diff == Difference::TypeConflict {
            // Don't allow a newline in a filename to masquerade as another entry.
            let _ = writeln!(conflicts, "  {path:?}");
        }
    }
    if !conflicts.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "File/directory conflicts · comparison stopped before copying.\n\
                 Back up both versions, then move or rename the conflicting file or directory \
                 so the types match. Run Compare again.\n{conflicts}"
            ),
        ));
    }
    let differences = entries
        .iter()
        .map(|(path, diff)| {
            let label = match diff {
                Difference::Contents => "Modified",
                Difference::SourceOnly => "Local only",
                Difference::TargetOnly => "Remote only",
                Difference::TypeConflict => unreachable!(),
            };
            format!("{label:12} {}", path.display())
        })
        .collect();
    match ask(Question::Sync { differences })? {
        Answer::Sync(choice) => Ok(choice),
        _ => Err(io::Error::other("invalid sync decision")),
    }
}

fn execute(
    profile: &Profile,
    revision: &str,
    action: Action,
    job: &Job,
    ask: &impl Fn(Question) -> io::Result<Answer>,
    preview: &Mutex<Option<Question>>,
) -> io::Result<Outcome> {
    let reviewed_config = || {
        let config = profile.load()?;
        if config.revision() != revision {
            return Err(io::Error::other(
                "Configuration changed. Press F5 and review the settings again.",
            ));
        }
        Ok(config)
    };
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
            let config = reviewed_config()?;
            if compare {
                core::remote_sync(config, job, Some(&mut |entries| choose_sync(entries, ask)))?;
            } else {
                core::remote_sync(config, job, None)?;
            }
            if job.is_cancelled() {
                return Ok(Outcome::Cancelled);
            }
        }
        Action::Trash { side, action } => {
            if matches!(action, TrashAction::Clean { dry_run: false }) {
                return Err(io::Error::other("Preview the cleanup before approving it."));
            }
            let preview = matches!(action, TrashAction::Clean { dry_run: true });
            let report = core::trash(&reviewed_config()?, side, action, job)?;
            return Ok(Outcome::Trash {
                report: Box::new(report),
                preview,
            });
        }
        Action::Backup {
            source,
            targets,
            threads,
            retention,
        } => match retention {
            Some(policy) => {
                core::perform_backup_with_retention(source, targets, threads, &policy, job)?
            }
            None => core::perform_backup(source, targets, threads, job)?,
        },
        Action::Restore {
            backup,
            destination,
        } => core::perform_restore(backup, destination, job)?,
    }
    Ok(Outcome::Completed("Finished".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comparison_reports_every_conflict_without_offering_overwrite() {
        let entries = BTreeMap::from([
            (PathBuf::from("nested/dir"), core::Difference::TypeConflict),
            (PathBuf::from("different"), core::Difference::Contents),
            (PathBuf::from("also\nconflicting"), core::Difference::TypeConflict),
        ]);
        let error = choose_sync(&entries, &|_| panic!("conflicts cannot be approved"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("nested/dir"));
        assert!(error.contains(r"also\nconflicting"));
        assert!(!error.contains("different"));
    }

    #[test]
    fn edited_backup_paths_never_inherit_automatic_pruning() {
        let summary = Summary {
            backup_source: Some("documents".into()),
            backup_targets: vec!["daily".into()],
            backup_retention: Some(RetentionConfig::default()),
            ..Summary::default()
        };
        let source = summary.backup_source.as_deref().unwrap();
        assert!(summary.backup_policy(source, &["other".into()]).is_none());
        assert!(summary.backup_policy("other".as_ref(), &summary.backup_targets).is_none());
    }

    #[test]
    fn warnings_survive_normal_progress_and_dont_change_retry_state() {
        let mut progress = Progress::default();
        progress.update(Event::Retrying {
            error: &io::Error::other("unavailable"),
            delay: Duration::from_secs(10),
        });
        progress.update(Event::Warning { message: "using SFTP" });
        assert!(progress.detail.as_ref().unwrap().contains("unavailable"));
        progress.update(Event::Watching);
        assert_eq!(progress.warnings.as_slice(), ["using SFTP"]);
        assert!(progress.detail.is_none());
    }
}
