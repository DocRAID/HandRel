use crate::{Direction, Operation};
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// Borrowed events are valid during the callback. Copy only values needed by the UI.
#[derive(Debug)]
#[non_exhaustive]
pub enum Event<'a> {
    Connecting,
    Warning { message: &'a str },
    Retrying { error: &'a io::Error, delay: Duration },
    Scanning,
    Comparing { local: &'a Path, remote: &'a str },
    Approval { direction: Direction, local: &'a Path, user: &'a str, host: &'a str, remote: &'a str, operations: &'a [Operation] },
    /// Cumulative bytes in the current file copy, not the entire job.
    Bytes { path: &'a Path, transferred: u64 },
    Progress { path: &'a Path, completed: usize, total: usize },
    Verifying,
    Watching,
    Applied { path: &'a Path },
    Deferred { path: &'a Path, error: &'a io::Error },
}

type Observer = dyn Fn(Event<'_>) + Send + Sync;

/// Create one per operation. Clones share cancellation; cancellation is never reset.
#[derive(Clone)]
pub struct Job {
    running: Arc<AtomicBool>,
    observer: Option<Arc<Observer>>,
    mass_delete: bool,
    revision: Option<Arc<str>>,
}

impl Default for Job {
    fn default() -> Self {
        Self { running: Arc::new(AtomicBool::new(true)), observer: None, mass_delete: false, revision: None }
    }
}

impl Job {
    pub fn with_mass_delete_approval(mut self, approved: bool) -> Self {
        self.mass_delete = approved;
        self
    }

    pub fn mass_delete_approved(&self) -> bool { self.mass_delete }

    pub fn with_config_revision(mut self, revision: String) -> Self {
        self.revision = Some(revision.into());
        self
    }

    pub(crate) fn check_config(&self, config: &crate::Config) -> io::Result<()> {
        if self.revision.as_deref().is_some_and(|expected| expected != config.revision()) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "configuration changed; reload and confirm again"));
        }
        Ok(())
    }

    /// Executes synchronously on the emitting thread, possibly a backup worker.
    pub fn with_observer(mut self, observer: impl Fn(Event<'_>) + Send + Sync + 'static) -> Self {
        self.observer = Some(Arc::new(observer));
        self
    }

    pub fn cancel(&self) {
        self.running.store(false, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        !self.running.load(Ordering::SeqCst)
    }

    pub(crate) fn running(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.running)
    }

    pub(crate) fn check(&self) -> io::Result<()> {
        if self.is_cancelled() {
            Err(crate::handoff::failure(130, "operation cancelled"))
        } else {
            Ok(())
        }
    }

    pub(crate) fn emit(&self, event: Event<'_>) {
        if let Some(observer) = &self.observer { observer(event); }
    }
}
