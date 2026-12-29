//! Blocking operations shared by the CLI and desktop clients. Run long jobs on a worker thread.
mod configure;
pub mod credentials;
mod full_sync;
mod handoff;
mod job;
mod local_recovery;
mod logging;
mod platform;
mod profiles;
mod remote_sync;
mod session;
mod ssh;
mod storage;
mod sync_queue;
mod util;

pub use configure::{get_config, get_transfer_config, BackupConfig, Config, DeletePolicy, HandoffConfig, SourceConfig, SystemConfig, TargetConfig};
pub use full_sync::{Choice, ChooseSync, Difference};
pub use handoff::{error_code, run_transfer, Direction, Operation, TransferOptions, TransferReport, TransferState};
pub use job::{Event, Job};
pub use local_recovery::{perform_backup, perform_restore};
pub use logging::diagnostic;
pub use profiles::{config_path, list_profiles, load_profile, profile_path};
pub use remote_sync::remote_sync;
pub use util::PathState;
