mod cli_logging;
mod cli_output;
mod cli_sync;

use clap::{Parser, Subcommand};
use cli_logging::log_init;
use cli_output::Output;
use cli_sync::Basis;
use handrel_core::{
    config_path, credentials, error_code, get_config, list_profiles, load_profile,
    perform_backup_with_retention, perform_restore, profile_path, remote_sync, retry_failed_sync,
    run_transfer, session_abort, session_replan, session_status, sync_status, trash, BackupConfig,
    Direction, Event, Job, RetentionConfig, SessionStatus, TransferOptions, TrashAction, TrashReport,
    TrashSide,
};
use log::info;
use serde_json::{json, Value};
use std::{
    io,
    path::PathBuf,
    process::ExitCode,
    sync::atomic::{AtomicBool, Ordering},
    sync::Arc,
};

#[derive(Parser, Debug)]
#[command(name = "handrel", version)]
#[command(about = "Multipurpose backup tools", long_about = None)]
struct Cli {
    /// 기본 경로 대신 사용할 설정 파일
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    /// 기본 설정 폴더 아래 profiles/이름/config.toml 사용
    #[arg(long, global = true, conflicts_with = "config")]
    profile: Option<String>,
    /// 진행 상황은 stderr에, 최종 결과 한 건만 JSON으로 stdout에 출력합니다.
    #[arg(long, global = true)]
    json: bool,
    /// 이번 실행에 한해 추적 중인 항목의 대량 삭제를 명시적으로 승인합니다.
    #[arg(long, global = true)]
    approve_mass_delete: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// 터미널 대시보드에서 작업을 관리합니다.
    #[cfg(feature = "tui")]
    Tui,
    /// 설정 파일 위치를 확인합니다.
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    /// 현재 프로필의 SSH 비밀번호를 OS 자격 증명 저장소에서 관리합니다.
    Credential {
        #[command(subcommand)]
        command: CredentialCommand,
    },
    /// 백업을 수행합니다.      example: backup --source </temp/source> --targets </temp/backup> </temp/backup2..>
    Backup {
        /// 원본 디렉토리
        #[arg(short, long)]
        source: Option<PathBuf>,

        /// 대상 디렉토리들 (2개 이상 권장)
        #[arg(short, long, num_args=1..10)]
        targets: Option<Vec<PathBuf>>,
    },
    /// 복원을 수행합니다.      example: restore --backup-path </TEMP/backup> --restore-to </TEMP/source>
    Restore {
        #[arg(short, long)]
        backup_path: PathBuf,

        #[arg(short, long)]
        restore_to: PathBuf,
    },
    /// 원격지와 실시간 백업을 수행합니다. (config.toml)
    Sync {
        /// 감시 전에 기존 파일을 비교합니다.
        #[arg(short = 'a', long)]
        all: bool,
        /// 최초 비교 시 업로드(source), 다운로드(target), 건너뛰기(skip). 비대화형 또는 --json이면 필수.
        #[arg(long, requires = "all", value_enum)]
        basis: Option<Basis>,
        /// 감시를 시작하지 않고 대기열과 실패 경로를 확인합니다.
        #[arg(long, conflicts_with_all = ["all", "retry_failed"])]
        status: bool,
        /// 실패한 작업을 재시도 가능 상태로 돌립니다. 이후 sync를 실행하세요.
        #[arg(long, conflicts_with = "all")]
        retry_failed: bool,
    },
    /// 중단된 인계 또는 가져오기 상태를 확인하고 복구합니다.
    Session {
        #[command(subcommand)]
        command: SessionCommand,
    },
    /// 삭제 보류 항목을 관리합니다. 기본 대상은 원격 PC입니다.
    Trash {
        /// 가져오기(pull)로 로컬 PC에서 삭제된 항목을 관리합니다.
        #[arg(long, global = true)]
        local: bool,
        #[command(subcommand)]
        command: TrashCommand,
    },
    /// 설정된 source 폴더를 원격 target으로 보냅니다.
    Handoff {
        #[arg(long, help = "화면에 표시된 최초 전송 승인 값을 지정합니다")]
        approve_initial: Option<String>,
        #[arg(long, help = "이 명령이 실행되는 동안 연결을 기다리고 일시적 실패를 재시도합니다")]
        wait: bool,
        #[arg(long, help = "검증된 전송 완료 후 파일을 보낸 이 PC의 종료를 요청합니다")]
        shutdown_source: bool,
    },
    /// 원격 target의 파일을 이 PC의 source 폴더로 가져옵니다.
    Pull {
        #[arg(long, help = "화면에 표시된 최초 전송 승인 값을 지정합니다")]
        approve_initial: Option<String>,
        #[arg(long, help = "이 명령이 실행되는 동안 연결을 기다리고 일시적 실패를 재시도합니다")]
        wait: bool,
        #[arg(long, help = "검증된 전송 완료 후 SSH 계정 권한으로 원격 PC의 종료를 요청합니다")]
        shutdown_source: bool,
    },
}

#[derive(Subcommand, Debug)]
enum ConfigCommand {
    /// 파일이 없어도 사용할 설정 파일의 절대 경로를 출력합니다.
    Path,
    /// 등록된 프로필 이름을 표시합니다.
    Profiles,
}

#[derive(Subcommand, Debug)]
enum CredentialCommand {
    /// 비밀번호를 화면에 표시하지 않고 입력해 저장합니다.
    Set,
    /// 같은 호스트, 포트, 계정에 저장된 비밀번호를 삭제합니다.
    Delete,
}

#[derive(Subcommand, Debug)]
enum SessionCommand {
    /// 진행 상태를 간단히 확인합니다.
    Status,
    /// 경로별 변경 계획까지 확인합니다.
    Inspect,
    /// 진행 중인 계획을 폐기합니다. 이미 반영된 파일은 되돌리지 않습니다.
    Abort {
        #[arg(long, required = true)]
        yes: bool,
    },
    /// 이미 반영된 항목을 재검증하고 전송 계획을 다시 만듭니다.
    Replan,
}

#[derive(Subcommand, Debug)]
enum TrashCommand {
    /// 보관 항목과 복구에 필요한 ID를 표시합니다.
    List,
    /// 보관 용량과 정리 가능한 용량을 확인합니다.
    Status,
    /// 보관된 항목을 원래 위치로 복원합니다.
    Restore { id: String },
    /// 보관 정책에 따라 항목을 영구 삭제합니다.
    Clean {
        /// 실제로 삭제하지 않고 대상 ID만 표시합니다.
        #[arg(long)]
        dry_run: bool,
    },
    /// 지정한 항목 하나를 영구 삭제합니다.
    Delete {
        id: String,
        #[arg(long, required = true)]
        yes: bool,
    },
}

fn cli_event(event: Event<'_>) {
    match event {
        Event::Retrying { error, delay } => {
            eprintln!("SSH/SFTP transfer paused: {error}; retrying in {}s (Ctrl+C stops)", delay.as_secs());
        }
        Event::Approval { direction, local, user, host, remote, operations } => {
            eprintln!("Initial {} approval: local {} ↔ {user}@{host}:{remote}", direction.as_str(), local.display());
            for operation in operations {
                eprintln!("  {}: {:?} → {:?}", operation.path, operation.old, operation.new);
            }
        }
        Event::Comparing { local, remote } => eprintln!("  {} -> {remote}", local.display()),
        Event::Warning { message } => eprintln!("Warning: {message}"),
        Event::Deferred { path, error } => eprintln!("Deferred {}: {error}", path.display()),
        Event::Watching => eprintln!("Watching local changes (Ctrl+C stops)"),
        _ => {}
    }
}

fn print_session(status: &SessionStatus, details: bool) {
    let direction = status.direction.map(Direction::as_str).unwrap_or("-");
    println!("active={} direction={direction} completed={}/{} pending={}",
        status.active, status.completed, status.total, status.pending);
    if let Some(entries) = status.baseline_entries { println!("Baseline entries: {entries}"); }
    if let Some(path) = &status.next_path { println!("Next: {path}"); }
    if status.shutdown_requested { println!("Source shutdown requested"); }
    if let Some(shutdown) = &status.shutdown { println!("Shutdown: {shutdown}"); }
    if details {
        for operation in &status.operations {
            println!("  {}: {:?} → {:?}", operation.path, operation.old, operation.new);
        }
    }
    if let Some(approval) = &status.approval_digest {
        println!("Review the plan with handrel session inspect, then run handrel {direction} --approve-initial {approval}");
    } else if status.active {
        println!("Resume with handrel {direction}");
    }
}

fn print_trash(report: &TrashReport, side: &str, action: &TrashCommand) {
    println!("{side} trash: {} bytes, {} eligible bytes", report.bytes, report.eligible_bytes);
    if let (Some(available), Some(total)) = (report.available, report.total) {
        println!("Disk: {available} available / {total} total bytes");
    }
    let label = match action {
        TrashCommand::List => {
            for item in &report.items {
                let deleted = i64::try_from(item.deleted_at).ok()
                    .and_then(|t| chrono::DateTime::from_timestamp(t, 0))
                    .map(|time| time.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
                    .unwrap_or_else(|| item.deleted_at.to_string());
                println!("{}  {}  {} bytes  deleted_at={deleted}  eligible={}  {}",
                    item.id, item.state, item.bytes, item.eligible, item.path);
            }
            return;
        }
        TrashCommand::Status => return,
        TrashCommand::Clean { dry_run: true } => "Would delete",
        TrashCommand::Clean { dry_run: false } | TrashCommand::Delete { .. } => "Deleted",
        TrashCommand::Restore { .. } => "Restored",
    };
    println!("{label}: {} item(s)", report.affected.len());
    for id in &report.affected { println!("  {id}"); }
}

fn resolve_backup(
    source: Option<PathBuf>,
    targets: Option<Vec<PathBuf>>,
    defaults: Option<BackupConfig>,
) -> io::Result<(PathBuf, Vec<PathBuf>, RetentionConfig)> {
    let defaults = defaults.unwrap_or_default();
    // A profile's pruning policy is scoped to the configured backup, not to
    // arbitrary generations under a different command-line destination.
    let overridden = source.as_ref().is_some_and(|path| Some(path) != defaults.source.as_ref())
        || targets.as_ref().is_some_and(|paths| *paths != defaults.targets);
    let source = source.or(defaults.source).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "백업 원본이 없습니다: --source 또는 [backup].source를 지정하세요.",
        )
    })?;
    let targets = targets.unwrap_or(defaults.targets);
    if targets.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "백업 대상이 없습니다: --targets 또는 [backup].targets를 지정하세요.",
        ));
    }
    let retention = if overridden && defaults.retention.enabled {
        eprintln!("Warning: backup paths differ from the configured backup; retention is disabled for this run");
        RetentionConfig::disabled()
    } else {
        defaults.retention
    };
    Ok((source, targets, retention))
}

fn main() -> ExitCode {
    let (cli, output) = match Output::parse() {
        Ok(parsed) => parsed,
        Err(code) => return code,
    };
    ExitCode::from(run(cli, &output).unwrap_or_else(|error| output.failure(&error)))
}

fn config_error(error: io::Error) -> io::Error {
    if error_code(&error) == 2 { error } else { io::Error::new(io::ErrorKind::InvalidInput, error) }
}

fn run(cli: Cli, output: &Output) -> io::Result<u8> {
    #[cfg(feature = "tui")]
    if matches!(cli.command, Commands::Tui) {
        if cli.json || cli.approve_mass_delete {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "tui cannot use --json or --approve-mass-delete"));
        }
        // The TUI owns the terminal and handles Ctrl+C in raw mode.
        handrel_tui::run(cli.config, cli.profile)?;
        return Ok(0);
    }
    let path = || match cli.profile.as_deref() {
        Some(name) => profile_path(name),
        None => config_path(cli.config.as_deref()),
    };
    let load = || match cli.profile.as_deref() {
        Some(name) => load_profile(name),
        None => get_config(&path()?),
    };
    // Never create a working-directory log for inspection or dry-run commands.
    let _log = if matches!(&cli.command, Commands::Backup { .. } | Commands::Restore { .. }
        | Commands::Handoff { .. } | Commands::Pull { .. }
        | Commands::Sync { status: false, retry_failed: false, .. })
    {
        Some(log_init(PathBuf::from("log/handrel.log"))?)
    } else {
        None
    };
    let job = Job::default()
        .with_mass_delete_approval(cli.approve_mass_delete)
        .with_observer(cli_event);
    let interrupted = Arc::new(AtomicBool::new(false));
    if _log.is_some() || matches!(cli.command, Commands::Trash { .. } | Commands::Session { command: SessionCommand::Replan }) {
        let job = job.clone();
        let interrupted = Arc::clone(&interrupted);
        ctrlc::set_handler(move || {
            interrupted.store(true, Ordering::SeqCst);
            job.cancel();
        }).map_err(io::Error::other)?;
    }
    let is_pull = matches!(&cli.command, Commands::Pull { .. });
    let mut data = Value::Null;
    match cli.command {
        #[cfg(feature = "tui")]
        Commands::Tui => unreachable!("TUI starts before terminal logging"),
        Commands::Config { command: ConfigCommand::Path } => {
            let file = path()?;
            if cli.json { data = json!({"path": file.to_string_lossy()}); }
            else { println!("{}", file.display()); }
        }
        Commands::Config { command: ConfigCommand::Profiles } => {
            let profiles = list_profiles()?;
            if cli.json { data = json!({"profiles": profiles}); }
            else { for profile in profiles { println!("{profile}"); } }
        }
        Commands::Credential { command } => {
            let target = load().map_err(config_error)?.target;
            match command {
                CredentialCommand::Set => {
                    let password = rpassword::prompt_password("SSH password: ")?;
                    credentials::set_password(&target, &password)?;
                }
                CredentialCommand::Delete => credentials::delete_password(&target)?,
            }
        }
        Commands::Handoff { approve_initial, wait, shutdown_source }
        | Commands::Pull { approve_initial, wait, shutdown_source } => {
            let direction = if is_pull { Direction::Pull } else { Direction::Handoff };
            let options = TransferOptions { approve_initial: approve_initial.as_deref(), wait, shutdown_source };
            let report = run_transfer(&path()?, direction, options, &job).map_err(config_error)?;
            return output.transfer(report);
        }
        Commands::Session { command } => {
            let config = path()?;
            let status = match command {
                SessionCommand::Status | SessionCommand::Inspect => session_status(&config)?,
                SessionCommand::Abort { .. } => session_abort(&config)?,
                SessionCommand::Replan => session_replan(&config, &job)?,
            };
            if cli.json {
                data = serde_json::to_value(status).map_err(io::Error::other)?;
            } else {
                if matches!(command, SessionCommand::Abort { .. }) {
                    println!("Session aborted. Already published files were not rolled back.");
                }
                print_session(&status, matches!(command, SessionCommand::Inspect | SessionCommand::Replan));
            }
        }
        Commands::Trash { local, command } => {
            let side = if local { TrashSide::Local } else { TrashSide::Remote };
            let side_name = if local { "local" } else { "remote" };
            let action = match &command {
                TrashCommand::List => TrashAction::List,
                TrashCommand::Status => TrashAction::Status,
                TrashCommand::Restore { id } => TrashAction::Restore(id.clone()),
                TrashCommand::Clean { dry_run } => TrashAction::Clean { dry_run: *dry_run },
                TrashCommand::Delete { id, .. } => TrashAction::Delete(id.clone()),
            };
            let report = trash(&load().map_err(config_error)?, side, action, &job)?;
            if cli.json {
                data = serde_json::to_value(report).map_err(io::Error::other)?;
                data["side"] = side_name.into();
                if let TrashCommand::Clean { dry_run } = command { data["dry_run"] = dry_run.into(); }
            } else {
                print_trash(&report, side_name, &command);
            }
        }
        Commands::Backup { source, targets } => {
            let config = match load() {
                Ok(config) => Some(config),
                Err(err) if cli.profile.is_none() && source.is_some() && targets.is_some()
                    && err.kind() != io::ErrorKind::InvalidInput => {
                    if cli.config.is_some() || err.kind() != io::ErrorKind::NotFound {
                        eprintln!("Warning: {err}; using explicit backup paths without retention");
                    }
                    None
                }
                Err(err) => return Err(config_error(err)),
            };
            let thread_limit = config.as_ref().and_then(|c| c.system.applier_thread);
            let (source, targets, retention) = resolve_backup(source, targets, config.and_then(|c| c.backup))?;
            if targets.len() == 1 {
                info!("Tip: 대상 디렉토리는 2개 이상을 권장합니다.");
            }
            if cli.json {
                data = json!({
                    "source": source.to_string_lossy(),
                    "targets": targets.iter().map(|p| p.to_string_lossy()).collect::<Vec<_>>(),
                    "retention_enabled": retention.enabled,
                });
            }
            perform_backup_with_retention(source, targets, thread_limit, &retention, &job)?;
        }
        Commands::Restore { backup_path, restore_to } => {
            if cli.json {
                data = json!({"backup_path": backup_path.to_string_lossy(), "restore_to": restore_to.to_string_lossy()});
            }
            perform_restore(backup_path, restore_to, &job)?;
        }
        Commands::Sync { all, basis, status, retry_failed } => {
            let config = load().map_err(config_error)?;
            if status || retry_failed {
                let queue = if retry_failed { retry_failed_sync(&config)? } else { sync_status(&config)? };
                if cli.json {
                    data = serde_json::to_value(queue).map_err(io::Error::other)?;
                } else {
                    if retry_failed { println!("Retry scheduled. Run handrel sync to process the queue."); }
                    println!("pending={} delayed={} tracked={} failed={}",
                        queue.pending, queue.delayed, queue.tracked, queue.failed.len());
                    for (path, error) in queue.failed { println!("  {}: {error}", path.display()); }
                }
            } else {
                let result = if all {
                    cli_sync::check_basis(basis, cli.json)?;
                    eprintln!("Initial full SHA256 comparison (extra files are preserved):");
                    remote_sync(config, &job, Some(&mut |differences| cli_sync::choose(differences, basis, &job)))
                } else {
                    remote_sync(config, &job, None)
                };
                // Core can stop a watcher successfully after draining events.
                // Preserve actual journal errors even when Ctrl+C initiated shutdown.
                result?;
                if interrupted.load(Ordering::SeqCst) { return Ok(output.cancelled()); }
            }
        }
    }

    Ok(output.success(data))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn defaults() -> BackupConfig {
        BackupConfig {
            source: Some("./TEMP".into()),
            targets: vec!["./backup1".into(), "./backup2".into()],
            ..Default::default()
        }
    }

    #[test]
    fn backup_uses_config_defaults() {
        let (source, targets, _) = resolve_backup(None, None, Some(defaults())).unwrap();
        assert_eq!(source, PathBuf::from("./TEMP"));
        assert_eq!(
            targets,
            vec![PathBuf::from("./backup1"), PathBuf::from("./backup2")]
        );
    }

    #[test]
    fn backup_cli_overrides_each_default_independently() {
        for (args, expected_source, expected_targets) in [
            (
                vec!["handrel", "backup", "--source", "./other"],
                "./other",
                vec!["./backup1", "./backup2"],
            ),
            (
                vec!["handrel", "backup", "--targets", "./other"],
                "./TEMP",
                vec!["./other"],
            ),
            (
                vec![
                    "handrel",
                    "backup",
                    "--source",
                    "./explicit",
                    "--targets",
                    "./other",
                ],
                "./explicit",
                vec!["./other"],
            ),
        ] {
            let Commands::Backup { source, targets } = Cli::try_parse_from(args).unwrap().command
            else {
                panic!("expected backup command");
            };
            let (source, targets, _) = resolve_backup(source, targets, Some(defaults())).unwrap();
            assert_eq!(source, PathBuf::from(expected_source));
            assert_eq!(
                targets,
                expected_targets
                    .into_iter()
                    .map(PathBuf::from)
                    .collect::<Vec<_>>()
            );
        }
    }

    #[test]
    fn backup_explicit_arguments_need_no_config() {
        let (source, targets, retention) =
            resolve_backup(Some("./TEMP".into()), Some(vec!["./backup1".into()]), None).unwrap();
        assert!(!retention.enabled);
        assert_eq!(source, PathBuf::from("./TEMP"));
        assert_eq!(targets, vec![PathBuf::from("./backup1")]);
    }

    #[test]
    fn configured_pruning_cannot_follow_an_override_to_an_unrelated_backup() {
        let mut configured = defaults();
        configured.retention.enabled = true;
        for (source, targets, enabled) in [
            (None, None, true),
            (configured.source.clone(), Some(configured.targets.clone()), true),
            (Some("./other".into()), None, false),
            (None, Some(vec!["./unrelated".into()]), false),
        ] {
            let (_, _, policy) = resolve_backup(source, targets, Some(configured.clone())).unwrap();
            assert_eq!(policy.enabled, enabled);
        }
    }

    #[test]
    fn backup_missing_values_are_invalid_input() {
        for (source, targets, defaults, missing) in [
            (None, None, None, "--source"),
            (Some("./TEMP".into()), None, None, "--targets"),
            (None, Some(vec!["./backup1".into()]), None, "--source"),
            (None, None, Some(BackupConfig::default()), "--source"),
            (
                None,
                None,
                Some(BackupConfig {
                    source: Some("./TEMP".into()),
                    targets: Vec::new(),
                    ..Default::default()
                }),
                "--targets",
            ),
            (None, Some(Vec::new()), Some(defaults()), "--targets"),
        ] {
            let error = resolve_backup(source, targets, defaults).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            assert!(error.to_string().contains(missing));
        }
    }
}
