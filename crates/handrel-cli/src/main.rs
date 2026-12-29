mod cli_logging;
mod cli_sync;

use handrel_core::{
    config_path, credentials, diagnostic, error_code, get_config, list_profiles, load_profile,
    perform_backup, perform_restore, profile_path, remote_sync, run_transfer, BackupConfig,
    Direction, Event, Job, TransferOptions, TransferReport, TransferState,
};
use cli_logging::log_init;
use chrono::{Datelike, Local, Timelike};
use clap::{Parser, Subcommand};
use log::{info, trace};
use std::{
    io,
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
    sync::Arc,
};

#[derive(Parser, Debug)]
#[command(name = "handrel")]
#[command(about = "Multipurpose backup tools", long_about = None)]
struct Cli {
    /// 기본 경로 대신 사용할 설정 파일
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    /// 기본 설정 폴더 아래 profiles/이름/config.toml 사용
    #[arg(long, global = true, conflicts_with = "config")]
    profile: Option<String>,
    #[arg(long, global = true)]
    json: bool,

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
        #[arg(short = 'a', long)]
        all: bool,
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
        Event::Comparing { local, remote } => println!("  {} -> {remote}", local.display()),
        _ => {}
    }
}

fn print_transfer(report: &TransferReport, json: bool) -> io::Result<()> {
    if let Some(error) = &report.error { eprintln!("{error}"); }
    if json {
        println!("{}", serde_json::to_string(report).map_err(io::Error::other)?);
    } else {
        let direction = report.direction.as_str();
        let state = match report.state {
            TransferState::Completed => "COMPLETED",
            TransferState::NeedsApproval => "NEEDS_APPROVAL",
            TransferState::Conflict => "CONFLICT",
            TransferState::Failed => "FAILED",
            TransferState::Cancelled => "CANCELLED",
        };
        eprintln!("{direction} {state}: changed={} deleted={} conflicts={}{}", report.changed, report.deleted, report.conflicts,
            report.shutdown.as_ref().map(|outcome| format!(" shutdown={outcome}")).unwrap_or_default());
        if let Some(approval) = &report.approval_digest {
            eprintln!("Review both snapshots, then rerun handrel {direction} --approve-initial {approval}");
        }
    }
    Ok(())
}


fn resolve_backup(
    source: Option<PathBuf>,
    targets: Option<Vec<PathBuf>>,
    defaults: Option<BackupConfig>,
) -> io::Result<(PathBuf, Vec<PathBuf>)> {
    let defaults = defaults.unwrap_or_default();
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
    Ok((source, targets))
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(code) => std::process::ExitCode::from(code),
        Err(err) => {
            eprintln!("Error: {}", diagnostic(&err));
            std::process::ExitCode::from(error_code(&err))
        }
    }
}

fn run() -> io::Result<u8> {
    let cli = Cli::parse();
    #[cfg(feature = "tui")]
    if matches!(cli.command, Commands::Tui) {
        if cli.json {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "--json cannot be combined with tui"));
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
    let log_handle = if matches!(&cli.command, Commands::Config { .. } | Commands::Credential { .. }) {
        None
    } else {
        let handle = log_init(PathBuf::from("log/handrel.log"))?;
        trace!(
            "=============== [ Start at : {}-{}-{} {}:{}:{} ] ================",
            Local::now().year(),
            Local::now().month(),
            Local::now().day(),
            Local::now().hour(),
            Local::now().minute(),
            Local::now().second()
        );
        info!("HandRel started.");
        trace!("{:?}", &cli);
        Some(handle)
    };

    let watching = Arc::new(AtomicBool::new(matches!(cli.command, Commands::Sync { all: false })));
    let watch_status = watching.clone();
    let job = Job::default().with_observer(move |event| match event {
        Event::Watching => watch_status.store(true, Ordering::SeqCst),
        other => cli_event(other),
    });
    let prompting = Arc::new(AtomicBool::new(false));
    if log_handle.is_some() {
        let job = job.clone();
        let prompting = prompting.clone();
        ctrlc::set_handler(move || {
            job.cancel();
            // Only the terminal adapter can be blocked on a stdin selection.
            if prompting.load(Ordering::SeqCst) { std::process::exit(130); }
        }).map_err(io::Error::other)?;
    }
    let is_pull = matches!(&cli.command, Commands::Pull { .. });
    match cli.command {
        #[cfg(feature = "tui")]
        Commands::Tui => unreachable!("TUI starts before terminal logging"),
        Commands::Config { command: ConfigCommand::Path } => println!("{}", path()?.display()),
        Commands::Config { command: ConfigCommand::Profiles } => {
            for profile in list_profiles()? { println!("{profile}"); }
        }
        Commands::Credential { command } => {
            let target = load()?.target;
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
            let report = match path().and_then(|path| run_transfer(&path, direction, options, &job)) {
                Ok(report) => report,
                Err(error) => {
                    eprintln!("Error: {}", diagnostic(&error));
                    return Ok(2);
                }
            };
            print_transfer(&report, cli.json)?;
            return Ok(report.code);
        }
        Commands::Backup { source, targets } => {
            let config = match load() {
                Ok(config) => Some(config),
                Err(_) if cli.profile.is_none() && source.is_some() && targets.is_some() => None,
                Err(err) => return Err(err),
            };
            let thread_limit = config.as_ref().and_then(|c| c.system.applier_thread);
            let (source, targets) = resolve_backup(source, targets, config.and_then(|c| c.backup))?;
            if targets.len() == 1 {
                info!("Tip: 대상 디렉토리는 2개 이상을 권장합니다.");
            }
            perform_backup(source, targets, thread_limit, &job)?;
        }
        Commands::Restore {
            backup_path,
            restore_to,
        } => {
            perform_restore(backup_path, restore_to, &job)?;
        }
        Commands::Sync { all } => {
            let config = load()?;
            let result = if all {
                println!("Initial full SHA256 comparison (extra files are preserved):");
                remote_sync(config, &job, Some(&mut |differences| {
                    prompting.store(true, Ordering::SeqCst);
                    if job.is_cancelled() { std::process::exit(130); }
                    let choice = cli_sync::choose(differences);
                    prompting.store(false, Ordering::SeqCst);
                    choice
                }))
            } else {
                remote_sync(config, &job, None)
            };
            if let Err(error) = result {
                // Ctrl+C stops a running watcher normally, but cancels an unfinished initial sync.
                if error_code(&error) != 130 || !watching.load(Ordering::SeqCst) {
                    return Err(error);
                }
            }
        }
    }

    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn defaults() -> BackupConfig {
        BackupConfig {
            source: Some("./TEMP".into()),
            targets: vec!["./backup1".into(), "./backup2".into()],
        }
    }

    #[test]
    fn backup_uses_config_defaults() {
        let (source, targets) = resolve_backup(None, None, Some(defaults())).unwrap();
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
            let (source, targets) = resolve_backup(source, targets, Some(defaults())).unwrap();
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
        let (source, targets) =
            resolve_backup(Some("./TEMP".into()), Some(vec!["./backup1".into()]), None).unwrap();
        assert_eq!(source, PathBuf::from("./TEMP"));
        assert_eq!(targets, vec![PathBuf::from("./backup1")]);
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
