mod configure;
mod full_sync;
mod local_recovery;
mod logging;
mod remote_sync;
mod sync_queue;
mod util;
mod platform;
mod storage;
mod ssh;
mod handoff;
mod session;

use crate::configure::{get_config, BackupConfig};
use crate::local_recovery::{perform_backup, perform_restore};
use crate::logging::log_init;
use crate::remote_sync::remote_sync;
use chrono::{Datelike, Local, Timelike};
use clap::{Parser, Subcommand};
use log::{info, trace};
use std::{
    io,
    path::{Path, PathBuf},
};

#[derive(Parser, Debug)]
#[command(name = "handrel")]
#[command(about = "Multipurpose backup tools", long_about = None)]
struct Cli {
    /// 기본 경로 대신 사용할 설정 파일
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// 설정 파일 위치를 확인합니다.
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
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
}

fn resolve_config_path(explicit: Option<&Path>) -> io::Result<PathBuf> {
    if let Some(path) = explicit {
        return std::path::absolute(path);
    }

    #[cfg(target_os = "macos")]
    let directory = crate::platform::home_dir()?.join("Library/Application Support/HandRel");
    #[cfg(windows)]
    let directory = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "LOCALAPPDATA must be an absolute path to locate config.toml, or use --config PATH",
            )
        })?
        .join("HandRel");
    #[cfg(not(any(target_os = "macos", windows)))]
    let directory = match std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
    {
        Some(path) => path,
        None => crate::platform::home_dir()?.join(".config"),
    }
    .join("handrel");

    std::path::absolute(directory.join("config.toml"))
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
            eprintln!("Error: {}", logging::diagnostic(&err));
            std::process::ExitCode::from(handoff::error_code(&err))
        }
    }
}

fn run() -> io::Result<u8> {
    let cli = Cli::parse();
    let config_path = || resolve_config_path(cli.config.as_deref());
    let _log_handle = if matches!(&cli.command, Commands::Config { .. }) {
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

    let is_pull = matches!(&cli.command, Commands::Pull { .. });
    match cli.command {
        Commands::Config { command: ConfigCommand::Path } => {
            println!("{}", config_path()?.display());
        }
        Commands::Handoff { approve_initial, wait, shutdown_source }
        | Commands::Pull { approve_initial, wait, shutdown_source } => {
            let (config_path, config) = match config_path().and_then(|path| {
                let config = configure::get_transfer_config(&path)?;
                Ok((path, config))
            }) {
                Ok(loaded) => loaded,
                Err(error) => {
                    eprintln!("Error: {}", logging::diagnostic(&error));
                    return Ok(2);
                }
            };
            handoff::interrupt_handler()?;
            return handoff::run(
                &config,
                &config_path,
                is_pull,
                approve_initial,
                wait,
                shutdown_source,
                cli.json,
            );
        }
        Commands::Backup { source, targets } => {
            let config = match config_path().and_then(|path| get_config(&path)) {
                Ok(config) => Some(config),
                Err(_) if source.is_some() && targets.is_some() => None,
                Err(err) => return Err(err),
            };
            let thread_limit = config.as_ref().and_then(|c| c.system.applier_thread);
            let (source, targets) = resolve_backup(source, targets, config.and_then(|c| c.backup))?;
            if targets.len() == 1 {
                info!("Tip: 대상 디렉토리는 2개 이상을 권장합니다.");
            }
            perform_backup(source, targets, thread_limit)?;
        }
        Commands::Restore {
            backup_path,
            restore_to,
        } => {
            perform_restore(backup_path, restore_to)?;
        }
        Commands::Sync { all } => {
            remote_sync(get_config(&config_path()?)?, all)?;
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
