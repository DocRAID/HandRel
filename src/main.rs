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

use crate::configure::{get_config, BackupConfig};
use crate::local_recovery::{perform_backup, perform_restore};
use crate::logging::log_init;
use crate::remote_sync::remote_sync;
use chrono::{Datelike, Local, Timelike};
use clap::builder::TypedValueParser;
use clap::{Parser, Subcommand};
use log::{info, log, trace, warn};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::option::Option;
use std::sync::mpsc::{RecvError, Sender};
use std::sync::{mpsc, Arc};
use std::{fs, io, path::PathBuf, time::SystemTime};
use walkdir::WalkDir;

#[derive(Parser, Debug)]
#[command(name = "fileDRust2")]
#[command(about = "Multipurpose backup tools", long_about = None)]
struct Cli {
    #[arg(long, global = true, default_value = "config.toml")]
    config: PathBuf,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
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
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("Error: {err}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn run() -> io::Result<()> {
    let cli = Cli::parse();
    let config_path = std::path::absolute(&cli.config)?;
    let _log_handle = log_init(PathBuf::from("log/fileDRust.log"))?;
    trace!(
        "=============== [ Start at : {}-{}-{} {}:{}:{} ] ================",
        Local::now().year(),
        Local::now().month(),
        Local::now().day(),
        Local::now().hour(),
        Local::now().minute(),
        Local::now().second()
    );

    info!("fileDRust started.");
    trace!("{:?}", &cli);

    match cli.command {
        Commands::Backup { source, targets } => {
            let config = match get_config(&config_path) {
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
            remote_sync(get_config(&config_path)?, all)?;
        }
    }

    Ok(())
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
                vec!["fileDRust2", "backup", "--source", "./other"],
                "./other",
                vec!["./backup1", "./backup2"],
            ),
            (
                vec!["fileDRust2", "backup", "--targets", "./other"],
                "./TEMP",
                vec!["./other"],
            ),
            (
                vec![
                    "fileDRust2",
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
