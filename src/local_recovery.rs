use crate::util::calculate_hash;
use chrono::Local;
use log::Level::Error;
use log::{error, info, trace, warn};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Mutex};
use std::time::Instant;
use std::{fs, io};
use walkdir::WalkDir;

const BACKUP_JOB_BATCH: usize = 32;

struct FileJob {
    path: PathBuf,
    rel_path: PathBuf,
}

pub fn perform_backup(
    source: PathBuf,
    targets: Vec<PathBuf>,
    thread_limit: Option<usize>,
) -> io::Result<()> {
    let timer = Instant::now();
    if source.is_file() {
        let (file, hash) = backup_one_file(&source, &source, &targets)?;
        trace!("{:?} => {}", file, hash);
        info!("백업 완료: {}", Local::now());
        trace!("Backup elapse : {:.2?}", timer.elapsed());
        return Ok(());
    }

    let jobs = collect_file_jobs(&source)?;
    if jobs.is_empty() {
        info!("백업 완료: {}", Local::now());
        return Ok(());
    }

    prepare_target_dirs(&jobs, &targets)?;

    let pool_size = resolve_pool_size(thread_limit, jobs.len());
    info!(
        "backup thread pool size: {} (files: {})",
        pool_size,
        jobs.len()
    );

    let (tx, rx) = mpsc::channel();
    let jobs = Mutex::new(jobs);
    let targets_ref = targets.as_slice();

    std::thread::scope(|s| {
        for _ in 0..pool_size {
            let tx = tx.clone();
            let jobs = &jobs;
            s.spawn(move || loop {
                let batch = take_jobs(jobs, BACKUP_JOB_BATCH);
                if batch.is_empty() {
                    break;
                }
                for job in batch {
                    if tx.send(backup_prepared_file(job, targets_ref)).is_err() {
                        return;
                    }
                }
            });
        }
    });
    drop(tx);

    let mut hash_map = HashMap::new();
    let mut first_err = None;
    for result in rx {
        match result {
            Ok((file, hash)) => {
                hash_map.insert(file, hash);
            }
            Err(err) => {
                warn!("Cannot backup: {err}");
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }
    }

    if let Some(err) = first_err {
        return Err(err);
    }

    info!("백업 완료: {} files, {}", hash_map.len(), Local::now());
    trace!("Backup elapse : {:.2?}", timer.elapsed());
    Ok(())
}

fn resolve_pool_size(thread_limit: Option<usize>, work_count: usize) -> usize {
    let configured = thread_limit.filter(|&n| n > 0).unwrap_or_else(|| {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
    });
    configured.min(work_count.max(1)).max(1)
}

fn collect_file_jobs(root: &Path) -> io::Result<Vec<FileJob>> {
    let mut jobs = Vec::new();
    let mut dirs = vec![root.to_path_buf()];
    let mut index = 0;
    while index < dirs.len() {
        for entry in fs::read_dir(&dirs[index])? {
            let entry = entry?;
            let path = entry.path();
            let file_type = entry.file_type()?;
            if file_type.is_dir() {
                dirs.push(path);
                continue;
            }
            if !path.is_file() {
                continue;
            }
            let rel_path = relative_to(&path, root)?;
            jobs.push(FileJob { path, rel_path });
        }
        index += 1;
    }
    Ok(jobs)
}

fn prepare_target_dirs(jobs: &[FileJob], targets: &[PathBuf]) -> io::Result<()> {
    let mut parents = HashSet::new();
    parents.insert(PathBuf::new());
    for job in jobs {
        if let Some(parent) = job.rel_path.parent() {
            parents.insert(parent.to_path_buf());
        }
    }
    for target in targets {
        for parent in &parents {
            fs::create_dir_all(target.join(parent))?;
        }
    }
    Ok(())
}

fn take_jobs(jobs: &Mutex<Vec<FileJob>>, n: usize) -> Vec<FileJob> {
    let mut jobs = jobs.lock().unwrap();
    let mut batch = Vec::with_capacity(n.min(jobs.len()));
    for _ in 0..n {
        match jobs.pop() {
            Some(job) => batch.push(job),
            None => break,
        }
    }
    batch
}

fn backup_prepared_file(job: FileJob, targets: &[PathBuf]) -> io::Result<(PathBuf, String)> {
    let hash = calculate_hash(&job.path)
        .map_err(|err| io::Error::new(err.kind(), format!("hash {}: {err}", job.path.display())))?;
    for target in targets {
        let dest = target.join(&job.rel_path);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).map_err(|err| {
                error!(
                    "directory create error {} -> {}: {err}",
                    job.path.display(),
                    dest.display()
                );
                io::Error::new(
                    err.kind(),
                    format!("create dir {}: {err}", parent.display()),
                )
            })?;
        }
        fs::copy(&job.path, &dest).map_err(|err| {
            error!(
                "file copy error {} -> {}: {err}",
                job.path.display(),
                dest.display()
            );
            io::Error::new(
                err.kind(),
                format!("{} -> {}: {err}", job.path.display(), dest.display()),
            )
        })?;
    }
    trace!("{:?} => {}", job.rel_path, hash);
    Ok((job.rel_path, hash))
}

fn backup_one_file(
    path: &Path,
    source: &Path,
    targets: &[PathBuf],
) -> io::Result<(PathBuf, String)> {
    let rel_path = relative_to(path, source)?;
    backup_prepared_file(
        FileJob {
            path: path.to_path_buf(),
            rel_path,
        },
        targets,
    )
}

fn relative_to(path: &Path, root: &Path) -> io::Result<PathBuf> {
    path.strip_prefix(root).map(|p| p.to_owned()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("path {:?} is not under {:?}", path, root),
        )
    })
}

pub fn perform_restore(backup_path: PathBuf, restore_to: PathBuf) -> io::Result<()> {
    for entry in WalkDir::new(&backup_path)
        .into_iter()
        .filter_map(|e| e.ok())
    {
        let path = entry.path();
        if path.is_file() {
            let rel_path = path.strip_prefix(&backup_path).unwrap();
            let dest_path = restore_to.join(rel_path);
            if let Some(parent) = dest_path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::copy(path, dest_path)?;
        }
    }
    info!("복원 완료: {}", Local::now());
    Ok(())
}
