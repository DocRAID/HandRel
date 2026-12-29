use crate::{configure, platform, storage, Config};
use std::io;
use std::path::{Path, PathBuf};

/// Resolve the existing platform default or an explicit file, without creating it.
pub fn config_path(explicit: Option<&Path>) -> io::Result<PathBuf> {
    if let Some(path) = explicit { return std::path::absolute(path); }
    #[cfg(target_os = "macos")]
    let directory = platform::home_dir()?.join("Library/Application Support/HandRel");
    #[cfg(windows)]
    let directory = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput,
            "LOCALAPPDATA must be an absolute path to locate config.toml, or use --config PATH"))?
        .join("HandRel");
    #[cfg(not(any(target_os = "macos", windows)))]
    let directory = match std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from).filter(|path| path.is_absolute()) {
        Some(path) => path,
        None => platform::home_dir()?.join(".config"),
    }.join("handrel");
    std::path::absolute(directory.join("config.toml"))
}

fn profiles_dir() -> io::Result<PathBuf> {
    Ok(config_path(None)?.with_file_name("profiles"))
}

fn validate_name(name: &str) -> io::Result<()> {
    if name.is_empty() || !name.chars().all(|c| c.is_alphanumeric() || matches!(c, '-' | '_')) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "profile names must contain only letters, numbers, '-' or '_'"));
    }
    storage::validate_component(name.as_ref())
}

/// Each named profile has its own config.toml, relative handoff state and sync journal.
pub fn profile_path(name: &str) -> io::Result<PathBuf> {
    validate_name(name)?;
    Ok(profiles_dir()?.join(name).join("config.toml"))
}

pub fn list_profiles() -> io::Result<Vec<String>> {
    let directory = match storage::open_directory(&profiles_dir()?) {
        Ok(dir) => dir,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err),
    };
    let mut names = Vec::new();
    for entry in directory.entries()? {
        let entry = entry?;
        let Ok(name) = entry.file_name().into_string() else { continue };
        if validate_name(&name).is_err() || !entry.file_type()?.is_dir() { continue; }
        let profile = storage::open_dir_nofollow(&directory, name.as_ref())?;
        match profile.symlink_metadata("config.toml") {
            Ok(meta) if meta.is_file() => names.push(name),
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
    }
    names.sort();
    Ok(names)
}

pub fn load_profile(name: &str) -> io::Result<Config> {
    let path = profile_path(name)?;
    let directory = path.parent().unwrap();
    let _pinned = storage::open_directory(directory)?;
    platform::validate_file_type(&std::fs::symlink_metadata(&path)?)?;
    let mut config = configure::get_config(&path)?;
    config.sync_directory = Some(directory.to_owned());
    Ok(config)
}
