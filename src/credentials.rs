use crate::configure::TargetConfig;
use sha2::{Digest, Sha256};
use std::io;

/// Store or replace the opted-in SSH target's password in the current user's keyring.
pub fn set_password(target: &TargetConfig, password: &str) -> io::Result<()> {
    if password.is_empty() || password.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "SSH password must not be empty or contain NUL",
        ));
    }
    store::set(&target_account(target)?, password)
}

/// Delete the SSH password shared by all profiles using this host, port and user.
pub fn delete_password(target: &TargetConfig) -> io::Result<()> {
    store::delete(&target_account(target)?)
}

pub(crate) fn get_password(host: &str, port: u16, user: &str) -> io::Result<String> {
    store::get(&account(host, port, user)?)
}

fn target_account(target: &TargetConfig) -> io::Result<String> {
    if !target.keyring_enabled()? {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "set target_use_keyring=true before managing the SSH password",
        ));
    }
    // Match the endpoint normalization used for SSH connections.
    account(
        target.target_ip.as_deref().unwrap_or_default().trim(),
        target.target_port.unwrap_or(22),
        target.target_user.as_deref().unwrap_or_default().trim(),
    )
}

fn account(host: &str, port: u16, user: &str) -> io::Result<String> {
    if port == 0 || [host, user].iter().any(|s| s.is_empty() || s.chars().any(char::is_control)) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid SSH host, user or port"));
    }
    // A bounded lowercase identifier preserves case-sensitive SSH usernames even
    // in case-insensitive stores. NUL cannot occur in either component.
    let id = Sha256::new()
        .chain_update(port.to_be_bytes())
        .chain_update(host)
        .chain_update([0])
        .chain_update(user)
        .finalize();
    Ok(format!("{id:x}"))
}

#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
mod store {
    use keyring::{Entry, Error};
    use std::io;

    fn entry(account: &str) -> io::Result<Entry> {
        Entry::new("HandRel SSH", account).map_err(store_error)
    }

    pub(super) fn set(account: &str, password: &str) -> io::Result<()> {
        entry(account)?.set_password(password).map_err(store_error)
    }

    pub(super) fn delete(account: &str) -> io::Result<()> {
        entry(account)?.delete_credential().map_err(store_error)
    }

    pub(super) fn get(account: &str) -> io::Result<String> {
        entry(account)?.get_password().map_err(store_error)
    }

    // Backend errors can contain the secret bytes or platform-provided details.
    fn store_error(error: Error) -> io::Error {
        use io::ErrorKind::*;
        let (kind, message) = match error {
            Error::NoEntry => (NotFound, "no SSH password stored in the OS keyring for this target"),
            Error::NoStorageAccess(_) => (PermissionDenied, "cannot access the OS keyring"),
            Error::BadEncoding(_) => (InvalidData, "invalid SSH password encoding in the OS keyring"),
            Error::TooLong(..) => (InvalidInput, "SSH credential exceeds the OS keyring size limit"),
            Error::Invalid(..) => (InvalidInput, "OS keyring rejected the SSH credential"),
            _ => (Other, "OS keyring operation failed"),
        };
        io::Error::new(kind, message)
    }

    #[cfg(test)]
    #[test]
    fn backend_errors_cannot_disclose_secrets() {
        let error = store_error(Error::PlatformFailure(Box::new(io::Error::other("private-value"))));
        assert!(!format!("{error:?}").contains("private-value"));
        assert_eq!(store_error(Error::NoEntry).kind(), io::ErrorKind::NotFound);
    }
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
mod store {
    use std::io;

    fn unsupported() -> io::Error {
        io::Error::new(io::ErrorKind::Unsupported, "OS keyring is unavailable on this platform")
    }

    pub(super) fn set(_: &str, _: &str) -> io::Result<()> {
        Err(unsupported())
    }

    pub(super) fn delete(_: &str) -> io::Result<()> {
        Err(unsupported())
    }

    pub(super) fn get(_: &str) -> io::Result<String> {
        Err(unsupported())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_matches_ssh_defaults_and_isolates_distinct_endpoints() {
        let target: TargetConfig = toml::from_str(
            "target_use_keyring = true\ntarget_ip = ' ::1 '\ntarget_user = ' Alice '",
        ).unwrap();
        let id = target_account(&target).unwrap();
        assert_eq!(id, account("::1", 22, "Alice").unwrap());
        assert_ne!(id, account("::1", 2222, "Alice").unwrap());
        assert_ne!(id, account("::1", 22, "alice").unwrap());
        assert_ne!(id, account("::2", 22, "Alice").unwrap());
        assert_ne!(account("ab", 22, "c").unwrap(), account("a", 22, "bc").unwrap());
    }

    #[test]
    #[ignore = "writes and removes a unique temporary entry in the user's native credential store"]
    fn native_credential_round_trip() {
        let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let host = format!("handrel-test-{stamp}.invalid");
        let target: TargetConfig = toml::from_str(&format!(
            "target_ip = '{host}'\ntarget_user = 'test'\ntarget_use_keyring = true"
        )).unwrap();
        assert_eq!(get_password(&host, 22, "test").unwrap_err().kind(), io::ErrorKind::NotFound);
        set_password(&target, "test value 한글").unwrap();
        let saved = get_password(&host, 22, "test");
        delete_password(&target).unwrap();
        assert_eq!(saved.unwrap(), "test value 한글");
        assert_eq!(get_password(&host, 22, "test").unwrap_err().kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn management_requires_explicit_opt_in_and_a_complete_endpoint() {
        let mut target: TargetConfig = toml::from_str("target_ip = 'host'\ntarget_user = 'user'").unwrap();
        assert!(target_account(&target).is_err());
        target.target_use_keyring = true;
        target.target_password = Some("plaintext".into());
        assert!(target_account(&target).is_err());
        target.target_password = None;
        target.target_port = Some(0);
        assert!(target_account(&target).is_err());
        target.target_port = None;
        target.target_user = None;
        assert!(target_account(&target).is_err());
    }
}
