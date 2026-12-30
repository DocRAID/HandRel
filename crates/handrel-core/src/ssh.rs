use libssh2_sys as raw;
use ssh2::{CheckResult, KnownHostFileKind, KnownHosts, Session};
use std::ffi::{c_char, c_int};
use std::{io, ptr, slice};
use crate::configure::SshAuthentication;
use std::net::{TcpStream, ToSocketAddrs};
use std::path::Path;
use std::time::Duration;

pub struct SshEndpoint<'a> {
    pub host: &'a str,
    pub port: u16,
    pub user: &'a str,
    pub authentication: SshAuthentication<'a>,
    pub known_hosts: &'a Path,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectErrorKind {
    Unavailable,
    Authentication,
    HostTrust,
    Configuration,
    Protocol,
}

#[derive(Debug)]
pub struct ConnectError {
    pub kind: ConnectErrorKind,
    message: String,
}

impl std::fmt::Display for ConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for ConnectError {}

fn connection_error(kind: ConnectErrorKind, message: impl std::fmt::Display) -> ConnectError {
    ConnectError { kind, message: message.to_string() }
}


pub(crate) fn transport_kind(code: ssh2::ErrorCode) -> Option<io::ErrorKind> {
    use ssh2::ErrorCode::{Session, SFTP};
    match code {
        Session(raw::LIBSSH2_ERROR_SOCKET_SEND | raw::LIBSSH2_ERROR_SOCKET_RECV
            | raw::LIBSSH2_ERROR_SOCKET_DISCONNECT | raw::LIBSSH2_ERROR_BAD_SOCKET)
        | SFTP(raw::LIBSSH2_FX_NO_CONNECTION | raw::LIBSSH2_FX_CONNECTION_LOST) => {
            Some(io::ErrorKind::ConnectionAborted)
        }
        Session(raw::LIBSSH2_ERROR_TIMEOUT | raw::LIBSSH2_ERROR_SOCKET_TIMEOUT
            | raw::LIBSSH2_ERROR_EAGAIN) => Some(io::ErrorKind::TimedOut),
        _ => None,
    }
}

// ssh2's Read/Write implementations discard the ssh2::Error when converting to
// io::Error. Recover the transport failure before any other session operation.
pub(crate) fn stream_error(session: &Session, error: io::Error) -> io::Error {
    if error.kind() == io::ErrorKind::WouldBlock {
        return io::Error::new(io::ErrorKind::TimedOut, error);
    }
    if error.kind() == io::ErrorKind::Other {
        if let Some(ssh) = ssh2::Error::last_session_error(session) {
            if let Some(kind) = transport_kind(ssh.code()) {
                return io::Error::new(kind, ssh);
            }
        }
    }
    error
}

fn handshake_error(error: ssh2::Error) -> ConnectError {
    let kind = if transport_kind(error.code()).is_some() {
        ConnectErrorKind::Unavailable
    } else {
        ConnectErrorKind::Protocol
    };
    connection_error(kind, error)
}

pub fn connect(endpoint: SshEndpoint<'_>) -> Result<Session, ConnectError> {
    use ConnectErrorKind::*;
    if endpoint.host.is_empty() || endpoint.host.contains('\0') || endpoint.user.is_empty()
        || endpoint.user.contains('\0') || endpoint.port == 0
    {
        return Err(connection_error(Configuration, "invalid SSH host, user or port"));
    }
    let addresses = (endpoint.host, endpoint.port).to_socket_addrs()
        .map_err(|err| connection_error(Unavailable, err))?;
    let mut last_failure = None;
    let mut tcp = None;
    for address in addresses {
        match TcpStream::connect_timeout(&address, Duration::from_secs(10)) {
            Ok(stream) => { tcp = Some(stream); break; }
            Err(error) => last_failure = Some((address, error)),
        }
    }
    let tcp = tcp.ok_or_else(|| match last_failure {
        Some((address, error)) => connection_error(Unavailable, format_args!("TCP connect to {address} failed: {error}")),
        None => connection_error(Unavailable, "no SSH address resolved"),
    })?;
    tcp.set_read_timeout(Some(Duration::from_secs(30))).map_err(|err| connection_error(Unavailable, err))?;
    tcp.set_write_timeout(Some(Duration::from_secs(30))).map_err(|err| connection_error(Unavailable, err))?;
    let mut session = Session::new().map_err(|err| connection_error(Protocol, err))?;
    session.set_tcp_stream(tcp);
    session.set_timeout(30_000);
    session.handshake().map_err(handshake_error)?;
    log::info!("Verifying SSH server identity before sending credentials");
    let trust_error = |error: String| connection_error(HostTrust,
        format!("SSH server identity verification failed: {error}; login authentication was not attempted"));
    let mut hosts = session.known_hosts().map_err(|err| trust_error(err.to_string()))?;
    hosts.read_file(endpoint.known_hosts, KnownHostFileKind::OpenSSH).map_err(|err| {
        trust_error(format!("cannot read {}: {err}; known_hosts is the server trust list, not a login key",
            endpoint.known_hosts.display()))
    })?;
    let (key, _) = session.host_key().ok_or_else(|| trust_error("server did not provide a host key".into()))?;
    check_known_host(&hosts, endpoint.host, endpoint.port, key).map_err(|err| trust_error(err.to_string()))?;
    authenticate(&session, endpoint)?;
    session.set_keepalive(true, 30);
    Ok(session)
}

pub(crate) fn check_known_host(hosts: &KnownHosts, host: &str, port: u16, key: &[u8]) -> io::Result<()> {
    if host.contains('\0') || port == 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid SSH host or port"));
    }
    let message = match hosts.check_port(host, port, key) {
        CheckResult::Match => return Ok(()),
        CheckResult::Mismatch => "SSH host key changed; verify known_hosts out of band",
        CheckResult::NotFound => "SSH host is not in known_hosts; verify and register its key first",
        CheckResult::Failure => "SSH host key verification failed",
    };
    Err(io::Error::new(io::ErrorKind::PermissionDenied, message))
}


extern "C" {
    fn libssh2_sftp_posix_rename_ex(
        sftp: *mut raw::LIBSSH2_SFTP,
        source: *const c_char,
        source_len: usize,
        destination: *const c_char,
        destination_len: usize,
    ) -> c_int;
}

pub(crate) fn posix_rename(
    session: &Session,
    source: &str,
    destination: &str,
) -> io::Result<()> {
    if source.contains('\0') || destination.contains('\0') {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "SFTP path contains NUL"));
    }
    let mut guard = session.raw();
    let session = &mut *guard as *mut raw::LIBSSH2_SESSION;
    // The guard serializes every C call; safe ssh2 APIs would lock it again.
    unsafe {
        if raw::libssh2_session_get_blocking(session) == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "posix-rename requires a blocking SSH session",
            ));
        }
        let sftp = raw::libssh2_sftp_init(session);
        if sftp.is_null() {
            return Err(session_error(session, "SFTP initialization", None, None));
        }
        let rc = libssh2_sftp_posix_rename_ex(
            sftp,
            source.as_ptr().cast(),
            source.len(),
            destination.as_ptr().cast(),
            destination.len(),
        );
        // Unsupported can be positive 8; only zero means the rename happened.
        let result = if rc == 0 {
            Ok(())
        } else {
            Err(session_error(
                session,
                "posix-rename@openssh.com replacement",
                Some(rc),
                Some(raw::libssh2_sftp_last_error(sftp)),
            ))
        };
        let shutdown = raw::libssh2_sftp_shutdown(sftp);
        match result {
            Err(err) => Err(err),
            Ok(()) if shutdown == 0 => Ok(()),
            Ok(()) => Err(session_error(
                session,
                "SFTP shutdown after successful replacement",
                Some(shutdown),
                None,
            )),
        }
    }
}

unsafe fn session_error(
    session: *mut raw::LIBSSH2_SESSION,
    operation: &str,
    result: Option<c_int>,
    status: Option<std::ffi::c_ulong>,
) -> io::Error {
    let mut message = ptr::null_mut();
    let mut length = 0;
    let code = raw::libssh2_session_last_error(session, &mut message, &mut length, 0);
    let message = if message.is_null() || length <= 0 {
        String::new()
    } else {
        String::from_utf8_lossy(slice::from_raw_parts(message.cast(), length as usize)).into_owned()
    };
    let transport = result.and_then(|rc| transport_kind(ssh2::ErrorCode::Session(rc)))
        .or_else(|| transport_kind(ssh2::ErrorCode::Session(code)))
        .or_else(|| status.and_then(|rc| transport_kind(ssh2::ErrorCode::SFTP(rc as c_int))));
    let unsupported = transport.is_none() && (result == Some(raw::LIBSSH2_FX_OP_UNSUPPORTED)
        || status == Some(raw::LIBSSH2_FX_OP_UNSUPPORTED as _));
    io::Error::new(
        transport.unwrap_or(if unsupported { io::ErrorKind::Unsupported } else { io::ErrorKind::Other }),
        format!(
            "{operation} failed (return {}, SSH {code}, SFTP {status:?}): {message}{}",
            result.unwrap_or(code),
            if unsupported { "; replacing an existing file requires posix-rename@openssh.com; update the SFTP server" } else { "" },
        ),
    )
}

fn authenticate(session: &Session, endpoint: SshEndpoint<'_>) -> Result<(), ConnectError> {
    let SshEndpoint { user, host, port, authentication, .. } = endpoint;
    let (result, method, setting) = match authentication {
        SshAuthentication::Password(password) => (
            session.userauth_password(user, password),
            "password",
            "target_password",
        ),
        SshAuthentication::Keyring => {
            // Use only the endpoint that passed host verification, never a separate lookup target.
            let password = crate::credentials::get_password(host, port, user)
                .map_err(|error| connection_error(ConnectErrorKind::Authentication, error))?;
            (
                session.userauth_password(user, &password),
                "password",
                "target_use_keyring",
            )
        }
        SshAuthentication::PrivateKey(key) => (
            session.userauth_pubkey_file(user, None, key.as_ref(), None),
            "private-key",
            "target_ssh_key",
        ),
    };
    result.map_err(|err| {
        if transport_kind(err.code()).is_some() {
            connection_error(ConnectErrorKind::Unavailable,
                format_args!("SSH connection lost during {method} authentication for {user}@{host}: {}", err.code()))
        } else {
            connection_error(ConnectErrorKind::Authentication,
                format_args!("SSH {method} authentication failed for {user}@{host} using {setting}: {:?}", err.code()))
        }
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn handshake_retries_transport_failures_but_not_protocol_or_authentication_errors() {
        for code in [-7, -9, -13, -30, -37, -43] {
            let error = ssh2::Error::from_errno(ssh2::ErrorCode::Session(code));
            let classified = super::handshake_error(error);
            assert_eq!(classified.kind, super::ConnectErrorKind::Unavailable);
        }
        for code in [-5, -14, -18] {
            let error = ssh2::Error::from_errno(ssh2::ErrorCode::Session(code));
            assert_eq!(super::handshake_error(error).kind, super::ConnectErrorKind::Protocol);
        }
    }

    #[test]
    fn rejects_nul_before_opening_sftp() {
        let session = ssh2::Session::new().unwrap();
        assert_eq!(
            super::posix_rename(&session, "bad\0path", "destination").unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput,
        );
    }

    #[test]
    fn positive_unsupported_is_an_error() {
        let session = ssh2::Session::new().unwrap();
        let mut guard = session.raw();
        let error = unsafe {
            super::session_error(&mut *guard, "posix-rename@openssh.com", Some(8), Some(0))
        };
        assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
        assert!(error.to_string().contains("replacing an existing file requires posix-rename@openssh.com"));
    }

    #[test]
    fn interrupted_rename_preserves_retryable_transport_error() {
        let session = ssh2::Session::new().unwrap();
        let mut guard = session.raw();
        for (rc, status, expected) in [
            (-43, 0, std::io::ErrorKind::ConnectionAborted),
            (-9, 8, std::io::ErrorKind::TimedOut),
            (-31, 7, std::io::ErrorKind::ConnectionAborted),
        ] {
            let error = unsafe {
                super::session_error(&mut *guard, "replacement", Some(rc), Some(status))
            };
            assert_eq!(error.kind(), expected);
        }
    }

    #[test]
    fn checks_actual_ports_and_ipv6_host_keys() {
        let session = ssh2::Session::new().unwrap();
        let mut hosts = session.known_hosts().unwrap();
        for host in ["example.test", "::1"] {
            assert!(super::check_known_host(&hosts, host, 2222, b"key").is_err());
            hosts.add(&format!("[{host}]:2222"), b"key", "", ssh2::KnownHostKeyFormat::SshRsa).unwrap();
            assert!(super::check_known_host(&hosts, host, 2222, b"key").is_ok());
            assert!(super::check_known_host(&hosts, host, 22, b"key").is_err());
            assert!(super::check_known_host(&hosts, host, 2222, b"changed").is_err());
        }
    }
}
