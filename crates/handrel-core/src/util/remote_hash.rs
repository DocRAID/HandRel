use super::{hash_reader, ssh_io, validate_remote_parents, RemoteFile, RemoteSync};
use crate::ssh::stream_error;
use crate::{Event, RemoteHash};
use libssh2_sys as raw;
use ssh2::{Channel, ErrorCode, FileStat, Session, Sftp};
use std::io::{self, Read, Write};
use std::path::Path;
use std::time::{Duration, Instant};

// The SSH exec requests are constants. The only user data is the UTF-8 SFTP
// realpath on stdin, never shell code, an option, or part of the hash output.
// A sentinel protects even trailing newlines from POSIX command substitution.
const UNIX: &str = r#"/bin/sh -c 'PATH=/usr/bin:/bin; export PATH
p=$(/bin/cat && printf x) || exit 1
p=${p%x}
if [ -n "$p" ]; then
    [ -f "$p" ] && [ ! -L "$p" ] || exit 1
    exec < "$p"
fi
if [ -x /usr/bin/sha256sum ]; then exec /usr/bin/sha256sum; fi
if [ -x /bin/sha256sum ]; then exec /bin/sha256sum; fi
exec /usr/bin/shasum -a 256'"#;

// Use the system binary, not a PATH/CWD lookup. Plain .NET streams bypass
// PowerShell wildcard/provider expansion and the Windows console code page.
// Frame each request with SSH EOF: Windows OpenSSH may buffer line-based stdin.
const WINDOWS_PROBE: &str = r#"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoLogo -NoProfile -NonInteractive -Command "[Console]::WriteLine([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([Console]::OpenStandardInput())).Replace('-',''))""#;
const WINDOWS: &str = r#"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoLogo -NoProfile -NonInteractive -Command "[Console]::WriteLine([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([IO.File]::OpenRead([IO.StreamReader]::new([Console]::OpenStandardInput(),[Text.UTF8Encoding]::new(0,1),0).ReadToEnd()))).Replace('-',''))""#;
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

#[derive(Clone, Copy)]
pub(super) enum Method {
    Native,
    Sftp,
}

pub(super) fn windows_server(session: &Session) -> bool {
    session.banner().is_some_and(|banner| banner.starts_with("SSH-2.0-OpenSSH_for_Windows"))
}

impl RemoteSync {
    pub(crate) fn hash_remote(&self, path: &str) -> io::Result<String> {
        let sftp = self.sftp()?;
        validate_remote_parents(sftp, path)?;
        let before = sftp.lstat(Path::new(path)).map_err(ssh_io)?;
        self.hash_checked(sftp, path, &before)
    }

    pub(super) fn hash_checked(&self, sftp: &Sftp, path: &str, before: &FileStat) -> io::Result<String> {
        let session = self.session()?;
        if !before.is_file() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "cannot hash a remote link or non-file"));
        }
        let hash = match self.hash_method()? {
            Method::Native => {
                // In particular, SFTP's initial directory need not be the SSH
                // login shell's cwd, and '~' is an ordinary SFTP filename.
                let canonical = sftp.realpath(Path::new(path)).map_err(ssh_io)?;
                let path = canonical.to_str().ok_or_else(|| invalid("non-UTF-8 SFTP realpath"))?;
                let windows = windows_server(session);
                let input = native_path(path, windows)?;
                self.run_hash(input, before.size.unwrap_or(0), windows)?
            }
            Method::Sftp => {
                let mut file = sftp.open(Path::new(path)).map_err(ssh_io)?;
                let opened = opened_file(&mut file, before, path)?;
                let hash = hash_reader(&mut RemoteFile(session, &mut file), &self.job)?;
                check_handle(&opened, &file.stat().map_err(ssh_io)?, path)?;
                hash
            }
        };
        self.job.check()?;
        check_file(before, &sftp.lstat(Path::new(path)).map_err(ssh_io)?, path)?;
        Ok(hash)
    }

    pub(super) fn hash_method(&self) -> io::Result<Method> {
        if let Some(method) = self.hash_method.get() {
            return Ok(method);
        }
        let mode = self.config.target.remote_hash;
        let method = if matches!(mode, RemoteHash::Sftp) {
            Method::Sftp
        } else {
            // Only an unavailable *probe* permits fallback. A wrong digest,
            // malformed reply, transport failure or failed file hash never does.
            let windows = windows_server(self.session()?);
            select_method(mode, self.run_hash("", 0, windows), &self.job)?
        };
        self.hash_method.set(Some(method));
        Ok(method)
    }

    fn run_hash(&self, input: &str, bytes: u64, windows: bool) -> io::Result<String> {
        let session = self.session()?;
        let command = match (windows, input.is_empty()) {
            (true, true) => WINDOWS_PROBE,
            (true, false) => WINDOWS,
            (false, _) => UNIX,
        };
        let mut channel = session.channel_session().map_err(exec_error)?;
        channel.handle_extended_data(ssh2::ExtendedData::Merge).map_err(ssh_io)?;
        channel.exec(command).map_err(exec_error)?;
        channel.write_all(input.as_bytes()).map_err(|error| stream_error(session, error))?;
        channel.send_eof().map_err(ssh_io)?;
        let mut output = [0; 512];
        let count = self.read_reply(session, &mut channel, bytes, &mut output)?;
        channel.wait_close().map_err(ssh_io)?;
        let status = channel.exit_status().map_err(ssh_io)?;
        if status != 0 {
            let kind = if input.is_empty() { io::ErrorKind::Unsupported } else { io::ErrorKind::InvalidData };
            return Err(io::Error::new(kind, format!("remote SHA-256 command failed (exit {status})")));
        }
        parse_hash(&output[..count], windows)
    }

    // A large file can take far longer to hash than the session's blocking
    // I/O timeout. Poll only this channel, allowing cancellation and keepalives.
    fn read_reply(&self, session: &Session, channel: &mut Channel, bytes: u64, output: &mut [u8]) -> io::Result<usize> {
        struct RestoreBlocking<'a>(&'a Session);
        impl Drop for RestoreBlocking<'_> {
            fn drop(&mut self) { self.0.set_blocking(true); }
        }
        session.set_blocking(false);
        let _restore = RestoreBlocking(session);
        let deadline = Duration::from_secs(30 + bytes / (1024 * 1024));
        let start = Instant::now();
        let mut keepalive = start;
        let mut delay_ms = 1;
        let mut count = 0;
        loop {
            self.job.check()?;
            match channel.read(&mut output[count..]) {
                Ok(0) if channel.eof() => return Ok(count),
                Ok(0) => {}
                Ok(n) => {
                    count += n;
                    if count == output.len() { return Err(invalid("oversized remote SHA-256 response")); }
                    continue;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(stream_error(session, error)),
            }
            if start.elapsed() > deadline {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "remote SHA-256 timed out"));
            }
            if keepalive.elapsed() >= Duration::from_secs(30) {
                session.keepalive_send().map_err(ssh_io)?;
                keepalive = Instant::now();
            }
            std::thread::sleep(Duration::from_millis(delay_ms));
            delay_ms = (delay_ms * 2).min(100);
        }
    }
}

fn select_method(mode: RemoteHash, probe: io::Result<String>, job: &crate::Job) -> io::Result<Method> {
    match probe {
        Ok(hash) if hash == EMPTY_SHA256 => Ok(Method::Native),
        Ok(_) => Err(invalid("remote SHA-256 self-test failed")),
        Err(error) if matches!(mode, RemoteHash::Auto) && error.kind() == io::ErrorKind::Unsupported => {
            let message = format!("{error}; downloading file contents over SFTP for SHA-256 verification (remote_hash = required forbids this fallback)");
            log::warn!("{message}");
            job.emit(Event::Warning { message: &message });
            job.check()?;
            Ok(Method::Sftp)
        }
        Err(error) => Err(error),
    }
}

// Win32-OpenSSH synthesizes different POSIX modes for LSTAT and FSTAT.
// Match the open handle's size to the path, then compare each view to itself.
pub(super) fn opened_file(file: &mut ssh2::File, path_stat: &FileStat, path: &str) -> io::Result<FileStat> {
    let opened = file.stat().map_err(ssh_io)?;
    if opened.size.is_none() || opened.size != path_stat.size || opened.is_dir() {
        return Err(crate::handoff::failure(4, format!("remote file changed while opening: {path}")));
    }
    Ok(opened)
}

pub(super) fn check_file(before: &FileStat, after: &FileStat, path: &str) -> io::Result<()> {
    if !after.is_file() {
        return Err(crate::handoff::failure(4, format!("remote file replaced during verification: {path}")));
    }
    check_handle(before, after, path)
}

pub(super) fn check_handle(before: &FileStat, after: &FileStat, path: &str) -> io::Result<()> {
    if (before.size, before.mtime, before.perm) != (after.size, after.mtime, after.perm) {
        return Err(crate::handoff::failure(4, format!("remote file changed during verification: {path}")));
    }
    Ok(())
}

fn exec_error(error: ssh2::Error) -> io::Error {
    match error.code() {
        ErrorCode::Session(raw::LIBSSH2_ERROR_CHANNEL_REQUEST_DENIED | raw::LIBSSH2_ERROR_REQUEST_DENIED
            | raw::LIBSSH2_ERROR_METHOD_NOT_SUPPORTED | raw::LIBSSH2_ERROR_CHANNEL_FAILURE) => {
            io::Error::new(io::ErrorKind::Unsupported, "server does not allow SSH execution for SHA-256")
        }
        _ => ssh_io(error),
    }
}

fn invalid(message: &'static str) -> io::Error { io::Error::new(io::ErrorKind::InvalidData, message) }

fn native_path(path: &str, windows: bool) -> io::Result<&str> {
    // SFTP on Windows normally presents /C:/dir/file. Reject drive-relative,
    // device, UNC and alternate stream paths rather than guessing a mapping.
    let (path, parts) = if windows {
        let drive = path.strip_prefix('/').unwrap_or(path);
        let [letter, b':', b'/', ..] = drive.as_bytes() else { return Err(invalid("expected a Windows SFTP drive path")); };
        if !letter.is_ascii_alphabetic() || drive[3..].contains([':', '\\', '\r', '\n']) {
            return Err(invalid("ambiguous Windows SFTP realpath"));
        }
        (drive, &drive[3..])
    } else {
        (path, path.strip_prefix('/').ok_or_else(|| invalid("expected an absolute SFTP realpath"))?)
    };
    if parts.contains('\0') || parts.split('/').any(|part| matches!(part, "" | "." | "..")
        || (windows && part.ends_with(['.', ' ']))) {
        return Err(invalid("ambiguous SFTP realpath"));
    }
    Ok(path)
}

fn parse_hash(reply: &[u8], windows: bool) -> io::Result<String> {
    let line = reply.strip_suffix(b"\r\n").or_else(|| reply.strip_suffix(b"\n"));
    let digest = line.and_then(|line| if windows { Some(line) } else { line.strip_suffix(b"  -") });
    let Some(digest) = digest.filter(|bytes| bytes.len() == 64 && bytes.iter().all(u8::is_ascii_hexdigit)) else {
        return Err(invalid("invalid or ambiguous remote SHA-256 response"));
    };
    Ok(std::str::from_utf8(digest).unwrap().to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_literal_names_but_rejects_ambiguous_shell_paths() {
        let unix = "/work/한 글/'\";$(false) `x` \\ \n";
        assert_eq!(native_path(unix, false).unwrap(), unix);
        let windows = "D:/한 글/'& %PATH% $x/[literal]";
        assert_eq!(native_path(&format!("/{windows}"), true).unwrap(), windows);
        for path in ["a/b", "~/file", "//server/share", "/a/../b", "/a/./b", "/a\0b"] {
            assert!(native_path(path, false).is_err());
        }
        for path in ["/Windows/foo", "C:relative", "//server/share", "/C:/a:stream", "D:/a./file", "C:/..\\bad", "C:/a\nb", "C:/a\rb"] {
            assert!(native_path(path, true).is_err());
        }
    }

    #[test]
    fn only_auto_allows_announced_fallback_for_unavailable_hashing() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        let warned = Arc::new(AtomicBool::new(false));
        let observer = Arc::clone(&warned);
        let job = crate::Job::default().with_observer(move |event| {
            if let Event::Warning { message } = event {
                assert!(message.contains("SFTP"));
                observer.store(true, Ordering::Relaxed);
            }
        });
        for failure in [Ok("0".repeat(64)), Err(invalid("bad reply")), Err(io::ErrorKind::TimedOut.into())] {
            assert!(select_method(RemoteHash::Auto, failure, &job).is_err());
        }
        let unavailable = || Err(io::Error::from(io::ErrorKind::Unsupported));
        assert!(select_method(RemoteHash::Required, unavailable(), &job).is_err());
        assert!(!warned.load(Ordering::Relaxed));
        assert!(matches!(select_method(RemoteHash::Auto, unavailable(), &job), Ok(Method::Sftp)));
        assert!(warned.load(Ordering::Relaxed));
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn native_unix_hash_treats_quotes_substitutions_and_newlines_as_filename_data() {
        use std::process::{Command, Stdio};
        let path = std::env::temp_dir().join(format!("handrel-hash-{}-한 글-'\"-$(false)-`false`-\\\n", std::process::id()));
        let bytes = b"test\r\nbinary\0payload";
        std::fs::File::create_new(&path).unwrap().write_all(bytes).unwrap();
        let mut child = Command::new("/bin/sh").args(["-c", UNIX])
            .stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
        child.stdin.take().unwrap().write_all(path.as_os_str().as_encoded_bytes()).unwrap();
        let result = child.wait_with_output().unwrap();
        std::fs::remove_file(path).unwrap();
        assert!(result.status.success());
        assert_eq!(parse_hash(&result.stdout, false).unwrap(),
            hash_reader(&mut bytes.as_slice(), &crate::Job::default()).unwrap());
    }

    #[test]
    fn digest_parser_rejects_truncation_extra_records_and_wrong_tool_output() {
        let unix = format!("{EMPTY_SHA256}  -\n");
        let windows = format!("{}\r\n", EMPTY_SHA256.to_ascii_uppercase());
        assert_eq!(parse_hash(unix.as_bytes(), false).unwrap(), EMPTY_SHA256);
        assert_eq!(parse_hash(windows.as_bytes(), true).unwrap(), EMPTY_SHA256);
        assert!(parse_hash(unix.as_bytes(), true).is_err());
        assert!(parse_hash(windows.as_bytes(), false).is_err());
        for line in [unix.repeat(2), format!("banner\n{unix}"), unix.replace('-', "file"), unix[1..].to_string(), unix.replace('a', "z")] {
            assert!(parse_hash(line.as_bytes(), false).is_err());
        }
    }
}
