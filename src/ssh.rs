use libssh2_sys as raw;
use ssh2::Session;
use std::ffi::{c_char, c_int};
use std::{io, ptr, slice};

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
    let unsupported = result == Some(raw::LIBSSH2_FX_OP_UNSUPPORTED)
        || status == Some(raw::LIBSSH2_FX_OP_UNSUPPORTED as _);
    io::Error::new(
        if unsupported { io::ErrorKind::Unsupported } else { io::ErrorKind::Other },
        format!(
            "{operation} failed (return {}, SSH {code}, SFTP {status:?}): {message}{}",
            result.unwrap_or(code),
            if unsupported { "; server must support posix-rename@openssh.com; no fallback was attempted" } else { "" },
        ),
    )
}

#[cfg(test)]
mod tests {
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
        assert!(error.to_string().contains("no fallback"));
    }
}
