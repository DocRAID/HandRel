
pub fn diagnostic(error: &std::io::Error) -> String {
    use std::error::Error;
    use std::fmt::Write;
    let mut message = format!("{error} [HandRel={} platform={}/{} kind={:?} os_error={:?}]",
        env!("CARGO_PKG_VERSION"), std::env::consts::OS, std::env::consts::ARCH, error.kind(), error.raw_os_error());
    let mut cause = error.source();
    while let Some(error) = cause {
        let _ = write!(message, "; caused by: {error}");
        cause = error.source();
    }
    message
}


#[cfg(test)]
mod tests {
    use super::*;
    #[derive(Debug)]
    struct PublishFailure(std::io::Error);
    impl std::fmt::Display for PublishFailure {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("cannot publish session state") }
    }
    impl std::error::Error for PublishFailure {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> { Some(&self.0) }
    }
    #[test]
    fn reports_the_native_cause_hidden_by_a_context_error() {
        let native = std::io::Error::from_raw_os_error(13); let cause = native.to_string();
        let error = std::io::Error::other(PublishFailure(native)); let report = diagnostic(&error);
        assert!(report.contains("cannot publish session state")); assert!(report.contains(&cause));
        assert!(report.contains(&format!("platform={}/{}", std::env::consts::OS, std::env::consts::ARCH)));
        assert!(report.contains("kind=Other"));
    }
}
