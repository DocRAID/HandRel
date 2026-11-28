use log::LevelFilter;
use log4rs::append::console::{ConsoleAppender, Target};
use log4rs::append::file::FileAppender;
use log4rs::config::{Appender, Config, Root};
use log4rs::encode::pattern::PatternEncoder;
use log4rs::filter::threshold::ThresholdFilter;
use std::path::PathBuf;

pub fn diagnostic(error: &std::io::Error) -> String {
    use std::error::Error;
    use std::fmt::Write;
    let mut message = format!("{error} [fileDRust={} platform={}/{} kind={:?} os_error={:?}]",
        env!("CARGO_PKG_VERSION"), std::env::consts::OS, std::env::consts::ARCH, error.kind(), error.raw_os_error());
    let mut cause = error.source();
    while let Some(error) = cause {
        let _ = write!(message, "; caused by: {error}");
        cause = error.source();
    }
    message
}

pub fn log_init(path_buf: PathBuf) -> std::io::Result<log4rs::Handle> {
    let file_appender = FileAppender::builder()
        .encoder(Box::new(PatternEncoder::new(
            "{d(%Y-%m-%d %H:%M:%S)} [{l}] [{I}]: {m}{n}",
        )))
        .build(path_buf)
        .map_err(std::io::Error::other)?;

    let stderr = ConsoleAppender::builder()
        .target(Target::Stderr)
        .encoder(Box::new(PatternEncoder::new("[{l}]:{m}{n}")))
        .build();

    let file_appender = Appender::builder().build("file", Box::new(file_appender));

    let console_appender = Appender::builder()
        .filter(Box::new(ThresholdFilter::new(LevelFilter::Info)))
        .build("console", Box::new(stderr));

    let config = Config::builder()
        .appender(file_appender)
        .appender(console_appender)
        .build(
            Root::builder()
                .appender("file")
                .appender("console")
                .build(LevelFilter::Trace),
        )
        .map_err(std::io::Error::other)?;

    log4rs::init_config(config).map_err(std::io::Error::other)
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
