use log::LevelFilter;
use log4rs::append::console::{ConsoleAppender, Target};
use log4rs::append::file::FileAppender;
use log4rs::config::{Appender, Config, Root};
use log4rs::encode::pattern::PatternEncoder;
use log4rs::filter::threshold::ThresholdFilter;
use std::path::PathBuf;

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
