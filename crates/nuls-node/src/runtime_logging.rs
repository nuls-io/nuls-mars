use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use log::{LevelFilter, Log, Metadata, Record};
use serde::Deserialize;

const DEFAULT_LOG_MAX_BYTES: u64 = 50 * 1024 * 1024;
const DEFAULT_LOG_RETENTION_FILES: u16 = 5;
const MAX_LOG_RETENTION_FILES: u16 = 100;
const MIN_LOG_MAX_BYTES: u64 = 1024;

#[derive(Debug, Clone, Deserialize)]
pub struct RuntimeLogConfig {
    #[serde(default = "default_log_enabled")]
    pub enabled: bool,
    #[serde(default = "default_log_file")]
    pub file: String,
    #[serde(default = "default_log_level")]
    pub level: String,
    #[serde(default = "default_log_max_bytes")]
    pub max_bytes: u64,
    #[serde(default = "default_log_retention_files")]
    pub retention_files: u16,
    #[serde(default)]
    pub stdout: bool,
    #[serde(default)]
    pub json: bool,
}

impl Default for RuntimeLogConfig {
    fn default() -> Self {
        Self {
            enabled: default_log_enabled(),
            file: default_log_file(),
            level: default_log_level(),
            max_bytes: default_log_max_bytes(),
            retention_files: default_log_retention_files(),
            stdout: false,
            json: false,
        }
    }
}

impl RuntimeLogConfig {
    pub fn validate(&self) -> Result<(), String> {
        parse_level_filter(&self.level).map_err(|_| {
            format!(
                "observability.log.level must be one of off, error, warn, info, debug, trace; got {}",
                self.level
            )
        })?;
        if !self.enabled {
            return Ok(());
        }
        if self.file.trim().is_empty() {
            return Err(
                "observability.log.file must not be empty when logging is enabled".to_owned(),
            );
        }
        if self.max_bytes < MIN_LOG_MAX_BYTES {
            return Err(format!(
                "observability.log.max_bytes must be at least {MIN_LOG_MAX_BYTES}"
            ));
        }
        if self.retention_files > MAX_LOG_RETENTION_FILES {
            return Err(format!(
                "observability.log.retention_files must be at most {MAX_LOG_RETENTION_FILES}"
            ));
        }
        Ok(())
    }

    fn level_filter(&self) -> LevelFilter {
        parse_level_filter(&self.level).unwrap_or(LevelFilter::Info)
    }
}

pub fn init_runtime_logging(config: &RuntimeLogConfig) -> Result<bool, String> {
    config.validate()?;
    if !config.enabled {
        return Ok(false);
    }

    let logger = FileLogger::new(config)
        .map_err(|error| format!("open runtime log file {} failed: {error}", config.file))?;
    let level = logger.level;
    match log::set_boxed_logger(Box::new(logger)) {
        Ok(()) => {
            log::set_max_level(level);
            log::info!(
                target: "nuls-node",
                "runtime logging initialized file={} level={} max_bytes={} retention_files={} stdout={} json={}",
                config.file,
                config.level,
                config.max_bytes,
                config.retention_files,
                config.stdout,
                config.json,
            );
            Ok(true)
        }
        Err(_) => Ok(false),
    }
}

struct FileLogger {
    path: PathBuf,
    max_bytes: u64,
    retention_files: u16,
    stdout: bool,
    json: bool,
    level: LevelFilter,
    state: Mutex<LogFileState>,
}

struct LogFileState {
    file: Option<File>,
    bytes: u64,
}

impl FileLogger {
    fn new(config: &RuntimeLogConfig) -> io::Result<Self> {
        let path = PathBuf::from(&config.file);
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            fs::create_dir_all(parent)?;
        }
        let file = open_log_file(&path)?;
        let bytes = file.metadata()?.len();
        Ok(Self {
            path,
            max_bytes: config.max_bytes,
            retention_files: config.retention_files,
            stdout: config.stdout,
            json: config.json,
            level: config.level_filter(),
            state: Mutex::new(LogFileState {
                file: Some(file),
                bytes,
            }),
        })
    }

    fn write_record(&self, record: &Record<'_>) -> io::Result<()> {
        let line = format_record(record, self.json);
        let line_bytes = line.as_bytes();
        let mut state = self
            .state
            .lock()
            .map_err(|_| io::Error::other("runtime log file lock poisoned"))?;
        if let Some(file) = state.file.as_ref() {
            if let Ok(bytes) = file.metadata().map(|metadata| metadata.len()) {
                state.bytes = bytes;
            }
        }

        if state.bytes > 0 && state.bytes.saturating_add(line_bytes.len() as u64) > self.max_bytes {
            rotate_log_file(&self.path, &mut state, self.retention_files)?;
        }
        if let Some(file) = state.file.as_mut() {
            file.write_all(line_bytes)?;
            file.flush()?;
            state.bytes = state.bytes.saturating_add(line_bytes.len() as u64);
        }
        drop(state);

        if self.stdout {
            let mut stdout = io::stdout().lock();
            stdout.write_all(line_bytes)?;
            stdout.flush()?;
        }
        Ok(())
    }
}

impl Log for FileLogger {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.level() <= self.level
    }

    fn log(&self, record: &Record<'_>) {
        if !self.enabled(record.metadata()) {
            return;
        }
        if let Err(error) = self.write_record(record) {
            eprintln!("nuls runtime log write failed: {error}");
        }
    }

    fn flush(&self) {
        if let Ok(mut state) = self.state.lock() {
            if let Some(file) = state.file.as_mut() {
                let _ = file.flush();
            }
        }
    }
}

fn open_log_file(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new().create(true).append(true).open(path)?;
    set_owner_only_permissions(path);
    Ok(file)
}

fn truncate_log_file(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)?;
    set_owner_only_permissions(path);
    Ok(file)
}

fn rotate_log_file(path: &Path, state: &mut LogFileState, retention_files: u16) -> io::Result<()> {
    state.file.take();
    if retention_files == 0 {
        state.file = Some(truncate_log_file(path)?);
        state.bytes = 0;
        return Ok(());
    }

    for index in (1..=retention_files).rev() {
        let source = rotated_log_path(path, index);
        if index == retention_files {
            let _ = fs::remove_file(&source);
        } else {
            let destination = rotated_log_path(path, index + 1);
            rename_if_exists(&source, &destination)?;
        }
    }
    let first_archive = rotated_log_path(path, 1);
    rename_if_exists(path, &first_archive)?;
    state.file = Some(open_log_file(path)?);
    state.bytes = 0;
    Ok(())
}

fn rename_if_exists(source: &Path, destination: &Path) -> io::Result<()> {
    match fs::rename(source, destination) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn rotated_log_path(path: &Path, index: u16) -> PathBuf {
    PathBuf::from(format!("{}.{}", path.display(), index))
}

fn format_record(record: &Record<'_>, json: bool) -> String {
    let timestamp_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let message = format!("{}", record.args());
    if json {
        format!(
            "{{\"ts_unix_ms\":{timestamp_ms},\"level\":\"{}\",\"target\":\"{}\",\"message\":\"{}\"}}\n",
            record.level(),
            escape_json(record.target()),
            escape_json(&message),
        )
    } else {
        format!(
            "ts_unix_ms={timestamp_ms} level={} target={} message={}\n",
            record.level(),
            record.target(),
            message.replace('\n', "\\n"),
        )
    }
}

fn escape_json(value: &str) -> String {
    value
        .chars()
        .flat_map(|character| match character {
            '"' => "\\\"".chars().collect::<Vec<_>>(),
            '\\' => "\\\\".chars().collect::<Vec<_>>(),
            '\n' => "\\n".chars().collect::<Vec<_>>(),
            '\r' => "\\r".chars().collect::<Vec<_>>(),
            '\t' => "\\t".chars().collect::<Vec<_>>(),
            character if character.is_control() => format!("\\u{:04x}", character as u32)
                .chars()
                .collect::<Vec<_>>(),
            character => vec![character],
        })
        .collect()
}

fn parse_level_filter(value: &str) -> Result<LevelFilter, ()> {
    match value.trim().to_ascii_lowercase().as_str() {
        "off" => Ok(LevelFilter::Off),
        "error" => Ok(LevelFilter::Error),
        "warn" | "warning" => Ok(LevelFilter::Warn),
        "info" => Ok(LevelFilter::Info),
        "debug" => Ok(LevelFilter::Debug),
        "trace" => Ok(LevelFilter::Trace),
        _ => Err(()),
    }
}

#[cfg(unix)]
fn set_owner_only_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
fn set_owner_only_permissions(_path: &Path) {}

fn default_log_enabled() -> bool {
    true
}

fn default_log_file() -> String {
    "./logs/network.log".to_owned()
}

fn default_log_level() -> String {
    "info".to_owned()
}

fn default_log_max_bytes() -> u64 {
    DEFAULT_LOG_MAX_BYTES
}

fn default_log_retention_files() -> u16 {
    DEFAULT_LOG_RETENTION_FILES
}

#[cfg(test)]
mod tests {
    use super::*;
    use log::Level;

    #[test]
    fn default_log_config_is_enabled_and_bounded() {
        let config = RuntimeLogConfig::default();
        config.validate().unwrap();
        assert!(config.enabled);
        assert_eq!(config.level, "info");
        assert_eq!(config.retention_files, DEFAULT_LOG_RETENTION_FILES);
    }

    #[test]
    fn record_format_escapes_json_fields() {
        let metadata = Metadata::builder()
            .level(Level::Warn)
            .target("nuls-network")
            .build();
        let record = Record::builder()
            .metadata(metadata)
            .args(format_args!("peer said \"no\"\n"))
            .build();
        let line = format_record(&record, true);
        assert!(line.contains("\\\"no\\\""));
        assert!(line.contains("\\n"));
    }

    #[test]
    fn file_logger_rotates_old_runtime_logs() {
        let root = std::env::temp_dir().join(format!(
            "nuls-runtime-log-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        let path = root.join("network.log");
        let config = RuntimeLogConfig {
            enabled: true,
            file: path.display().to_string(),
            level: "info".to_owned(),
            max_bytes: 1024,
            retention_files: 1,
            stdout: false,
            json: false,
        };
        let logger = FileLogger::new(&config).unwrap();
        let metadata = Metadata::builder()
            .level(Level::Info)
            .target("nuls-network")
            .build();
        for _ in 0..32 {
            let message = "x".repeat(128);
            let args = format_args!("{message}");
            let record = Record::builder()
                .metadata(metadata.clone())
                .args(args)
                .build();
            logger.write_record(&record).unwrap();
        }
        assert!(path.exists());
        assert!(rotated_log_path(&path, 1).exists());
        drop(logger);
        fs::remove_dir_all(root).unwrap();
    }
}
