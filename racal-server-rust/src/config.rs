//! Runtime configuration.
//!
//! Precedence: built-in defaults, TOML file, environment variables, CLI
//! arguments. Master keys are only read from external configuration.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;

use crate::error::{Error, Result};
use crate::keys::{KeyStore, MASTER_KEY_TYPES};
use crate::logging::LogLevel;
use crate::protocol::MAX_FRAME_PAYLOAD;
use crate::snowflake;

pub const DEFAULT_LISTEN: &str = "0.0.0.0:10081";
pub const DEFAULT_TIMEOUT_SECONDS: u64 = 60;
pub const DEFAULT_HEAD_LENGTH: usize = 0;
pub const MAX_HEAD_LENGTH: usize = MAX_FRAME_PAYLOAD - 4;
pub const DEFAULT_MAX_CONNECTIONS: usize = 4096;
pub const DEFAULT_BACKLOG: i32 = 1024;

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub listen: SocketAddr,
    pub timeout: Duration,
    pub head_length: usize,
    pub max_connections: usize,
    pub backlog: i32,
    pub worker_id: u16,
}

impl ServerConfig {
    pub(crate) fn validate_admission(&self) -> Result<()> {
        if self.max_connections == 0 {
            return Err(Error::config("max connections must be positive"));
        }
        if self.backlog <= 0 {
            return Err(Error::config("backlog must be positive"));
        }
        Ok(())
    }
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: DEFAULT_LISTEN
                .parse()
                .expect("default listen address is valid"),
            timeout: Duration::from_secs(DEFAULT_TIMEOUT_SECONDS),
            head_length: DEFAULT_HEAD_LENGTH,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            backlog: DEFAULT_BACKLOG,
            worker_id: snowflake::DEFAULT_WORKER_ID,
        }
    }
}

#[derive(Debug, Clone)]
pub struct LoggingConfig {
    pub level: LogLevel,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: LogLevel::Info,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    pub server: ServerConfig,
    pub logging: LoggingConfig,
    pub keys: KeyStore,
}

#[derive(Debug)]
pub enum Action {
    Run(Config),
    Help,
    Version,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileConfig {
    #[serde(default)]
    server: FileServer,
    #[serde(default)]
    logging: FileLogging,
    #[serde(default)]
    master_keys: BTreeMap<String, String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileServer {
    listen: Option<String>,
    timeout_seconds: Option<u64>,
    head_length: Option<usize>,
    max_connections: Option<usize>,
    backlog: Option<i32>,
    worker_id: Option<u16>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileLogging {
    level: Option<String>,
}

#[derive(Debug, Default)]
struct Cli {
    config: Option<PathBuf>,
    listen: Option<String>,
    timeout_seconds: Option<u64>,
    head_length: Option<usize>,
    max_connections: Option<usize>,
    backlog: Option<i32>,
    worker_id: Option<u16>,
    log_level: Option<String>,
}

/// Parse CLI arguments and build the effective configuration.
pub fn load(args: &[String]) -> Result<Action> {
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        return Ok(Action::Help);
    }
    if args.iter().any(|arg| arg == "--version" || arg == "-V") {
        return Ok(Action::Version);
    }

    let cli = parse_cli(args)?;
    let path = cli
        .config
        .clone()
        .or_else(|| env::var_os("HSM_CONFIG").map(PathBuf::from));
    let file = match path {
        Some(path) => Some(load_file(&path)?),
        None => None,
    };

    let mut config = Config {
        server: ServerConfig::default(),
        logging: LoggingConfig::default(),
        keys: KeyStore::new(),
    };

    if let Some(file) = &file {
        apply_file(&mut config, file)?;
    }
    apply_env(&mut config)?;
    apply_cli(&mut config, &cli)?;

    if config.keys.is_empty() {
        return Err(Error::config(
            "no master keys configured; use a config file or HSM_MASTER_KEY_* variables",
        ));
    }
    config.keys.ensure_complete()?;
    config.server.validate_admission()?;
    Ok(Action::Run(config))
}

fn parse_cli(args: &[String]) -> Result<Cli> {
    let mut cli = Cli::default();
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        let (name, inline_value) = match arg.split_once('=') {
            Some((name, value)) => (name, Some(value.to_owned())),
            None => (arg.as_str(), None),
        };
        match name {
            "--config" => {
                cli.config = Some(PathBuf::from(take_value(args, &mut index, inline_value)?));
            }
            "--listen" => cli.listen = Some(take_value(args, &mut index, inline_value)?),
            "--timeout" => {
                cli.timeout_seconds = Some(parse_u64(
                    &take_value(args, &mut index, inline_value)?,
                    "--timeout",
                )?);
            }
            "--head-length" => {
                cli.head_length = Some(parse_usize(
                    &take_value(args, &mut index, inline_value)?,
                    "--head-length",
                )?);
            }
            "--max-connections" => {
                cli.max_connections = Some(parse_usize(
                    &take_value(args, &mut index, inline_value)?,
                    "--max-connections",
                )?);
            }
            "--backlog" => {
                cli.backlog = Some(parse_backlog(&take_value(args, &mut index, inline_value)?)?);
            }
            "--worker-id" => {
                cli.worker_id = Some(parse_worker_id_str(
                    &take_value(args, &mut index, inline_value)?,
                    "--worker-id",
                )?);
            }
            "--log-level" => {
                cli.log_level = Some(take_value(args, &mut index, inline_value)?);
            }
            other => {
                return Err(Error::config(format!(
                    "unknown command line argument {other:?}"
                )))
            }
        }
        index += 1;
    }
    Ok(cli)
}

fn take_value(args: &[String], index: &mut usize, inline: Option<String>) -> Result<String> {
    if let Some(value) = inline {
        return Ok(value);
    }
    *index += 1;
    args.get(*index)
        .cloned()
        .ok_or_else(|| Error::config("command line option is missing its value"))
}

fn parse_u64(value: &str, option: &str) -> Result<u64> {
    value
        .parse()
        .map_err(|_| Error::config(format!("{option} requires an unsigned integer")))
}

fn parse_usize(value: &str, option: &str) -> Result<usize> {
    value
        .parse()
        .map_err(|_| Error::config(format!("{option} requires an unsigned integer")))
}

fn load_file(path: &Path) -> Result<FileConfig> {
    let text = fs::read_to_string(path).map_err(|error| {
        Error::config(format!(
            "cannot read config file {}: {error}",
            path.display()
        ))
    })?;
    parse_toml(&text)
}

fn parse_toml(text: &str) -> Result<FileConfig> {
    let file: FileConfig = toml::from_str(text).map_err(|error| {
        Error::config(match error.span() {
            Some(span) => {
                let before = text.get(..span.start).unwrap_or("");
                let line = before.bytes().filter(|byte| *byte == b'\n').count() + 1;
                let column = before
                    .rsplit_once('\n')
                    .map_or(before.chars().count() + 1, |(_, tail)| {
                        tail.chars().count() + 1
                    });
                format!("invalid config file at line {line} column {column}")
            }
            None => "invalid config file (syntax or type mismatch)".to_owned(),
        })
    })?;
    Ok(file)
}

fn apply_file(config: &mut Config, file: &FileConfig) -> Result<()> {
    if let Some(listen) = &file.server.listen {
        config.server.listen = parse_listen(listen)?;
    }
    if let Some(seconds) = file.server.timeout_seconds {
        config.server.timeout = parse_timeout(seconds)?;
    }
    if let Some(head_length) = file.server.head_length {
        config.server.head_length = parse_head_length(head_length)?;
    }
    if let Some(backlog) = file.server.backlog {
        config.server.backlog = backlog;
    }
    if let Some(limit) = file.server.max_connections {
        config.server.max_connections = limit;
    }
    if let Some(worker_id) = file.server.worker_id {
        config.server.worker_id = validate_worker_id(worker_id)?;
    }
    if let Some(level) = &file.logging.level {
        config.logging.level = LogLevel::parse(level)?;
    }
    for (code, value) in &file.master_keys {
        config.keys.insert_hex(code, value)?;
    }
    Ok(())
}

fn apply_env(config: &mut Config) -> Result<()> {
    if let Some(value) = env::var_os("HSM_LISTEN") {
        config.server.listen = parse_listen(&value.to_string_lossy())?;
    }
    if let Some(value) = env::var_os("HSM_TIMEOUT_SECONDS") {
        config.server.timeout =
            parse_timeout(parse_u64(&value.to_string_lossy(), "HSM_TIMEOUT_SECONDS")?)?;
    }
    if let Some(value) = env::var_os("HSM_HEAD_LENGTH") {
        config.server.head_length =
            parse_head_length(parse_usize(&value.to_string_lossy(), "HSM_HEAD_LENGTH")?)?;
    }

    if let Some(value) = env::var_os("HSM_MAX_CONNECTIONS") {
        config.server.max_connections =
            parse_usize(&value.to_string_lossy(), "HSM_MAX_CONNECTIONS")?;
    }
    if let Some(value) = env::var_os("HSM_BACKLOG") {
        config.server.backlog = parse_backlog(&value.to_string_lossy())?;
    }
    if let Some(value) = env::var_os("HSM_WORKER_ID") {
        config.server.worker_id = parse_worker_id_str(&value.to_string_lossy(), "HSM_WORKER_ID")?;
    }
    if let Some(value) = env::var_os("HSM_LOG_LEVEL") {
        config.logging.level = LogLevel::parse(&value.to_string_lossy())?;
    }

    for code in MASTER_KEY_TYPES {
        let name = format!("HSM_MASTER_KEY_{code}");
        if let Ok(value) = env::var(&name) {
            config.keys.insert_hex(code, &value)?;
        }
    }
    Ok(())
}

fn apply_cli(config: &mut Config, cli: &Cli) -> Result<()> {
    if let Some(listen) = &cli.listen {
        config.server.listen = parse_listen(listen)?;
    }
    if let Some(seconds) = cli.timeout_seconds {
        config.server.timeout = parse_timeout(seconds)?;
    }
    if let Some(head_length) = cli.head_length {
        config.server.head_length = parse_head_length(head_length)?;
    }
    if let Some(limit) = cli.max_connections {
        config.server.max_connections = limit;
    }
    if let Some(backlog) = cli.backlog {
        config.server.backlog = backlog;
    }
    if let Some(worker_id) = cli.worker_id {
        config.server.worker_id = validate_worker_id(worker_id)?;
    }
    if let Some(level) = &cli.log_level {
        config.logging.level = LogLevel::parse(level)?;
    }
    Ok(())
}

fn validate_worker_id(value: u16) -> Result<u16> {
    if value > snowflake::MAX_WORKER_ID {
        return Err(Error::config(format!(
            "server.worker_id must be between 0 and {}",
            snowflake::MAX_WORKER_ID
        )));
    }
    Ok(value)
}

fn parse_worker_id_str(value: &str, option: &str) -> Result<u16> {
    let parsed: u16 = value.trim().parse().map_err(|_| {
        Error::config(format!(
            "{option} must be between 0 and {}",
            snowflake::MAX_WORKER_ID
        ))
    })?;
    validate_worker_id(parsed)
}

fn parse_backlog(value: &str) -> Result<i32> {
    value
        .parse()
        .map_err(|_| Error::config("backlog requires an integer"))
}

fn parse_listen(value: &str) -> Result<SocketAddr> {
    value
        .parse()
        .map_err(|_| Error::config("listen address must be IP:PORT, for example 0.0.0.0:10081"))
}

fn parse_timeout(seconds: u64) -> Result<Duration> {
    if seconds == 0 {
        return Err(Error::config("timeout must be greater than zero"));
    }
    Ok(Duration::from_secs(seconds))
}

fn parse_head_length(value: usize) -> Result<usize> {
    if value > MAX_HEAD_LENGTH {
        return Err(Error::config(format!(
            "head length must not exceed {MAX_HEAD_LENGTH} bytes"
        )));
    }
    Ok(value)
}

/// Load master keys from a simple `code=hex` file.
pub fn load_key_file(path: &Path) -> Result<KeyStore> {
    let text = fs::read_to_string(path)
        .map_err(|error| Error::config(format!("cannot read key file: {error}")))?;
    let mut store = KeyStore::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (code, value) = line
            .split_once('=')
            .ok_or_else(|| Error::config("key file lines must use code=hex"))?;
        store.insert_hex(code.trim(), value.trim())?;
    }
    store.ensure_complete()?;
    Ok(store)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::MASTER_KEY_LEN;

    fn synthetic_toml() -> String {
        let mut text = String::from(
            "[server]\nlisten = \"127.0.0.1:19081\"\ntimeout_seconds = 5\nhead_length = 2\n\n[master_keys]\n",
        );
        for (index, code) in MASTER_KEY_TYPES.iter().enumerate() {
            let value: String = (0..MASTER_KEY_LEN)
                .map(|offset| format!("{:02x}", index * 16 + offset))
                .collect();
            text.push_str(&format!("\"{code}\" = \"{value}\"\n"));
        }
        text
    }

    #[test]
    fn parses_and_validates_toml() {
        let file = parse_toml(&synthetic_toml()).unwrap();
        let mut config = Config {
            server: ServerConfig::default(),
            logging: LoggingConfig::default(),
            keys: KeyStore::new(),
        };
        apply_file(&mut config, &file).unwrap();
        assert_eq!(config.server.listen.port(), 19081);
        assert_eq!(config.server.timeout, Duration::from_secs(5));
        assert_eq!(config.server.head_length, 2);
        assert_eq!(config.server.worker_id, 2);
        assert_eq!(config.logging.level, LogLevel::Info);
        assert!(config.keys.ensure_complete().is_ok());
    }

    #[test]
    fn rejects_unknown_fields_and_bad_values() {
        assert!(parse_toml("[server]\nunknown = 1\n").is_err());
        assert!(parse_timeout(0).is_err());
        assert!(parse_head_length(MAX_HEAD_LENGTH + 1).is_err());
        assert!(parse_listen("localhost").is_err());

        // Parse diagnostics must not echo likely key material.
        let error = parse_toml("[master_keys]\n\"000\" = \"deadbeef\n").unwrap_err();
        assert!(!error.to_string().contains("deadbeef"));
    }

    #[test]
    fn cli_overrides_file_values() {
        let cli = parse_cli(&[
            "--listen=127.0.0.1:20000".to_owned(),
            "--timeout".to_owned(),
            "9".to_owned(),
            "--head-length".to_owned(),
            "4".to_owned(),
        ])
        .unwrap();
        let mut config = Config {
            server: ServerConfig::default(),
            logging: LoggingConfig::default(),
            keys: KeyStore::new(),
        };
        apply_cli(&mut config, &cli).unwrap();
        assert_eq!(config.server.listen.port(), 20000);
        assert_eq!(config.server.timeout, Duration::from_secs(9));
        assert_eq!(config.server.head_length, 4);
    }

    #[test]
    fn key_file_round_trip() {
        let path = env::temp_dir().join(format!(
            "racal-server-rust-keys-{}-{}.conf",
            std::process::id(),
            std::thread::current().name().unwrap_or("test")
        ));
        let mut text = String::new();
        for (index, code) in MASTER_KEY_TYPES.iter().enumerate() {
            let value: String = (0..MASTER_KEY_LEN)
                .map(|offset| format!("{:02x}", index * 16 + offset))
                .collect();
            text.push_str(&format!("{code}={value}\n"));
        }
        fs::write(&path, text).unwrap();
        let store = load_key_file(&path).unwrap();
        fs::remove_file(&path).unwrap();
        assert!(store.ensure_complete().is_ok());
    }

    #[test]
    fn worker_id_and_logging_toml_and_cli_override_defaults() {
        let mut toml_text = synthetic_toml();
        toml_text.push_str("\n[logging]\nlevel = \"warn\"\n");
        let toml_text = toml_text.replace("head_length = 2\n", "head_length = 2\nworker_id = 7\n");
        let file = parse_toml(&toml_text).unwrap();
        let mut config = Config {
            server: ServerConfig::default(),
            logging: LoggingConfig::default(),
            keys: KeyStore::new(),
        };
        apply_file(&mut config, &file).unwrap();
        assert_eq!(config.logging.level, LogLevel::Warn);
        assert_eq!(config.server.worker_id, 7);

        let cli = parse_cli(&[
            "--log-level=debug".to_owned(),
            "--worker-id".to_owned(),
            "9".to_owned(),
        ])
        .unwrap();
        apply_cli(&mut config, &cli).unwrap();
        assert_eq!(config.logging.level, LogLevel::Debug);
        assert_eq!(config.server.worker_id, 9);

        assert!(parse_cli(&["--worker-id=1024".to_owned()]).is_err());
        let bad_level = parse_toml("[logging]\nlevel = \"verbose\"\n").unwrap();
        assert!(apply_file(&mut config, &bad_level).is_err());
        assert!(parse_toml("[logging]\nworker_id = 7\n").is_err());
    }
}
