// Configuration loading (TOML + environment + CLI) with validation.
//
// Defaults: heartbeat interval=5s, timeout=15s; discovery broadcast interval=30s.
// NOTE: Study Syncthing lib/config/config.go for config struct patterns.

use clap::Parser;
use serde::Deserialize;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const MAX_CONFIG_BYTES: u64 = 64 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("config io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("config parse error: {0}")]
    Parse(String),
    #[error("invalid setting `{0}`: {1}")]
    Invalid(&'static str, &'static str),
}

#[derive(Debug, Deserialize, Default, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub heartbeat: HeartbeatConfig,
    pub discovery: DiscoveryConfig,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct HeartbeatConfig {
    pub interval_secs: u64,
    pub timeout_secs: u64,
}

impl Default for HeartbeatConfig {
    fn default() -> Self {
        Self {
            interval_secs: 5,
            timeout_secs: 15,
        }
    }
}

#[derive(Debug, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct DiscoveryConfig {
    pub port: u16,
    pub broadcast_interval_secs: u64,
}

impl Default for DiscoveryConfig {
    fn default() -> Self {
        Self {
            port: crate::discovery::DEFAULT_PORT,
            broadcast_interval_secs: 30,
        }
    }
}

#[derive(Parser, Debug)]
#[command(name = "grid", about = "Personal Grid")]
pub struct CliArgs {
    /// Path to config file (default: per-user Grid config directory)
    #[arg(short, long, env = "GRID_CONFIG")]
    pub config: Option<PathBuf>,

    /// Heartbeat interval in seconds
    #[arg(long, env = "GRID_HEARTBEAT_INTERVAL")]
    pub heartbeat_interval: Option<u64>,

    /// Heartbeat timeout in seconds
    #[arg(long, env = "GRID_HEARTBEAT_TIMEOUT")]
    pub heartbeat_timeout: Option<u64>,

    /// Discovery UDP port
    #[arg(long, env = "GRID_DISCOVERY_PORT")]
    pub discovery_port: Option<u16>,

    /// Discovery broadcast interval in seconds
    #[arg(long, env = "GRID_DISCOVERY_BROADCAST_INTERVAL")]
    pub broadcast_interval: Option<u64>,
}

impl Config {
    pub fn load() -> Result<Self, ConfigError> {
        let args = CliArgs::try_parse().map_err(|e| ConfigError::Parse(e.to_string()))?;
        Self::load_with(&args)
    }

    pub fn load_with(args: &CliArgs) -> Result<Self, ConfigError> {
        let explicit_path = args.config.is_some();
        let path = args.config.clone().or_else(default_config_path);
        let mut cfg = match path.as_deref() {
            Some(path) if path.try_exists()? => Self::from_file(path)?,
            Some(_) if explicit_path => {
                return Err(ConfigError::Io(std::io::ErrorKind::NotFound.into()));
            }
            _ => Self::default(),
        };

        if let Some(value) = args.heartbeat_interval {
            cfg.heartbeat.interval_secs = value;
        }
        if let Some(value) = args.heartbeat_timeout {
            cfg.heartbeat.timeout_secs = value;
        }
        if let Some(value) = args.discovery_port {
            cfg.discovery.port = value;
        }
        if let Some(value) = args.broadcast_interval {
            cfg.discovery.broadcast_interval_secs = value;
        }

        cfg.validate()?;
        Ok(cfg)
    }

    pub fn from_file(path: &Path) -> Result<Self, ConfigError> {
        let file = std::fs::File::open(path)?;
        if file.metadata()?.len() > MAX_CONFIG_BYTES {
            return Err(ConfigError::Invalid("file", "too large"));
        }

        let mut contents = Vec::new();
        file.take(MAX_CONFIG_BYTES + 1).read_to_end(&mut contents)?;
        if contents.len() as u64 > MAX_CONFIG_BYTES {
            return Err(ConfigError::Invalid("file", "too large"));
        }
        let contents =
            std::str::from_utf8(&contents).map_err(|e| ConfigError::Parse(e.to_string()))?;
        let cfg: Config =
            toml::from_str(contents).map_err(|e| ConfigError::Parse(e.to_string()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        use ConfigError::Invalid as invalid;

        let heartbeat = &self.heartbeat;
        if !(1..=300).contains(&heartbeat.interval_secs) {
            return Err(invalid("heartbeat.interval_secs", "must be 1..=300"));
        }
        if heartbeat.timeout_secs <= heartbeat.interval_secs || heartbeat.timeout_secs > 3600 {
            return Err(invalid(
                "heartbeat.timeout_secs",
                "must exceed the interval and be <= 3600",
            ));
        }

        let discovery = &self.discovery;
        if discovery.port < 1024 {
            return Err(invalid("discovery.port", "must be >= 1024"));
        }
        if discovery.port == 21027 {
            return Err(invalid(
                "discovery.port",
                "21027 is Syncthing's discovery port",
            ));
        }
        if !(5..=3600).contains(&discovery.broadcast_interval_secs) {
            return Err(invalid(
                "discovery.broadcast_interval_secs",
                "must be 5..=3600",
            ));
        }

        Ok(())
    }

    pub fn heartbeat_interval(&self) -> Duration {
        Duration::from_secs(self.heartbeat.interval_secs)
    }

    pub fn heartbeat_timeout(&self) -> Duration {
        Duration::from_secs(self.heartbeat.timeout_secs)
    }
}

fn default_config_path() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("APPDATA") {
        return Some(PathBuf::from(path).join("grid").join("config.toml"));
    }
    if let Some(path) = std::env::var_os("XDG_CONFIG_HOME") {
        return Some(PathBuf::from(path).join("grid").join("config.toml"));
    }
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .map(|home| home.join(".config").join("grid").join("config.toml"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir() -> PathBuf {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("grid-config-test-{}-{nonce}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        dir
    }

    fn parse(contents: &str) -> Result<Config, ConfigError> {
        let cfg: Config =
            toml::from_str(contents).map_err(|e| ConfigError::Parse(e.to_string()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    #[test]
    fn defaults_are_valid_and_use_grid_discovery_port() {
        let cfg = Config::default();
        cfg.validate().unwrap();
        assert_eq!(cfg.discovery.port, crate::discovery::DEFAULT_PORT);
        assert_ne!(cfg.discovery.port, 21027);
    }

    #[test]
    fn unknown_keys_and_out_of_range_values_are_rejected() {
        assert!(parse("[heartbeat]\nintervl_secs = 10").is_err());
        assert!(parse("[unknown]\nvalue = 1").is_err());
        assert!(parse("[discovery]\nport = 21027").is_err());
        assert!(parse("[discovery]\nport = 80").is_err());
        assert!(parse("[heartbeat]\ninterval_secs = 10\ntimeout_secs = 5").is_err());
        assert!(parse("[heartbeat]\ninterval_secs = 5\ntimeout_secs = 15").is_ok());
    }

    #[test]
    fn command_line_overrides_are_validated() {
        let dir = temp_dir();
        let config_path = dir.join("config.toml");
        std::fs::write(&config_path, "").unwrap();
        let config_path = config_path.to_str().unwrap();
        let args =
            CliArgs::try_parse_from(["grid", "--discovery-port", "21027", "--config", config_path])
                .unwrap();
        assert!(Config::load_with(&args).is_err());

        let args =
            CliArgs::try_parse_from(["grid", "--heartbeat-interval", "7", "--config", config_path])
                .unwrap();
        assert_eq!(Config::load_with(&args).unwrap().heartbeat.interval_secs, 7);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn explicitly_requested_missing_config_is_an_error() {
        let dir = temp_dir();
        let path = dir.join("missing.toml");
        let args = CliArgs::try_parse_from(["grid", "--config", path.to_str().unwrap()]).unwrap();
        assert!(matches!(
            Config::load_with(&args),
            Err(ConfigError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound
        ));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn oversized_config_file_is_rejected() {
        let dir = temp_dir();
        let path = dir.join("config.toml");
        std::fs::write(&path, vec![b'#'; (MAX_CONFIG_BYTES + 1) as usize]).unwrap();
        assert!(matches!(
            Config::from_file(&path),
            Err(ConfigError::Invalid("file", "too large"))
        ));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
