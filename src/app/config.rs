// Configuration loading (toml + env + CLI) with validation.
//
// Security properties:
//   * unknown keys are an error (a typo in a security setting must not be
//     silently ignored);
//   * every numeric setting has hard bounds, so a config file (or env var) can
//     never turn pairing windows, token lifetimes or session caps into
//     unbounded values;
//   * the config file is looked up in the per-user Grid directory, never
//     implicitly in the current working directory (planting a config.toml in a
//     directory the user happens to run from must not change behaviour);
//   * the file is size-capped and holds NO secrets (keys live in
//     storage::secure_file-protected files).

use crate::pairing::manager::PairingConfig;
use clap::Parser;
use serde::Deserialize;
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
    pub security: SecurityConfig,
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
    /// UDP port for Grid local discovery. Deliberately not Syncthing's 21027.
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

#[derive(Debug, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct SecurityConfig {
    /// Override for the Grid data directory (identity, trust store, audit log).
    pub data_dir: Option<PathBuf>,
    /// How long an explicit "accept pairing requests" window stays open.
    pub pairing_window_secs: u64,
    pub token_ttl_secs: u64,
    pub session_ttl_secs: u64,
    pub max_pending_sessions: usize,
    pub cert_validity_days: u64,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            data_dir: None,
            pairing_window_secs: 120,
            token_ttl_secs: 300,
            session_ttl_secs: 120,
            max_pending_sessions: 4,
            cert_validity_days: 90,
        }
    }
}

#[derive(Parser, Debug)]
#[command(name = "grid", about = "Personal Grid")]
pub struct CliArgs {
    /// Path to config file (default: <grid config dir>/config.toml)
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
    /// Parse the process command line (exits on `--help`/usage errors, as is
    /// normal for a binary entry point). Libraries/tests use [`Config::load_with`].
    pub fn load() -> Result<Self, ConfigError> {
        let args = CliArgs::try_parse().map_err(|e| ConfigError::Parse(e.to_string()))?;
        Self::load_with(&args)
    }

    pub fn load_with(args: &CliArgs) -> Result<Self, ConfigError> {
        let path = args.config.clone().or_else(|| {
            crate::storage::files::GridPaths::default_for_user()
                .map(|p| p.config_dir.join("config.toml"))
        });
        let mut cfg = match path.as_deref() {
            Some(p) if p.exists() => Self::from_file(p)?,
            _ => Config::default(),
        };
        if let Some(v) = args.heartbeat_interval {
            cfg.heartbeat.interval_secs = v;
        }
        if let Some(v) = args.heartbeat_timeout {
            cfg.heartbeat.timeout_secs = v;
        }
        if let Some(v) = args.discovery_port {
            cfg.discovery.port = v;
        }
        if let Some(v) = args.broadcast_interval {
            cfg.discovery.broadcast_interval_secs = v;
        }
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn from_file(p: &Path) -> Result<Self, ConfigError> {
        if std::fs::metadata(p)?.len() > MAX_CONFIG_BYTES {
            return Err(ConfigError::Invalid("file", "too large"));
        }
        let s = std::fs::read_to_string(p)?;
        let cfg: Config = toml::from_str(&s).map_err(|e| ConfigError::Parse(e.to_string()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        use ConfigError::Invalid as I;
        let h = &self.heartbeat;
        if !(1..=300).contains(&h.interval_secs) {
            return Err(I("heartbeat.interval_secs", "must be 1..=300"));
        }
        if h.timeout_secs <= h.interval_secs || h.timeout_secs > 3600 {
            return Err(I(
                "heartbeat.timeout_secs",
                "must exceed the interval and be <= 3600",
            ));
        }
        let d = &self.discovery;
        if d.port < 1024 {
            return Err(I("discovery.port", "must be >= 1024"));
        }
        if d.port == 21027 {
            return Err(I("discovery.port", "21027 is Syncthing's discovery port"));
        }
        if !(5..=3600).contains(&d.broadcast_interval_secs) {
            return Err(I("discovery.broadcast_interval_secs", "must be 5..=3600"));
        }
        let s = &self.security;
        if !(1..=600).contains(&s.pairing_window_secs) {
            return Err(I("security.pairing_window_secs", "must be 1..=600"));
        }
        if !(30..=600).contains(&s.token_ttl_secs) {
            return Err(I("security.token_ttl_secs", "must be 30..=600"));
        }
        if !(10..=600).contains(&s.session_ttl_secs) {
            return Err(I("security.session_ttl_secs", "must be 10..=600"));
        }
        if !(1..=16).contains(&s.max_pending_sessions) {
            return Err(I("security.max_pending_sessions", "must be 1..=16"));
        }
        if !(7..=120).contains(&s.cert_validity_days) {
            return Err(I("security.cert_validity_days", "must be 7..=120"));
        }
        Ok(())
    }

    pub fn heartbeat_interval(&self) -> Duration {
        Duration::from_secs(self.heartbeat.interval_secs)
    }

    pub fn heartbeat_timeout(&self) -> Duration {
        Duration::from_secs(self.heartbeat.timeout_secs)
    }

    pub fn pairing(&self) -> PairingConfig {
        let s = &self.security;
        PairingConfig {
            max_pending_total: s.max_pending_sessions,
            session_ttl: s.session_ttl_secs,
            token_ttl: s.token_ttl_secs,
            max_window: s.pairing_window_secs.max(60),
            ..PairingConfig::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(s: &str) -> Result<Config, ConfigError> {
        let c: Config = toml::from_str(s).map_err(|e| ConfigError::Parse(e.to_string()))?;
        c.validate()?;
        Ok(c)
    }

    #[test]
    fn defaults_are_valid_and_not_syncthings_port() {
        let c = Config::default();
        c.validate().unwrap();
        assert_ne!(c.discovery.port, 21027);
    }

    #[test]
    fn unknown_keys_and_out_of_range_values_are_rejected() {
        assert!(parse("[security]\npairing_windw_secs = 9999").is_err()); // typo
        assert!(parse("[bogus]\nx = 1").is_err());
        assert!(parse("[security]\npairing_window_secs = 100000").is_err());
        assert!(parse("[security]\ntoken_ttl_secs = 86400").is_err());
        assert!(parse("[security]\nmax_pending_sessions = 0").is_err());
        assert!(parse("[security]\nmax_pending_sessions = 1000000").is_err());
        assert!(parse("[discovery]\nport = 21027").is_err());
        assert!(parse("[discovery]\nport = 80").is_err());
        assert!(parse("[heartbeat]\ninterval_secs = 10\ntimeout_secs = 5").is_err());
        assert!(parse("[heartbeat]\ninterval_secs = 5\ntimeout_secs = 15\n[security]\ncert_validity_days = 3650").is_err());
        assert!(parse("[heartbeat]\ninterval_secs = 5\ntimeout_secs = 15").is_ok());
    }

    #[test]
    fn cli_overrides_are_validated_too() {
        let args = CliArgs::try_parse_from([
            "grid",
            "--discovery-port",
            "21027",
            "--config",
            "/nonexistent/x.toml",
        ])
        .unwrap();
        assert!(Config::load_with(&args).is_err());
        let args = CliArgs::try_parse_from([
            "grid",
            "--config",
            "/nonexistent/x.toml",
            "--heartbeat-interval",
            "7",
        ])
        .unwrap();
        assert_eq!(Config::load_with(&args).unwrap().heartbeat.interval_secs, 7);
    }

    #[test]
    fn oversized_config_file_rejected_and_pairing_limits_are_bounded() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("c.toml");
        std::fs::write(&p, vec![b'#'; (MAX_CONFIG_BYTES + 1) as usize]).unwrap();
        assert!(Config::from_file(&p).is_err());
        let pc = Config::default().pairing();
        assert!(pc.max_pending_total <= 16 && pc.token_ttl <= 600);
    }
}
