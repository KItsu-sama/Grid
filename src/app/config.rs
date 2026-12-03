// Configuration loading (toml).
//
// TODO: Implement Config struct + loading:
//   - Config { heartbeat: HeartbeatConfig, discovery: DiscoveryConfig, ... }
//   - Load from file (toml crate), merge with env vars + CLI flags
//   - Defaults: heartbeat interval=5s, timeout=15s (temp.rb:244-246)
//   - Discovery: port=21027, broadcast_interval=30s
//
// Config file example (temp.rb):
//   [heartbeat]
//   interval_seconds = 5
//   timeout_seconds = 15
//
// NOTE: Add toml + serde to Cargo.toml.
// NOTE: Study Syncthing lib/config/config.go for config struct patterns.


use clap::Parser;
use serde::Deserialize;
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

// 1. Main Config Struct (Deserialized from TOML)
#[derive(Debug, Deserialize, Default)]
#[serde(default)] // Allows partial TOML files (missing fields use Default)
pub struct Config {
    pub heartbeat: HeartbeatConfig,
    pub discovery: DiscoveryConfig,
}

#[derive(Debug, Deserialize)]
#[serde(default)]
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

#[derive(Debug, Deserialize)]
#[serde(default)]
pub struct DiscoveryConfig {
    pub port: u16,
    pub broadcast_interval_secs: u64,
}

impl Default for DiscoveryConfig {
    fn default() -> Self {
        Self {
            port: 21027,
            broadcast_interval_secs: 30,
        }
    }
}

// 2. CLI & Env Overrides via Clap
#[derive(Parser, Debug)]
#[command(name = "my-app")]
pub struct CliArgs {
    /// Path to config file
    #[arg(short, long, env = "APP_CONFIG", default_value = "config.toml")]
    pub config: PathBuf,

    /// Heartbeat interval in seconds
    #[arg(long, env = "APP_HEARTBEAT_INTERVAL")]
    pub heartbeat_interval: Option<u64>,

    /// Heartbeat timeout in seconds
    #[arg(long, env = "APP_HEARTBEAT_TIMEOUT")]
    pub heartbeat_timeout: Option<u64>,

    /// Discovery UDP/TCP port
    #[arg(long, env = "APP_DISCOVERY_PORT")]
    pub discovery_port: Option<u16>,

    /// Discovery broadcast interval in seconds
    #[arg(long, env = "APP_DISCOVERY_BROADCAST_INTERVAL")]
    pub broadcast_interval: Option<u64>,
}

// 3. Loading & Merging Logic
impl Config {
    pub fn load() -> Result<Self, Box<dyn std::error::Error>> {
        let args = CliArgs::parse();

        // Load from TOML if the file exists, otherwise start with defaults
        let mut cfg: Config = if args.config.exists() {
            let content = fs::read_to_string(&args.config)?;
            toml::from_str(&content)?
        } else {
            Config::default()
        };

        // Merge CLI / Env overrides (only if provided)
        if let Some(val) = args.heartbeat_interval {
            cfg.heartbeat.interval_secs = val;
        }
        if let Some(val) = args.heartbeat_timeout {
            cfg.heartbeat.timeout_secs = val;
        }
        if let Some(val) = args.discovery_port {
            cfg.discovery.port = val;
        }
        if let Some(val) = args.broadcast_interval {
            cfg.discovery.broadcast_interval_secs = val;
        }

        Ok(cfg)
    }

    // Helper methods to get std::time::Duration directly
    pub fn heartbeat_interval(&self) -> Duration {
        Duration::from_secs(self.heartbeat.interval_secs)
    }

    pub fn heartbeat_timeout(&self) -> Duration {
        Duration::from_secs(self.heartbeat.timeout_secs)
    }
}

