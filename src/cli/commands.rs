use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::app::config::Config;
use crate::app::runtime::Runtime;
use crate::network::protocol;
use crate::pairing::identity::PublicIdentity;
use crate::pairing::token::PairingToken;
use crate::storage::cli_files::{self as files, TrustedPeer};
use crate::storage::files::GridPaths;
use crate::sync::apply;
use crate::sync::manager::SyncManager;
use crate::sync::manifest::{ReleaseManifest, collect_release_files, validate_project_name};

#[derive(Parser)]
#[command(
    name = "grid",
    about = "Pair devices and publish verified Grid updates"
)]
struct Cli {
    #[arg(long, global = true, default_value = ".grid-node")]
    state_dir: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Init,
    Identity,
    Trust {
        device_id: String,
        public_key_hex: String,
        #[arg(long, help = "Authorize this peer to publish application updates")]
        publisher: bool,
    },
    Serve {
        #[arg(long, default_value = "0.0.0.0")]
        bind: String,
        #[arg(long, default_value_t = crate::app::runtime::DEFAULT_PAIRING_PORT)]
        port: u16,
    },
    Status {
        address: String,
        device_id: String,
    },
    Push {
        address: String,
        project_dir: PathBuf,
        #[arg(long)]
        name: Option<String>,
    },
    Updates,
    Apply {
        project: String,
        version: String,
        #[arg(long)]
        to: PathBuf,
        #[arg(long, help = "Confirm installation without prompting")]
        yes: bool,
    },
    Pair {
        #[command(subcommand)]
        command: PairCommand,
    },
}

#[derive(Subcommand)]
enum PairCommand {
    Serve {
        #[arg(long, default_value = "0.0.0.0")]
        bind: String,
        #[arg(long, default_value_t = protocol::DEFAULT_PORT)]
        port: u16,
        #[arg(long, default_value_t = 120)]
        window_secs: u64,
    },
    Join {
        address: String,
        #[arg(long, help = "One-time invitation token from the pairing Root")]
        token: Option<String>,
    },
}

pub fn run() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Init => {
            let runtime = Runtime::initialize(
                Config::default(),
                GridPaths::under(&cli.state_dir),
                "grid-device",
            )?;
            files::persist_cli_identity(&cli.state_dir, &runtime.identity)?;
            print_identity(&runtime.identity);
            println!("State directory: {}", cli.state_dir.display());
            Ok(())
        }
        Command::Identity => {
            print_identity(&files::load_identity(&cli.state_dir)?);
            Ok(())
        }
        Command::Trust {
            device_id,
            public_key_hex,
            publisher,
        } => {
            files::trust_peer(
                &cli.state_dir,
                TrustedPeer {
                    device_id,
                    public_key_hex,
                    can_publish_updates: publisher,
                },
            )?;
            println!(
                "Trusted peer added{}. Only add keys obtained from the device owner.",
                if publisher {
                    " with update-publishing permission"
                } else {
                    ""
                }
            );
            Ok(())
        }
        Command::Serve { bind, port } => {
            let runtime = Arc::new(Runtime::initialize(
                Config::default(),
                GridPaths::under(&cli.state_dir),
                "grid-device",
            )?);
            files::persist_cli_identity(&cli.state_dir, &runtime.identity)?;
            runtime.start_background_services(port)?;
            let state_dir = cli.state_dir.clone();
            let address = format!("{bind}:{port}");
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .context("could not start Grid service runtime")?
                .block_on(protocol::serve_async(state_dir, address))
        }
        Command::Status { address, device_id } => {
            protocol::check_status(&cli.state_dir, &address, &device_id)
        }
        Command::Push {
            address,
            project_dir,
            name,
        } => {
            if !project_dir.is_dir() {
                bail!(
                    "project directory does not exist: {}",
                    project_dir.display()
                );
            }
            let project = match name {
                Some(name) => name,
                None => project_dir
                    .file_name()
                    .and_then(|part| part.to_str())
                    .context("provide --name because the project directory has no valid name")?
                    .to_owned(),
            };
            validate_project_name(&project)?;
            let files = collect_release_files(&project_dir)?;
            if files.is_empty() {
                bail!("project directory contains no files to publish");
            }
            let version = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .context("system clock is before the Unix epoch")?
                .as_nanos()
                .to_string();
            let identity = files::load_identity(&cli.state_dir)?;
            let manifest = ReleaseManifest::sign(&identity, project, version, files)?;
            protocol::push_release(&cli.state_dir, &address, &project_dir, manifest)
        }
        Command::Updates => {
            let releases = apply::list_releases(&cli.state_dir)?;
            if releases.is_empty() {
                println!("No received updates.");
            } else {
                for (project, version, path) in releases {
                    println!("{project} {version}  {}", path.display());
                }
            }
            Ok(())
        }
        Command::Apply {
            project,
            version,
            to,
            yes,
        } => {
            let mut manager = SyncManager::new();
            manager.verify_received(&cli.state_dir, &project, &version)?;
            if !yes && !confirm_install(&project, &version)? {
                manager.apply_confirmed(&cli.state_dir, &project, &version, &to, false)?;
                println!("Installation cancelled.");
                return Ok(());
            }
            let retained = manager
                .apply_confirmed(&cli.state_dir, &project, &version, &to, true)?
                .context("verified release was not installed")?;
            println!("Applied {project} {version} to {}", to.display());
            if retained != to {
                println!("Previous version retained at {}", retained.display());
            }
            Ok(())
        }
        Command::Pair { command } => match command {
            PairCommand::Serve {
                bind,
                port,
                window_secs,
            } => {
                let runtime = Arc::new(Runtime::initialize(
                    Config::default(),
                    GridPaths::under(&cli.state_dir),
                    "grid-device",
                )?);
                files::persist_cli_identity(&cli.state_dir, &runtime.identity)?;
                let until = runtime.open_pairing_window(window_secs);
                println!("Pairing approval window open until Unix time {until}.");
                let address = format!("{bind}:{port}")
                    .parse()
                    .context("invalid pairing listener address")?;
                tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .build()
                    .context("could not start Grid pairing runtime")?
                    .block_on(runtime.serve_pairing(address))
            }
            PairCommand::Join { address, token } => {
                let runtime = Arc::new(Runtime::initialize_joining(
                    Config::default(),
                    GridPaths::under(&cli.state_dir),
                    "grid-device",
                )?);
                files::persist_cli_identity(&cli.state_dir, &runtime.identity)?;
                let address = address
                    .parse()
                    .context("pairing address must be an IP address with a port")?;
                let token = token
                    .as_deref()
                    .map(PairingToken::decode)
                    .transpose()
                    .context("invalid pairing token")?;
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .context("could not start Grid pairing runtime")?
                    .block_on(runtime.join_pairing(address, token))
            }
        },
    }
}

fn confirm_install(project: &str, version: &str) -> Result<bool> {
    print!("Install verified {project} version {version}? [y/N] ");
    io::stdout()
        .flush()
        .context("could not display installation confirmation")?;
    let mut answer = String::new();
    io::stdin()
        .read_line(&mut answer)
        .context("could not read installation confirmation")?;
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

fn print_identity(identity: &crate::pairing::identity::Identity) {
    let public = PublicIdentity::from_identity(identity);
    println!("Device ID: {}", public.device_id_hex());
    println!("Public key: {}", public.public_key_hex());
}
