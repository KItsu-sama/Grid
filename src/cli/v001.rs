use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::network::protocol;
use crate::pairing::identity::PublicIdentity;
use crate::storage::cli_files::{self as files, TrustedPeer};
use crate::sync::apply;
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
    },
    Serve {
        #[arg(long, default_value = "0.0.0.0")]
        bind: String,
        #[arg(long, default_value_t = protocol::DEFAULT_PORT)]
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
    },
}

pub fn run() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Init => {
            let identity = files::initialize_identity(&cli.state_dir)?;
            print_identity(&identity);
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
        } => {
            files::trust_peer(
                &cli.state_dir,
                TrustedPeer {
                    device_id,
                    public_key_hex,
                },
            )?;
            println!("Trusted peer added. Only add keys obtained from the device owner.");
            Ok(())
        }
        Command::Serve { bind, port } => protocol::serve(&cli.state_dir, &bind, port),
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
        } => {
            let retained = apply::apply_release(&cli.state_dir, &project, &version, &to)?;
            println!("Applied {project} {version} to {}", to.display());
            if retained != to {
                println!("Previous version retained at {}", retained.display());
            }
            Ok(())
        }
    }
}

fn print_identity(identity: &crate::pairing::identity::Identity) {
    let public = PublicIdentity::from_identity(identity);
    println!("Device ID: {}", public.device_id_hex());
    println!("Public key: {}", public.public_key_hex());
}
