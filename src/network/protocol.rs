use anyhow::{Context, Result, bail};
use ed25519_dalek::{Signature, Verifier};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::pairing::identity::{Identity, PublicIdentity};
use crate::storage::cli_files::{TrustedPeer, load_identity, load_trusted_peers, write_json};
use crate::sync::manifest::{RELEASE_METADATA_FILE, ReleaseManifest};
use crate::sync::transfer::{receive_release_files, send_release_files};

pub const DEFAULT_PORT: u16 = 47651;
const MAX_FRAME_SIZE: usize = 16 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
struct Request {
    command: String,
    identity: PublicIdentity,
    nonce: String,
    manifest_sha256: Option<String>,
    signature_hex: String,
    manifest: Option<ReleaseManifest>,
}

#[derive(Serialize)]
struct AuthPayload<'a> {
    command: &'a str,
    nonce: &'a str,
    manifest_sha256: &'a Option<String>,
}

#[derive(Serialize, Deserialize)]
struct Response {
    ok: bool,
    message: String,
    device_id: Option<String>,
    identity: Option<PublicIdentity>,
    signature_hex: Option<String>,
}

pub fn serve(state_dir: &Path, bind: &str, port: u16) -> Result<()> {
    load_identity(state_dir)?;
    let address = format!("{bind}:{port}");
    let listener =
        TcpListener::bind(&address).with_context(|| format!("could not listen on {address}"))?;
    println!("Grid update service listening on {address}");
    println!("Keep this process running on the receiving device.");

    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                if let Err(error) = handle_connection(stream, state_dir) {
                    eprintln!("request failed: {error:#}");
                }
            }
            Err(error) => eprintln!("connection failed: {error}"),
        }
    }
    Ok(())
}

pub fn check_status(state_dir: &Path, address: &str, expected_device_id: &str) -> Result<()> {
    let identity = load_identity(state_dir)?;
    let trusted = load_trusted_peers(state_dir)?
        .into_iter()
        .find(|peer| peer.device_id == expected_device_id)
        .context("target device is not trusted; exchange public keys and run `grid trust` first")?;
    let expected_identity = peer_identity(&trusted)?;
    let trusted_key = expected_identity.verifying_key()?;
    let mut stream = connect(address)?;
    let request = make_request(&identity, "status", None, None)?;
    write_frame(&mut stream, &request)?;
    let response: Response = read_frame(&mut stream)?;
    if !response.ok {
        bail!("peer rejected status request: {}", response.message);
    }
    let public = response
        .identity
        .context("peer did not authenticate its status response")?;
    if public.device_id_hex() != expected_device_id
        || public.public_key_hex() != expected_identity.public_key_hex()
        || response.device_id.as_deref() != Some(expected_device_id)
    {
        bail!("connected service is not the expected trusted device");
    }
    let signature = Signature::from_slice(&hex::decode(
        response
            .signature_hex
            .context("status signature is missing")?,
    )?)?;
    trusted_key
        .verify(
            &status_statement(&request.nonce, expected_device_id),
            &signature,
        )
        .context("status response authentication failed")?;
    println!(
        "Online: {} (device {})",
        response.message, expected_device_id
    );
    Ok(())
}

pub fn push_release(
    state_dir: &Path,
    address: &str,
    project_dir: &Path,
    manifest: ReleaseManifest,
) -> Result<()> {
    manifest.validate()?;
    let manifest_hash = hex::encode(Sha256::digest(serde_json::to_vec(&manifest)?));
    let identity = load_identity(state_dir)?;
    if manifest.publisher_device_id != identity.device_id_hex() {
        bail!("release manifest was not signed by this device");
    }
    let mut stream = connect(address)?;
    let request = make_request(
        &identity,
        "push",
        Some(manifest_hash),
        Some(manifest.clone()),
    )?;
    write_frame(&mut stream, &request)?;
    let response: Response = read_frame(&mut stream)?;
    if !response.ok {
        bail!("peer rejected update: {}", response.message);
    }
    send_release_files(&mut stream, project_dir, &manifest)?;
    let response: Response = read_frame(&mut stream)?;
    if !response.ok {
        bail!("receiver rejected update: {}", response.message);
    }
    let total_size: u64 = manifest.files.iter().map(|file| file.size).sum();
    println!(
        "Published {} version {} ({} files, {} bytes) to {}",
        manifest.project,
        manifest.version,
        manifest.files.len(),
        total_size,
        address
    );
    Ok(())
}

fn handle_connection(mut stream: TcpStream, state_dir: &Path) -> Result<()> {
    let request: Request = read_frame(&mut stream)?;
    let peers = load_trusted_peers(state_dir)?;
    let peer = peers
        .iter()
        .find(|peer| peer.device_id == request.identity.device_id_hex())
        .context("device is not trusted on this receiver")?;
    if peer.public_key_hex != request.identity.public_key_hex() {
        bail!("trusted device public key mismatch");
    }
    let key = request
        .identity
        .verifying_key()
        .context("invalid sender identity")?;
    let payload = AuthPayload {
        command: &request.command,
        nonce: &request.nonce,
        manifest_sha256: &request.manifest_sha256,
    };
    let signature = Signature::from_slice(&hex::decode(&request.signature_hex)?)
        .context("invalid request signature")?;
    key.verify(&serde_json::to_vec(&payload)?, &signature)
        .context("request authentication failed")?;

    match request.command.as_str() {
        "status" => {
            let identity = load_identity(state_dir)?;
            let device_id = identity.device_id_hex();
            write_response(
                &mut stream,
                &Response {
                    ok: true,
                    message: "Grid service is online".to_owned(),
                    device_id: Some(device_id.clone()),
                    identity: Some(PublicIdentity::from_identity(&identity)),
                    signature_hex: Some(hex::encode(
                        identity
                            .sign_simple(&status_statement(&request.nonce, &device_id))
                            .as_ref(),
                    )),
                },
            )
        }
        "push" => receive_release(&mut stream, state_dir, peer, request),
        _ => bail!("unsupported request"),
    }
}

fn receive_release(
    stream: &mut TcpStream,
    state_dir: &Path,
    peer: &TrustedPeer,
    request: Request,
) -> Result<()> {
    let manifest = request.manifest.context("push request has no manifest")?;
    manifest.validate()?;
    if manifest.publisher_device_id != peer.device_id {
        bail!("release publisher does not match authenticated sender");
    }
    let manifest_bytes = serde_json::to_vec(&manifest)?;
    let actual_hash = hex::encode(Sha256::digest(&manifest_bytes));
    if request.manifest_sha256.as_deref() != Some(actual_hash.as_str()) {
        bail!("manifest hash mismatch");
    }
    let publisher_key = peer_identity(peer)?.verifying_key()?;
    crate::sync::manifest::verify_release_signature(&manifest, &publisher_key)?;

    let project_dir = state_dir.join("received").join(&manifest.project);
    let releases_dir = project_dir.join("releases");
    fs::create_dir_all(&releases_dir)?;
    let release_path = releases_dir.join(&manifest.version);
    if release_path.exists() {
        bail!("release {} already exists", manifest.version);
    }
    let staging = project_dir.join(format!(".{}.part", manifest.version));
    if staging.exists() {
        bail!("staging directory already exists: {}", staging.display());
    }
    fs::create_dir(&staging)?;
    write_response(
        stream,
        &Response {
            ok: true,
            message: "ready".to_owned(),
            device_id: None,
            identity: None,
            signature_hex: None,
        },
    )?;

    let result = receive_release_files(stream, &staging, &manifest)
        .and_then(|()| write_json(&staging.join(RELEASE_METADATA_FILE), &manifest));
    if let Err(error) = result {
        fs::remove_dir_all(&staging).context("could not clean up incomplete release")?;
        return Err(error);
    }
    fs::rename(&staging, &release_path)
        .with_context(|| format!("could not finalize release at {}", release_path.display()))?;
    write_response(
        stream,
        &Response {
            ok: true,
            message: "release verified and saved".to_owned(),
            device_id: None,
            identity: None,
            signature_hex: None,
        },
    )
}

fn make_request(
    identity: &Identity,
    command: &str,
    manifest_sha256: Option<String>,
    manifest: Option<ReleaseManifest>,
) -> Result<Request> {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before the Unix epoch")?
        .as_nanos()
        .to_string();
    let payload = AuthPayload {
        command,
        nonce: &nonce,
        manifest_sha256: &manifest_sha256,
    };
    let signature_hex = hex::encode(identity.sign_simple(&serde_json::to_vec(&payload)?).as_ref());
    Ok(Request {
        command: command.to_owned(),
        identity: PublicIdentity::from_identity(identity),
        nonce,
        manifest_sha256,
        signature_hex,
        manifest,
    })
}

fn peer_identity(peer: &TrustedPeer) -> Result<PublicIdentity> {
    let identity = PublicIdentity {
        device_id: peer.device_id.parse().map_err(|_| anyhow::anyhow!("invalid device ID"))?,
        public_key: hex::decode(&peer.public_key_hex).map_err(|_| anyhow::anyhow!("invalid public key hex"))?.try_into().map_err(|_| anyhow::anyhow!("public key must be 32 bytes"))?,
        identity_version: 1,
        key_version: 1,
        device_name: String::new(),
        device_type: crate::pairing::identity::DeviceType::Other,
        claimed_role: crate::pairing::identity::GridRole::Client,
        created_at: 0,
        protocol_versions: vec![1],
        rotation_chain: vec![],
    };
    identity.verifying_key()?;
    Ok(identity)
}

fn status_statement(nonce: &str, device_id: &str) -> Vec<u8> {
    format!("grid-v001:status:v1:{nonce}:{device_id}").into_bytes()
}

fn connect(address: &str) -> Result<TcpStream> {
    let addresses = address
        .to_socket_addrs()
        .with_context(|| format!("invalid peer address: {address}"))?;
    let mut last_error = None;
    for socket in addresses {
        match TcpStream::connect_timeout(&socket, std::time::Duration::from_secs(5)) {
            Ok(stream) => {
                stream.set_read_timeout(Some(std::time::Duration::from_secs(30)))?;
                stream.set_write_timeout(Some(std::time::Duration::from_secs(30)))?;
                return Ok(stream);
            }
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error
        .map(anyhow::Error::from)
        .unwrap_or_else(|| anyhow::anyhow!("peer address resolved to no endpoints")))
    .with_context(|| format!("could not connect to {address}"))
}

fn write_frame<T: Serialize>(stream: &mut TcpStream, value: &T) -> Result<()> {
    let bytes = serde_json::to_vec(value)?;
    if bytes.len() > MAX_FRAME_SIZE {
        bail!("message exceeds the 16 MiB protocol limit");
    }
    stream.write_all(&(bytes.len() as u32).to_be_bytes())?;
    stream.write_all(&bytes)?;
    stream.flush()?;
    Ok(())
}

fn read_frame<T: for<'de> Deserialize<'de>>(stream: &mut TcpStream) -> Result<T> {
    let mut length_bytes = [0u8; 4];
    stream.read_exact(&mut length_bytes)?;
    let length = u32::from_be_bytes(length_bytes) as usize;
    if length == 0 || length > MAX_FRAME_SIZE {
        bail!("invalid protocol message size: {length}");
    }
    let mut bytes = vec![0u8; length];
    stream.read_exact(&mut bytes)?;
    serde_json::from_slice(&bytes).context("invalid protocol message")
}

fn write_response(stream: &mut TcpStream, response: &Response) -> Result<()> {
    write_frame(stream, response)
}