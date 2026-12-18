//! Authenticated Grid update protocol over the Grid mutual-TLS transport.
//!
//! The request signatures and signed status response are retained as
//! application-layer authentication. The connection itself now uses the
//! v0.0.2 TLS 1.3 implementation (`network::tls`): both ends present
//! identity-bound certificates, only pinned peers are admitted, and the
//! ALPN is `grid/1`. Discovery is never used as trust.
//!
//! Release files are streamed to a fresh staging directory, hash-checked,
//! and finalized only after every file has arrived successfully.

use anyhow::{Context, Result, bail};
use ed25519_dalek::Signature;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{Duration, timeout};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::crypto::{Clock, SystemClock};
use crate::network::tls::{
    self, AuthenticatedPeer, GeneratedCert, Mode, PeerPolicy, TransportContext,
};
use crate::pairing::identity::{self, DeviceId, Identity, PublicIdentity, SigContext};
use crate::pairing::trust::{DomainId, PeerStanding};
use crate::storage::cli_files::{TrustedPeer, load_identity, load_trusted_peers, write_json};
use crate::sync::manifest::{RELEASE_METADATA_FILE, ReleaseManifest};
use crate::sync::transfer::{receive_release_files_async, send_release_files_async};

pub const DEFAULT_PORT: u16 = 47651;
const MAX_FRAME_SIZE: usize = 16 * 1024 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const IO_TIMEOUT: Duration = Duration::from_secs(30);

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

/// Compatibility policy for the existing flat CLI trust file. New runtime
/// services use `StorePolicy` backed by the signed `TrustStore`.
#[derive(Debug)]
struct CliPeerPolicy(PathBuf);

impl PeerPolicy for CliPeerPolicy {
    fn standing(&self, id: &DeviceId, key: &[u8; 32]) -> PeerStanding {
        let peers = match load_trusted_peers(&self.0) {
            Ok(peers) => peers,
            Err(_) => return PeerStanding::Unknown,
        };
        match peers.iter().find(|peer| peer.device_id == id.to_string()) {
            Some(peer) => match hex::decode(&peer.public_key_hex)
                .ok()
                .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
            {
                Some(pinned) if &pinned == key => PeerStanding::Trusted {
                    domains: vec![DomainId::from_bytes([0; 16])],
                },
                Some(_) => PeerStanding::KeyMismatch,
                None => PeerStanding::Unknown,
            },
            None => PeerStanding::Unknown,
        }
    }
}

fn tls_material(
    state_dir: &Path,
    identity: &Identity,
) -> Result<(
    GeneratedCert,
    TransportContext,
    Arc<dyn PeerPolicy>,
    Arc<dyn Clock>,
)> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before the Unix epoch")?
        .as_secs();
    let cert = tls::generate_certificate(identity, now, tls::DEFAULT_VALIDITY_SECS)
        .context("could not generate Grid transport certificate")?;
    let policy: Arc<dyn PeerPolicy> = Arc::new(CliPeerPolicy(state_dir.to_path_buf()));
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let context = TransportContext {
        policy: policy.clone(),
        clock: clock.clone(),
        audit: None,
    };
    Ok((cert, context, policy, clock))
}

pub fn serve(state_dir: &Path, bind: &str, port: u16) -> Result<()> {
    let state_dir = state_dir.to_path_buf();
    let address = format!("{bind}:{port}");
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("could not start Grid network runtime")?;
    runtime.block_on(serve_async(state_dir, address))
}

pub async fn serve_async(state_dir: PathBuf, address: String) -> Result<()> {
    let identity = Arc::new(load_identity(&state_dir)?);
    let (cert, context, policy, clock) = tls_material(&state_dir, &identity)?;
    let config = tls::build_server_config(&cert, &context, Mode::Authenticated)
        .context("could not configure authenticated Grid TLS")?;
    let listener = TcpListener::bind(&address)
        .await
        .with_context(|| format!("could not listen on {address}"))?;
    println!("Grid TLS update service listening on {address}");
    println!("Keep this process running on the receiving device.");

    let acceptor = TlsAcceptor::from(config);
    loop {
        let (socket, source) = listener.accept().await?;
        let state_dir = state_dir.clone();
        let acceptor = acceptor.clone();
        let policy = policy.clone();
        let clock = clock.clone();
        tokio::spawn(async move {
            let result = async {
                let stream = timeout(IO_TIMEOUT, acceptor.accept(socket))
                    .await
                    .context("TLS handshake timed out")??;
                handle_connection(stream, source.ip(), &state_dir, policy, clock).await
            }
            .await;
            if let Err(error) = result {
                eprintln!("request from {source} failed: {error:#}");
            }
        });
    }
}

pub fn check_status(state_dir: &Path, address: &str, expected_device_id: &str) -> Result<()> {
    let (_, message) = probe_status(state_dir, address, expected_device_id)?;
    println!("Online: {message} (device {expected_device_id})");
    Ok(())
}

pub fn probe_status(
    state_dir: &Path,
    address: &str,
    expected_device_id: &str,
) -> Result<(AuthenticatedPeer, String)> {
    let identity = load_identity(state_dir)?;
    let peers = load_trusted_peers(state_dir)?;
    let trusted = peers
        .iter()
        .find(|peer| peer.device_id == expected_device_id)
        .context("target device is not trusted; exchange public keys and run `grid trust` first")?;
    let expected_identity = peer_identity(trusted)?;
    let (cert, context, policy, clock) = tls_material(state_dir, &identity)?;
    let client = tls::build_client_config(&cert, &context, Mode::Authenticated)
        .context("could not configure authenticated Grid TLS")?;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("could not start Grid network runtime")?;
    runtime.block_on(async {
        let mut stream = connect(address, client).await?;
        let peer = AuthenticatedPeer::from_peer_certificates(
            stream.get_ref().1.peer_certificates(),
            policy.as_ref(),
            clock.as_ref(),
        )
        .context("TLS peer identity is not trusted")?;
        if peer.device_id().to_string() != expected_device_id {
            bail!("connected service is not the expected trusted device");
        }
        let request = make_request(&identity, "status", None, None)?;
        write_frame(&mut stream, &request).await?;
        let response: Response = read_frame(&mut stream).await?;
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
        if !identity::verify(
            &expected_identity.public_key,
            SigContext::RequestAuth,
            &status_statement(&request.nonce, expected_device_id),
            &signature.to_bytes(),
        ) {
            bail!("status response authentication failed");
        }
        Ok((peer, response.message))
    })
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
    let (cert, context, _, _) = tls_material(state_dir, &identity)?;
    let client = tls::build_client_config(&cert, &context, Mode::Authenticated)
        .context("could not configure authenticated Grid TLS")?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("could not start Grid network runtime")?;
    runtime.block_on(async {
        let mut stream = connect(address, client).await?;
        let request = make_request(
            &identity,
            "push",
            Some(manifest_hash),
            Some(manifest.clone()),
        )?;
        write_frame(&mut stream, &request).await?;
        let response: Response = read_frame(&mut stream).await?;
        if !response.ok {
            bail!("peer rejected update: {}", response.message);
        }
        send_release_files_async(&mut stream, project_dir, &manifest).await?;
        let response: Response = read_frame(&mut stream).await?;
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
    })
}

async fn handle_connection(
    mut stream: tokio_rustls::server::TlsStream<TcpStream>,
    source: IpAddr,
    state_dir: &Path,
    policy: Arc<dyn PeerPolicy>,
    clock: Arc<dyn Clock>,
) -> Result<()> {
    let authenticated = AuthenticatedPeer::from_peer_certificates(
        stream.get_ref().1.peer_certificates(),
        policy.as_ref(),
        clock.as_ref(),
    )
    .context("TLS peer is not trusted")?;
    let request: Request = read_frame(&mut stream).await?;
    if authenticated.device_id().to_string() != request.identity.device_id_hex()
        || authenticated.identity_key() != request.identity.public_key
    {
        bail!("request identity does not match the authenticated TLS peer at {source}");
    }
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
    if !identity::verify(
        key.as_bytes(),
        SigContext::RequestAuth,
        &serde_json::to_vec(&payload)?,
        &signature.to_bytes(),
    ) {
        bail!("request authentication failed");
    }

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
            .await
        }
        "push" => receive_release(&mut stream, state_dir, peer, request).await,
        _ => bail!("unsupported request"),
    }
}

async fn receive_release<S>(
    stream: &mut S,
    state_dir: &Path,
    peer: &TrustedPeer,
    request: Request,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let manifest = request.manifest.context("push request has no manifest")?;
    manifest.validate()?;
    manifest.validate_platform(&crate::sync::manifest::current_platform())?;
    if manifest.publisher_device_id != peer.device_id {
        bail!("release publisher does not match authenticated sender");
    }
    if !peer.can_publish_updates {
        bail!("authenticated peer is not authorized to publish updates");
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
    )
    .await?;

    let result = async {
        receive_release_files_async(stream, &staging, &manifest).await?;
        write_json(&staging.join(RELEASE_METADATA_FILE), &manifest)?;
        Ok::<(), anyhow::Error>(())
    }
    .await;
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
    .await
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
    let signature_hex = hex::encode(
        identity
            .sign_simple(&serde_json::to_vec(&payload)?)
            .as_ref(),
    );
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
        device_id: peer
            .device_id
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid device ID"))?,
        public_key: hex::decode(&peer.public_key_hex)
            .map_err(|_| anyhow::anyhow!("invalid public key hex"))?
            .try_into()
            .map_err(|_| anyhow::anyhow!("public key must be 32 bytes"))?,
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

async fn connect(
    address: &str,
    config: Arc<rustls::ClientConfig>,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let addresses: Vec<SocketAddr> = timeout(CONNECT_TIMEOUT, tokio::net::lookup_host(address))
        .await
        .context("peer address lookup timed out")??
        .collect();
    if addresses.is_empty() {
        bail!("peer address resolved to no endpoints");
    }
    let mut last_error = None;
    for socket in addresses {
        match timeout(CONNECT_TIMEOUT, TcpStream::connect(socket)).await {
            Ok(Ok(stream)) => {
                stream.set_nodelay(true)?;
                let connector = TlsConnector::from(config.clone());
                return timeout(IO_TIMEOUT, connector.connect(tls::server_name(), stream))
                    .await
                    .context("TLS handshake timed out")?
                    .context("Grid TLS authentication failed");
            }
            Ok(Err(error)) => last_error = Some(error),
            Err(_) => {
                last_error = Some(io::Error::new(io::ErrorKind::TimedOut, "connect timed out"))
            }
        }
    }
    Err(last_error
        .map(anyhow::Error::from)
        .unwrap_or_else(|| anyhow::anyhow!("peer address resolved to no endpoints")))
    .with_context(|| format!("could not connect to {address}"))
}

async fn write_frame<W, T>(stream: &mut W, value: &T) -> Result<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let bytes = serde_json::to_vec(value)?;
    if bytes.len() > MAX_FRAME_SIZE {
        bail!("message exceeds the 16 MiB protocol limit");
    }
    timeout(IO_TIMEOUT, async {
        stream
            .write_all(&(bytes.len() as u32).to_be_bytes())
            .await?;
        stream.write_all(&bytes).await?;
        stream.flush().await
    })
    .await
    .context("protocol write timed out")??;
    Ok(())
}

async fn read_frame<R, T>(stream: &mut R) -> Result<T>
where
    R: AsyncRead + Unpin,
    T: for<'de> Deserialize<'de>,
{
    let bytes = timeout(IO_TIMEOUT, async {
        let mut length_bytes = [0u8; 4];
        stream.read_exact(&mut length_bytes).await?;
        let length = u32::from_be_bytes(length_bytes) as usize;
        if length == 0 || length > MAX_FRAME_SIZE {
            bail!("invalid protocol message size: {length}");
        }
        let mut bytes = vec![0u8; length];
        stream.read_exact(&mut bytes).await?;
        Ok::<_, anyhow::Error>(bytes)
    })
    .await
    .context("protocol read timed out")??;
    serde_json::from_slice(&bytes).context("invalid protocol message")
}

async fn write_response<W>(stream: &mut W, response: &Response) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    write_frame(stream, response).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pairing::identity::test_identity;
    use crate::storage::cli_files::{initialize_identity, trust_peer};
    use tokio_rustls::TlsAcceptor;

    #[test]
    fn cli_tls_policy_requires_the_pinned_identity_key() {
        let identity = test_identity("peer");
        let state = tempfile::tempdir().unwrap();
        let peer = TrustedPeer {
            device_id: identity.device_id().to_string(),
            public_key_hex: hex::encode(identity.public_key()),
            can_publish_updates: false,
        };
        trust_peer(state.path(), peer).unwrap();
        let policy = CliPeerPolicy(state.path().to_path_buf());
        assert!(matches!(
            policy.standing(&identity.device_id(), &identity.public_key()),
            PeerStanding::Trusted { .. }
        ));
        let mut wrong_key = identity.public_key();
        wrong_key[0] ^= 1;
        assert_eq!(
            policy.standing(&identity.device_id(), &wrong_key),
            PeerStanding::KeyMismatch
        );
    }

    #[tokio::test]
    async fn status_exchange_uses_mutual_tls_between_two_grid_identities() {
        let client_dir = tempfile::tempdir().unwrap();
        let server_dir = tempfile::tempdir().unwrap();
        let client_identity = initialize_identity(client_dir.path()).unwrap();
        let server_identity = initialize_identity(server_dir.path()).unwrap();
        trust_peer(
            client_dir.path(),
            TrustedPeer {
                device_id: server_identity.device_id().to_string(),
                public_key_hex: hex::encode(server_identity.public_key()),
                can_publish_updates: false,
            },
        )
        .unwrap();
        trust_peer(
            server_dir.path(),
            TrustedPeer {
                device_id: client_identity.device_id().to_string(),
                public_key_hex: hex::encode(client_identity.public_key()),
                can_publish_updates: false,
            },
        )
        .unwrap();

        let (server_cert, server_context, server_policy, server_clock) =
            tls_material(server_dir.path(), &server_identity).unwrap();
        let server_config =
            tls::build_server_config(&server_cert, &server_context, Mode::Authenticated).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let acceptor = TlsAcceptor::from(server_config);
        let server_path = server_dir.path().to_path_buf();
        let server_task = tokio::spawn(async move {
            let (socket, source) = listener.accept().await.unwrap();
            let stream = acceptor.accept(socket).await.unwrap();
            handle_connection(
                stream,
                source.ip(),
                &server_path,
                server_policy,
                server_clock,
            )
            .await
            .unwrap();
        });

        let (client_cert, client_context, _, _) =
            tls_material(client_dir.path(), &client_identity).unwrap();
        let client_config =
            tls::build_client_config(&client_cert, &client_context, Mode::Authenticated).unwrap();
        let mut stream = connect(&address.to_string(), client_config).await.unwrap();
        let request = make_request(&client_identity, "status", None, None).unwrap();
        write_frame(&mut stream, &request).await.unwrap();
        let response: Response = read_frame(&mut stream).await.unwrap();
        assert!(response.ok);
        assert_eq!(
            response.device_id.as_deref(),
            Some(server_identity.device_id_hex().as_str())
        );
        server_task.await.unwrap();
    }
}
