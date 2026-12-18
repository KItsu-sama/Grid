// Runtime lifecycle:
//   1. Load and validate app/config.rs settings.
//   2. Load or initialize the persistent device identity.
//   3. Load the signed trust store; a new installation creates its Root domain.
//   4. Open the audit log and create the pairing manager with durable trust writes.
//   5. Generate and persist the TLS transport certificate bound to the identity.
//   6. Build mode-specific TLS configs when a listener or client is started.
//   7. Start signed discovery and authenticated heartbeat polling with the
//      long-running service command; keep this separate from identity setup.

use crate::app::config::Config;
use crate::audit::{AuditSink, FileAudit};
use crate::crypto::{Clock, SystemClock};
use crate::discovery::{HintCache, LocalDiscovery};
use crate::network::heartbeat::HeartbeatTracker;
use crate::network::tls::{self, GeneratedCert, Mode, StorePolicy, TransportContext};
use crate::pairing::identity::{DeviceId, DeviceType, GridRole, Identity};
use crate::pairing::manager::{Event, PairingManager};
use crate::pairing::protocol::{Decision, Message, SessionId};
use crate::pairing::token::PairingToken;
use crate::pairing::trust::{DomainKind, TrustStore};
use crate::pairing::wire;
use crate::storage::files::{self, GridPaths};
use anyhow::{Context, Result, bail};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;

enum PairingOutput {
    Message(Message),
    Close,
}

pub const DEFAULT_PAIRING_PORT: u16 = 47652;

pub struct Runtime {
    pub config: Config,
    pub paths: GridPaths,
    pub identity: Arc<Identity>,
    pub trust: Arc<RwLock<TrustStore>>,
    pub pairing: Arc<PairingManager>,
    pub audit: Arc<dyn AuditSink>,
    pub clock: Arc<dyn Clock>,
    pub certificate: GeneratedCert,
    pub discovery_hints: Arc<Mutex<HintCache>>,
    pub heartbeats: Arc<Mutex<HeartbeatTracker>>,
}

impl Runtime {
    pub fn initialize(config: Config, paths: GridPaths, device_name: &str) -> Result<Self> {
        Self::initialize_with_role(config, paths, device_name, GridRole::Main)
    }

    pub fn initialize_joining(config: Config, paths: GridPaths, device_name: &str) -> Result<Self> {
        Self::initialize_with_role(config, paths, device_name, GridRole::Client)
    }

    fn initialize_with_role(
        config: Config,
        mut paths: GridPaths,
        device_name: &str,
        role: GridRole,
    ) -> Result<Self> {
        config.validate().context("invalid Grid configuration")?;
        if let Some(data_dir) = &config.security.data_dir {
            paths = GridPaths::under(data_dir);
        }

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .context("system clock is before the Unix epoch")?
            .as_secs();
        let (identity, _) = load_or_migrate_identity(&paths, device_name, role, now)
            .context("could not load or initialize Grid identity")?;
        let identity = Arc::new(identity);

        let mut trust = files::load_trust_store(&paths, &identity)
            .context("could not load Grid trust store")?;
        if role == GridRole::Main && trust.domains().next().is_none() {
            trust
                .found_domain("Grid", DomainKind::Personal, identity.public())
                .context("could not initialize the local Grid trust domain")?;
            files::save_trust_store(&paths, &identity, &trust)
                .context("could not persist the initial Grid trust domain")?;
        }
        let trust = Arc::new(RwLock::new(trust));

        let audit =
            Arc::new(FileAudit::open(&paths.audit_log()).context("could not open Grid audit log")?);
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let persist_paths = paths.clone();
        let persist_identity = identity.clone();
        let persist = Arc::new(move |store: &TrustStore| {
            files::save_trust_store(&persist_paths, &persist_identity, store)
                .map_err(|error| error.to_string())
        });
        let pairing = Arc::new(PairingManager::new(
            identity.clone(),
            trust.clone(),
            clock.clone(),
            audit.clone(),
            config.pairing(),
            Some(persist),
        ));
        if let Ok(store) = trust.read() {
            if let Some(domain) = store.domains().find(|domain| {
                domain
                    .roots
                    .iter()
                    .any(|root| root.device_id == identity.device_id())
            }) {
                pairing
                    .offer_domain(Some(domain.id))
                    .context("could not configure the local Root pairing domain")?;
            }
        }

        let certificate = tls::generate_certificate(
            &identity,
            now,
            config.security.cert_validity_days.saturating_mul(24 * 3600),
        )
        .context("could not generate Grid TLS certificate")?;
        tls::save_certificate(&paths.transport_cert(), &certificate)
            .context("could not persist Grid TLS certificate")?;
        tls::save_private_key(&paths.transport_key(), &certificate)
            .context("could not persist Grid TLS private key")?;
        let discovery_hints = Arc::new(Mutex::new(HintCache::default()));
        let heartbeats = Arc::new(Mutex::new(HeartbeatTracker::new(
            config.heartbeat_interval(),
            config.heartbeat_timeout(),
        )));

        Ok(Self {
            config,
            paths,
            identity,
            trust,
            pairing,
            audit,
            clock,
            certificate,
            discovery_hints,
            heartbeats,
        })
    }

    /// Start signed LAN discovery and authenticated heartbeat polling.
    pub fn start_background_services(self: &Arc<Self>, service_port: u16) -> Result<()> {
        let bind = SocketAddr::from(([0, 0, 0, 0], self.config.discovery.port));
        let discovery = Arc::new(
            LocalDiscovery::new(
                self.identity.clone(),
                bind,
                service_port,
                self.clock.clone(),
            )
            .context("could not bind signed discovery socket")?,
        );
        let discovery_port = self.config.discovery.port;
        let send_interval =
            std::time::Duration::from_secs(self.config.discovery.broadcast_interval_secs);
        let sender = discovery.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(send_interval);
            loop {
                interval.tick().await;
                if let Err(error) = sender.send_broadcast(discovery_port) {
                    tracing::warn!(error = %error, "Grid discovery broadcast failed");
                }
            }
        });

        let hints = self.discovery_hints.clone();
        let policy = Arc::new(StorePolicy(self.trust.clone()));
        let discovery_clock = self.clock.clone();
        let receiver = discovery.clone();
        tokio::task::spawn_blocking(move || {
            loop {
                match receiver.recv() {
                    Ok(Ok((announcement, source))) => {
                        let now = discovery_clock.now();
                        if let Err(reason) = hints
                            .lock()
                            .unwrap_or_else(|error| error.into_inner())
                            .observe(&announcement, source, now, policy.as_ref())
                        {
                            tracing::debug!(?reason, "Grid discovery hint ignored");
                        }
                    }
                    Ok(Err(reason)) => tracing::debug!(?reason, "Grid discovery packet ignored"),
                    Err(error) => {
                        tracing::error!(error = %error, "Grid discovery receive loop failed");
                        std::thread::sleep(std::time::Duration::from_secs(1));
                    }
                }
            }
        });

        let runtime = self.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(runtime.config.heartbeat_interval());
            loop {
                interval.tick().await;
                let peers: Vec<DeviceId> = match runtime.trust.read() {
                    Ok(store) => store
                        .active_records()
                        .map(|record| record.device_id)
                        .collect(),
                    Err(_) => {
                        tracing::error!("trust store lock poisoned during heartbeat polling");
                        continue;
                    }
                };
                for id in peers {
                    let address = runtime
                        .discovery_hints
                        .lock()
                        .unwrap_or_else(|error| error.into_inner())
                        .get(&id, runtime.clock.now())
                        .map(|hint| hint.addr.to_string());
                    let Some(address) = address else {
                        continue;
                    };
                    let base = runtime
                        .paths
                        .config_dir
                        .parent()
                        .unwrap_or_else(|| Path::new("."))
                        .to_path_buf();
                    let expected = id.to_string();
                    let result = tokio::task::spawn_blocking(move || {
                        crate::network::protocol::probe_status(&base, &address, &expected)
                    })
                    .await;
                    match result {
                        Ok(Ok((peer, _))) => runtime
                            .heartbeats
                            .lock()
                            .unwrap_or_else(|error| error.into_inner())
                            .record(&peer),
                        Ok(Err(error)) => tracing::debug!(%id, error = %error, "heartbeat failed"),
                        Err(error) => tracing::warn!(%id, error = %error, "heartbeat task failed"),
                    }
                }
            }
        });
        Ok(())
    }

    pub fn peer_is_online(&self, id: &DeviceId) -> bool {
        self.heartbeats
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .is_online(id)
    }

    pub fn discovered_address(&self, id: &DeviceId) -> Option<SocketAddr> {
        self.discovery_hints
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(id, self.clock.now())
            .map(|hint| hint.addr)
    }

    /// Run a pairing TLS listener and a terminal approval console. Pairing
    /// remains closed until the user explicitly opens the admission window.
    pub async fn serve_pairing(self: Arc<Self>, bind: SocketAddr) -> Result<()> {
        if !self
            .trust
            .read()
            .map_err(|_| anyhow::anyhow!("trust store lock is poisoned"))?
            .domains()
            .any(|domain| {
                domain
                    .roots
                    .iter()
                    .any(|root| root.device_id == self.identity.device_id())
            })
        {
            anyhow::bail!("only a trusted Root can serve pairing requests");
        }
        self.start_background_services(crate::network::protocol::DEFAULT_PORT)?;
        let base = self
            .paths
            .config_dir
            .parent()
            .context("Grid config directory has no base path")?
            .to_path_buf();
        tokio::spawn(async move {
            if let Err(error) = crate::network::protocol::serve_async(
                base,
                format!("0.0.0.0:{}", crate::network::protocol::DEFAULT_PORT),
            )
            .await
            {
                tracing::error!(error = %error, "Grid update service stopped");
            }
        });
        let config = self.server_config(Mode::Pairing)?;
        let listener = TcpListener::bind(bind)
            .await
            .with_context(|| format!("could not listen for pairing on {bind}"))?;
        println!(
            "Pairing TLS service listening on {}",
            listener.local_addr()?
        );
        let acceptor = TlsAcceptor::from(config);
        let channels = Arc::new(Mutex::new(HashMap::<
            SessionId,
            mpsc::UnboundedSender<PairingOutput>,
        >::new()));
        let runtime = self.clone();
        let accept_channels = channels.clone();
        tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((socket, source)) => {
                        let runtime = runtime.clone();
                        let acceptor = acceptor.clone();
                        let channels = accept_channels.clone();
                        tokio::spawn(async move {
                            if let Err(error) = serve_pairing_connection(
                                runtime, acceptor, socket, source, channels,
                            )
                            .await
                            {
                                tracing::warn!(%source, error = %error, "pairing connection ended");
                            }
                        });
                    }
                    Err(error) => tracing::error!(error = %error, "pairing listener failed"),
                }
            }
        });
        pairing_console(self, channels).await
    }

    /// Connect as a joining device and complete the human SAS approval step.
    pub async fn join_pairing(
        self: Arc<Self>,
        address: SocketAddr,
        token: Option<PairingToken>,
    ) -> Result<()> {
        let config = self.client_config(Mode::Pairing)?;
        let socket = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            TcpStream::connect(address),
        )
        .await
        .context("pairing connection timed out")??;
        let connector = tokio_rustls::TlsConnector::from(config);
        let mut stream = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            connector.connect(tls::server_name(), socket),
        )
        .await
        .context("pairing TLS handshake timed out")?
        .context("pairing TLS authentication failed")?;
        if stream.get_ref().1.alpn_protocol() != Some(tls::ALPN_PAIRING) {
            anyhow::bail!("peer did not negotiate the Grid pairing protocol");
        }
        let claim = tls::peer_claim(stream.get_ref().1.peer_certificates(), self.clock.as_ref())
            .context("could not verify pairing peer identity")?;
        let mut exporter = [0u8; 32];
        stream
            .get_ref()
            .1
            .export_keying_material(&mut exporter, b"EXPORTER-Grid-pairing-v1", None)
            .context("could not bind pairing to the TLS session")?;
        let source = address.ip();
        let (sid, hello) = self
            .pairing
            .start_outbound(source, claim.clone(), exporter, token, None)
            .context("could not start pairing session")?;
        wire::write_message(&mut stream, &hello).await?;
        println!("Connected to pairing peer {}.", claim.device_id);

        loop {
            let message = wire::read_message(&mut stream).await?;
            let dispatch = self
                .pairing
                .on_message(source, claim.clone(), exporter, message)
                .context("pairing protocol rejected the peer message")?;
            for outgoing in dispatch.out {
                wire::write_message(&mut stream, &outgoing).await?;
            }
            if let Event::Paired { peer, .. } = dispatch.event {
                println!("Paired with device {peer}.");
                return Ok(());
            }
            if let Event::Failed(error) = dispatch.event {
                anyhow::bail!("pairing failed: {error}");
            }
            if let Some(pending) = self
                .pairing
                .pending()
                .into_iter()
                .find(|pending| pending.session_id == sid)
            {
                println!(
                    "Compare this SAS with the other device: {} (device {}, fingerprint {}).",
                    pending.sas, pending.peer.device_name, pending.fingerprint
                );
                let decision = prompt_local_decision().await?;
                let approved = matches!(&decision, Decision::Approve { .. });
                let result = self.pairing.decide(sid, decision, false)?;
                for outgoing in result.out {
                    wire::write_message(&mut stream, &outgoing).await?;
                }
                if !approved {
                    anyhow::bail!("pairing rejected locally");
                }
            }
        }
    }

    pub fn transport_context(&self) -> TransportContext {
        TransportContext {
            policy: Arc::new(StorePolicy(self.trust.clone())),
            clock: self.clock.clone(),
            audit: Some(self.audit.clone()),
        }
    }

    pub fn server_config(&self, mode: Mode) -> Result<Arc<rustls::ServerConfig>> {
        tls::build_server_config(&self.certificate, &self.transport_context(), mode)
            .context("could not configure Grid TLS server")
    }

    pub fn client_config(&self, mode: Mode) -> Result<Arc<rustls::ClientConfig>> {
        tls::build_client_config(&self.certificate, &self.transport_context(), mode)
            .context("could not configure Grid TLS client")
    }

    pub fn open_pairing_window(&self, seconds: u64) -> u64 {
        self.pairing.open_window(seconds)
    }

    pub fn ensure_paths(paths: &GridPaths) -> Result<()> {
        paths
            .ensure()
            .context("could not create Grid state directories")
    }
}

async fn serve_pairing_connection(
    runtime: Arc<Runtime>,
    acceptor: TlsAcceptor,
    socket: TcpStream,
    source: SocketAddr,
    channels: Arc<Mutex<HashMap<SessionId, mpsc::UnboundedSender<PairingOutput>>>>,
) -> Result<()> {
    let mut stream =
        tokio::time::timeout(std::time::Duration::from_secs(10), acceptor.accept(socket))
            .await
            .context("pairing TLS handshake timed out")??;
    if stream.get_ref().1.alpn_protocol() != Some(tls::ALPN_PAIRING) {
        anyhow::bail!("peer did not negotiate the Grid pairing protocol");
    }
    let claim = tls::peer_claim(
        stream.get_ref().1.peer_certificates(),
        runtime.clock.as_ref(),
    )
    .context("could not verify pairing peer identity")?;
    let mut exporter = [0u8; 32];
    stream
        .get_ref()
        .1
        .export_keying_material(&mut exporter, b"EXPORTER-Grid-pairing-v1", None)
        .context("could not bind pairing to the TLS session")?;

    let first = wire::read_message(&mut stream).await?;
    let sid = first.session_id();
    let (sender, mut receiver) = mpsc::unbounded_channel();
    {
        let mut active = channels.lock().unwrap_or_else(|error| error.into_inner());
        if active.contains_key(&sid) {
            anyhow::bail!("duplicate live pairing session id");
        }
        active.insert(sid, sender);
    }
    let result = async {
        let mut dispatch = runtime
            .pairing
            .on_message(source.ip(), claim.clone(), exporter, first)
            .context("pairing protocol rejected the initial message")?;
        for outgoing in dispatch.out.drain(..) {
            wire::write_message(&mut stream, &outgoing).await?;
        }
        if matches!(dispatch.event, Event::Paired { .. } | Event::Rejected | Event::Failed(_)) {
            return Ok(());
        }
        loop {
            tokio::select! {
                incoming = wire::read_message(&mut stream) => {
                    let message = incoming?;
                    let dispatch = runtime.pairing
                        .on_message(source.ip(), claim.clone(), exporter, message)
                        .context("pairing protocol rejected the peer message")?;
                    for outgoing in dispatch.out {
                        wire::write_message(&mut stream, &outgoing).await?;
                    }
                    if matches!(dispatch.event, Event::Paired { .. } | Event::Rejected | Event::Failed(_)) {
                        return Ok(());
                    }
                }
                outgoing = receiver.recv() => {
                    let Some(output) = outgoing else {
                        return Ok(());
                    };
                    match output {
                        PairingOutput::Message(message) => {
                            wire::write_message(&mut stream, &message).await?;
                        }
                        PairingOutput::Close => return Ok(()),
                    }
                }
            }
        }
    }
    .await;
    channels
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .remove(&sid);
    runtime.pairing.sweep();
    result
}

async fn pairing_console(
    runtime: Arc<Runtime>,
    channels: Arc<Mutex<HashMap<SessionId, mpsc::UnboundedSender<PairingOutput>>>>,
) -> Result<()> {
    println!(
        "Pairing console: `invite`, `window <seconds>`, `pending`, `approve <session-id> [publisher] [reapprove]`, `reject <session-id>`, `mismatch <session-id>`, `close`, or `exit`."
    );
    let (input_sender, mut input_receiver) = mpsc::unbounded_channel::<String>();
    tokio::spawn(async move {
        let mut lines = BufReader::new(tokio::io::stdin()).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            if input_sender.send(line).is_err() {
                break;
            }
        }
    });
    let mut printed = HashSet::new();
    let mut refresh = tokio::time::interval(std::time::Duration::from_secs(1));
    loop {
        tokio::select! {
            _ = refresh.tick() => {
                for pending in runtime.pairing.pending() {
                    if printed.insert(pending.session_id) {
                        display_pending(&pending);
                    }
                }
            }
            command = input_receiver.recv() => {
                let Some(command) = command else {
                    anyhow::bail!("pairing console input closed");
                };
                let mut parts = command.split_whitespace();
                match parts.next().unwrap_or_default() {
                    "invite" => {
                        let (token, expires) = runtime
                            .pairing
                            .create_token(false)
                            .context("could not create pairing invitation; token capacity may be full")?;
                        let encoded = token.encode();
                        println!(
                            "One-time pairing invitation: {} (expires at Unix time {expires}).",
                            encoded.as_str()
                        );
                    }
                    "window" => {
                        let seconds = parts.next().context("usage: window <seconds>")?
                            .parse::<u64>().context("window duration must be an integer")?;
                        let until = runtime.pairing.open_window(seconds);
                        println!("Pairing window open until Unix time {until}.");
                    }
                    "close" => {
                        runtime.pairing.close_window();
                        println!("Pairing window closed.");
                    }
                    "pending" => {
                        let pending = runtime.pairing.pending();
                        if pending.is_empty() {
                            println!("No pairing requests are awaiting approval.");
                        }
                        for item in pending {
                            printed.insert(item.session_id);
                            display_pending(&item);
                        }
                    }
                    "approve" | "reject" | "mismatch" => {
                        let action = command.split_whitespace().next().unwrap_or_default();
                        let command_name = parts.next().context("missing pairing session id")?;
                        let sid = parse_session_id(command_name)?;
                        let flags: HashSet<&str> = parts.collect();
                        if flags.iter().any(|flag| !matches!(*flag, "publisher" | "reapprove")) {
                            anyhow::bail!("supported approval flags are `publisher` and `reapprove`");
                        }
                        if action != "approve" && !flags.is_empty() {
                            anyhow::bail!("approval flags can only be used with `approve`");
                        }
                        let publisher = flags.contains("publisher");
                        let reapprove = flags.contains("reapprove");
                        let decision = match action {
                            "approve" => {
                                let grants = if publisher {
                                    crate::authorization::permissions::PermissionSet::of(&[
                                        crate::authorization::permissions::Permission::PublishUpdates,
                                    ])
                                } else {
                                    crate::authorization::permissions::PermissionSet::empty()
                                };
                                Decision::Approve {
                                    grants,
                                    scope: crate::authorization::permissions::FileScope::default(),
                                }
                            }
                            "reject" => Decision::Reject,
                            _ => Decision::SasMismatch,
                        };
                        let dispatch = runtime.pairing.decide(sid, decision, reapprove)?;
                        let sender = channels
                            .lock()
                            .unwrap_or_else(|error| error.into_inner())
                            .get(&sid)
                            .cloned()
                            .context("pairing connection is no longer active")?;
                        for message in dispatch.out {
                            sender.send(PairingOutput::Message(message))
                                .map_err(|_| anyhow::anyhow!("pairing connection closed"))?;
                        }
                        if matches!(dispatch.event, Event::Paired { .. } | Event::Rejected | Event::Failed(_)) {
                            sender.send(PairingOutput::Close)
                                .map_err(|_| anyhow::anyhow!("pairing connection closed"))?;
                        }
                        println!("Pairing decision submitted.");
                    }
                    "exit" => return Ok(()),
                    "" => {}
                    _ => println!("Unknown command. Type `pending` or see the pairing console help."),
                }
            }
        }
    }
}

fn display_pending(pending: &crate::pairing::manager::PendingView) {
    println!(
        "Pending device: {}  id={}  fingerprint={}  SAS={}  session={}",
        pending.peer.device_name,
        pending.peer.device_id,
        pending.fingerprint,
        pending.sas,
        hex::encode(pending.session_id),
    );
    if pending.previously_revoked {
        println!("This device was previously revoked; explicit re-approval is required.");
    }
}

fn parse_session_id(value: &str) -> Result<SessionId> {
    let bytes = hex::decode(value).context("session id must be 32 hexadecimal characters")?;
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("session id must be exactly 16 bytes"))
}

async fn prompt_local_decision() -> Result<Decision> {
    println!(
        "After comparing SAS codes, enter `approve`, `approve updates`, `reject`, or `mismatch`:"
    );
    let mut answer = String::new();
    BufReader::new(tokio::io::stdin())
        .read_line(&mut answer)
        .await
        .context("could not read pairing decision")?;
    let mut parts = answer.split_whitespace();
    match parts
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase()
        .as_str()
    {
        "approve" | "y" | "yes" => {
            let grants = if parts
                .next()
                .is_some_and(|grant| grant.eq_ignore_ascii_case("updates"))
            {
                crate::authorization::permissions::PermissionSet::of(&[
                    crate::authorization::permissions::Permission::PublishUpdates,
                ])
            } else {
                crate::authorization::permissions::PermissionSet::empty()
            };
            Ok(Decision::Approve {
                grants,
                scope: crate::authorization::permissions::FileScope::default(),
            })
        }
        "mismatch" => Ok(Decision::SasMismatch),
        _ => Ok(Decision::Reject),
    }
}

pub fn default_paths() -> Result<GridPaths> {
    GridPaths::default_for_user().context("could not resolve Grid's per-user data directory")
}

fn load_or_migrate_identity(
    paths: &GridPaths,
    device_name: &str,
    role: GridRole,
    now: u64,
) -> Result<(Identity, bool)> {
    let modern = (
        paths.identity_secret().exists(),
        paths.identity_public().exists(),
    );
    let legacy_base = paths
        .config_dir
        .parent()
        .context("Grid config directory has no state-directory parent")?;
    let legacy = (
        legacy_base.join("identity.key").exists(),
        legacy_base.join("identity.pub.json").exists(),
    );

    match modern {
        (false, false) => match legacy {
            (true, true) => {
                let identity = crate::storage::cli_files::load_identity(legacy_base)
                    .context("could not load existing CLI identity for safe migration")?;
                files::persist_identity(paths, &identity)
                    .context("could not migrate existing CLI identity")?;
                Ok((identity, false))
            }
            (false, false) => Ok(files::load_or_create_identity(
                paths,
                device_name,
                device_type(),
                role,
                now,
            )?),
            _ => bail!(
                "legacy CLI identity files are incomplete; refusing to generate a different identity"
            ),
        },
        (true, true) => {
            let result =
                files::load_or_create_identity(paths, device_name, device_type(), role, now)?;
            match legacy {
                (true, true) => {
                    let old_identity = crate::storage::cli_files::load_identity(legacy_base)
                        .context("could not validate existing CLI identity")?;
                    if old_identity.device_id() != result.0.device_id()
                        || old_identity.public_key() != result.0.public_key()
                    {
                        bail!("CLI and runtime state contain different Grid identities");
                    }
                }
                (false, false) => {}
                _ => bail!("legacy CLI identity files are incomplete; refusing to continue"),
            }
            Ok(result)
        }
        _ => Err(files::FilesError::IncompleteIdentity.into()),
    }
}

fn device_type() -> DeviceType {
    if cfg!(target_os = "windows") {
        DeviceType::Windows
    } else if cfg!(target_os = "linux") {
        DeviceType::Linux
    } else if cfg!(target_os = "macos") {
        DeviceType::Mac
    } else {
        DeviceType::Other
    }
}

pub fn initialize_from_config_path(config: Config, base: &Path, name: &str) -> Result<Runtime> {
    Runtime::initialize(config, GridPaths::under(base), name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authorization::permissions::{FileScope, Permission, PermissionSet};
    use crate::pairing::trust::PeerStanding;
    use crate::storage::cli_files::{load_trusted_peers, persist_cli_identity};
    use crate::sync::manifest::{ReleaseManifest, collect_release_files};

    #[test]
    fn initializes_identity_root_trust_and_tls_and_reloads_without_replacing_identity() {
        let temp = tempfile::tempdir().unwrap();
        let config = Config::default();
        let paths = GridPaths::under(temp.path());

        let first = Runtime::initialize(config.clone(), paths.clone(), "test-node").unwrap();
        let id = first.identity.device_id();
        let trust = first.trust.read().unwrap();
        let domain = trust.domains().next().unwrap();
        assert!(domain.roots.iter().any(|root| root.device_id == id));
        assert!(matches!(
            trust.standing(&id, &first.identity.public_key()),
            PeerStanding::Unknown
        ));
        drop(trust);
        assert!(paths.transport_cert().is_file());
        assert!(paths.transport_key().is_file());
        assert!(first.server_config(Mode::Pairing).is_ok());
        assert!(first.client_config(Mode::Authenticated).is_ok());

        drop(first);
        let second = Runtime::initialize(config, paths, "different-name").unwrap();
        assert_eq!(second.identity.device_id(), id);
    }

    #[test]
    fn migrates_existing_cli_identity_without_replacing_it() {
        let temp = tempfile::tempdir().unwrap();
        let legacy = crate::storage::cli_files::initialize_identity(temp.path()).unwrap();

        let runtime =
            Runtime::initialize(Config::default(), GridPaths::under(temp.path()), "new-name")
                .unwrap();

        assert_eq!(runtime.identity.device_id(), legacy.device_id());
        assert_eq!(runtime.identity.public_key(), legacy.public_key());
        assert!(GridPaths::under(temp.path()).identity_secret().is_file());
        persist_cli_identity(temp.path(), &runtime.identity).unwrap();
        assert!(
            runtime
                .trust
                .read()
                .unwrap()
                .domains()
                .next()
                .unwrap()
                .roots
                .iter()
                .any(|root| root.device_id == legacy.device_id())
        );
    }

    #[tokio::test]
    async fn two_runtime_instances_pair_over_tls_and_persist_update_publisher_grant() {
        let root_dir = tempfile::tempdir().unwrap();
        let joining_dir = tempfile::tempdir().unwrap();
        let root = Arc::new(
            Runtime::initialize(Config::default(), GridPaths::under(root_dir.path()), "root")
                .unwrap(),
        );
        let joining = Arc::new(
            Runtime::initialize_joining(
                Config::default(),
                GridPaths::under(joining_dir.path()),
                "joining",
            )
            .unwrap(),
        );
        root.open_pairing_window(60);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let acceptor = TlsAcceptor::from(root.server_config(Mode::Pairing).unwrap());
        let channels = Arc::new(Mutex::new(HashMap::new()));
        let server_runtime = root.clone();
        let server_channels = channels.clone();
        let server = tokio::spawn(async move {
            let (socket, source) = listener.accept().await.unwrap();
            serve_pairing_connection(server_runtime, acceptor, socket, source, server_channels)
                .await
                .unwrap();
        });

        let connector =
            tokio_rustls::TlsConnector::from(joining.client_config(Mode::Pairing).unwrap());
        let mut stream = connector
            .connect(
                tls::server_name(),
                TcpStream::connect(address).await.unwrap(),
            )
            .await
            .unwrap();
        let claim = tls::peer_claim(
            stream.get_ref().1.peer_certificates(),
            joining.clock.as_ref(),
        )
        .unwrap();
        let mut exporter = [0u8; 32];
        stream
            .get_ref()
            .1
            .export_keying_material(&mut exporter, b"EXPORTER-Grid-pairing-v1", None)
            .unwrap();
        let (sid, hello) = joining
            .pairing
            .start_outbound(address.ip(), claim.clone(), exporter, None, None)
            .unwrap();
        wire::write_message(&mut stream, &hello).await.unwrap();

        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                if joining
                    .pairing
                    .pending()
                    .iter()
                    .any(|pending| pending.session_id == sid)
                {
                    break;
                }
                let message = wire::read_message(&mut stream).await.unwrap();
                let dispatch = joining
                    .pairing
                    .on_message(address.ip(), claim.clone(), exporter, message)
                    .unwrap();
                for outgoing in dispatch.out {
                    wire::write_message(&mut stream, &outgoing).await.unwrap();
                }
            }
        })
        .await
        .unwrap();
        let root_pending = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                if let Some(pending) = root
                    .pairing
                    .pending()
                    .into_iter()
                    .find(|pending| pending.session_id == sid)
                {
                    break pending;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let joining_pending = joining
            .pairing
            .pending()
            .into_iter()
            .find(|pending| pending.session_id == sid)
            .unwrap();
        assert_eq!(root_pending.sas, joining_pending.sas);

        let root_decision = root
            .pairing
            .decide(
                sid,
                Decision::Approve {
                    grants: PermissionSet::empty(),
                    scope: FileScope::default(),
                },
                false,
            )
            .unwrap();
        let sender = channels.lock().unwrap().get(&sid).cloned().unwrap();
        for message in root_decision.out {
            sender.send(PairingOutput::Message(message)).unwrap();
        }

        let join_decision = joining
            .pairing
            .decide(
                sid,
                Decision::Approve {
                    grants: PermissionSet::of(&[Permission::PublishUpdates]),
                    scope: FileScope::default(),
                },
                false,
            )
            .unwrap();
        for message in join_decision.out {
            wire::write_message(&mut stream, &message).await.unwrap();
        }

        let remote_confirm = wire::read_message(&mut stream).await.unwrap();
        let completion = joining
            .pairing
            .on_message(address.ip(), claim, exporter, remote_confirm)
            .unwrap();
        assert!(matches!(completion.event, Event::Paired { .. }));
        server.await.unwrap();

        let peers = load_trusted_peers(joining_dir.path()).unwrap();
        assert!(peers.iter().any(|peer| {
            peer.device_id == root.identity.device_id().to_string() && peer.can_publish_updates
        }));

        persist_cli_identity(root_dir.path(), &root.identity).unwrap();
        persist_cli_identity(joining_dir.path(), &joining.identity).unwrap();
        let reservation = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let update_address = reservation.local_addr().unwrap();
        drop(reservation);
        let server_state = joining_dir.path().to_path_buf();
        let update_server = tokio::spawn(async move {
            crate::network::protocol::serve_async(server_state, update_address.to_string())
                .await
                .unwrap();
        });

        let root_state = root_dir.path().to_path_buf();
        let expected = joining.identity.device_id().to_string();
        let endpoint = update_address.to_string();
        let mut online_peer = None;
        for _ in 0..50 {
            let state = root_state.clone();
            let address = endpoint.clone();
            let expected_id = expected.clone();
            if let Ok(Ok((peer, _))) = tokio::task::spawn_blocking(move || {
                crate::network::protocol::probe_status(&state, &address, &expected_id)
            })
            .await
            {
                online_peer = Some(peer);
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let online_peer =
            online_peer.expect("paired update service should answer authenticated status");
        let mut heartbeat = HeartbeatTracker::new(
            std::time::Duration::from_secs(5),
            std::time::Duration::from_secs(15),
        );
        heartbeat.record(&online_peer);
        assert!(heartbeat.is_online(&joining.identity.device_id()));

        let source = root_dir.path().join("release-source");
        std::fs::create_dir_all(&source).unwrap();
        std::fs::write(source.join("grid.exe"), b"verified Grid release").unwrap();
        let release_files = collect_release_files(&source).unwrap();
        let manifest =
            ReleaseManifest::sign(&root.identity, "grid".into(), "1".into(), release_files)
                .unwrap();
        let push_state = root_dir.path().to_path_buf();
        let push_address = endpoint;
        let push_source = source.clone();
        tokio::task::spawn_blocking(move || {
            crate::network::protocol::push_release(
                &push_state,
                &push_address,
                &push_source,
                manifest,
            )
        })
        .await
        .unwrap()
        .unwrap();

        let mut sync = crate::sync::manager::SyncManager::new();
        sync.verify_received(joining_dir.path(), "grid", "1")
            .unwrap();
        assert_eq!(
            sync.state(),
            crate::devices::status::SyncState::AwaitingConfirmation
        );
        let install_dir = tempfile::tempdir().unwrap();
        let installed = install_dir.path().join("installed-grid");
        sync.apply_confirmed(joining_dir.path(), "grid", "1", &installed, true)
            .unwrap();
        assert_eq!(
            std::fs::read(installed.join("grid.exe")).unwrap(),
            b"verified Grid release"
        );
        update_server.abort();
    }
}
