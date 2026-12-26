//! mTLS 1.3 client daemon listener and one-shot SPAKE2 pairing server.
//!
//! Designed for single-threaded Tokio execution on memory-constrained devices
//! (Raspberry Pi 512 MB):
//!
//! * Strict mTLS 1.3 with certificate fingerprint pinning ([`TrustStore`]).
//! * At most one active host session at a time; a newly authenticated host
//!   safely releases all held keys from the previous host before taking over.
//! * Dead-Man's Switch releases all held inputs on disconnect, protocol error,
//!   host takeover, or heartbeat timeout (default 3 seconds).

use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use netkvm_crypto::identity::{CertFingerprint, Identity};
use netkvm_crypto::pairing::{generate_pin, pair_server};
use netkvm_crypto::tls::{build_pairing_server_config, build_server_config};
use netkvm_crypto::trust::TrustStore;
use netkvm_proto::keymap::ModifierRemap;
use netkvm_proto::packet::{read_packet, write_packet, EventPacket, Platform};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Semaphore};
use tokio::time::{sleep_until, timeout, Instant as TokioInstant};
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor;

use crate::config::PROTOCOL_VERSION;
use crate::injector::InputInjector;
use crate::state::{ClientState, DEFAULT_HEARTBEAT_TIMEOUT};
use crate::ClientdError;

/// Maximum time allowed for a peer to complete the TLS 1.3 handshake.
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum concurrent in-flight TLS handshakes to bound memory on 512 MB Pi.
const MAX_CONCURRENT_HANDSHAKES: usize = 8;
/// Interval for polling local keyboard LED state while a host is connected.
const LED_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// Runtime configuration for the mTLS client daemon server.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// Human-readable client name sent in `ClientHello`.
    pub client_name: String,
    /// Dead-Man's Switch timeout when no packets arrive from the active host.
    pub heartbeat_timeout: Duration,
    /// Optional client-side modifier/JIS remapping.
    pub remap: ModifierRemap,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            client_name: default_client_name(),
            heartbeat_timeout: DEFAULT_HEARTBEAT_TIMEOUT,
            remap: ModifierRemap::none(),
        }
    }
}

/// Return the protocol [`Platform`] for the current target OS.
pub const fn current_platform() -> Platform {
    #[cfg(target_os = "linux")]
    {
        Platform::Linux
    }
    #[cfg(target_os = "windows")]
    {
        Platform::Windows
    }
    #[cfg(target_os = "macos")]
    {
        Platform::MacOs
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        Platform::Other
    }
}

/// Best-effort default client name derived from environment or static fallback.
pub fn default_client_name() -> String {
    for var in ["HOSTNAME", "COMPUTERNAME"] {
        if let Ok(val) = std::env::var(var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return trimmed.to_owned();
            }
        }
    }
    "netkvm-client".to_owned()
}

struct AuthenticatedPeer {
    stream: TlsStream<TcpStream>,
}

type FileStamp = Option<(Option<SystemTime>, u64)>;

fn file_stamp(path: &Path) -> FileStamp {
    let meta = std::fs::metadata(path).ok()?;
    Some((meta.modified().ok(), meta.len()))
}

struct AcceptorReloader {
    identity: Identity,
    trust_store_path: Option<PathBuf>,
    last_stamp: FileStamp,
    acceptor: TlsAcceptor,
}

impl AcceptorReloader {
    fn new(
        identity: Identity,
        trust_store: &TrustStore,
        trust_store_path: Option<PathBuf>,
    ) -> Result<Self, ClientdError> {
        let tls_cfg = build_server_config(&identity, trust_store)?;
        let last_stamp = trust_store_path.as_deref().and_then(file_stamp);
        Ok(Self {
            identity,
            trust_store_path,
            last_stamp,
            acceptor: TlsAcceptor::from(Arc::new(tls_cfg)),
        })
    }

    /// Return a `TlsAcceptor`, transparently reloading `truststore.toml` when
    /// its modification time or length has changed (e.g. after `pair`/`revoke`).
    fn current(&mut self) -> TlsAcceptor {
        let Some(path) = self.trust_store_path.as_deref() else {
            return self.acceptor.clone();
        };
        let stamp = file_stamp(path);
        if stamp != self.last_stamp {
            match TrustStore::load(path).and_then(|store| {
                build_server_config(&self.identity, &store).map(|c| (c, store.len()))
            }) {
                Ok((tls_cfg, count)) => {
                    eprintln!(
                        "netkvm-clientd: reloaded trust store from {} ({count} trusted host(s))",
                        path.display()
                    );
                    self.acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
                    self.last_stamp = stamp;
                }
                Err(err) => {
                    eprintln!(
                        "netkvm-clientd: failed to reload trust store {}: {err}",
                        path.display()
                    );
                }
            }
        }
        self.acceptor.clone()
    }
}

/// Bind `bind_addr` and serve authenticated mTLS host connections until
/// `shutdown` completes.
pub async fn run_server<I, F>(
    bind_addr: SocketAddr,
    identity: Identity,
    trust_store: TrustStore,
    injector: I,
    config: ServerConfig,
    shutdown: F,
) -> Result<(), ClientdError>
where
    I: InputInjector,
    F: Future<Output = ()>,
{
    let listener = TcpListener::bind(bind_addr).await?;
    serve_listener(listener, identity, trust_store, injector, config, shutdown).await
}

/// Bind `bind_addr` and serve authenticated mTLS host connections, automatically
/// reloading `trust_store_path` whenever it changes on disk.
pub async fn run_server_with_reload<I, F>(
    bind_addr: SocketAddr,
    identity: Identity,
    trust_store: TrustStore,
    trust_store_path: PathBuf,
    injector: I,
    config: ServerConfig,
    shutdown: F,
) -> Result<(), ClientdError>
where
    I: InputInjector,
    F: Future<Output = ()>,
{
    let listener = TcpListener::bind(bind_addr).await?;
    serve_listener_with_reload(
        listener,
        identity,
        trust_store,
        Some(trust_store_path),
        injector,
        config,
        shutdown,
    )
    .await
}

/// Serve authenticated mTLS host connections on a pre-bound [`TcpListener`]
/// until `shutdown` completes.
pub async fn serve_listener<I, F>(
    listener: TcpListener,
    identity: Identity,
    trust_store: TrustStore,
    injector: I,
    config: ServerConfig,
    shutdown: F,
) -> Result<(), ClientdError>
where
    I: InputInjector,
    F: Future<Output = ()>,
{
    serve_listener_with_reload(
        listener,
        identity,
        trust_store,
        None,
        injector,
        config,
        shutdown,
    )
    .await
}

/// Serve authenticated mTLS host connections on a pre-bound [`TcpListener`],
/// optionally watching `trust_store_path` for on-disk updates (`pair`/`revoke`).
pub async fn serve_listener_with_reload<I, F>(
    listener: TcpListener,
    identity: Identity,
    trust_store: TrustStore,
    trust_store_path: Option<PathBuf>,
    injector: I,
    config: ServerConfig,
    shutdown: F,
) -> Result<(), ClientdError>
where
    I: InputInjector,
    F: Future<Output = ()>,
{
    let mut reloader = AcceptorReloader::new(identity, &trust_store, trust_store_path)?;
    let mut state = ClientState::with_options(injector, config.remap, config.heartbeat_timeout);

    // Channel delivering newly authenticated mTLS peers so that unauthenticated
    // or slow handshakes never interrupt the currently active host session.
    let (auth_tx, mut auth_rx) = mpsc::channel::<AuthenticatedPeer>(4);
    let handshake_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_HANDSHAKES));

    let mut active: Option<AuthenticatedPeer> = None;
    let mut heartbeat_deadline = TokioInstant::now() + config.heartbeat_timeout;
    let mut led_interval = tokio::time::interval(LED_POLL_INTERVAL);
    led_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    tokio::pin!(shutdown);

    loop {
        if let Some(peer) = active.as_mut() {
            let deadline_sleep = sleep_until(heartbeat_deadline);
            tokio::pin!(deadline_sleep);

            tokio::select! {
                () = &mut shutdown => {
                    let _ = state.release_all();
                    break;
                }
                accept_res = listener.accept() => {
                    if let Ok((tcp, _addr)) = accept_res {
                        let _ = tcp.set_nodelay(true);
                        spawn_tls_handshake(
                            reloader.current(),
                            tcp,
                            auth_tx.clone(),
                            Arc::clone(&handshake_sem),
                        );
                    }
                }
                maybe_new = auth_rx.recv() => {
                    if let Some(mut new_peer) = maybe_new {
                        // Safely release all inputs held by the previous host before switching.
                        let _ = state.release_all();
                        state.reset_led_cache();
                        if send_client_hello(&mut new_peer.stream, &config.client_name).await.is_ok() {
                            state.touch(Instant::now());
                            heartbeat_deadline = TokioInstant::now() + config.heartbeat_timeout;
                            active = Some(new_peer);
                        } else {
                            active = None;
                        }
                    }
                }
                pkt_res = read_packet(&mut peer.stream) => {
                    match pkt_res {
                        Ok(Some(packet)) => {
                            heartbeat_deadline = TokioInstant::now() + config.heartbeat_timeout;
                            match state.handle_packet(packet) {
                                Ok(Some(reply)) => {
                                    if write_packet(&mut peer.stream, &reply).await.is_err() {
                                        let _ = state.release_all();
                                        active = None;
                                    }
                                }
                                Ok(None) => {}
                                Err(_) => {
                                    let _ = state.release_all();
                                    active = None;
                                }
                            }
                        }
                        Ok(None) | Err(_) => {
                            // Clean EOF or protocol/transport error -> Dead-Man's Switch.
                            let _ = state.release_all();
                            active = None;
                        }
                    }
                }
                () = &mut deadline_sleep => {
                    // Heartbeat timeout expired -> Dead-Man's Switch.
                    let _ = state.release_all();
                    active = None;
                }
                _ = led_interval.tick() => {
                    if let Some(led_pkt) = state.poll_led_state() {
                        if write_packet(&mut peer.stream, &led_pkt).await.is_err() {
                            let _ = state.release_all();
                            active = None;
                        }
                    }
                }
            }
        } else {
            tokio::select! {
                () = &mut shutdown => {
                    let _ = state.release_all();
                    break;
                }
                accept_res = listener.accept() => {
                    if let Ok((tcp, _addr)) = accept_res {
                        let _ = tcp.set_nodelay(true);
                        spawn_tls_handshake(
                            reloader.current(),
                            tcp,
                            auth_tx.clone(),
                            Arc::clone(&handshake_sem),
                        );
                    }
                }
                maybe_new = auth_rx.recv() => {
                    if let Some(mut new_peer) = maybe_new {
                        state.reset_led_cache();
                        if send_client_hello(&mut new_peer.stream, &config.client_name).await.is_ok() {
                            state.touch(Instant::now());
                            heartbeat_deadline = TokioInstant::now() + config.heartbeat_timeout;
                            active = Some(new_peer);
                        }
                    }
                }
            }
        }
    }

    let _ = active.take();
    let _ = state.release_all();
    Ok(())
}

fn spawn_tls_handshake(
    acceptor: TlsAcceptor,
    tcp: TcpStream,
    auth_tx: mpsc::Sender<AuthenticatedPeer>,
    semaphore: Arc<Semaphore>,
) {
    let Ok(permit) = semaphore.try_acquire_owned() else {
        // Too many concurrent handshakes in flight; drop immediately to bound memory.
        drop(tcp);
        return;
    };
    tokio::spawn(async move {
        let _permit = permit;
        if let Ok(Ok(stream)) = timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await {
            let _ = auth_tx.send(AuthenticatedPeer { stream }).await;
        }
    });
}

async fn send_client_hello(
    stream: &mut TlsStream<TcpStream>,
    client_name: &str,
) -> Result<(), ClientdError> {
    let hello = EventPacket::ClientHello {
        client_name: client_name.to_owned(),
        platform: current_platform(),
        protocol_version: PROTOCOL_VERSION,
    };
    write_packet(stream, &hello).await?;
    Ok(())
}

/// Run a one-shot SPAKE2 pairing listener on `bind_addr`.
///
/// Generates a fresh 6-digit PIN, invokes `on_ready(local_addr, &pin)` so the
/// caller can display it, waits up to `timeout_dur` for a single pairing
/// attempt, and persists the peer's certificate fingerprint to
/// `trust_store_path` on success.
pub async fn run_pairing_server<F>(
    bind_addr: SocketAddr,
    identity: &Identity,
    trust_store_path: &Path,
    peer_name: &str,
    timeout_dur: Duration,
    on_ready: F,
) -> Result<CertFingerprint, ClientdError>
where
    F: FnOnce(SocketAddr, &str),
{
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let pin = generate_pin();
    on_ready(local_addr, &pin);
    run_pairing_listener(
        listener,
        identity,
        trust_store_path,
        peer_name,
        &pin,
        timeout_dur,
    )
    .await
}

/// Run a one-shot SPAKE2 pairing exchange on a pre-bound [`TcpListener`] using
/// the supplied `pin`.
pub async fn run_pairing_listener(
    listener: TcpListener,
    identity: &Identity,
    trust_store_path: &Path,
    peer_name: &str,
    pin: &str,
    timeout_dur: Duration,
) -> Result<CertFingerprint, ClientdError> {
    let (tls_cfg, _captured) = build_pairing_server_config(identity)?;
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

    timeout(timeout_dur, async {
        let (tcp, _peer_addr) = listener.accept().await?;
        let _ = tcp.set_nodelay(true);

        let mut tls_stream = timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(tcp))
            .await
            .map_err(|_| ClientdError::Pairing("pairing TLS handshake timed out".into()))?
            .map_err(ClientdError::Io)?;

        let mut trust_store = TrustStore::load(trust_store_path)?;
        let fingerprint =
            pair_server(&mut tls_stream, pin, identity, &mut trust_store, peer_name).await?;
        trust_store.save(trust_store_path)?;
        Ok::<CertFingerprint, ClientdError>(fingerprint)
    })
    .await
    .map_err(|_| ClientdError::Pairing("pairing timed out waiting for host".into()))?
}
