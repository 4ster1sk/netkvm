//! Per-client asynchronous connection manager (mTLS 1.3) and pairing.

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::MissedTickBehavior;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

use netkvm_crypto::identity::{CertFingerprint, Identity};
use netkvm_crypto::pairing::pair_client;
use netkvm_crypto::tls::{build_client_config, build_pairing_client_config};
use netkvm_crypto::trust::TrustStore;
use netkvm_ipc::HotkeyBinding;
use netkvm_proto::packet::{read_packet, write_packet, EventPacket};

use crate::config::{ClientConfig, HostConfig, CONFIG_FILE, TRUST_STORE_FILE};
use crate::HostdError;

/// Initial reconnect delay.
pub const INITIAL_BACKOFF: Duration = Duration::from_millis(500);
/// Maximum reconnect delay.
pub const MAX_BACKOFF: Duration = Duration::from_secs(30);
/// TCP / TLS connect timeout.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum duration for a SPAKE2 pairing exchange.
pub const PAIRING_TIMEOUT: Duration = Duration::from_secs(60);
/// Heartbeat interval.
pub const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(1);
/// Consider a connection dead if no packet/heartbeat ACK arrives for this long.
pub const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(3);
/// Default mTLS service port used by `netkvm-clientd run`.
pub const DEFAULT_CLIENT_PORT: u16 = 24800;
/// Default one-shot SPAKE2 pairing port used by `netkvm-clientd pair`.
pub const DEFAULT_PAIRING_PORT: u16 = 24801;

const TLS_SERVER_NAME: &str = "netkvm.local";

/// Events emitted by client connection tasks to the daemon.
#[derive(Debug, Clone)]
pub enum NetworkEvent {
    Connected {
        client_id: String,
    },
    Disconnected {
        client_id: String,
        reason: String,
    },
    ConnectFailed {
        client_id: String,
        reason: String,
    },
    Rtt {
        client_id: String,
        rtt_ms: u32,
    },
    Packet {
        client_id: String,
        packet: EventPacket,
    },
}

enum ConnCommand {
    Send(EventPacket),
    Stop,
}

enum ConnectionEnd {
    Stopped,
    Disconnected(String),
}

struct ClientHandle {
    tx: mpsc::UnboundedSender<ConnCommand>,
    connected: Arc<AtomicBool>,
    rtt_ms: Arc<AtomicU32>,
    join: tokio::task::JoinHandle<()>,
}

/// Manages one reconnect/keepalive task per configured client.
pub struct NetworkManager {
    identity: Identity,
    trust_store_path: PathBuf,
    events_tx: mpsc::UnboundedSender<NetworkEvent>,
    clients: HashMap<String, ClientHandle>,
}

impl NetworkManager {
    /// Create a manager and a channel receiving [`NetworkEvent`]s.
    pub fn new(
        identity: Identity,
        trust_store_path: PathBuf,
    ) -> (Self, mpsc::UnboundedReceiver<NetworkEvent>) {
        let (events_tx, events_rx) = mpsc::unbounded_channel();
        (
            Self {
                identity,
                trust_store_path,
                events_tx,
                clients: HashMap::new(),
            },
            events_rx,
        )
    }

    /// Start (or restart) the connection task for a client.
    pub fn start_client(&mut self, config: ClientConfig) {
        if let Some(old) = self.clients.remove(&config.id) {
            let _ = old.tx.send(ConnCommand::Stop);
            // Detach the old task; it will gracefully send ReleaseAll and exit.
            drop(old.join);
        }

        let client_id = config.id.clone();
        let connected = Arc::new(AtomicBool::new(false));
        let rtt_ms = Arc::new(AtomicU32::new(0));
        let (tx, command_rx) = mpsc::unbounded_channel();
        let join = tokio::spawn(run_client_task(
            config,
            self.identity.clone(),
            self.trust_store_path.clone(),
            self.events_tx.clone(),
            command_rx,
            Arc::clone(&connected),
            Arc::clone(&rtt_ms),
        ));
        self.clients.insert(
            client_id,
            ClientHandle {
                tx,
                connected,
                rtt_ms,
                join,
            },
        );
    }

    /// Stop and remove a client task.
    pub fn remove_client(&mut self, id: &str) {
        if let Some(handle) = self.clients.remove(id) {
            let _ = handle.tx.send(ConnCommand::Stop);
            drop(handle.join);
        }
    }

    /// Return `true` if the client's TLS connection is currently up.
    pub fn is_connected(&self, id: &str) -> bool {
        self.clients
            .get(id)
            .is_some_and(|h| h.connected.load(Ordering::Relaxed))
    }

    /// Latest measured round-trip time in milliseconds (0 if unknown).
    pub fn rtt_ms(&self, id: &str) -> u32 {
        self.clients
            .get(id)
            .map_or(0, |h| h.rtt_ms.load(Ordering::Relaxed))
    }

    /// Send a packet to a connected client. Returns `false` if disconnected.
    pub fn send(&self, id: &str, packet: EventPacket) -> bool {
        let Some(handle) = self.clients.get(id) else {
            return false;
        };
        if !handle.connected.load(Ordering::Relaxed) {
            return false;
        }
        handle.tx.send(ConnCommand::Send(packet)).is_ok()
    }

    /// Ask every connected client to release all keys/buttons.
    pub fn release_all(&self) {
        for handle in self.clients.values() {
            if handle.connected.load(Ordering::Relaxed) {
                let _ = handle.tx.send(ConnCommand::Send(EventPacket::ReleaseAll));
            }
        }
    }

    /// Stop all client tasks, allowing each to send `ReleaseAll` first.
    pub async fn shutdown(&mut self) {
        let mut joins = Vec::new();
        for (_, handle) in self.clients.drain() {
            let _ = handle.tx.send(ConnCommand::Stop);
            joins.push(handle.join);
        }
        for join in joins {
            let _ = tokio::time::timeout(Duration::from_secs(1), join).await;
        }
    }
}

/// Compute the next exponential backoff delay, capped at [`MAX_BACKOFF`].
pub fn next_backoff(current: Duration) -> Duration {
    current.saturating_mul(2).min(MAX_BACKOFF)
}

/// Deterministic client ID derived from the peer certificate fingerprint.
pub fn client_id_for_fingerprint(fingerprint: &CertFingerprint) -> String {
    let hex = fingerprint.to_hex();
    format!("client-{}", &hex[..8])
}

/// Derive the persistent mTLS client address from the pairing address.
///
/// `netkvm-clientd pair` listens on port [`DEFAULT_PAIRING_PORT`] (`24801`) by
/// default while `netkvm-clientd run` serves mTLS on [`DEFAULT_CLIENT_PORT`]
/// (`24800`). When the pairing address uses the default pairing port, rewrite
/// it to the default mTLS port; custom ports are preserved as-is.
pub fn pairing_addr_to_client_addr(pairing_addr: &str) -> String {
    let trimmed = pairing_addr.trim();
    if let Ok(mut sock) = trimmed.parse::<std::net::SocketAddr>() {
        if sock.port() == DEFAULT_PAIRING_PORT {
            sock.set_port(DEFAULT_CLIENT_PORT);
        }
        return sock.to_string();
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':') {
        if port_str.parse::<u16>() == Ok(DEFAULT_PAIRING_PORT) {
            return format!("{host}:{DEFAULT_CLIENT_PORT}");
        }
    }
    trimmed.to_string()
}

async fn run_client_task(
    config: ClientConfig,
    identity: Identity,
    trust_store_path: PathBuf,
    events_tx: mpsc::UnboundedSender<NetworkEvent>,
    mut command_rx: mpsc::UnboundedReceiver<ConnCommand>,
    connected: Arc<AtomicBool>,
    rtt_ms: Arc<AtomicU32>,
) {
    let client_id = config.id.clone();
    let mut backoff = INITIAL_BACKOFF;

    loop {
        // Process any pending commands before dialing.
        loop {
            match command_rx.try_recv() {
                Ok(ConnCommand::Stop) | Err(mpsc::error::TryRecvError::Disconnected) => {
                    connected.store(false, Ordering::SeqCst);
                    return;
                }
                Ok(ConnCommand::Send(_)) => continue,
                Err(mpsc::error::TryRecvError::Empty) => break,
            }
        }

        match connect_once(&config, &identity, &trust_store_path).await {
            Ok(stream) => {
                backoff = INITIAL_BACKOFF;
                connected.store(true, Ordering::SeqCst);
                let _ = events_tx.send(NetworkEvent::Connected {
                    client_id: client_id.clone(),
                });

                let end =
                    handle_connection(stream, &client_id, &mut command_rx, &events_tx, &rtt_ms)
                        .await;

                connected.store(false, Ordering::SeqCst);
                rtt_ms.store(0, Ordering::SeqCst);
                match end {
                    ConnectionEnd::Stopped => return,
                    ConnectionEnd::Disconnected(reason) => {
                        let _ = events_tx.send(NetworkEvent::Disconnected {
                            client_id: client_id.clone(),
                            reason,
                        });
                    }
                }
            }
            Err(e) => {
                let reason = e.to_string();
                eprintln!("netkvm-hostd: client {client_id} connect failed: {reason}");
                let _ = events_tx.send(NetworkEvent::ConnectFailed {
                    client_id: client_id.clone(),
                    reason,
                });
            }
        }

        // Wait before reconnecting, but stay responsive to Stop commands.
        tokio::select! {
            _ = tokio::time::sleep(backoff) => {
                backoff = next_backoff(backoff);
            }
            cmd = command_rx.recv() => {
                match cmd {
                    Some(ConnCommand::Stop) | None => return,
                    Some(ConnCommand::Send(_)) => {
                        // Drop outgoing packets while disconnected.
                    }
                }
            }
        }
    }
}

async fn connect_once(
    config: &ClientConfig,
    identity: &Identity,
    trust_store_path: &Path,
) -> Result<TlsStream<TcpStream>, HostdError> {
    let trust_store = TrustStore::load(trust_store_path)?;
    let tls_config = build_client_config(identity, &trust_store)?;
    let connector = TlsConnector::from(Arc::new(tls_config));

    let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(&config.addr))
        .await
        .map_err(|_| {
            HostdError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "TCP connect timed out",
            ))
        })??;
    tcp.set_nodelay(true)?;

    let server_name = ServerName::try_from(TLS_SERVER_NAME)
        .map_err(|e| HostdError::Pairing(format!("invalid TLS server name: {e}")))?;
    let stream = tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(server_name, tcp))
        .await
        .map_err(|_| {
            HostdError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "TLS handshake timed out",
            ))
        })??;
    Ok(stream)
}

async fn handle_connection(
    stream: TlsStream<TcpStream>,
    client_id: &str,
    command_rx: &mut mpsc::UnboundedReceiver<ConnCommand>,
    events_tx: &mpsc::UnboundedSender<NetworkEvent>,
    rtt_ms: &AtomicU32,
) -> ConnectionEnd {
    handle_connection_io(
        stream,
        client_id,
        command_rx,
        events_tx,
        rtt_ms,
        HEARTBEAT_INTERVAL,
        HEARTBEAT_TIMEOUT,
    )
    .await
}

async fn handle_connection_io<S>(
    stream: S,
    client_id: &str,
    command_rx: &mut mpsc::UnboundedReceiver<ConnCommand>,
    events_tx: &mpsc::UnboundedSender<NetworkEvent>,
    rtt_ms: &AtomicU32,
    heartbeat_interval: Duration,
    heartbeat_timeout: Duration,
) -> ConnectionEnd
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (mut reader, mut writer) = tokio::io::split(stream);
    let mut heartbeat = tokio::time::interval(heartbeat_interval);
    heartbeat.set_missed_tick_behavior(MissedTickBehavior::Delay);
    // Consume the immediate first tick.
    heartbeat.tick().await;

    let mut seq: u32 = 0;
    let mut pending: Option<(u32, Instant)> = None;
    let mut last_activity = Instant::now();

    loop {
        tokio::select! {
            command = command_rx.recv() => {
                match command {
                    Some(ConnCommand::Send(packet)) => {
                        if let Err(e) = write_packet(&mut writer, &packet).await {
                            return ConnectionEnd::Disconnected(e.to_string());
                        }
                    }
                    Some(ConnCommand::Stop) | None => {
                        let _ = write_packet(&mut writer, &EventPacket::ReleaseAll).await;
                        let _ = writer.shutdown().await;
                        return ConnectionEnd::Stopped;
                    }
                }
            }
            packet = read_packet(&mut reader) => {
                match packet {
                    Ok(Some(EventPacket::HeartbeatAck { seq: ack_seq })) => {
                        last_activity = Instant::now();
                        if let Some((sent_seq, sent_at)) = pending {
                            if sent_seq == ack_seq {
                                let elapsed = sent_at.elapsed().as_millis();
                                let millis = elapsed.min(u32::MAX as u128) as u32;
                                rtt_ms.store(millis, Ordering::Relaxed);
                                let _ = events_tx.send(NetworkEvent::Rtt {
                                    client_id: client_id.to_string(),
                                    rtt_ms: millis,
                                });
                                pending = None;
                            }
                        }
                    }
                    Ok(Some(EventPacket::Heartbeat { seq: incoming })) => {
                        last_activity = Instant::now();
                        if let Err(e) = write_packet(&mut writer, &EventPacket::HeartbeatAck { seq: incoming }).await {
                            return ConnectionEnd::Disconnected(e.to_string());
                        }
                    }
                    Ok(Some(packet)) => {
                        last_activity = Instant::now();
                        let _ = events_tx.send(NetworkEvent::Packet {
                            client_id: client_id.to_string(),
                            packet,
                        });
                    }
                    Ok(None) => return ConnectionEnd::Disconnected("connection closed".into()),
                    Err(e) => return ConnectionEnd::Disconnected(e.to_string()),
                }
            }
            _ = heartbeat.tick() => {
                if last_activity.elapsed() >= heartbeat_timeout {
                    return ConnectionEnd::Disconnected("heartbeat timeout".into());
                }
                seq = seq.wrapping_add(1);
                if let Err(e) = write_packet(&mut writer, &EventPacket::Heartbeat { seq }).await {
                    return ConnectionEnd::Disconnected(e.to_string());
                }
                pending = Some((seq, Instant::now()));
            }
        }
    }
}

/// Perform the client half of PIN pairing against `addr`.
pub async fn pair_with_device(
    identity: &Identity,
    trust_store: &mut TrustStore,
    addr: &str,
    pin: &str,
    peer_name: &str,
) -> Result<CertFingerprint, HostdError> {
    let (tls_config, _captured) = build_pairing_client_config(identity)?;
    let connector = TlsConnector::from(Arc::new(tls_config));

    let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| {
            HostdError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "pairing TCP connect timed out",
            ))
        })??;
    tcp.set_nodelay(true)?;

    let server_name = ServerName::try_from(TLS_SERVER_NAME)
        .map_err(|e| HostdError::Pairing(format!("invalid TLS server name: {e}")))?;
    let mut stream = tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(server_name, tcp))
        .await
        .map_err(|_| {
            HostdError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "pairing TLS handshake timed out",
            ))
        })??;
    let fingerprint = tokio::time::timeout(
        PAIRING_TIMEOUT,
        pair_client(&mut stream, pin, identity, trust_store, peer_name),
    )
    .await
    .map_err(|_| HostdError::Pairing("pairing exchange timed out".into()))??;
    Ok(fingerprint)
}

/// Result of a completed pairing flow, including the persisted config.
#[derive(Debug, Clone)]
pub struct PairingOutcome {
    pub client_id: String,
    pub fingerprint: CertFingerprint,
    pub client: ClientConfig,
    pub config: HostConfig,
    pub trust_store: TrustStore,
}

/// Pair with a device and persist both the trust store and `config.toml`.
///
/// The caller starts the returned client's connection task in
/// [`NetworkManager`] (via [`NetworkManager::start_client`]).
pub async fn perform_pairing(
    config_dir: &Path,
    identity: &Identity,
    addr: String,
    pin: String,
    display_name: String,
    hotkey: Option<HotkeyBinding>,
) -> Result<PairingOutcome, HostdError> {
    let trust_store_path = config_dir.join(TRUST_STORE_FILE);
    let config_path = config_dir.join(CONFIG_FILE);

    let mut trust_store = TrustStore::load(&trust_store_path)?;
    let fingerprint =
        pair_with_device(identity, &mut trust_store, &addr, &pin, &display_name).await?;
    trust_store.save(&trust_store_path)?;

    let mut config = HostConfig::load(&config_path)?;
    let client_id = client_id_for_fingerprint(&fingerprint);
    let client_addr = pairing_addr_to_client_addr(&addr);
    let mut client = config.find_client(&client_id).cloned().unwrap_or_else(|| {
        ClientConfig::new(client_id.clone(), display_name.clone(), client_addr.clone())
    });
    client.name = display_name;
    client.addr = client_addr;
    client.fingerprint = fingerprint.to_hex();
    if hotkey.is_some() {
        client.hotkey = hotkey;
    }
    config.upsert_client(client.clone());
    config.save(&config_path)?;

    Ok(PairingOutcome {
        client_id,
        fingerprint,
        client,
        config,
        trust_store,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_doubles_and_caps() {
        let mut delay = INITIAL_BACKOFF;
        assert_eq!(delay, Duration::from_millis(500));
        delay = next_backoff(delay);
        assert_eq!(delay, Duration::from_secs(1));
        delay = next_backoff(delay);
        assert_eq!(delay, Duration::from_secs(2));
        for _ in 0..20 {
            delay = next_backoff(delay);
        }
        assert_eq!(delay, MAX_BACKOFF);
    }

    #[test]
    fn client_id_is_derived_from_fingerprint() {
        let fp = CertFingerprint([0xAB; 32]);
        assert_eq!(client_id_for_fingerprint(&fp), "client-abababab");
    }

    #[test]
    fn pairing_addr_rewrites_default_pairing_port_to_client_port() {
        assert_eq!(
            pairing_addr_to_client_addr("192.168.1.20:24801"),
            "192.168.1.20:24800"
        );
        assert_eq!(pairing_addr_to_client_addr("[::1]:24801"), "[::1]:24800");
        assert_eq!(
            pairing_addr_to_client_addr("raspberrypi.local:24801"),
            "raspberrypi.local:24800"
        );
        // Custom non-default ports are preserved unchanged.
        assert_eq!(
            pairing_addr_to_client_addr("192.168.1.20:25000"),
            "192.168.1.20:25000"
        );
        assert_eq!(
            pairing_addr_to_client_addr("raspberrypi.local:24800"),
            "raspberrypi.local:24800"
        );
    }

    #[tokio::test]
    async fn heartbeat_timeout_disconnects_unresponsive_peer() {
        let (host_io, _peer_io) = tokio::io::duplex(1024);
        let (_cmd_tx, mut cmd_rx) = mpsc::unbounded_channel();
        let (events_tx, _events_rx) = mpsc::unbounded_channel();
        let rtt_ms = AtomicU32::new(0);

        let end = tokio::time::timeout(
            Duration::from_secs(2),
            handle_connection_io(
                host_io,
                "client-test",
                &mut cmd_rx,
                &events_tx,
                &rtt_ms,
                Duration::from_millis(25),
                Duration::from_millis(80),
            ),
        )
        .await
        .expect("heartbeat timeout must fire promptly");

        match end {
            ConnectionEnd::Disconnected(reason) => {
                assert!(
                    reason.contains("heartbeat timeout"),
                    "unexpected disconnect reason: {reason}"
                );
            }
            ConnectionEnd::Stopped => panic!("expected heartbeat timeout disconnect"),
        }
    }
}
