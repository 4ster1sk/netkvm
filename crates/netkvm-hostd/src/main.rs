use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use clap::Parser;
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio::time::MissedTickBehavior;

use netkvm_crypto::identity::{CertFingerprint, Identity};
use netkvm_crypto::trust::TrustStore;
use netkvm_ipc::{
    Error, IpcEvent, IpcRequest, IpcResponse, PairingResult, StateSnapshot, TargetId,
};
use netkvm_proto::packet::{EventPacket, Platform};

use netkvm_hostd::coalesce::{MouseCoalescer, MouseDelta};
use netkvm_hostd::config::{
    resolve_config_dir, ClientConfig, HostConfig, CONFIG_FILE, DEFAULT_MOUSE_COALESCE_MS,
    IDENTITY_CERT_FILE, IDENTITY_KEY_FILE, TRUST_STORE_FILE,
};
use netkvm_hostd::hotkey::{HotkeyDecision, HotkeyEngine, SwitchDecision};
use netkvm_hostd::input::{InputEvent, InputOptions, InputService};
use netkvm_hostd::ipc_server::{bind_socket, serve, IncomingRequest};
use netkvm_hostd::network::{perform_pairing, NetworkEvent, NetworkManager, PairingOutcome};
use netkvm_hostd::HostdError;

#[derive(Debug, Parser)]
#[command(name = "netkvm-hostd", version, about = "netkvm host daemon")]
struct Args {
    /// Configuration directory (defaults to ~/.config/netkvm or /etc/netkvm).
    #[arg(long)]
    config_dir: Option<PathBuf>,
    /// Unix domain socket for the GUI IPC server.
    #[arg(long, default_value = "/run/netkvm/hostd.sock")]
    socket: PathBuf,
    /// Do not grab physical devices (for testing).
    #[arg(long)]
    no_grab: bool,
}

enum PairingEvent {
    Finished {
        reply: oneshot::Sender<IpcResponse>,
        result: Result<PairingOutcome, HostdError>,
    },
}

struct Daemon {
    config: HostConfig,
    config_path: PathBuf,
    trust_store_path: PathBuf,
    engine: HotkeyEngine,
    coalescer: MouseCoalescer,
    network: NetworkManager,
    input: InputService,
    event_tx: broadcast::Sender<IpcEvent>,
    last_errors: std::collections::HashMap<String, String>,
}

impl Daemon {
    fn snapshot(&self) -> StateSnapshot {
        let available_devices = self.input.devices();
        let captured_devices = if self.config.captured_devices.is_empty() {
            available_devices.clone()
        } else {
            available_devices
                .iter()
                .filter(|d| self.config.captured_devices.contains(&d.path))
                .cloned()
                .collect()
        };
        let clients = self
            .config
            .clients
            .iter()
            .map(|c| {
                c.to_status(
                    self.network.is_connected(&c.id),
                    self.network.rtt_ms(&c.id),
                    self.last_errors.get(&c.id).cloned(),
                )
            })
            .collect();
        StateSnapshot {
            active_target: self.engine.active_target().clone(),
            local_hotkey: self.config.local_hotkey.clone(),
            clients,
            captured_devices,
            available_devices,
        }
    }

    fn broadcast_state(&self) {
        let _ = self.event_tx.send(IpcEvent::StateChanged(self.snapshot()));
    }

    fn save_config(&self) -> Result<(), HostdError> {
        self.config.save(&self.config_path)?;
        Ok(())
    }

    fn active_client(&self) -> Option<&ClientConfig> {
        match self.engine.active_target() {
            TargetId::Client(id) => self.config.find_client(id),
            TargetId::Local => None,
        }
    }

    fn send_release_all_to(&mut self, target: &TargetId) {
        match target {
            TargetId::Local => self.input.emit_local(EventPacket::ReleaseAll),
            TargetId::Client(id) => {
                self.network.send(id, EventPacket::ReleaseAll);
            }
        }
    }

    fn apply_switch(&mut self, decision: &SwitchDecision) {
        if decision.release_all {
            self.send_release_all_to(&decision.from);
        }
        self.broadcast_state();
    }

    fn forward_packet(&mut self, packet: EventPacket) {
        match self.engine.active_target().clone() {
            TargetId::Local => self.input.emit_local(packet),
            TargetId::Client(id) => {
                self.network.send(&id, packet);
            }
        }
    }

    fn flush_mouse(&mut self) {
        if let Some(delta) = self.coalescer.flush() {
            self.send_mouse_delta(delta);
        }
    }

    fn send_mouse_delta(&mut self, delta: MouseDelta) {
        if delta.dx == 0 && delta.dy == 0 {
            return;
        }
        self.forward_packet(EventPacket::MouseMove {
            dx: delta.dx,
            dy: delta.dy,
        });
    }

    fn tick(&mut self) {
        if let Some(delta) = self.coalescer.flush_if_due(Instant::now()) {
            self.send_mouse_delta(delta);
        }
    }

    fn handle_input(&mut self, event: InputEvent) {
        match event {
            InputEvent::Key { hid_usage, pressed } => {
                self.flush_mouse();
                let decision = self
                    .engine
                    .handle_key_checked(hid_usage, pressed, |target| match target {
                        TargetId::Local => true,
                        TargetId::Client(id) => self.network.is_connected(id),
                    });
                match decision {
                    HotkeyDecision::ForwardKey { hid_usage, pressed } => {
                        let mapped = self
                            .active_client()
                            .map_or(hid_usage, |c| c.modifier_remap.apply(hid_usage));
                        self.forward_packet(EventPacket::Key {
                            hid_usage: mapped,
                            pressed,
                        });
                    }
                    HotkeyDecision::Suppress => {}
                    HotkeyDecision::Switch(sw) => self.apply_switch(&sw),
                    HotkeyDecision::ForwardMouseButton { .. } => {}
                }
            }
            InputEvent::MouseButton { button, pressed } => {
                self.flush_mouse();
                match self.engine.handle_mouse_button(button, pressed) {
                    HotkeyDecision::ForwardMouseButton { button, pressed } => {
                        self.forward_packet(EventPacket::MouseButton { button, pressed });
                    }
                    HotkeyDecision::Suppress => {}
                    HotkeyDecision::Switch(sw) => self.apply_switch(&sw),
                    HotkeyDecision::ForwardKey { .. } => {}
                }
            }
            InputEvent::MouseMove { dx, dy } => {
                let sensitivity = self.active_client().map_or(1.0, |c| c.mouse_sensitivity);
                let window_ms = self
                    .active_client()
                    .map_or(DEFAULT_MOUSE_COALESCE_MS, |c| c.mouse_coalesce_ms);
                let desired_window = Duration::from_millis(window_ms as u64);
                if self.coalescer.window() != desired_window {
                    self.flush_mouse();
                    self.coalescer = MouseCoalescer::with_window(desired_window);
                }
                let (dx, dy) = scale_mouse(sensitivity, dx, dy);
                if let Some(delta) = self.coalescer.push(dx, dy, Instant::now()) {
                    self.send_mouse_delta(delta);
                }
            }
            InputEvent::MouseWheel { dx, dy, high_res } => {
                self.flush_mouse();
                self.forward_packet(EventPacket::MouseWheel { dx, dy, high_res });
            }
        }
    }

    fn handle_network_event(&mut self, event: NetworkEvent) {
        match event {
            NetworkEvent::Connected { client_id } => {
                eprintln!("netkvm-hostd: client {client_id} connected");
                self.last_errors.remove(&client_id);
                self.broadcast_state();
            }
            NetworkEvent::Disconnected { client_id, reason } => {
                eprintln!("netkvm-hostd: client {client_id} disconnected: {reason}");
                self.last_errors.insert(client_id.clone(), reason);
                if self.engine.active_target() == &TargetId::Client(client_id.clone()) {
                    self.coalescer.clear();
                    if let Some(sw) = self.engine.force_switch(TargetId::Local) {
                        self.apply_switch(&sw);
                    }
                }
                self.broadcast_state();
            }
            NetworkEvent::ConnectFailed { client_id, reason } => {
                let changed = self.last_errors.get(&client_id) != Some(&reason);
                if changed {
                    self.last_errors.insert(client_id, reason);
                    self.broadcast_state();
                }
            }
            NetworkEvent::Rtt { .. } => {
                self.broadcast_state();
            }
            NetworkEvent::Packet { client_id, packet } => match packet {
                EventPacket::LedState { caps, num, scroll } => {
                    if self.engine.active_target() == &TargetId::Client(client_id) {
                        self.input.set_leds(caps, num, scroll);
                    }
                }
                EventPacket::ClientHello { platform, .. } => {
                    let platform = platform_name(platform).to_string();
                    if let Some(client) = self.config.find_client_mut(&client_id) {
                        if client.platform != platform {
                            client.platform = platform;
                            let _ = self.save_config();
                        }
                    }
                    self.broadcast_state();
                }
                _ => {}
            },
        }
    }

    fn handle_request(&mut self, request: IpcRequest) -> IpcResponse {
        match request {
            IpcRequest::GetState => IpcResponse::StateSnapshot(self.snapshot()),
            IpcRequest::Subscribe => IpcResponse::Ok,
            IpcRequest::ListInputDevices => {
                self.input.rescan();
                IpcResponse::InputDevices(self.input.devices())
            }
            IpcRequest::SwitchTarget { target } => {
                if let TargetId::Client(id) = &target {
                    if self.config.find_client(id).is_none() {
                        return IpcResponse::Error(Error::new(format!("unknown client: {id}")));
                    }
                    if !self.network.is_connected(id) {
                        return IpcResponse::Error(Error::new(format!(
                            "client is not connected: {id}"
                        )));
                    }
                }
                self.flush_mouse();
                if let Some(sw) = self.engine.force_switch(target) {
                    self.apply_switch(&sw);
                }
                IpcResponse::StateSnapshot(self.snapshot())
            }
            IpcRequest::StartPairing { .. } => {
                IpcResponse::Error(Error::new("pairing is handled asynchronously"))
            }
            IpcRequest::UpdateClientConfig {
                client_id,
                display_name,
                hotkey,
                mouse_sensitivity,
                mouse_coalesce_ms,
                modifier_remap,
            } => {
                let Some(client) = self.config.find_client_mut(&client_id) else {
                    return IpcResponse::Error(Error::new(format!("unknown client: {client_id}")));
                };
                if let Some(name) = display_name {
                    client.name = name;
                }
                if let Some(hotkey) = hotkey {
                    client.hotkey = hotkey;
                }
                if let Some(sensitivity) = mouse_sensitivity {
                    if sensitivity.is_finite() && sensitivity > 0.0 {
                        client.mouse_sensitivity = sensitivity;
                    }
                }
                if let Some(ms) = mouse_coalesce_ms {
                    client.mouse_coalesce_ms = ms;
                }
                if let Some(remap) = modifier_remap {
                    client.modifier_remap = remap;
                }
                if let Err(e) = self.save_config() {
                    return IpcResponse::Error(Error::new(e.to_string()));
                }
                self.engine
                    .set_client_rules(self.config.client_hotkey_rules());
                self.broadcast_state();
                IpcResponse::StateSnapshot(self.snapshot())
            }
            IpcRequest::RemoveClient { client_id } => {
                let Some(removed) = self.config.find_client(&client_id).cloned() else {
                    return IpcResponse::Error(Error::new(format!("unknown client: {client_id}")));
                };
                self.config.remove_client(&client_id);
                self.network.remove_client(&client_id);
                self.last_errors.remove(&client_id);
                if let Ok(fingerprint) = removed.fingerprint.parse::<CertFingerprint>() {
                    if let Ok(mut store) = TrustStore::load(&self.trust_store_path) {
                        if store.remove(&fingerprint) {
                            let _ = store.save(&self.trust_store_path);
                        }
                    }
                }
                if self.engine.active_target() == &TargetId::Client(client_id.clone()) {
                    self.coalescer.clear();
                    if let Some(sw) = self.engine.force_switch(TargetId::Local) {
                        self.apply_switch(&sw);
                    }
                }
                if let Err(e) = self.save_config() {
                    return IpcResponse::Error(Error::new(e.to_string()));
                }
                self.engine
                    .set_client_rules(self.config.client_hotkey_rules());
                self.broadcast_state();
                IpcResponse::StateSnapshot(self.snapshot())
            }
            IpcRequest::SetLocalHotkey { hotkey } => {
                self.config.local_hotkey = hotkey;
                if let Err(e) = self.save_config() {
                    return IpcResponse::Error(Error::new(e.to_string()));
                }
                self.engine
                    .set_local_hotkey(self.config.local_hotkey.clone());
                self.broadcast_state();
                IpcResponse::StateSnapshot(self.snapshot())
            }
            IpcRequest::SetCapturedDevices { device_paths } => {
                self.config.captured_devices = device_paths.clone();
                if let Err(e) = self.save_config() {
                    return IpcResponse::Error(Error::new(e.to_string()));
                }
                self.input.set_captured_devices(device_paths);
                self.broadcast_state();
                IpcResponse::StateSnapshot(self.snapshot())
            }
        }
    }

    fn finish_pairing(
        &mut self,
        reply: oneshot::Sender<IpcResponse>,
        result: Result<PairingOutcome, HostdError>,
    ) {
        match result {
            Ok(outcome) => {
                // Merge into the authoritative in-memory config so edits made
                // while pairing was in flight are never clobbered.
                self.config.upsert_client(outcome.client.clone());
                if let Err(e) = self.save_config() {
                    eprintln!("netkvm-hostd: failed to save config after pairing: {e}");
                }
                self.engine
                    .set_client_rules(self.config.client_hotkey_rules());
                self.network.start_client(outcome.client.clone());
                self.broadcast_state();
                let _ = reply.send(IpcResponse::PairingResult(PairingResult::success(
                    outcome.client_id,
                )));
            }
            Err(e) => {
                let _ = reply.send(IpcResponse::PairingResult(PairingResult::failure(
                    e.to_string(),
                )));
            }
        }
    }
}

fn scale_mouse(sensitivity: f32, dx: i16, dy: i16) -> (i16, i16) {
    let sensitivity = if sensitivity.is_finite() && sensitivity > 0.0 {
        sensitivity
    } else {
        1.0
    };
    let scale = |v: i16| -> i16 {
        let scaled = (f32::from(v) * sensitivity).round();
        scaled.clamp(f32::from(i16::MIN), f32::from(i16::MAX)) as i16
    };
    (scale(dx), scale(dy))
}

fn platform_name(platform: Platform) -> &'static str {
    match platform {
        Platform::Windows => "windows",
        Platform::Linux => "linux",
        Platform::MacOs => "macos",
        Platform::Android => "android",
        Platform::Ios => "ios",
        Platform::Other => "other",
    }
}

fn load_or_create_identity(config_dir: &Path) -> Result<Identity, HostdError> {
    let cert_path = config_dir.join(IDENTITY_CERT_FILE);
    let key_path = config_dir.join(IDENTITY_KEY_FILE);
    if cert_path.exists() && key_path.exists() {
        Ok(Identity::load_from_files(&cert_path, &key_path)?)
    } else {
        let identity = Identity::generate("netkvm-host")?;
        identity.save_to_files(&cert_path, &key_path)?;
        Ok(identity)
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                let _ = signal.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}

async fn run(args: Args) -> Result<(), HostdError> {
    let config_dir = resolve_config_dir(args.config_dir);
    std::fs::create_dir_all(&config_dir)?;
    let config_path = config_dir.join(CONFIG_FILE);
    let trust_store_path = config_dir.join(TRUST_STORE_FILE);

    let config = HostConfig::load(&config_path)?;
    let identity = load_or_create_identity(&config_dir)?;

    let (event_tx, _) = broadcast::channel::<IpcEvent>(64);
    let (request_tx, mut request_rx) = mpsc::unbounded_channel::<IncomingRequest>();
    let (pairing_tx, mut pairing_rx) = mpsc::unbounded_channel::<PairingEvent>();

    let listener = bind_socket(&args.socket).await?;
    let server_task = tokio::spawn(serve(listener, request_tx, event_tx.clone()));

    let mut input = InputService::start(InputOptions {
        input_dir: PathBuf::from("/dev/input"),
        captured_devices: config.captured_devices.clone(),
        no_grab: args.no_grab,
    });
    let mut input_events = input
        .take_events()
        .expect("fresh InputService exposes an event receiver");

    let (mut network, mut network_rx) =
        NetworkManager::new(identity.clone(), trust_store_path.clone());
    for client in &config.clients {
        network.start_client(client.clone());
    }

    let engine = HotkeyEngine::new(config.local_hotkey.clone(), config.client_hotkey_rules());
    let mut daemon = Daemon {
        config,
        config_path,
        trust_store_path,
        engine,
        coalescer: MouseCoalescer::new(DEFAULT_MOUSE_COALESCE_MS),
        network,
        input,
        event_tx,
        last_errors: std::collections::HashMap::new(),
    };

    let mut ticker = tokio::time::interval(Duration::from_millis(1));
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    ticker.tick().await;

    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                break;
            }
            request = request_rx.recv() => {
                let Some(incoming) = request else { continue; };
                let IncomingRequest { request, reply } = incoming;
                match request {
                    IpcRequest::StartPairing { addr, pin, display_name, hotkey } => {
                        let config_dir = config_dir.clone();
                        let identity = identity.clone();
                        let pairing_tx = pairing_tx.clone();
                        tokio::spawn(async move {
                            let result = perform_pairing(
                                &config_dir,
                                &identity,
                                addr,
                                pin,
                                display_name,
                                hotkey,
                            )
                            .await;
                            let _ = pairing_tx.send(PairingEvent::Finished { reply, result });
                        });
                    }
                    request => {
                        let response = daemon.handle_request(request);
                        let _ = reply.send(response);
                    }
                }
            }
            pairing = pairing_rx.recv() => {
                if let Some(PairingEvent::Finished { reply, result }) = pairing {
                    daemon.finish_pairing(reply, result);
                }
            }
            event = network_rx.recv() => {
                if let Some(event) = event {
                    daemon.handle_network_event(event);
                }
            }
            event = input_events.recv() => {
                if let Some(event) = event {
                    daemon.handle_input(event);
                }
            }
            _ = ticker.tick() => {
                daemon.tick();
            }
        }
    }

    // Clean shutdown: release all keys on clients, stop tasks, and close all
    // input fds (which releases EVIOCGRAB deterministically).
    daemon.coalescer.clear();
    daemon.network.release_all();
    daemon.network.shutdown().await;
    daemon.input.shutdown();
    server_task.abort();
    let _ = std::fs::remove_file(&args.socket);
    Ok(())
}

#[tokio::main]
async fn main() {
    let args = Args::parse();
    if let Err(e) = run(args).await {
        eprintln!("netkvm-hostd: fatal error: {e}");
        std::process::exit(1);
    }
}
