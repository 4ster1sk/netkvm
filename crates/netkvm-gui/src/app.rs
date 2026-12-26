//! Main `iced::daemon` application state, update logic, and view rendering.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use iced::futures::SinkExt;
use iced::widget::{
    button, column, container, horizontal_rule, horizontal_space, row, scrollable, slider,
    text_input,
};
use iced::{window, Alignment, Border, Color, Element, Length, Size, Subscription, Task, Theme};
use tokio::sync::mpsc;

use netkvm_ipc::{
    ClientStatus, InputDeviceInfo, IpcRequest, IpcResponse, PairingResult, StateSnapshot, TargetId,
};

use crate::font::{ui_checkbox as checkbox, ui_text as text};

use crate::hotkey_ui::{
    format_hotkey, view_hotkey_editor, HotkeyDraft, RemapFlags, EMERGENCY_ESCAPE_LABEL,
};
use crate::ipc_client::{
    send_request, subscribe_stream, ConnectionStatus, IpcStreamEvent, DEFAULT_SOCKET_PATH,
};
use crate::tray::{TrayCommand, TrayController, TrayState};

/// Startup configuration passed from the CLI.
#[derive(Debug, Clone)]
pub struct AppConfig {
    pub socket_path: PathBuf,
    pub start_minimized: bool,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            socket_path: PathBuf::from(DEFAULT_SOCKET_PATH),
            start_minimized: false,
        }
    }
}

/// Active navigation tab in the main window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Targets,
    Pairing,
    Devices,
}

/// Editable draft for a paired client's configuration.
#[derive(Debug, Clone, PartialEq)]
pub struct ClientEditDraft {
    pub display_name: String,
    pub mouse_sensitivity: f32,
    pub mouse_coalesce_ms: u8,
    pub remap: RemapFlags,
    pub use_hotkey: bool,
    pub hotkey: HotkeyDraft,
}

impl ClientEditDraft {
    /// Initialize a draft from a [`ClientStatus`] snapshot.
    pub fn from_status(client: &ClientStatus) -> Self {
        Self {
            display_name: client.name.clone(),
            mouse_sensitivity: client.mouse_sensitivity,
            mouse_coalesce_ms: client.mouse_coalesce_ms,
            remap: RemapFlags::from_ipc(&client.modifier_remap),
            use_hotkey: client.hotkey.is_some(),
            hotkey: client
                .hotkey
                .as_ref()
                .map(HotkeyDraft::from_binding)
                .unwrap_or_else(HotkeyDraft::default_client),
        }
    }

    /// Build the [`IpcRequest::UpdateClientConfig`] for `client_id`.
    pub fn to_request(&self, client_id: String) -> IpcRequest {
        let hotkey = if self.use_hotkey {
            Some(Some(self.hotkey.to_binding()))
        } else {
            Some(None)
        };
        IpcRequest::UpdateClientConfig {
            client_id,
            display_name: Some(self.display_name.trim().to_string()),
            hotkey,
            mouse_sensitivity: Some(self.mouse_sensitivity),
            mouse_coalesce_ms: Some(self.mouse_coalesce_ms),
            modifier_remap: Some(self.remap.to_ipc()),
        }
    }
}

/// Form state for the pairing tab.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingForm {
    pub addr: String,
    pub pin: String,
    pub display_name: String,
    pub use_hotkey: bool,
    pub hotkey: HotkeyDraft,
    pub in_progress: bool,
    pub status_message: Option<Result<String, String>>,
}

impl Default for PairingForm {
    fn default() -> Self {
        Self {
            addr: "192.168.1.20:24801".to_string(),
            pin: String::new(),
            display_name: String::new(),
            use_hotkey: true,
            hotkey: HotkeyDraft::default_client(),
            in_progress: false,
            status_message: None,
        }
    }
}

impl PairingForm {
    /// Validate inputs and construct a [`IpcRequest::StartPairing`].
    pub fn build_request(&self) -> Result<IpcRequest, String> {
        let addr = validate_addr(&self.addr)?;
        let pin = validate_pin(&self.pin)?;
        let display_name = self.display_name.trim().to_string();
        if display_name.is_empty() {
            return Err("表示名を入力してください".to_string());
        }
        let hotkey = self.use_hotkey.then(|| self.hotkey.to_binding());
        Ok(IpcRequest::StartPairing {
            addr,
            pin,
            display_name,
            hotkey,
        })
    }
}

/// Validate a 6-digit pairing PIN.
pub fn validate_pin(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.len() == 6 && trimmed.bytes().all(|b| b.is_ascii_digit()) {
        Ok(trimmed.to_string())
    } else {
        Err("PIN は 6 桁の数字で入力してください".to_string())
    }
}

/// Validate a client `host:port` (or `IP:Port`) address string.
pub fn validate_addr(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("クライアントアドレス (IP:Port) を入力してください".to_string());
    }
    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        if sock.port() > 0 {
            return Ok(trimmed.to_string());
        }
        return Err("ポート番号は 1 以上を指定してください".to_string());
    }
    // Also accept hostname:port (e.g., `macbook.local:24801`).
    if let Some((host, port_str)) = trimmed.rsplit_once(':') {
        let host = host.trim();
        if !host.is_empty() && !host.contains(char::is_whitespace) {
            if let Ok(port) = port_str.parse::<u16>() {
                if port > 0 {
                    return Ok(trimmed.to_string());
                }
            }
        }
    }
    Err("アドレスは IP:Port 形式で入力してください (例: 192.168.1.20:24801)".to_string())
}

/// Format a SHA-256 hex certificate fingerprint in a compact readable form.
pub fn short_fingerprint(fp: &str) -> String {
    let clean = fp.trim();
    if clean.is_empty() {
        return "未取得".to_string();
    }
    if clean.len() <= 16 {
        return clean.to_string();
    }
    format!("{}…{}", &clean[..8], &clean[clean.len() - 8..])
}

/// Application messages processed by [`App::update`].
#[derive(Debug, Clone)]
pub enum Message {
    // Window & tray lifecycle
    WindowCloseRequested(window::Id),
    TrayReady(TrayController),
    TrayCommandReceived(TrayCommand),
    TraySynced,

    // IPC stream & one-shot responses
    IpcEvent(IpcStreamEvent),
    RequestFinished(Result<IpcResponse, String>),
    PairingFinished(Result<IpcResponse, String>),
    DevicesListed(Result<IpcResponse, String>),

    // Navigation & global actions
    SelectTab(Tab),
    SwitchTarget(TargetId),
    DismissBanner,

    // Local hotkey editing
    ToggleEditLocalHotkey,
    LocalHotkeyToggleMod(u16),
    LocalHotkeySelectTrigger(u16),
    SaveLocalHotkey,

    // Client card interactions
    ToggleExpandClient(String),
    ClientDraftName(String, String),
    ClientDraftSensitivity(String, f32),
    ClientDraftCoalesce(String, u8),
    ClientDraftSwapSuperCmd(String, bool),
    ClientDraftSwapCtrlCmd(String, bool),
    ClientDraftJisToMacIme(String, bool),
    ClientDraftUseHotkey(String, bool),
    ClientDraftToggleMod(String, u16),
    ClientDraftSelectTrigger(String, u16),
    SaveClientConfig(String),
    AskRemoveClient(String),
    CancelRemoveClient,
    ConfirmRemoveClient(String),

    // Pairing form
    PairingAddrChanged(String),
    PairingPinChanged(String),
    PairingNameChanged(String),
    PairingUseHotkeyToggled(bool),
    PairingToggleMod(u16),
    PairingSelectTrigger(u16),
    StartPairing,

    // Input devices tab
    ToggleDevicePath(String, bool),
    ClearDeviceSelection,
    ApplyCapturedDevices,
    RescanDevices,
}

/// Main GUI application state.
pub struct App {
    pub config: AppConfig,
    pub main_window: Option<window::Id>,
    pub connection: ConnectionStatus,
    pub snapshot: Option<StateSnapshot>,
    pub active_tab: Tab,

    pub editing_local_hotkey: bool,
    pub local_hotkey_draft: HotkeyDraft,

    pub expanded_client_id: Option<String>,
    pub client_drafts: BTreeMap<String, ClientEditDraft>,
    pub confirm_delete_client_id: Option<String>,

    pub pairing: PairingForm,

    pub selected_device_paths: BTreeSet<String>,
    pub devices_dirty: bool,
    pub banner_message: Option<(bool, String)>,

    tray: Option<TrayController>,
    tray_rx: Arc<Mutex<Option<mpsc::UnboundedReceiver<TrayCommand>>>>,
}

impl App {
    /// Construct the initial application state and startup tasks.
    pub fn new(config: AppConfig) -> (Self, Task<Message>) {
        let (tray_tx, tray_rx) = mpsc::unbounded_channel();
        let initial_window_visible = !config.start_minimized;

        let mut app = Self {
            config,
            main_window: None,
            connection: ConnectionStatus::Connecting,
            snapshot: None,
            active_tab: Tab::Targets,
            editing_local_hotkey: false,
            local_hotkey_draft: HotkeyDraft::default(),
            expanded_client_id: None,
            client_drafts: BTreeMap::new(),
            confirm_delete_client_id: None,
            pairing: PairingForm::default(),
            selected_device_paths: BTreeSet::new(),
            devices_dirty: false,
            banner_message: None,
            tray: None,
            tray_rx: Arc::new(Mutex::new(Some(tray_rx))),
        };

        let mut tasks = Vec::new();
        if initial_window_visible {
            let (id, open_task) = window::open(main_window_settings());
            app.main_window = Some(id);
            tasks.push(open_task.discard());
        }

        let initial_tray_state = app.tray_state();
        tasks.push(Task::perform(
            TrayController::spawn(initial_tray_state, tray_tx),
            Message::TrayReady,
        ));

        (app, Task::batch(tasks))
    }

    /// Construct a headless state instance for pure unit tests (without opening
    /// a window or touching D-Bus).
    #[cfg(test)]
    pub fn new_for_test(config: AppConfig) -> Self {
        Self {
            config,
            main_window: None,
            connection: ConnectionStatus::Connecting,
            snapshot: None,
            active_tab: Tab::Targets,
            editing_local_hotkey: false,
            local_hotkey_draft: HotkeyDraft::default(),
            expanded_client_id: None,
            client_drafts: BTreeMap::new(),
            confirm_delete_client_id: None,
            pairing: PairingForm::default(),
            selected_device_paths: BTreeSet::new(),
            devices_dirty: false,
            banner_message: None,
            tray: None,
            tray_rx: Arc::new(Mutex::new(None)),
        }
    }

    /// Window title for `iced::daemon`.
    pub fn title(&self, _window: window::Id) -> String {
        format!("netkvm — {}", self.active_target_label())
    }

    /// Theme for `iced::daemon`.
    pub fn theme(&self, _window: window::Id) -> Theme {
        Theme::Dark
    }

    /// Subscriptions for IPC state stream, tray commands, and window close
    /// requests.
    pub fn subscription(&self) -> Subscription<Message> {
        let socket_path = self.config.socket_path.clone();
        let ipc_sub = Subscription::run_with_id("ipc-stream", subscribe_stream(socket_path))
            .map(Message::IpcEvent);

        let tray_rx = Arc::clone(&self.tray_rx);
        let tray_sub = Subscription::run_with_id(
            "tray-commands",
            iced::stream::channel(16, move |mut output| async move {
                let rx_opt = tray_rx.lock().ok().and_then(|mut guard| guard.take());
                if let Some(mut rx) = rx_opt {
                    while let Some(cmd) = rx.recv().await {
                        let _ = output.send(cmd).await;
                    }
                }
                // Keep the subscription alive if the receiver was already taken
                // or closed so iced does not spin-restart it.
                std::future::pending::<()>().await;
            }),
        )
        .map(Message::TrayCommandReceived);

        let close_sub = window::close_requests().map(Message::WindowCloseRequested);

        Subscription::batch([ipc_sub, tray_sub, close_sub])
    }

    /// Whether the daemon IPC connection is currently established.
    pub fn is_connected(&self) -> bool {
        matches!(self.connection, ConnectionStatus::Connected)
    }

    /// Human-readable label of the current active target.
    pub fn active_target_label(&self) -> String {
        match &self.snapshot {
            Some(snap) => match &snap.active_target {
                TargetId::Local => "ローカル PC".to_string(),
                TargetId::Client(id) => snap
                    .clients
                    .iter()
                    .find(|c| &c.id == id)
                    .map(|c| {
                        if c.name.is_empty() {
                            c.id.clone()
                        } else {
                            c.name.clone()
                        }
                    })
                    .unwrap_or_else(|| id.clone()),
            },
            None => "ローカル PC".to_string(),
        }
    }

    /// Build the current [`TrayState`] snapshot.
    pub fn tray_state(&self) -> TrayState {
        TrayState::from_snapshot(
            self.is_connected(),
            self.main_window.is_some(),
            self.snapshot.as_ref(),
        )
    }

    /// Apply a new [`ConnectionStatus`] from the IPC stream.
    pub fn apply_connection_status(&mut self, status: ConnectionStatus) {
        self.connection = status;
    }

    /// Apply a [`StateSnapshot`] received from `netkvm-hostd`.
    pub fn apply_snapshot(&mut self, snapshot: StateSnapshot) {
        if !self.editing_local_hotkey {
            self.local_hotkey_draft = HotkeyDraft::from_binding(&snapshot.local_hotkey);
        }

        // Remove stale drafts for clients that no longer exist.
        let valid_ids: BTreeSet<&str> = snapshot.clients.iter().map(|c| c.id.as_str()).collect();
        self.client_drafts
            .retain(|id, _| valid_ids.contains(id.as_str()));
        if let Some(expanded) = &self.expanded_client_id {
            if !valid_ids.contains(expanded.as_str()) {
                self.expanded_client_id = None;
            }
        }
        if let Some(confirm_id) = &self.confirm_delete_client_id {
            if !valid_ids.contains(confirm_id.as_str()) {
                self.confirm_delete_client_id = None;
            }
        }

        if !self.devices_dirty {
            self.sync_selected_devices_from_snapshot(&snapshot);
        }

        self.snapshot = Some(snapshot);
    }

    /// Update only the `available_devices` list after `ListInputDevices`.
    pub fn apply_device_list(&mut self, devices: Vec<InputDeviceInfo>) {
        if let Some(snap) = &mut self.snapshot {
            snap.available_devices = devices;
            if !self.devices_dirty {
                let cloned = snap.clone();
                self.sync_selected_devices_from_snapshot(&cloned);
            }
        }
    }

    fn sync_selected_devices_from_snapshot(&mut self, snapshot: &StateSnapshot) {
        let avail_paths: BTreeSet<&str> = snapshot
            .available_devices
            .iter()
            .map(|d| d.path.as_str())
            .collect();
        let cap_paths: BTreeSet<String> = snapshot
            .captured_devices
            .iter()
            .map(|d| d.path.clone())
            .collect();

        // When all available devices are captured (the default when
        // `captured_devices` config is empty), represent it as empty selection
        // ("all physical devices automatic").
        if cap_paths.is_empty()
            || (!avail_paths.is_empty()
                && avail_paths.len() == cap_paths.len()
                && avail_paths.iter().all(|p| cap_paths.contains(*p)))
        {
            self.selected_device_paths.clear();
        } else {
            self.selected_device_paths = cap_paths;
        }
    }

    /// Apply a [`PairingResult`] to the pairing form state.
    pub fn apply_pairing_result(&mut self, result: PairingResult) {
        self.pairing.in_progress = false;
        if result.ok {
            let id_str = result.client_id.unwrap_or_default();
            self.pairing.pin.clear();
            self.pairing.status_message = Some(Ok(format!(
                "ペアリングに成功しました (クライアント ID: {id_str})"
            )));
            self.banner_message =
                Some((true, "新しいクライアントをペアリングしました".to_string()));
        } else {
            let err = result
                .error
                .unwrap_or_else(|| "不明なペアリングエラー".to_string());
            self.pairing.status_message = Some(Err(format!("ペアリング失敗: {err}")));
        }
    }

    fn sync_tray_task(&self) -> Task<Message> {
        let Some(tray) = self.tray.clone() else {
            return Task::none();
        };
        let state = self.tray_state();
        Task::perform(
            async move {
                tray.update(state).await;
            },
            |()| Message::TraySynced,
        )
    }

    fn send_ipc_task(&self, request: IpcRequest) -> Task<Message> {
        let socket_path = self.config.socket_path.clone();
        Task::perform(send_request(socket_path, request), Message::RequestFinished)
    }

    /// Process a [`Message`] and return any follow-up [`Task`].
    pub fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::WindowCloseRequested(id) => {
                if self.main_window == Some(id) {
                    self.main_window = None;
                }
                Task::batch([window::close(id), self.sync_tray_task()])
            }
            Message::TrayReady(controller) => {
                self.tray = Some(controller);
                self.sync_tray_task()
            }
            Message::TraySynced => Task::none(),
            Message::TrayCommandReceived(cmd) => match cmd {
                TrayCommand::ToggleWindow => {
                    if let Some(id) = self.main_window.take() {
                        Task::batch([window::close(id), self.sync_tray_task()])
                    } else {
                        let (id, open_task) = window::open(main_window_settings());
                        self.main_window = Some(id);
                        Task::batch([open_task.discard(), self.sync_tray_task()])
                    }
                }
                TrayCommand::SwitchTarget(target) => {
                    self.send_ipc_task(IpcRequest::SwitchTarget { target })
                }
                TrayCommand::Quit => iced::exit(),
            },
            Message::IpcEvent(event) => match event {
                IpcStreamEvent::StatusChanged(status) => {
                    self.apply_connection_status(status);
                    self.sync_tray_task()
                }
                IpcStreamEvent::Snapshot(snapshot) => {
                    self.apply_snapshot(snapshot);
                    self.sync_tray_task()
                }
            },
            Message::RequestFinished(result) => match result {
                Ok(IpcResponse::StateSnapshot(snapshot)) => {
                    self.apply_snapshot(snapshot);
                    self.sync_tray_task()
                }
                Ok(IpcResponse::Ok) => Task::none(),
                Ok(IpcResponse::Error(err)) => {
                    self.banner_message = Some((false, format!("エラー: {}", err.message)));
                    Task::none()
                }
                Ok(_) => Task::none(),
                Err(err) => {
                    self.banner_message = Some((false, err));
                    Task::none()
                }
            },
            Message::PairingFinished(result) => match result {
                Ok(IpcResponse::PairingResult(res)) => {
                    self.apply_pairing_result(res);
                    self.sync_tray_task()
                }
                Ok(IpcResponse::Error(err)) => {
                    self.pairing.in_progress = false;
                    self.pairing.status_message = Some(Err(format!("エラー: {}", err.message)));
                    Task::none()
                }
                Ok(other) => {
                    self.pairing.in_progress = false;
                    self.pairing.status_message =
                        Some(Err(format!("予期しない応答を受信しました: {other:?}")));
                    Task::none()
                }
                Err(err) => {
                    self.pairing.in_progress = false;
                    self.pairing.status_message = Some(Err(err));
                    Task::none()
                }
            },
            Message::DevicesListed(result) => match result {
                Ok(IpcResponse::InputDevices(devices)) => {
                    self.apply_device_list(devices);
                    self.banner_message =
                        Some((true, "入力デバイス一覧を再スキャンしました".to_string()));
                    Task::none()
                }
                Ok(IpcResponse::Error(err)) => {
                    self.banner_message = Some((false, format!("エラー: {}", err.message)));
                    Task::none()
                }
                Ok(_) => Task::none(),
                Err(err) => {
                    self.banner_message = Some((false, err));
                    Task::none()
                }
            },
            Message::SelectTab(tab) => {
                self.active_tab = tab;
                Task::none()
            }
            Message::SwitchTarget(target) => {
                self.send_ipc_task(IpcRequest::SwitchTarget { target })
            }
            Message::DismissBanner => {
                self.banner_message = None;
                Task::none()
            }
            Message::ToggleEditLocalHotkey => {
                self.editing_local_hotkey = !self.editing_local_hotkey;
                if self.editing_local_hotkey {
                    if let Some(snap) = &self.snapshot {
                        self.local_hotkey_draft = HotkeyDraft::from_binding(&snap.local_hotkey);
                    }
                }
                Task::none()
            }
            Message::LocalHotkeyToggleMod(hid) => {
                self.local_hotkey_draft.toggle_modifier(hid);
                Task::none()
            }
            Message::LocalHotkeySelectTrigger(hid) => {
                self.local_hotkey_draft.set_trigger(hid);
                Task::none()
            }
            Message::SaveLocalHotkey => {
                self.editing_local_hotkey = false;
                let hotkey = self.local_hotkey_draft.to_binding();
                self.banner_message =
                    Some((true, "ローカル復帰ショートカットを更新しました".into()));
                self.send_ipc_task(IpcRequest::SetLocalHotkey { hotkey })
            }
            Message::ToggleExpandClient(client_id) => {
                if self.expanded_client_id.as_deref() == Some(client_id.as_str()) {
                    self.expanded_client_id = None;
                } else {
                    if let Some(client) = self
                        .snapshot
                        .as_ref()
                        .and_then(|s| s.clients.iter().find(|c| c.id == client_id))
                    {
                        self.client_drafts
                            .insert(client_id.clone(), ClientEditDraft::from_status(client));
                    }
                    self.expanded_client_id = Some(client_id);
                }
                self.confirm_delete_client_id = None;
                Task::none()
            }
            Message::ClientDraftName(id, name) => {
                if let Some(d) = self.client_drafts.get_mut(&id) {
                    d.display_name = name;
                }
                Task::none()
            }
            Message::ClientDraftSensitivity(id, val) => {
                if let Some(d) = self.client_drafts.get_mut(&id) {
                    d.mouse_sensitivity = (val * 10.0).round() / 10.0;
                }
                Task::none()
            }
            Message::ClientDraftCoalesce(id, ms) => {
                if let Some(d) = self.client_drafts.get_mut(&id) {
                    d.mouse_coalesce_ms = ms;
                }
                Task::none()
            }
            Message::ClientDraftSwapSuperCmd(id, val) => {
                if let Some(d) = self.client_drafts.get_mut(&id) {
                    d.remap.swap_super_cmd = val;
                }
                Task::none()
            }
            Message::ClientDraftSwapCtrlCmd(id, val) => {
                if let Some(d) = self.client_drafts.get_mut(&id) {
                    d.remap.swap_ctrl_cmd = val;
                }
                Task::none()
            }
            Message::ClientDraftJisToMacIme(id, val) => {
                if let Some(d) = self.client_drafts.get_mut(&id) {
                    d.remap.jis_to_mac_ime = val;
                }
                Task::none()
            }
            Message::ClientDraftUseHotkey(id, val) => {
                if let Some(d) = self.client_drafts.get_mut(&id) {
                    d.use_hotkey = val;
                }
                Task::none()
            }
            Message::ClientDraftToggleMod(id, hid) => {
                if let Some(d) = self.client_drafts.get_mut(&id) {
                    d.hotkey.toggle_modifier(hid);
                }
                Task::none()
            }
            Message::ClientDraftSelectTrigger(id, hid) => {
                if let Some(d) = self.client_drafts.get_mut(&id) {
                    d.hotkey.set_trigger(hid);
                }
                Task::none()
            }
            Message::SaveClientConfig(id) => {
                let Some(draft) = self.client_drafts.get(&id).cloned() else {
                    return Task::none();
                };
                self.banner_message = Some((true, "クライアント設定を保存しました".into()));
                self.send_ipc_task(draft.to_request(id))
            }
            Message::AskRemoveClient(id) => {
                self.confirm_delete_client_id = Some(id);
                Task::none()
            }
            Message::CancelRemoveClient => {
                self.confirm_delete_client_id = None;
                Task::none()
            }
            Message::ConfirmRemoveClient(id) => {
                self.confirm_delete_client_id = None;
                if self.expanded_client_id.as_deref() == Some(id.as_str()) {
                    self.expanded_client_id = None;
                }
                self.client_drafts.remove(&id);
                self.banner_message = Some((true, "クライアントを削除しました".into()));
                self.send_ipc_task(IpcRequest::RemoveClient { client_id: id })
            }
            Message::PairingAddrChanged(addr) => {
                self.pairing.addr = addr;
                Task::none()
            }
            Message::PairingPinChanged(pin) => {
                let filtered: String = pin.chars().filter(|c| c.is_ascii_digit()).take(6).collect();
                self.pairing.pin = filtered;
                Task::none()
            }
            Message::PairingNameChanged(name) => {
                self.pairing.display_name = name;
                Task::none()
            }
            Message::PairingUseHotkeyToggled(val) => {
                self.pairing.use_hotkey = val;
                Task::none()
            }
            Message::PairingToggleMod(hid) => {
                self.pairing.hotkey.toggle_modifier(hid);
                Task::none()
            }
            Message::PairingSelectTrigger(hid) => {
                self.pairing.hotkey.set_trigger(hid);
                Task::none()
            }
            Message::StartPairing => {
                if self.pairing.in_progress {
                    return Task::none();
                }
                match self.pairing.build_request() {
                    Ok(req) => {
                        self.pairing.in_progress = true;
                        self.pairing.status_message = None;
                        let socket_path = self.config.socket_path.clone();
                        Task::perform(send_request(socket_path, req), Message::PairingFinished)
                    }
                    Err(msg) => {
                        self.pairing.status_message = Some(Err(msg));
                        Task::none()
                    }
                }
            }
            Message::ToggleDevicePath(path, checked) => {
                if checked {
                    self.selected_device_paths.insert(path);
                } else {
                    self.selected_device_paths.remove(&path);
                }
                self.devices_dirty = true;
                Task::none()
            }
            Message::ClearDeviceSelection => {
                self.selected_device_paths.clear();
                self.devices_dirty = true;
                Task::none()
            }
            Message::ApplyCapturedDevices => {
                self.devices_dirty = false;
                let device_paths: Vec<String> =
                    self.selected_device_paths.iter().cloned().collect();
                self.banner_message = Some((true, "入力デバイス設定を適用しました".into()));
                self.send_ipc_task(IpcRequest::SetCapturedDevices { device_paths })
            }
            Message::RescanDevices => {
                let socket_path = self.config.socket_path.clone();
                Task::perform(
                    send_request(socket_path, IpcRequest::ListInputDevices),
                    Message::DevicesListed,
                )
            }
        }
    }

    /// Render the main window UI.
    pub fn view(&self, _window: window::Id) -> Element<'_, Message> {
        let header = self.view_header();
        let connection_banner = self.view_connection_banner();
        let tabs = self.view_tabs();

        let body = match self.active_tab {
            Tab::Targets => self.view_targets_tab(),
            Tab::Pairing => self.view_pairing_tab(),
            Tab::Devices => self.view_devices_tab(),
        };

        let mut content = column![header].spacing(10).padding(16);
        if let Some(banner) = connection_banner {
            content = content.push(banner);
        }
        if let Some((ok, msg)) = &self.banner_message {
            let color = if *ok {
                Color::from_rgb(0.2, 0.7, 0.4)
            } else {
                Color::from_rgb(0.85, 0.3, 0.3)
            };
            content = content.push(
                container(
                    row![
                        text(msg).size(13).color(color),
                        horizontal_space(),
                        button(text("閉じる").size(12))
                            .padding([2, 8])
                            .style(button::secondary)
                            .on_press(Message::DismissBanner),
                    ]
                    .align_y(Alignment::Center),
                )
                .padding([6, 10])
                .width(Length::Fill)
                .style(card_style),
            );
        }

        content = content
            .push(tabs)
            .push(horizontal_rule(1))
            .push(scrollable(body).height(Length::Fill));

        container(content)
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    }

    fn view_header(&self) -> Element<'_, Message> {
        let (status_label, status_color) = match &self.connection {
            ConnectionStatus::Connected => ("デーモン接続中", Color::from_rgb(0.25, 0.8, 0.45)),
            ConnectionStatus::Connecting => {
                ("デーモンへ接続試行中…", Color::from_rgb(0.9, 0.75, 0.25))
            }
            ConnectionStatus::Disconnected { .. } => {
                ("デーモン未接続", Color::from_rgb(0.9, 0.35, 0.35))
            }
        };

        let is_local = self
            .snapshot
            .as_ref()
            .is_none_or(|s| s.active_target == TargetId::Local);

        let target_badge =
            container(text(format!("アクティブ操作先: {}", self.active_target_label())).size(14))
                .padding([4, 10])
                .style(move |_| container::Style {
                    background: Some(
                        if is_local {
                            Color::from_rgb(0.18, 0.34, 0.24)
                        } else {
                            Color::from_rgb(0.16, 0.32, 0.52)
                        }
                        .into(),
                    ),
                    border: Border {
                        radius: 6.0.into(),
                        ..Default::default()
                    },
                    ..Default::default()
                });

        let mut back_local_btn = button(text("ローカルへ戻す").size(13))
            .padding([6, 12])
            .style(button::primary);
        if self.is_connected() && !is_local {
            back_local_btn = back_local_btn.on_press(Message::SwitchTarget(TargetId::Local));
        }

        let top_row = row![
            text("netkvm").size(22),
            text("●").size(14).color(status_color),
            text(status_label).size(13).color(status_color),
            horizontal_space(),
            target_badge,
            back_local_btn,
        ]
        .spacing(10)
        .align_y(Alignment::Center);

        let escape_hint = text(format!(
            "緊急復帰ショートカット: {EMERGENCY_ESCAPE_LABEL} (常にローカルへ強制復帰)"
        ))
        .size(12)
        .color(Color::from_rgb(0.7, 0.75, 0.82));

        column![top_row, escape_hint].spacing(4).into()
    }

    fn view_connection_banner(&self) -> Option<Element<'_, Message>> {
        match &self.connection {
            ConnectionStatus::Disconnected {
                reason,
                retry_in_secs,
            } => Some(
                container(
                    column![
                        text(format!("netkvm-hostd に接続できません: {reason}"))
                            .size(13)
                            .color(Color::from_rgb(1.0, 0.65, 0.65)),
                        text(format!(
                            "{retry_in_secs} 秒後に自動再接続します (ソケット: {})",
                            self.config.socket_path.display()
                        ))
                        .size(12)
                        .color(Color::from_rgb(0.85, 0.8, 0.8)),
                    ]
                    .spacing(2),
                )
                .padding([8, 12])
                .width(Length::Fill)
                .style(|_| container::Style {
                    background: Some(Color::from_rgb(0.32, 0.14, 0.14).into()),
                    border: Border {
                        color: Color::from_rgb(0.75, 0.25, 0.25),
                        width: 1.0,
                        radius: 6.0.into(),
                    },
                    ..Default::default()
                })
                .into(),
            ),
            ConnectionStatus::Connecting => Some(
                container(
                    text(format!(
                        "netkvm-hostd ({}) へ接続中…",
                        self.config.socket_path.display()
                    ))
                    .size(13),
                )
                .padding([6, 12])
                .width(Length::Fill)
                .style(card_style)
                .into(),
            ),
            ConnectionStatus::Connected => None,
        }
    }

    fn view_tabs(&self) -> Element<'_, Message> {
        let tab_btn = |label: &'static str, tab: Tab| {
            button(text(label).size(14))
                .padding([6, 14])
                .style(if self.active_tab == tab {
                    button::primary
                } else {
                    button::secondary
                })
                .on_press(Message::SelectTab(tab))
        };

        row![
            tab_btn("操作先・クライアント一覧", Tab::Targets),
            tab_btn("ペアリング", Tab::Pairing),
            tab_btn("入力デバイス", Tab::Devices),
        ]
        .spacing(8)
        .into()
    }

    fn view_targets_tab(&self) -> Element<'_, Message> {
        let local_card = self.view_local_card();

        let mut list = column![local_card].spacing(12).width(Length::Fill);

        match &self.snapshot {
            Some(snap) if !snap.clients.is_empty() => {
                list = list.push(text("ペアリング済みクライアント").size(15));
                for client in &snap.clients {
                    list = list.push(self.view_client_card(
                        client,
                        snap.active_target == TargetId::Client(client.id.clone()),
                    ));
                }
            }
            Some(_) => {
                list = list.push(
                    container(
                        text("ペアリング済みクライアントはありません。「ペアリング」タブから新しいマシンを追加してください。")
                            .size(13)
                            .color(Color::from_rgb(0.75, 0.78, 0.84)),
                    )
                    .padding(14)
                    .width(Length::Fill)
                    .style(card_style),
                );
            }
            None => {
                list = list.push(
                    container(
                        text("デーモンから状態を取得しています…")
                            .size(13)
                            .color(Color::from_rgb(0.75, 0.78, 0.84)),
                    )
                    .padding(14)
                    .width(Length::Fill)
                    .style(card_style),
                );
            }
        }

        list.into()
    }

    fn view_local_card(&self) -> Element<'_, Message> {
        let is_active = self
            .snapshot
            .as_ref()
            .is_none_or(|s| s.active_target == TargetId::Local);
        let hotkey_str = self
            .snapshot
            .as_ref()
            .map(|s| format_hotkey(&s.local_hotkey))
            .unwrap_or_else(|| self.local_hotkey_draft.display_label());

        let mut switch_btn = button(text(if is_active { "操作中" } else { "切替" }).size(13))
            .padding([6, 12])
            .style(if is_active {
                button::success
            } else {
                button::primary
            });
        if self.is_connected() && !is_active {
            switch_btn = switch_btn.on_press(Message::SwitchTarget(TargetId::Local));
        }

        let edit_btn = button(
            text(if self.editing_local_hotkey {
                "編集を閉じる"
            } else {
                "ショートカット設定"
            })
            .size(13),
        )
        .padding([6, 10])
        .style(button::secondary)
        .on_press(Message::ToggleEditLocalHotkey);

        let mut card_col = column![row![
            column![
                row![
                    text("ローカル PC (ホスト)").size(16),
                    if is_active {
                        text(" [アクティブ]")
                            .size(13)
                            .color(Color::from_rgb(0.35, 0.88, 0.52))
                    } else {
                        text("").size(13)
                    }
                ]
                .align_y(Alignment::Center),
                text(format!("ローカル復帰ショートカット: {hotkey_str}"))
                    .size(13)
                    .color(Color::from_rgb(0.75, 0.8, 0.86)),
            ]
            .spacing(4),
            horizontal_space(),
            edit_btn,
            switch_btn,
        ]
        .spacing(8)
        .align_y(Alignment::Center)]
        .spacing(10);

        if self.editing_local_hotkey {
            let editor = view_hotkey_editor(
                &self.local_hotkey_draft,
                Message::LocalHotkeyToggleMod,
                Message::LocalHotkeySelectTrigger,
            );
            let mut save_btn = button(text("保存").size(13))
                .padding([5, 14])
                .style(button::primary);
            if self.is_connected() {
                save_btn = save_btn.on_press(Message::SaveLocalHotkey);
            }
            card_col = card_col
                .push(horizontal_rule(1))
                .push(editor)
                .push(row![horizontal_space(), save_btn]);
        }

        container(card_col)
            .padding(14)
            .width(Length::Fill)
            .style(if is_active {
                active_card_style
            } else {
                card_style
            })
            .into()
    }

    fn view_client_card<'a>(
        &'a self,
        client: &'a ClientStatus,
        is_active: bool,
    ) -> Element<'a, Message> {
        let status_text = if client.connected {
            format!("オンライン (RTT {} ms)", client.rtt_ms)
        } else {
            "オフライン".to_string()
        };
        let status_color = if client.connected {
            Color::from_rgb(0.3, 0.85, 0.5)
        } else {
            Color::from_rgb(0.7, 0.7, 0.72)
        };

        let hotkey_label = client
            .hotkey
            .as_ref()
            .map(format_hotkey)
            .unwrap_or_else(|| "未設定".to_string());

        let expanded = self.expanded_client_id.as_deref() == Some(client.id.as_str());
        let confirming_delete =
            self.confirm_delete_client_id.as_deref() == Some(client.id.as_str());

        let mut switch_btn = button(text(if is_active { "操作中" } else { "切替" }).size(13))
            .padding([6, 12])
            .style(if is_active {
                button::success
            } else {
                button::primary
            });
        if self.is_connected() && client.connected && !is_active {
            switch_btn =
                switch_btn.on_press(Message::SwitchTarget(TargetId::Client(client.id.clone())));
        }

        let settings_btn = button(
            text(if expanded {
                "設定を閉じる"
            } else {
                "詳細設定"
            })
            .size(13),
        )
        .padding([6, 10])
        .style(button::secondary)
        .on_press(Message::ToggleExpandClient(client.id.clone()));

        let title_name = if client.name.is_empty() {
            client.id.as_str()
        } else {
            client.name.as_str()
        };

        let mut info_col = column![
            row![
                text(title_name).size(16),
                text(format!(" [{}]", client.platform))
                    .size(12)
                    .color(Color::from_rgb(0.72, 0.78, 0.86)),
                if is_active {
                    text(" ★アクティブ")
                        .size(13)
                        .color(Color::from_rgb(0.4, 0.78, 1.0))
                } else {
                    text("").size(13)
                },
            ]
            .align_y(Alignment::Center),
            row![
                text(status_text).size(12).color(status_color),
                text(format!("| アドレス: {}", client.addr))
                    .size(12)
                    .color(Color::from_rgb(0.7, 0.74, 0.8)),
                text(format!(
                    "| 指紋: {}",
                    short_fingerprint(&client.fingerprint)
                ))
                .size(12)
                .color(Color::from_rgb(0.7, 0.74, 0.8)),
            ]
            .spacing(8),
            text(format!("ショートカット: {hotkey_label}"))
                .size(12)
                .color(Color::from_rgb(0.75, 0.8, 0.86)),
        ]
        .spacing(4);

        if !client.connected {
            if let Some(err) = client.last_error.as_deref().filter(|s| !s.is_empty()) {
                info_col = info_col.push(
                    text(format!("接続エラー: {err}"))
                        .size(12)
                        .color(Color::from_rgb(1.0, 0.6, 0.55)),
                );
            }
        }

        let header_row = row![info_col, horizontal_space(), settings_btn, switch_btn,]
            .spacing(8)
            .align_y(Alignment::Center);

        let mut card_col = column![header_row].spacing(10);

        if expanded {
            if let Some(draft) = self.client_drafts.get(&client.id) {
                let id_name = client.id.clone();
                let id_sens = client.id.clone();
                let id_coal = client.id.clone();
                let id_super = client.id.clone();
                let id_ctrl = client.id.clone();
                let id_jis = client.id.clone();
                let id_use_hk = client.id.clone();
                let id_mod = client.id.clone();
                let id_trig = client.id.clone();

                let mut save_btn = button(text("設定を保存").size(13))
                    .padding([6, 14])
                    .style(button::primary);
                if self.is_connected() {
                    save_btn = save_btn.on_press(Message::SaveClientConfig(client.id.clone()));
                }

                let delete_area: Element<'_, Message> = if confirming_delete {
                    row![
                        text("このクライアントを削除しますか？")
                            .size(12)
                            .color(Color::from_rgb(1.0, 0.55, 0.55)),
                        button(text("本当に削除").size(12))
                            .padding([5, 10])
                            .style(button::danger)
                            .on_press(Message::ConfirmRemoveClient(client.id.clone())),
                        button(text("キャンセル").size(12))
                            .padding([5, 10])
                            .style(button::secondary)
                            .on_press(Message::CancelRemoveClient),
                    ]
                    .spacing(6)
                    .align_y(Alignment::Center)
                    .into()
                } else {
                    button(text("クライアント削除").size(12))
                        .padding([5, 10])
                        .style(button::danger)
                        .on_press(Message::AskRemoveClient(client.id.clone()))
                        .into()
                };

                let mut details = column![
                    horizontal_rule(1),
                    row![
                        text("表示名:").size(13).width(Length::Fixed(130.0)),
                        text_input("表示名", &draft.display_name)
                            .on_input(move |v| Message::ClientDraftName(id_name.clone(), v))
                            .width(Length::Fixed(260.0)),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                    row![
                        text(format!("マウス感度: {:.1}x", draft.mouse_sensitivity))
                            .size(13)
                            .width(Length::Fixed(130.0)),
                        slider(0.2..=3.0, draft.mouse_sensitivity, move |v| {
                            Message::ClientDraftSensitivity(id_sens.clone(), v)
                        })
                        .step(0.1_f32)
                        .width(Length::Fixed(220.0)),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                    row![
                        text(format!("マウス結合窓: {} ms", draft.mouse_coalesce_ms))
                            .size(13)
                            .width(Length::Fixed(130.0)),
                        slider(0u8..=20u8, draft.mouse_coalesce_ms, move |v| {
                            Message::ClientDraftCoalesce(id_coal.clone(), v)
                        })
                        .width(Length::Fixed(220.0)),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                    text("修飾キーリマップ:").size(13),
                    row![
                        checkbox("Super ↔ Cmd (Alt/Option)", draft.remap.swap_super_cmd)
                            .on_toggle(move |v| Message::ClientDraftSwapSuperCmd(
                                id_super.clone(),
                                v
                            ))
                            .text_size(13),
                        checkbox("Ctrl ↔ Cmd", draft.remap.swap_ctrl_cmd)
                            .on_toggle(move |v| Message::ClientDraftSwapCtrlCmd(id_ctrl.clone(), v))
                            .text_size(13),
                        checkbox("JIS → Mac 英数・かな", draft.remap.jis_to_mac_ime)
                            .on_toggle(move |v| Message::ClientDraftJisToMacIme(id_jis.clone(), v))
                            .text_size(13),
                    ]
                    .spacing(16),
                    checkbox("専用ショートカットを有効にする", draft.use_hotkey)
                        .on_toggle(move |v| Message::ClientDraftUseHotkey(id_use_hk.clone(), v))
                        .text_size(13),
                ]
                .spacing(8);

                if draft.use_hotkey {
                    details = details.push(view_hotkey_editor(
                        &draft.hotkey,
                        move |hid| Message::ClientDraftToggleMod(id_mod.clone(), hid),
                        move |hid| Message::ClientDraftSelectTrigger(id_trig.clone(), hid),
                    ));
                }

                details = details.push(
                    row![delete_area, horizontal_space(), save_btn]
                        .spacing(10)
                        .align_y(Alignment::Center),
                );

                card_col = card_col.push(details);
            }
        }

        container(card_col)
            .padding(14)
            .width(Length::Fill)
            .style(if is_active {
                active_card_style
            } else {
                card_style
            })
            .into()
    }

    fn view_pairing_tab(&self) -> Element<'_, Message> {
        let mut submit_btn = button(
            text(if self.pairing.in_progress {
                "ペアリング実行中…"
            } else {
                "ペアリング開始"
            })
            .size(14),
        )
        .padding([8, 18])
        .style(button::primary);

        if self.is_connected() && !self.pairing.in_progress {
            submit_btn = submit_btn.on_press(Message::StartPairing);
        }

        let mut form = column![
            text("新しいクライアントとペアリング").size(16),
            text("クライアント側で `netkvm-clientd pair` を実行し、表示されたアドレスと 6 桁 PIN を入力してください。")
                .size(12)
                .color(Color::from_rgb(0.75, 0.78, 0.84)),
            row![
                text("クライアントアドレス (IP:Port):").size(13).width(Length::Fixed(210.0)),
                text_input("192.168.1.20:24801", &self.pairing.addr)
                    .on_input(Message::PairingAddrChanged)
                    .width(Length::Fixed(260.0)),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
            row![
                text("6 桁 PIN:").size(13).width(Length::Fixed(210.0)),
                text_input("123456", &self.pairing.pin)
                    .on_input(Message::PairingPinChanged)
                    .width(Length::Fixed(160.0)),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
            row![
                text("表示名:").size(13).width(Length::Fixed(210.0)),
                text_input("例: MacBook Pro / Windows PC", &self.pairing.display_name)
                    .on_input(Message::PairingNameChanged)
                    .width(Length::Fixed(260.0)),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
            checkbox("初期ショートカットを割り当てる", self.pairing.use_hotkey)
                .on_toggle(Message::PairingUseHotkeyToggled)
                .text_size(13),
        ]
        .spacing(10);

        if self.pairing.use_hotkey {
            form = form.push(view_hotkey_editor(
                &self.pairing.hotkey,
                Message::PairingToggleMod,
                Message::PairingSelectTrigger,
            ));
        }

        form = form.push(row![submit_btn].align_y(Alignment::Center));

        if self.pairing.in_progress {
            form = form.push(
                text("SPAKE2 認証および証明書交換を実行中です。しばらくお待ちください…")
                    .size(13)
                    .color(Color::from_rgb(0.9, 0.8, 0.35)),
            );
        }

        if let Some(result) = &self.pairing.status_message {
            let (msg, color) = match result {
                Ok(ok) => (ok.as_str(), Color::from_rgb(0.3, 0.85, 0.5)),
                Err(err) => (err.as_str(), Color::from_rgb(0.95, 0.4, 0.4)),
            };
            form = form.push(text(msg).size(13).color(color));
        }

        container(form)
            .padding(16)
            .width(Length::Fill)
            .style(card_style)
            .into()
    }

    fn view_devices_tab(&self) -> Element<'_, Message> {
        let mut apply_btn = button(text("適用").size(13))
            .padding([6, 16])
            .style(button::primary);
        let mut rescan_btn = button(text("再スキャン").size(13))
            .padding([6, 14])
            .style(button::secondary);
        if self.is_connected() {
            apply_btn = apply_btn.on_press(Message::ApplyCapturedDevices);
            rescan_btn = rescan_btn.on_press(Message::RescanDevices);
        }

        let clear_btn = button(text("全選択解除 (自動対象)").size(12))
            .padding([6, 10])
            .style(button::secondary)
            .on_press(Message::ClearDeviceSelection);

        let mode_hint = if self.selected_device_paths.is_empty() {
            "現在の選択: 全物理キーボード・マウスを自動対象 (全未選択)"
        } else {
            "現在の選択: チェックしたデバイスのみをキャプチャ対象"
        };

        let mut col = column![
            row![
                text("入力デバイス設定").size(16),
                horizontal_space(),
                clear_btn,
                rescan_btn,
                apply_btn,
            ]
            .spacing(8)
            .align_y(Alignment::Center),
            text(mode_hint)
                .size(12)
                .color(Color::from_rgb(0.75, 0.8, 0.86)),
        ]
        .spacing(10);

        match &self.snapshot {
            Some(snap) if !snap.available_devices.is_empty() => {
                for dev in &snap.available_devices {
                    let kind = match (dev.is_keyboard, dev.is_mouse) {
                        (true, true) => "キーボード / マウス",
                        (true, false) => "キーボード",
                        (false, true) => "マウス",
                        (false, false) => "その他",
                    };
                    let checked = self.selected_device_paths.contains(&dev.path);
                    let path_clone = dev.path.clone();
                    col = col.push(
                        container(
                            row![
                                checkbox("", checked).on_toggle(
                                    move |v| Message::ToggleDevicePath(path_clone.clone(), v)
                                ),
                                column![
                                    text(&dev.name).size(14),
                                    text(format!("{}  [{}]", dev.path, kind))
                                        .size(12)
                                        .color(Color::from_rgb(0.7, 0.74, 0.8)),
                                ]
                                .spacing(2),
                            ]
                            .spacing(10)
                            .align_y(Alignment::Center),
                        )
                        .padding([8, 12])
                        .width(Length::Fill)
                        .style(card_style),
                    );
                }
            }
            Some(_) => {
                col = col.push(
                    container(
                        text("利用可能な物理入力デバイスが検出されていません。「再スキャン」を試してください。")
                            .size(13)
                            .color(Color::from_rgb(0.75, 0.78, 0.84)),
                    )
                    .padding(14)
                    .width(Length::Fill)
                    .style(card_style),
                );
            }
            None => {
                col = col.push(
                    container(text("デーモン接続後にデバイス一覧が表示されます。").size(13))
                        .padding(14)
                        .width(Length::Fill)
                        .style(card_style),
                );
            }
        }

        col.into()
    }
}

fn main_window_settings() -> window::Settings {
    window::Settings {
        size: Size::new(820.0, 620.0),
        min_size: Some(Size::new(640.0, 480.0)),
        exit_on_close_request: false,
        ..Default::default()
    }
}

fn card_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Color::from_rgb(0.14, 0.16, 0.2).into()),
        border: Border {
            color: Color::from_rgb(0.24, 0.27, 0.33),
            width: 1.0,
            radius: 8.0.into(),
        },
        ..Default::default()
    }
}

fn active_card_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Color::from_rgb(0.14, 0.2, 0.27).into()),
        border: Border {
            color: Color::from_rgb(0.3, 0.62, 0.92),
            width: 1.5,
            radius: 8.0.into(),
        },
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netkvm_ipc::{HotkeyBinding, ModifierRemap};
    use netkvm_proto::keymap::HID_RIGHT_CTRL;

    fn sample_snapshot() -> StateSnapshot {
        StateSnapshot {
            active_target: TargetId::Local,
            local_hotkey: HotkeyBinding::default_local(),
            clients: vec![ClientStatus {
                id: "c1".into(),
                name: "MacBook".into(),
                addr: "192.168.1.20:24800".into(),
                platform: "macos".into(),
                fingerprint: "0123456789abcdef".repeat(4),
                connected: true,
                rtt_ms: 4,
                last_error: None,
                hotkey: Some(HotkeyBinding::new(vec![HID_RIGHT_CTRL], 0x3B)),
                mouse_sensitivity: 1.2,
                mouse_coalesce_ms: 3,
                modifier_remap: ModifierRemap::default(),
            }],
            captured_devices: vec![InputDeviceInfo {
                path: "/dev/input/event0".into(),
                name: "USB Keyboard".into(),
                is_keyboard: true,
                is_mouse: false,
            }],
            available_devices: vec![
                InputDeviceInfo {
                    path: "/dev/input/event0".into(),
                    name: "USB Keyboard".into(),
                    is_keyboard: true,
                    is_mouse: false,
                },
                InputDeviceInfo {
                    path: "/dev/input/event1".into(),
                    name: "USB Mouse".into(),
                    is_keyboard: false,
                    is_mouse: true,
                },
            ],
        }
    }

    #[test]
    fn pin_validation_requires_exactly_six_digits() {
        assert_eq!(validate_pin("123456"), Ok("123456".to_string()));
        assert_eq!(validate_pin(" 000999 "), Ok("000999".to_string()));
        assert!(validate_pin("12345").is_err());
        assert!(validate_pin("1234567").is_err());
        assert!(validate_pin("12a456").is_err());
        assert!(validate_pin("").is_err());
    }

    #[test]
    fn addr_validation_accepts_ip_and_hostname_with_port() {
        assert_eq!(
            validate_addr("192.168.1.20:24801"),
            Ok("192.168.1.20:24801".to_string())
        );
        assert_eq!(validate_addr("[::1]:24801"), Ok("[::1]:24801".to_string()));
        assert_eq!(
            validate_addr("macbook.local:24801"),
            Ok("macbook.local:24801".to_string())
        );
        assert!(validate_addr("").is_err());
        assert!(validate_addr("192.168.1.20").is_err());
        assert!(validate_addr("192.168.1.20:0").is_err());
        assert!(validate_addr("192.168.1.20:abc").is_err());
        assert!(validate_addr(":24801").is_err());
    }

    #[test]
    fn short_fingerprint_formats_long_and_empty_values() {
        assert_eq!(short_fingerprint(""), "未取得");
        assert_eq!(short_fingerprint("abcdef1234"), "abcdef1234");
        let full = "0123456789abcdef0123456789abcdef";
        assert_eq!(short_fingerprint(full), "01234567…89abcdef");
    }

    #[test]
    fn pairing_form_builds_valid_request() {
        let mut form = PairingForm {
            addr: "192.168.1.20:24801".into(),
            pin: "654321".into(),
            display_name: "Work Mac".into(),
            use_hotkey: true,
            hotkey: HotkeyDraft::default_client(),
            in_progress: false,
            status_message: None,
        };
        let req = form.build_request().unwrap();
        assert_eq!(
            req,
            IpcRequest::StartPairing {
                addr: "192.168.1.20:24801".into(),
                pin: "654321".into(),
                display_name: "Work Mac".into(),
                hotkey: Some(HotkeyBinding::new(vec![HID_RIGHT_CTRL], 0x3B)),
            }
        );

        form.display_name = "   ".into();
        assert!(form.build_request().is_err());
    }

    #[test]
    fn snapshot_application_updates_target_devices_and_tray_state() {
        let mut app = App::new_for_test(AppConfig::default());
        app.apply_connection_status(ConnectionStatus::Connected);
        assert!(app.is_connected());

        let mut snap = sample_snapshot();
        app.apply_snapshot(snap.clone());
        assert_eq!(app.active_target_label(), "ローカル PC");
        // Only 1 of 2 available devices was captured, so selected_device_paths has that 1 path.
        assert_eq!(app.selected_device_paths.len(), 1);
        assert!(app.selected_device_paths.contains("/dev/input/event0"));

        // When active target switches to client c1 and all devices are captured:
        snap.active_target = TargetId::Client("c1".into());
        snap.captured_devices = snap.available_devices.clone();
        app.apply_snapshot(snap);
        assert_eq!(app.active_target_label(), "MacBook");
        // All available captured => represented as empty ("all physical devices automatic").
        assert!(app.selected_device_paths.is_empty());

        let tray = app.tray_state();
        assert!(tray.connected);
        assert_eq!(tray.active_target_label(), "MacBook");
    }

    #[test]
    fn pairing_result_updates_form_state() {
        let mut app = App::new_for_test(AppConfig::default());
        app.pairing.in_progress = true;
        app.pairing.pin = "123456".into();

        app.apply_pairing_result(PairingResult::failure("PIN mismatch"));
        assert!(!app.pairing.in_progress);
        assert!(matches!(app.pairing.status_message, Some(Err(_))));

        app.pairing.in_progress = true;
        app.apply_pairing_result(PairingResult::success("client-42"));
        assert!(!app.pairing.in_progress);
        assert!(app.pairing.pin.is_empty());
        assert!(matches!(app.pairing.status_message, Some(Ok(_))));
    }

    #[test]
    fn client_draft_roundtrip_update_request() {
        let snap = sample_snapshot();
        let mut draft = ClientEditDraft::from_status(&snap.clients[0]);
        draft.mouse_sensitivity = 1.5;
        draft.mouse_coalesce_ms = 5;
        draft.remap.swap_ctrl_cmd = true;
        draft.use_hotkey = false;

        let req = draft.to_request("c1".into());
        match req {
            IpcRequest::UpdateClientConfig {
                client_id,
                display_name,
                hotkey,
                mouse_sensitivity,
                mouse_coalesce_ms,
                modifier_remap,
            } => {
                assert_eq!(client_id, "c1");
                assert_eq!(display_name.as_deref(), Some("MacBook"));
                assert_eq!(hotkey, Some(None));
                assert_eq!(mouse_sensitivity, Some(1.5));
                assert_eq!(mouse_coalesce_ms, Some(5));
                assert!(!modifier_remap.unwrap().is_empty());
            }
            other => panic!("unexpected request: {other:?}"),
        }
    }
}
