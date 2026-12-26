//! System tray integration via `ksni` (StatusNotifierItem / AppIndicator).
//!
//! Designed to degrade gracefully in headless environments where D-Bus or a
//! StatusNotifierWatcher is unavailable: initialization logs a warning and
//! continues running without panicking.

use ksni::menu::{CheckmarkItem, StandardItem};
use ksni::{Handle, MenuItem, ToolTip, Tray, TrayMethods};
use tokio::sync::mpsc;

use netkvm_ipc::{StateSnapshot, TargetId};

/// Actions triggered by the user from the system tray menu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrayCommand {
    ToggleWindow,
    SwitchTarget(TargetId),
    Quit,
}

/// Minimal per-client metadata needed to render the tray menu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayClientEntry {
    pub id: String,
    pub name: String,
    pub connected: bool,
}

/// Snapshot of UI state mirrored into the system tray.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayState {
    pub connected: bool,
    pub active_target: TargetId,
    pub window_visible: bool,
    pub clients: Vec<TrayClientEntry>,
}

impl Default for TrayState {
    fn default() -> Self {
        Self {
            connected: false,
            active_target: TargetId::Local,
            window_visible: true,
            clients: Vec::new(),
        }
    }
}

impl TrayState {
    /// Build a [`TrayState`] from an optional daemon snapshot.
    pub fn from_snapshot(
        connected: bool,
        window_visible: bool,
        snapshot: Option<&StateSnapshot>,
    ) -> Self {
        match snapshot {
            Some(snap) => Self {
                connected,
                active_target: snap.active_target.clone(),
                window_visible,
                clients: snap
                    .clients
                    .iter()
                    .map(|c| TrayClientEntry {
                        id: c.id.clone(),
                        name: if c.name.is_empty() {
                            c.id.clone()
                        } else {
                            c.name.clone()
                        },
                        connected: c.connected,
                    })
                    .collect(),
            },
            None => Self {
                connected,
                active_target: TargetId::Local,
                window_visible,
                clients: Vec::new(),
            },
        }
    }

    /// Human-readable name of the active input target.
    pub fn active_target_label(&self) -> String {
        match &self.active_target {
            TargetId::Local => "ローカル PC".to_string(),
            TargetId::Client(id) => self
                .clients
                .iter()
                .find(|c| &c.id == id)
                .map(|c| c.name.clone())
                .unwrap_or_else(|| id.clone()),
        }
    }

    /// Tooltip title and description shown when hovering the tray icon.
    pub fn tooltip_text(&self) -> (String, String) {
        let title = format!("netkvm — {}", self.active_target_label());
        let description = if self.connected {
            format!("現在の操作先: {}", self.active_target_label())
        } else {
            "netkvm-hostd に未接続".to_string()
        };
        (title, description)
    }

    /// Pure description of the tray menu structure (used both to build `ksni`
    /// menus and to verify menu layout in unit tests without D-Bus).
    pub fn menu_entries(&self) -> Vec<TrayMenuEntry> {
        let mut entries = Vec::new();
        entries.push(TrayMenuEntry::Action {
            label: if self.window_visible {
                "ウィンドウを非表示".to_string()
            } else {
                "ウィンドウを表示".to_string()
            },
            enabled: true,
            command: TrayCommand::ToggleWindow,
        });
        entries.push(TrayMenuEntry::Separator);
        entries.push(TrayMenuEntry::Check {
            label: "ローカル PC へ切替".to_string(),
            checked: self.active_target == TargetId::Local,
            enabled: self.connected,
            command: TrayCommand::SwitchTarget(TargetId::Local),
        });

        for client in &self.clients {
            let label = if client.connected {
                format!("{} へ切替", client.name)
            } else {
                format!("{} (オフライン)", client.name)
            };
            entries.push(TrayMenuEntry::Check {
                label,
                checked: self.active_target == TargetId::Client(client.id.clone()),
                enabled: self.connected && client.connected,
                command: TrayCommand::SwitchTarget(TargetId::Client(client.id.clone())),
            });
        }

        entries.push(TrayMenuEntry::Separator);
        entries.push(TrayMenuEntry::Action {
            label: "終了".to_string(),
            enabled: true,
            command: TrayCommand::Quit,
        });
        entries
    }
}

/// Platform-independent representation of a tray menu entry for testing and
/// rendering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrayMenuEntry {
    Action {
        label: String,
        enabled: bool,
        command: TrayCommand,
    },
    Check {
        label: String,
        checked: bool,
        enabled: bool,
        command: TrayCommand,
    },
    Separator,
}

/// `ksni::Tray` implementation for `netkvm-gui`.
pub struct NetKvmTray {
    state: TrayState,
    cmd_tx: mpsc::UnboundedSender<TrayCommand>,
}

impl NetKvmTray {
    /// Construct a new tray instance.
    pub fn new(state: TrayState, cmd_tx: mpsc::UnboundedSender<TrayCommand>) -> Self {
        Self { state, cmd_tx }
    }

    fn send_cmd(&self, cmd: TrayCommand) {
        let _ = self.cmd_tx.send(cmd);
    }
}

impl Tray for NetKvmTray {
    fn id(&self) -> String {
        "netkvm-gui".to_string()
    }

    fn title(&self) -> String {
        format!("netkvm ({})", self.state.active_target_label())
    }

    fn icon_name(&self) -> String {
        if !self.state.connected {
            "dialog-warning".to_string()
        } else if self.state.active_target == TargetId::Local {
            "input-keyboard".to_string()
        } else {
            "network-wired".to_string()
        }
    }

    fn tool_tip(&self) -> ToolTip {
        let (title, description) = self.state.tooltip_text();
        ToolTip {
            title,
            description,
            ..Default::default()
        }
    }

    fn activate(&mut self, _x: i32, _y: i32) {
        self.send_cmd(TrayCommand::ToggleWindow);
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        self.state
            .menu_entries()
            .into_iter()
            .map(|entry| match entry {
                TrayMenuEntry::Action {
                    label,
                    enabled,
                    command,
                } => MenuItem::Standard(StandardItem {
                    label,
                    enabled,
                    activate: Box::new(move |tray: &mut Self| tray.send_cmd(command.clone())),
                    ..Default::default()
                }),
                TrayMenuEntry::Check {
                    label,
                    checked,
                    enabled,
                    command,
                } => MenuItem::Checkmark(CheckmarkItem {
                    label,
                    checked,
                    enabled,
                    activate: Box::new(move |tray: &mut Self| tray.send_cmd(command.clone())),
                    ..Default::default()
                }),
                TrayMenuEntry::Separator => MenuItem::Separator,
            })
            .collect()
    }
}

/// Handle to the running system tray service (or `None` when D-Bus /
/// StatusNotifierWatcher is unavailable).
#[derive(Clone)]
pub struct TrayController {
    handle: Option<Handle<NetKvmTray>>,
}

impl std::fmt::Debug for TrayController {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrayController")
            .field("active", &self.handle.is_some())
            .finish()
    }
}

impl TrayController {
    /// Spawn the system tray on D-Bus if available. Failures (such as running
    /// in a headless session without D-Bus) are logged as warnings and do not
    /// panic.
    pub async fn spawn(initial: TrayState, cmd_tx: mpsc::UnboundedSender<TrayCommand>) -> Self {
        let tray = NetKvmTray::new(initial, cmd_tx);
        match tray.spawn().await {
            Ok(handle) => Self {
                handle: Some(handle),
            },
            Err(err) => {
                eprintln!(
                    "netkvm-gui: 警告: システムトレイを初期化できませんでした (D-Bus / StatusNotifierWatcher 未検出): {err}"
                );
                Self { handle: None }
            }
        }
    }

    /// Update the tray state if the tray is active.
    pub async fn update(&self, state: TrayState) {
        if let Some(handle) = &self.handle {
            let _ = handle
                .update(move |tray| {
                    tray.state = state;
                })
                .await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netkvm_ipc::{ClientStatus, HotkeyBinding, ModifierRemap};

    fn sample_snapshot() -> StateSnapshot {
        StateSnapshot {
            active_target: TargetId::Client("c1".into()),
            local_hotkey: HotkeyBinding::default_local(),
            clients: vec![
                ClientStatus {
                    id: "c1".into(),
                    name: "MacBook Pro".into(),
                    addr: "192.168.1.20:24800".into(),
                    platform: "macos".into(),
                    fingerprint: "aa".repeat(32),
                    connected: true,
                    rtt_ms: 3,
                    last_error: None,
                    hotkey: None,
                    mouse_sensitivity: 1.0,
                    mouse_coalesce_ms: 2,
                    modifier_remap: ModifierRemap::default(),
                },
                ClientStatus {
                    id: "c2".into(),
                    name: "Raspberry Pi".into(),
                    addr: "192.168.1.30:24800".into(),
                    platform: "linux".into(),
                    fingerprint: "bb".repeat(32),
                    connected: false,
                    rtt_ms: 0,
                    last_error: None,
                    hotkey: None,
                    mouse_sensitivity: 1.0,
                    mouse_coalesce_ms: 2,
                    modifier_remap: ModifierRemap::default(),
                },
            ],
            captured_devices: vec![],
            available_devices: vec![],
        }
    }

    #[test]
    fn tray_menu_reflects_active_target_and_client_online_status() {
        let snap = sample_snapshot();
        let state = TrayState::from_snapshot(true, false, Some(&snap));
        assert_eq!(state.active_target_label(), "MacBook Pro");

        let (title, desc) = state.tooltip_text();
        assert!(title.contains("MacBook Pro"));
        assert!(desc.contains("MacBook Pro"));

        let entries = state.menu_entries();
        assert_eq!(
            entries[0],
            TrayMenuEntry::Action {
                label: "ウィンドウを表示".into(),
                enabled: true,
                command: TrayCommand::ToggleWindow,
            }
        );
        assert_eq!(entries[1], TrayMenuEntry::Separator);
        assert_eq!(
            entries[2],
            TrayMenuEntry::Check {
                label: "ローカル PC へ切替".into(),
                checked: false,
                enabled: true,
                command: TrayCommand::SwitchTarget(TargetId::Local),
            }
        );
        assert_eq!(
            entries[3],
            TrayMenuEntry::Check {
                label: "MacBook Pro へ切替".into(),
                checked: true,
                enabled: true,
                command: TrayCommand::SwitchTarget(TargetId::Client("c1".into())),
            }
        );
        assert_eq!(
            entries[4],
            TrayMenuEntry::Check {
                label: "Raspberry Pi (オフライン)".into(),
                checked: false,
                enabled: false,
                command: TrayCommand::SwitchTarget(TargetId::Client("c2".into())),
            }
        );
        assert_eq!(entries[5], TrayMenuEntry::Separator);
        assert_eq!(
            entries[6],
            TrayMenuEntry::Action {
                label: "終了".into(),
                enabled: true,
                command: TrayCommand::Quit,
            }
        );
    }

    #[test]
    fn tray_menu_when_disconnected_disables_switching() {
        let state = TrayState::from_snapshot(false, true, None);
        let (_, desc) = state.tooltip_text();
        assert!(desc.contains("未接続"));
        let entries = state.menu_entries();
        assert_eq!(
            entries[0],
            TrayMenuEntry::Action {
                label: "ウィンドウを非表示".into(),
                enabled: true,
                command: TrayCommand::ToggleWindow,
            }
        );
        assert_eq!(
            entries[2],
            TrayMenuEntry::Check {
                label: "ローカル PC へ切替".into(),
                checked: true,
                enabled: false,
                command: TrayCommand::SwitchTarget(TargetId::Local),
            }
        );
    }
}
