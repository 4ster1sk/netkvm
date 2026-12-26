//! Newline-delimited JSON protocol spoken between `netkvm-hostd` and
//! `netkvm-gui` over a Unix domain socket.
//!
//! Every message is a single line of UTF-8 JSON terminated by `\n`. Frames
//! larger than [`MAX_FRAME_LEN`] bytes are rejected before an unbounded buffer
//! can be allocated.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use netkvm_proto::keymap::{
    HID_0, HID_1, HID_A, HID_BACKSPACE, HID_CAPS_LOCK, HID_DOWN_ARROW, HID_ENTER, HID_ESCAPE,
    HID_F12, HID_F13, HID_F24, HID_LEFT_ALT, HID_LEFT_ARROW, HID_LEFT_CTRL, HID_LEFT_GUI,
    HID_LEFT_SHIFT, HID_RIGHT_ALT, HID_RIGHT_ARROW, HID_RIGHT_CTRL, HID_RIGHT_GUI, HID_RIGHT_SHIFT,
    HID_SPACE, HID_TAB, HID_UP_ARROW, HID_Z,
};

/// Maximum size of one JSON frame, excluding the trailing newline.
pub const MAX_FRAME_LEN: usize = 64 * 1024;

/// Framing / JSON codec errors.
#[derive(Debug, Error)]
pub enum IpcError {
    #[error("frame too large: {0} bytes (max {MAX_FRAME_LEN})")]
    FrameTooLarge(usize),
    #[error("truncated frame: stream ended before newline")]
    Truncated,
    #[error("JSON serialization error: {0}")]
    Serialize(#[from] serde_json::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Which machine should receive physical input right now.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetId {
    Local,
    Client(String),
}

impl fmt::Display for TargetId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Local => f.write_str("Local"),
            Self::Client(id) => write!(f, "Client({id})"),
        }
    }
}

/// A key chord expressed as USB HID usages (page 0x07).
///
/// `modifiers` contains the HID usages of modifier keys that must be held,
/// while `trigger_hid` is the final non-modifier key that activates the chord.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HotkeyBinding {
    pub modifiers: Vec<u16>,
    pub trigger_hid: u16,
}

impl HotkeyBinding {
    /// Create a new hotkey binding.
    pub fn new(modifiers: impl Into<Vec<u16>>, trigger_hid: u16) -> Self {
        Self {
            modifiers: modifiers.into(),
            trigger_hid,
        }
    }

    /// The default local hotkey: RightCtrl + F1.
    pub fn default_local() -> Self {
        Self::new(vec![HID_RIGHT_CTRL], 0x3A)
    }

    /// Return `true` when every modifier and the trigger are currently held.
    pub fn matches(&self, pressed: &BTreeSet<u16>) -> bool {
        pressed.contains(&self.trigger_hid) && self.modifiers.iter().all(|m| pressed.contains(m))
    }

    /// Convenience helper for callers with an iterator of pressed usages.
    pub fn matches_iter(&self, pressed: impl IntoIterator<Item = u16>) -> bool {
        let pressed: BTreeSet<u16> = pressed.into_iter().collect();
        self.matches(&pressed)
    }
}

impl fmt::Display for HotkeyBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut parts: Vec<String> = self
            .modifiers
            .iter()
            .map(|&hid| hid_name(hid).to_string())
            .collect();
        parts.push(hid_name(self.trigger_hid).to_string());
        f.write_str(&parts.join("+"))
    }
}

/// Human-readable name for common HID keyboard usages.
pub fn hid_name(hid: u16) -> String {
    match hid {
        HID_LEFT_CTRL => "LeftCtrl".into(),
        HID_LEFT_SHIFT => "LeftShift".into(),
        HID_LEFT_ALT => "LeftAlt".into(),
        HID_LEFT_GUI => "LeftGui".into(),
        HID_RIGHT_CTRL => "RightCtrl".into(),
        HID_RIGHT_SHIFT => "RightShift".into(),
        HID_RIGHT_ALT => "RightAlt".into(),
        HID_RIGHT_GUI => "RightGui".into(),
        HID_ESCAPE => "Esc".into(),
        HID_ENTER => "Enter".into(),
        HID_BACKSPACE => "Backspace".into(),
        HID_TAB => "Tab".into(),
        HID_SPACE => "Space".into(),
        HID_CAPS_LOCK => "CapsLock".into(),
        HID_UP_ARROW => "Up".into(),
        HID_DOWN_ARROW => "Down".into(),
        HID_LEFT_ARROW => "Left".into(),
        HID_RIGHT_ARROW => "Right".into(),
        // F1..F12
        0x3A..=HID_F12 => format!("F{}", hid - 0x3A + 1),
        // F13..F24
        HID_F13..=HID_F24 => format!("F{}", hid - HID_F13 + 13),
        HID_A..=HID_Z => {
            let letter = (b'A' + (hid - HID_A) as u8) as char;
            letter.to_string()
        }
        HID_1..=HID_0 => {
            let digit = (hid - HID_1 + 1) % 10;
            digit.to_string()
        }
        other => format!("HID 0x{other:02X}"),
    }
}

/// A mapping of one modifier HID usage to another (for example swapping
/// LeftCtrl and LeftAlt for macOS/Windows muscle memory).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModifierMapping {
    pub from: u16,
    pub to: u16,
}

/// Collection of modifier remappings applied before forwarding key events.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModifierRemap {
    #[serde(default)]
    pub mappings: Vec<ModifierMapping>,
}

impl ModifierRemap {
    /// Return the remapped HID usage, or `hid` itself if no mapping exists.
    pub fn apply(&self, hid: u16) -> u16 {
        self.mappings
            .iter()
            .find(|m| m.from == hid)
            .map_or(hid, |m| m.to)
    }

    /// Return `true` if no mappings are configured.
    pub fn is_empty(&self) -> bool {
        self.mappings.is_empty()
    }

    /// Build a lookup map of all configured mappings.
    pub fn as_map(&self) -> BTreeMap<u16, u16> {
        self.mappings.iter().map(|m| (m.from, m.to)).collect()
    }
}

/// Information about a physical input device on the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputDeviceInfo {
    pub path: String,
    pub name: String,
    pub is_keyboard: bool,
    pub is_mouse: bool,
}

/// Status of one paired client as reported to the GUI.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClientStatus {
    pub id: String,
    pub name: String,
    pub addr: String,
    pub platform: String,
    pub fingerprint: String,
    pub connected: bool,
    pub rtt_ms: u32,
    #[serde(default)]
    pub last_error: Option<String>,
    pub hotkey: Option<HotkeyBinding>,
    pub mouse_sensitivity: f32,
    pub mouse_coalesce_ms: u8,
    pub modifier_remap: ModifierRemap,
}

/// Complete host state snapshot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StateSnapshot {
    pub active_target: TargetId,
    pub local_hotkey: HotkeyBinding,
    pub clients: Vec<ClientStatus>,
    pub captured_devices: Vec<InputDeviceInfo>,
    pub available_devices: Vec<InputDeviceInfo>,
}

/// Result of a pairing attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingResult {
    pub ok: bool,
    pub client_id: Option<String>,
    pub error: Option<String>,
}

impl PairingResult {
    /// Construct a successful pairing result.
    pub fn success(client_id: impl Into<String>) -> Self {
        Self {
            ok: true,
            client_id: Some(client_id.into()),
            error: None,
        }
    }

    /// Construct a failed pairing result.
    pub fn failure(error: impl Into<String>) -> Self {
        Self {
            ok: false,
            client_id: None,
            error: Some(error.into()),
        }
    }
}

/// Error payload returned to the GUI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Error {
    pub message: String,
}

impl Error {
    /// Construct an error payload.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

/// Serde helper that preserves the distinction between an absent field
/// (`None`), an explicit `null` (`Some(None)`), and a value (`Some(Some(v))`).
mod double_option {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S, T>(value: &Option<Option<T>>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
        T: Serialize,
    {
        match value {
            Some(Some(v)) => v.serialize(serializer),
            Some(None) | None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
    where
        D: Deserializer<'de>,
        T: Deserialize<'de>,
    {
        Option::<T>::deserialize(deserializer).map(Some)
    }
}

/// Requests sent from the GUI to `netkvm-hostd`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IpcRequest {
    GetState,
    SwitchTarget {
        target: TargetId,
    },
    StartPairing {
        addr: String,
        pin: String,
        display_name: String,
        hotkey: Option<HotkeyBinding>,
    },
    UpdateClientConfig {
        client_id: String,
        display_name: Option<String>,
        /// Absent = leave unchanged, `null` = clear, object = set.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            serialize_with = "double_option::serialize",
            deserialize_with = "double_option::deserialize"
        )]
        hotkey: Option<Option<HotkeyBinding>>,
        mouse_sensitivity: Option<f32>,
        mouse_coalesce_ms: Option<u8>,
        modifier_remap: Option<ModifierRemap>,
    },
    RemoveClient {
        client_id: String,
    },
    SetLocalHotkey {
        hotkey: HotkeyBinding,
    },
    /// An empty list means "all physical keyboards and mice".
    SetCapturedDevices {
        device_paths: Vec<String>,
    },
    ListInputDevices,
    Subscribe,
}

/// Responses sent by `netkvm-hostd` for a request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload", rename_all = "snake_case")]
pub enum IpcResponse {
    StateSnapshot(StateSnapshot),
    InputDevices(Vec<InputDeviceInfo>),
    PairingResult(PairingResult),
    Ok,
    Error(Error),
}

/// Asynchronous events pushed to subscribed GUI clients.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload", rename_all = "snake_case")]
pub enum IpcEvent {
    StateChanged(StateSnapshot),
}

/// Serialize `value` to a single JSON line without the trailing newline.
///
/// Returns [`IpcError::FrameTooLarge`] if the encoded frame exceeds
/// [`MAX_FRAME_LEN`].
pub fn encode_frame<T: Serialize>(value: &T) -> Result<Vec<u8>, IpcError> {
    let frame = serde_json::to_vec(value)?;
    if frame.len() > MAX_FRAME_LEN {
        return Err(IpcError::FrameTooLarge(frame.len()));
    }
    Ok(frame)
}

/// Decode a single JSON frame (with or without a trailing newline).
pub fn decode_frame<T: DeserializeOwned>(frame: &[u8]) -> Result<T, IpcError> {
    let frame = frame.strip_suffix(b"\n").unwrap_or(frame);
    let frame = frame.strip_suffix(b"\r").unwrap_or(frame);
    if frame.len() > MAX_FRAME_LEN {
        return Err(IpcError::FrameTooLarge(frame.len()));
    }
    Ok(serde_json::from_slice(frame)?)
}

/// Read one newline-delimited frame from an async reader.
///
/// Returns `Ok(None)` on clean EOF at a frame boundary. An oversized frame is
/// rejected as soon as the limit is exceeded, without allocating beyond
/// [`MAX_FRAME_LEN`] bytes.
pub async fn read_frame<R>(reader: &mut R) -> Result<Option<Vec<u8>>, IpcError>
where
    R: AsyncRead + Unpin,
{
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match reader.read(&mut byte).await {
            Ok(0) => {
                if buf.is_empty() {
                    return Ok(None);
                }
                return Err(IpcError::Truncated);
            }
            Ok(_) => {
                if byte[0] == b'\n' {
                    if buf.last() == Some(&b'\r') {
                        buf.pop();
                    }
                    if buf.len() > MAX_FRAME_LEN {
                        return Err(IpcError::FrameTooLarge(buf.len()));
                    }
                    return Ok(Some(buf));
                }
                if buf.len() >= MAX_FRAME_LEN {
                    return Err(IpcError::FrameTooLarge(buf.len() + 1));
                }
                buf.push(byte[0]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(IpcError::Io(e)),
        }
    }
}

/// Serialize `value` as one JSON line and write it, including the newline.
pub async fn write_frame<W, T>(writer: &mut W, value: &T) -> Result<(), IpcError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let mut frame = encode_frame(value)?;
    frame.push(b'\n');
    writer.write_all(&frame).await?;
    writer.flush().await?;
    Ok(())
}

/// Read and deserialize one newline-delimited JSON message.
pub async fn read_message<R, T>(reader: &mut R) -> Result<Option<T>, IpcError>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    match read_frame(reader).await? {
        Some(frame) => Ok(Some(decode_frame(&frame)?)),
        None => Ok(None),
    }
}

/// Serialize and write one newline-delimited JSON message.
pub async fn write_message<W, T>(writer: &mut W, value: &T) -> Result<(), IpcError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    write_frame(writer, value).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    fn sample_snapshot() -> StateSnapshot {
        StateSnapshot {
            active_target: TargetId::Client("client-1".into()),
            local_hotkey: HotkeyBinding::default_local(),
            clients: vec![ClientStatus {
                id: "client-1".into(),
                name: "Laptop".into(),
                addr: "192.168.1.20:47654".into(),
                platform: "linux".into(),
                fingerprint: "ab".repeat(32),
                connected: true,
                rtt_ms: 12,
                last_error: None,
                hotkey: Some(HotkeyBinding::new(vec![HID_RIGHT_CTRL], 0x3B)),
                mouse_sensitivity: 1.5,
                mouse_coalesce_ms: 2,
                modifier_remap: ModifierRemap {
                    mappings: vec![ModifierMapping {
                        from: HID_LEFT_CTRL,
                        to: HID_LEFT_GUI,
                    }],
                },
            }],
            captured_devices: vec![InputDeviceInfo {
                path: "/dev/input/event0".into(),
                name: "Keyboard".into(),
                is_keyboard: true,
                is_mouse: false,
            }],
            available_devices: vec![
                InputDeviceInfo {
                    path: "/dev/input/event0".into(),
                    name: "Keyboard".into(),
                    is_keyboard: true,
                    is_mouse: false,
                },
                InputDeviceInfo {
                    path: "/dev/input/event1".into(),
                    name: "Mouse".into(),
                    is_keyboard: false,
                    is_mouse: true,
                },
            ],
        }
    }

    #[test]
    fn request_roundtrip() {
        let requests = vec![
            IpcRequest::GetState,
            IpcRequest::SwitchTarget {
                target: TargetId::Local,
            },
            IpcRequest::SwitchTarget {
                target: TargetId::Client("abc".into()),
            },
            IpcRequest::StartPairing {
                addr: "10.0.0.2:47654".into(),
                pin: "123456".into(),
                display_name: "Workstation".into(),
                hotkey: Some(HotkeyBinding::new(vec![HID_RIGHT_CTRL], 0x3B)),
            },
            IpcRequest::UpdateClientConfig {
                client_id: "abc".into(),
                display_name: Some("Renamed".into()),
                hotkey: Some(Some(HotkeyBinding::default_local())),
                mouse_sensitivity: Some(2.0),
                mouse_coalesce_ms: Some(4),
                modifier_remap: Some(ModifierRemap {
                    mappings: vec![ModifierMapping {
                        from: HID_RIGHT_CTRL,
                        to: HID_RIGHT_ALT,
                    }],
                }),
            },
            IpcRequest::UpdateClientConfig {
                client_id: "abc".into(),
                display_name: None,
                hotkey: Some(None),
                mouse_sensitivity: None,
                mouse_coalesce_ms: None,
                modifier_remap: None,
            },
            IpcRequest::RemoveClient {
                client_id: "abc".into(),
            },
            IpcRequest::SetLocalHotkey {
                hotkey: HotkeyBinding::default_local(),
            },
            IpcRequest::SetCapturedDevices {
                device_paths: vec!["/dev/input/event0".into()],
            },
            IpcRequest::SetCapturedDevices {
                device_paths: vec![],
            },
            IpcRequest::ListInputDevices,
            IpcRequest::Subscribe,
        ];

        for request in requests {
            let frame = encode_frame(&request).unwrap();
            let decoded: IpcRequest = decode_frame(&frame).unwrap();
            assert_eq!(decoded, request);
        }
    }

    #[test]
    fn response_and_event_roundtrip() {
        let snapshot = sample_snapshot();
        let responses = vec![
            IpcResponse::StateSnapshot(snapshot.clone()),
            IpcResponse::InputDevices(snapshot.available_devices.clone()),
            IpcResponse::PairingResult(PairingResult::success("client-1")),
            IpcResponse::PairingResult(PairingResult::failure("bad pin")),
            IpcResponse::Ok,
            IpcResponse::Error(Error::new("nope")),
        ];
        for response in responses {
            let frame = encode_frame(&response).unwrap();
            let decoded: IpcResponse = decode_frame(&frame).unwrap();
            assert_eq!(decoded, response);
        }

        let event = IpcEvent::StateChanged(snapshot);
        let frame = encode_frame(&event).unwrap();
        let decoded: IpcEvent = decode_frame(&frame).unwrap();
        assert_eq!(decoded, event);
    }

    #[test]
    fn rejects_oversized_frames() {
        // Oversized on the sync decode path.
        let huge = vec![b' '; MAX_FRAME_LEN + 1];
        assert!(matches!(
            decode_frame::<IpcRequest>(&huge),
            Err(IpcError::FrameTooLarge(_))
        ));

        // Oversized on the sync encode path.
        let huge_request = IpcRequest::StartPairing {
            addr: "x".repeat(MAX_FRAME_LEN),
            pin: "000000".into(),
            display_name: "x".into(),
            hotkey: None,
        };
        assert!(matches!(
            encode_frame(&huge_request),
            Err(IpcError::FrameTooLarge(_))
        ));
    }

    #[tokio::test]
    async fn async_framing_rejects_oversized_frame_without_newline() {
        let (mut a, mut b) = duplex(1024);
        tokio::spawn(async move {
            let _ = a.write_all(&vec![b'a'; MAX_FRAME_LEN + 32]).await;
        });
        let err = read_frame(&mut b).await.unwrap_err();
        assert!(matches!(err, IpcError::FrameTooLarge(_)));
    }

    #[tokio::test]
    async fn async_line_roundtrip() {
        let (mut a, mut b) = duplex(4096);
        let request = IpcRequest::SetCapturedDevices {
            device_paths: vec!["/dev/input/event0".into()],
        };
        let expected = request.clone();
        let writer = tokio::spawn(async move {
            write_message(&mut a, &request).await.unwrap();
            // Second frame on the same stream to verify boundaries.
            write_message(&mut a, &IpcRequest::GetState).await.unwrap();
        });
        let got: IpcRequest = read_message(&mut b).await.unwrap().unwrap();
        assert_eq!(got, expected);
        let got: IpcRequest = read_message(&mut b).await.unwrap().unwrap();
        assert_eq!(got, IpcRequest::GetState);
        writer.await.unwrap();
        assert!(read_message::<_, IpcRequest>(&mut b)
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn async_framing_reports_truncated_frame() {
        let (mut a, mut b) = duplex(64);
        a.write_all(b"{\"type\":").await.unwrap();
        drop(a);
        assert!(matches!(read_frame(&mut b).await, Err(IpcError::Truncated)));
    }

    #[test]
    fn hotkey_display_and_matching() {
        let right_ctrl_f1 = HotkeyBinding::new(vec![HID_RIGHT_CTRL], 0x3A);
        assert_eq!(right_ctrl_f1.to_string(), "RightCtrl+F1");

        let ctrl_alt_esc = HotkeyBinding::new(vec![HID_LEFT_CTRL, HID_LEFT_ALT], HID_ESCAPE);
        assert_eq!(ctrl_alt_esc.to_string(), "LeftCtrl+LeftAlt+Esc");

        let right_ctrl_f12 = HotkeyBinding::new(vec![HID_RIGHT_CTRL], HID_F12);
        assert_eq!(right_ctrl_f12.to_string(), "RightCtrl+F12");

        assert!(right_ctrl_f1.matches_iter([HID_RIGHT_CTRL, 0x3A]));
        assert!(right_ctrl_f1.matches_iter([HID_RIGHT_CTRL, 0x3A, HID_A]));
        assert!(!right_ctrl_f1.matches_iter([HID_LEFT_CTRL, 0x3A]));
        assert!(!right_ctrl_f1.matches_iter([HID_RIGHT_CTRL]));

        let mut pressed = BTreeSet::new();
        pressed.insert(HID_RIGHT_CTRL);
        pressed.insert(0x3A);
        assert!(right_ctrl_f1.matches(&pressed));
    }

    #[test]
    fn modifier_remap_apply() {
        let remap = ModifierRemap {
            mappings: vec![ModifierMapping {
                from: HID_LEFT_CTRL,
                to: HID_LEFT_GUI,
            }],
        };
        assert_eq!(remap.apply(HID_LEFT_CTRL), HID_LEFT_GUI);
        assert_eq!(remap.apply(HID_A), HID_A);
        assert!(!remap.is_empty());
        assert!(ModifierRemap::default().is_empty());
    }
}
