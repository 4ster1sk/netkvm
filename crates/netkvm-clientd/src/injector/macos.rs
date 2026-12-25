//! macOS input injection.
//!
//! Tier 1 uses `CGEventPost`. Because a `LaunchDaemon` runs outside the user's
//! GUI session, the daemon can forward commands over a Unix socket to a
//! per-user `LaunchAgent` which performs the actual `CGEventPost` calls.
//!
//! Cursor tracking/clamping and the bridge wire format are OS-independent and
//! unit-tested on every platform.

use netkvm_proto::packet::MouseButton;

use crate::injector::InjectorError;

/// Axis-aligned bounds of one display in global macOS points.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DisplayBounds {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

impl DisplayBounds {
    /// Create display bounds.
    pub const fn new(x: f64, y: f64, width: f64, height: f64) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }

    /// Return `true` if the point lies inside this display (inclusive edges).
    pub fn contains(&self, x: f64, y: f64) -> bool {
        x >= self.x && x <= self.x + self.width && y >= self.y && y <= self.y + self.height
    }

    fn clamp(&self, x: f64, y: f64) -> (f64, f64) {
        (
            x.clamp(self.x, self.x + self.width),
            y.clamp(self.y, self.y + self.height),
        )
    }

    fn squared_distance(&self, x: f64, y: f64) -> f64 {
        let max_x = self.x + self.width;
        let max_y = self.y + self.height;
        let dx = if x < self.x {
            self.x - x
        } else if x > max_x {
            x - max_x
        } else {
            0.0
        };
        let dy = if y < self.y {
            self.y - y
        } else if y > max_y {
            y - max_y
        } else {
            0.0
        };
        dx * dx + dy * dy
    }
}

/// Clamp a global pointer coordinate to the union of connected displays.
///
/// If the point is already on any display it is returned unchanged. Otherwise
/// it is clamped onto the nearest display rectangle. This keeps relative mouse
/// motion from escaping into the dead space of a multi-monitor layout.
pub fn clamp_to_displays(displays: &[DisplayBounds], x: f64, y: f64) -> (f64, f64) {
    if displays.is_empty() {
        return (x, y);
    }
    if displays.iter().any(|d| d.contains(x, y)) {
        return (x, y);
    }
    let nearest = displays
        .iter()
        .min_by(|a, b| {
            a.squared_distance(x, y)
                .partial_cmp(&b.squared_distance(x, y))
                .unwrap_or(std::cmp::Ordering::Equal)
        })
        .expect("displays is non-empty");
    nearest.clamp(x, y)
}

/// Tracks the current pointer position across relative-motion events.
#[derive(Debug, Clone, PartialEq)]
pub struct PointerTracker {
    position: (f64, f64),
    displays: Vec<DisplayBounds>,
}

impl PointerTracker {
    /// Create a tracker starting at `(x, y)`.
    pub fn new(displays: Vec<DisplayBounds>, x: f64, y: f64) -> Self {
        let position = clamp_to_displays(&displays, x, y);
        Self { position, displays }
    }

    /// Current tracked position.
    pub fn position(&self) -> (f64, f64) {
        self.position
    }

    /// Update the display layout (e.g. when monitors are hot-plugged).
    pub fn set_displays(&mut self, displays: Vec<DisplayBounds>) {
        self.displays = displays;
        self.position = clamp_to_displays(&self.displays, self.position.0, self.position.1);
    }

    /// Apply a relative delta and return the clamped new position.
    pub fn apply_delta(&mut self, dx: i16, dy: i16) -> (f64, f64) {
        let (x, y) = self.position;
        let next = clamp_to_displays(&self.displays, x + f64::from(dx), y + f64::from(dy));
        self.position = next;
        next
    }
}

/// Commands sent over the daemon -> agent Unix socket bridge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MacCommand {
    Key { hid_usage: u16, pressed: bool },
    MouseMove { dx: i16, dy: i16 },
    MouseButton { button: MouseButton, pressed: bool },
    MouseWheel { dx: i16, dy: i16, high_res: bool },
    ReleaseAll,
}

const CMD_KEY: u8 = 1;
const CMD_MOUSE_MOVE: u8 = 2;
const CMD_MOUSE_BUTTON: u8 = 3;
const CMD_MOUSE_WHEEL: u8 = 4;
const CMD_RELEASE_ALL: u8 = 5;

/// Encode a bridge command payload.
pub fn encode_mac_command(command: &MacCommand) -> Vec<u8> {
    let mut out = Vec::with_capacity(8);
    match command {
        MacCommand::Key { hid_usage, pressed } => {
            out.push(CMD_KEY);
            out.extend_from_slice(&hid_usage.to_be_bytes());
            out.push(u8::from(*pressed));
        }
        MacCommand::MouseMove { dx, dy } => {
            out.push(CMD_MOUSE_MOVE);
            out.extend_from_slice(&dx.to_be_bytes());
            out.extend_from_slice(&dy.to_be_bytes());
        }
        MacCommand::MouseButton { button, pressed } => {
            out.push(CMD_MOUSE_BUTTON);
            out.push(*button as u8);
            out.push(u8::from(*pressed));
        }
        MacCommand::MouseWheel { dx, dy, high_res } => {
            out.push(CMD_MOUSE_WHEEL);
            out.extend_from_slice(&dx.to_be_bytes());
            out.extend_from_slice(&dy.to_be_bytes());
            out.push(u8::from(*high_res));
        }
        MacCommand::ReleaseAll => out.push(CMD_RELEASE_ALL),
    }
    out
}

/// Decode a bridge command payload.
pub fn decode_mac_command(payload: &[u8]) -> Result<MacCommand, InjectorError> {
    let tag = *payload
        .first()
        .ok_or_else(|| InjectorError::Backend("empty mac command".into()))?;
    let malformed = || InjectorError::Backend("malformed mac command".into());
    match tag {
        CMD_KEY => {
            if payload.len() != 4 {
                return Err(malformed());
            }
            Ok(MacCommand::Key {
                hid_usage: u16::from_be_bytes([payload[1], payload[2]]),
                pressed: payload[3] != 0,
            })
        }
        CMD_MOUSE_MOVE => {
            if payload.len() != 5 {
                return Err(malformed());
            }
            Ok(MacCommand::MouseMove {
                dx: i16::from_be_bytes([payload[1], payload[2]]),
                dy: i16::from_be_bytes([payload[3], payload[4]]),
            })
        }
        CMD_MOUSE_BUTTON => {
            if payload.len() != 3 {
                return Err(malformed());
            }
            let button = match payload[1] {
                0 => MouseButton::Left,
                1 => MouseButton::Right,
                2 => MouseButton::Middle,
                3 => MouseButton::Side,
                4 => MouseButton::Extra,
                _ => return Err(malformed()),
            };
            Ok(MacCommand::MouseButton {
                button,
                pressed: payload[2] != 0,
            })
        }
        CMD_MOUSE_WHEEL => {
            if payload.len() != 6 {
                return Err(malformed());
            }
            Ok(MacCommand::MouseWheel {
                dx: i16::from_be_bytes([payload[1], payload[2]]),
                dy: i16::from_be_bytes([payload[3], payload[4]]),
                high_res: payload[5] != 0,
            })
        }
        CMD_RELEASE_ALL => {
            if payload.len() != 1 {
                return Err(malformed());
            }
            Ok(MacCommand::ReleaseAll)
        }
        _ => Err(malformed()),
    }
}

/// Environment variable that selects the LaunchAgent bridge socket.
pub const AGENT_SOCKET_ENV: &str = "NETKVM_MACOS_AGENT_SOCKET";
/// Default Unix socket shared between the LaunchDaemon and LaunchAgent.
pub const DEFAULT_AGENT_SOCKET: &str = "/var/run/netkvm/agent.sock";

/// Return the configured agent socket path, if bridge mode is enabled.
pub fn agent_socket_from_env() -> Option<std::path::PathBuf> {
    std::env::var_os(AGENT_SOCKET_ENV)
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
}

#[cfg(unix)]
mod unix_bridge {
    use super::*;
    use std::io::Write;
    use std::os::unix::net::UnixStream;
    use std::path::{Path, PathBuf};

    /// LaunchDaemon-side injector that forwards commands to the LaunchAgent.
    pub struct MacosBridgeInjector {
        path: PathBuf,
        stream: Option<UnixStream>,
    }

    impl MacosBridgeInjector {
        /// Create a bridge injector targeting `path`.
        pub fn new(path: impl AsRef<Path>) -> Self {
            Self {
                path: path.as_ref().to_path_buf(),
                stream: None,
            }
        }

        fn send(&mut self, command: MacCommand) -> Result<(), InjectorError> {
            if self.stream.is_none() {
                let stream = UnixStream::connect(&self.path)?;
                self.stream = Some(stream);
            }
            let payload = encode_mac_command(&command);
            let len = (payload.len() as u16).to_be_bytes();
            let stream = self.stream.as_mut().expect("connected above");
            let result = (|| -> std::io::Result<()> {
                stream.write_all(&len)?;
                stream.write_all(&payload)?;
                stream.flush()
            })();
            if let Err(e) = result {
                self.stream = None;
                return Err(InjectorError::Io(e));
            }
            Ok(())
        }
    }

    impl crate::injector::InputInjector for MacosBridgeInjector {
        fn key_event(&mut self, hid_usage: u16, pressed: bool) -> Result<(), InjectorError> {
            self.send(MacCommand::Key { hid_usage, pressed })
        }

        fn mouse_move(&mut self, dx: i16, dy: i16) -> Result<(), InjectorError> {
            self.send(MacCommand::MouseMove { dx, dy })
        }

        fn mouse_button(
            &mut self,
            button: MouseButton,
            pressed: bool,
        ) -> Result<(), InjectorError> {
            self.send(MacCommand::MouseButton { button, pressed })
        }

        fn mouse_wheel(&mut self, dx: i16, dy: i16, high_res: bool) -> Result<(), InjectorError> {
            self.send(MacCommand::MouseWheel { dx, dy, high_res })
        }

        fn release_all(&mut self) -> Result<(), InjectorError> {
            self.send(MacCommand::ReleaseAll)
        }
    }
}

#[cfg(unix)]
pub use unix_bridge::MacosBridgeInjector;

#[cfg(target_os = "macos")]
mod imp {
    use super::*;
    use std::collections::BTreeSet;
    use std::ffi::c_void;
    use std::path::Path;

    use netkvm_proto::keymap::hid_to_macos_keycode;

    type CGEventRef = *mut c_void;
    type CGEventSourceRef = *mut c_void;
    type CGDirectDisplayID = u32;

    #[repr(C)]
    #[derive(Debug, Clone, Copy, Default)]
    struct CGPoint {
        x: f64,
        y: f64,
    }

    #[repr(C)]
    #[derive(Debug, Clone, Copy, Default)]
    struct CGSize {
        width: f64,
        height: f64,
    }

    #[repr(C)]
    #[derive(Debug, Clone, Copy, Default)]
    struct CGRect {
        origin: CGPoint,
        size: CGSize,
    }

    const K_CG_HID_EVENT_TAP: u32 = 0;
    const K_CG_EVENT_SOURCE_STATE_HID_SYSTEM_STATE: i32 = 1;
    const K_CG_EVENT_LEFT_MOUSE_DOWN: u32 = 1;
    const K_CG_EVENT_LEFT_MOUSE_UP: u32 = 2;
    const K_CG_EVENT_RIGHT_MOUSE_DOWN: u32 = 3;
    const K_CG_EVENT_RIGHT_MOUSE_UP: u32 = 4;
    const K_CG_EVENT_MOUSE_MOVED: u32 = 5;
    const K_CG_EVENT_LEFT_MOUSE_DRAGGED: u32 = 6;
    const K_CG_EVENT_RIGHT_MOUSE_DRAGGED: u32 = 7;
    const K_CG_EVENT_OTHER_MOUSE_DOWN: u32 = 25;
    const K_CG_EVENT_OTHER_MOUSE_UP: u32 = 26;
    const K_CG_EVENT_OTHER_MOUSE_DRAGGED: u32 = 27;
    const K_CG_MOUSE_EVENT_DELTA_X: u32 = 4;
    const K_CG_MOUSE_EVENT_DELTA_Y: u32 = 5;
    const K_CG_SCROLL_EVENT_UNIT_PIXEL: u32 = 0;
    const K_CG_SCROLL_EVENT_UNIT_LINE: u32 = 1;

    #[link(name = "CoreGraphics", kind = "framework")]
    extern "C" {
        fn CGEventCreate(source: CGEventSourceRef) -> CGEventRef;
        fn CGEventCreateKeyboardEvent(
            source: CGEventSourceRef,
            virtual_key: u16,
            key_down: bool,
        ) -> CGEventRef;
        fn CGEventCreateMouseEvent(
            source: CGEventSourceRef,
            mouse_type: u32,
            mouse_cursor_position: CGPoint,
            mouse_button: u32,
        ) -> CGEventRef;
        fn CGEventCreateScrollWheelEvent2(
            source: CGEventSourceRef,
            units: u32,
            wheel_count: u32,
            wheel1: i32,
            wheel2: i32,
            wheel3: i32,
        ) -> CGEventRef;
        fn CGEventPost(tap: u32, event: CGEventRef);
        fn CGEventSetIntegerValueField(event: CGEventRef, field: u32, value: i64);
        fn CGEventGetLocation(event: CGEventRef) -> CGPoint;
        fn CGEventSourceCreate(state_id: i32) -> CGEventSourceRef;
        fn CGMainDisplayID() -> CGDirectDisplayID;
        fn CGDisplayBounds(display: CGDirectDisplayID) -> CGRect;
        fn CGGetActiveDisplayList(
            max_displays: u32,
            active_displays: *mut CGDirectDisplayID,
            display_count: *mut u32,
        ) -> i32;
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        fn CFRelease(cf: *const c_void);
    }

    fn active_display_bounds() -> Vec<DisplayBounds> {
        let mut count = 0u32;
        // SAFETY: null list with max 0 queries the count.
        let rc = unsafe { CGGetActiveDisplayList(0, std::ptr::null_mut(), &mut count) };
        let mut bounds = Vec::new();
        if rc != 0 || count == 0 {
            // SAFETY: CGMainDisplayID has no arguments.
            let main = unsafe { CGMainDisplayID() };
            // SAFETY: main is a valid display id.
            let rect = unsafe { CGDisplayBounds(main) };
            bounds.push(DisplayBounds::new(
                rect.origin.x,
                rect.origin.y,
                rect.size.width,
                rect.size.height,
            ));
            return bounds;
        }
        let mut ids = vec![0u32; count as usize];
        let mut actual = 0u32;
        // SAFETY: ids has room for `count` display ids.
        let rc = unsafe { CGGetActiveDisplayList(count, ids.as_mut_ptr(), &mut actual) };
        if rc != 0 {
            return bounds;
        }
        for id in ids.into_iter().take(actual as usize) {
            // SAFETY: id comes from CGGetActiveDisplayList.
            let rect = unsafe { CGDisplayBounds(id) };
            bounds.push(DisplayBounds::new(
                rect.origin.x,
                rect.origin.y,
                rect.size.width,
                rect.size.height,
            ));
        }
        bounds
    }

    fn current_pointer_location() -> (f64, f64) {
        // SAFETY: CGEventCreate with null source creates a snapshot event.
        let event = unsafe { CGEventCreate(std::ptr::null_mut()) };
        if event.is_null() {
            return (0.0, 0.0);
        }
        // SAFETY: event is valid.
        let point = unsafe { CGEventGetLocation(event) };
        // SAFETY: balance CGEventCreate.
        unsafe { CFRelease(event.cast()) };
        (point.x, point.y)
    }

    /// Direct `CGEventPost` injector. Used by the LaunchAgent (or when the
    /// daemon itself runs inside an Aqua session).
    pub struct CgEventInjector {
        source: CGEventSourceRef,
        tracker: PointerTracker,
        pressed_buttons: BTreeSet<MouseButton>,
    }

    impl CgEventInjector {
        /// Create a direct macOS injector.
        pub fn new() -> Result<Self, InjectorError> {
            let displays = active_display_bounds();
            let (x, y) = current_pointer_location();
            // SAFETY: creates a HID-system event source.
            let source = unsafe { CGEventSourceCreate(K_CG_EVENT_SOURCE_STATE_HID_SYSTEM_STATE) };
            Ok(Self {
                source,
                tracker: PointerTracker::new(displays, x, y),
                pressed_buttons: BTreeSet::new(),
            })
        }

        fn post_keyboard(&self, hid_usage: u16, pressed: bool) -> Result<(), InjectorError> {
            let Some(keycode) = hid_to_macos_keycode(hid_usage) else {
                return Ok(());
            };
            // SAFETY: creates a keyboard event owned by us.
            let event = unsafe { CGEventCreateKeyboardEvent(self.source, keycode, pressed) };
            if event.is_null() {
                return Err(InjectorError::Backend(
                    "CGEventCreateKeyboardEvent returned null".into(),
                ));
            }
            // SAFETY: event is valid.
            unsafe {
                CGEventPost(K_CG_HID_EVENT_TAP, event);
                CFRelease(event.cast());
            }
            Ok(())
        }

        fn post_mouse(&self, event_type: u32, button: u32) -> Result<(), InjectorError> {
            let (x, y) = self.tracker.position();
            // SAFETY: creates a mouse event owned by us.
            let event = unsafe {
                CGEventCreateMouseEvent(self.source, event_type, CGPoint { x, y }, button)
            };
            if event.is_null() {
                return Err(InjectorError::Backend(
                    "CGEventCreateMouseEvent returned null".into(),
                ));
            }
            // SAFETY: event is valid.
            unsafe {
                CGEventPost(K_CG_HID_EVENT_TAP, event);
                CFRelease(event.cast());
            }
            Ok(())
        }
    }

    impl crate::injector::InputInjector for CgEventInjector {
        fn key_event(&mut self, hid_usage: u16, pressed: bool) -> Result<(), InjectorError> {
            self.post_keyboard(hid_usage, pressed)
        }

        fn mouse_move(&mut self, dx: i16, dy: i16) -> Result<(), InjectorError> {
            let (x, y) = self.tracker.apply_delta(dx, dy);
            let event_type = if self.pressed_buttons.contains(&MouseButton::Left) {
                K_CG_EVENT_LEFT_MOUSE_DRAGGED
            } else if self.pressed_buttons.contains(&MouseButton::Right) {
                K_CG_EVENT_RIGHT_MOUSE_DRAGGED
            } else if self.pressed_buttons.contains(&MouseButton::Middle)
                || self.pressed_buttons.contains(&MouseButton::Side)
                || self.pressed_buttons.contains(&MouseButton::Extra)
            {
                K_CG_EVENT_OTHER_MOUSE_DRAGGED
            } else {
                K_CG_EVENT_MOUSE_MOVED
            };
            // SAFETY: creates a mouse event owned by us.
            let event =
                unsafe { CGEventCreateMouseEvent(self.source, event_type, CGPoint { x, y }, 0) };
            if event.is_null() {
                return Err(InjectorError::Backend(
                    "CGEventCreateMouseEvent returned null".into(),
                ));
            }
            // SAFETY: event is valid and the delta fields are supported on
            // mouse events.
            unsafe {
                CGEventSetIntegerValueField(event, K_CG_MOUSE_EVENT_DELTA_X, i64::from(dx));
                CGEventSetIntegerValueField(event, K_CG_MOUSE_EVENT_DELTA_Y, i64::from(dy));
                CGEventPost(K_CG_HID_EVENT_TAP, event);
                CFRelease(event.cast());
            }
            Ok(())
        }

        fn mouse_button(
            &mut self,
            button: MouseButton,
            pressed: bool,
        ) -> Result<(), InjectorError> {
            if pressed {
                self.pressed_buttons.insert(button);
            } else {
                self.pressed_buttons.remove(&button);
            }
            let (event_type, button_code) = match (button, pressed) {
                (MouseButton::Left, true) => (K_CG_EVENT_LEFT_MOUSE_DOWN, 0),
                (MouseButton::Left, false) => (K_CG_EVENT_LEFT_MOUSE_UP, 0),
                (MouseButton::Right, true) => (K_CG_EVENT_RIGHT_MOUSE_DOWN, 1),
                (MouseButton::Right, false) => (K_CG_EVENT_RIGHT_MOUSE_UP, 1),
                (MouseButton::Middle, true) => (K_CG_EVENT_OTHER_MOUSE_DOWN, 2),
                (MouseButton::Middle, false) => (K_CG_EVENT_OTHER_MOUSE_UP, 2),
                (MouseButton::Side, true) => (K_CG_EVENT_OTHER_MOUSE_DOWN, 3),
                (MouseButton::Side, false) => (K_CG_EVENT_OTHER_MOUSE_UP, 3),
                (MouseButton::Extra, true) => (K_CG_EVENT_OTHER_MOUSE_DOWN, 4),
                (MouseButton::Extra, false) => (K_CG_EVENT_OTHER_MOUSE_UP, 4),
            };
            self.post_mouse(event_type, button_code)
        }

        fn mouse_wheel(&mut self, dx: i16, dy: i16, high_res: bool) -> Result<(), InjectorError> {
            let units = if high_res {
                K_CG_SCROLL_EVENT_UNIT_PIXEL
            } else {
                K_CG_SCROLL_EVENT_UNIT_LINE
            };
            // SAFETY: creates a scroll event owned by us.
            let event = unsafe {
                CGEventCreateScrollWheelEvent2(
                    self.source,
                    units,
                    2,
                    i32::from(dy),
                    i32::from(dx),
                    0,
                )
            };
            if event.is_null() {
                return Err(InjectorError::Backend(
                    "CGEventCreateScrollWheelEvent2 returned null".into(),
                ));
            }
            // SAFETY: event is valid.
            unsafe {
                CGEventPost(K_CG_HID_EVENT_TAP, event);
                CFRelease(event.cast());
            }
            Ok(())
        }

        fn release_all(&mut self) -> Result<(), InjectorError> {
            let buttons: Vec<MouseButton> = self.pressed_buttons.iter().copied().collect();
            self.pressed_buttons.clear();
            for button in buttons {
                self.mouse_button(button, false)?;
            }
            Ok(())
        }
    }

    impl Drop for CgEventInjector {
        fn drop(&mut self) {
            let _ = self.release_all();
            if !self.source.is_null() {
                // SAFETY: balance CGEventSourceCreate.
                unsafe { CFRelease(self.source.cast()) };
            }
        }
    }

    /// Run the LaunchAgent Unix-socket bridge server.
    pub async fn run_agent_server(socket_path: &Path) -> Result<(), InjectorError> {
        if let Some(parent) = socket_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let _ = std::fs::remove_file(socket_path);
        let listener = tokio::net::UnixListener::bind(socket_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o660));
        }
        let mut injector = CgEventInjector::new()?;
        loop {
            let (mut stream, _) = listener.accept().await?;
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            loop {
                let mut len_bytes = [0u8; 2];
                match stream.read_exact(&mut len_bytes).await {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                    Err(e) => return Err(InjectorError::Io(e)),
                }
                let len = u16::from_be_bytes(len_bytes) as usize;
                if len > 64 {
                    return Err(InjectorError::Backend("mac bridge frame too large".into()));
                }
                let mut payload = vec![0u8; len];
                stream.read_exact(&mut payload).await?;
                let command = decode_mac_command(&payload)?;
                match command {
                    MacCommand::Key { hid_usage, pressed } => {
                        injector.key_event(hid_usage, pressed)?;
                    }
                    MacCommand::MouseMove { dx, dy } => {
                        injector.mouse_move(dx, dy)?;
                    }
                    MacCommand::MouseButton { button, pressed } => {
                        injector.mouse_button(button, pressed)?;
                    }
                    MacCommand::MouseWheel { dx, dy, high_res } => {
                        injector.mouse_wheel(dx, dy, high_res)?;
                    }
                    MacCommand::ReleaseAll => {
                        injector.release_all()?;
                    }
                }
                let _ = stream.flush().await;
            }
            // Connection closed: never leave keys held.
            let _ = injector.release_all();
        }
    }
}

#[cfg(target_os = "macos")]
pub use imp::{run_agent_server, CgEventInjector};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pointer_is_clamped_to_multi_monitor_union() {
        let displays = vec![
            DisplayBounds::new(0.0, 0.0, 1920.0, 1080.0),
            DisplayBounds::new(1920.0, 200.0, 1280.0, 1024.0),
        ];
        // Inside the primary display.
        assert_eq!(clamp_to_displays(&displays, 100.0, 100.0), (100.0, 100.0));
        // Inside the offset second display.
        assert_eq!(clamp_to_displays(&displays, 2500.0, 500.0), (2500.0, 500.0));
        // Dead space above the second display clamps to its nearest edge.
        assert_eq!(clamp_to_displays(&displays, 2500.0, 50.0), (2500.0, 200.0));
        // Beyond the right edge clamps to the rightmost display edge.
        assert_eq!(clamp_to_displays(&displays, 4000.0, 500.0), (3200.0, 500.0));
        // Below the primary clamps to the primary bottom edge.
        assert_eq!(clamp_to_displays(&displays, 100.0, 2000.0), (100.0, 1080.0));
    }

    #[test]
    fn tracker_accumulates_relative_deltas_and_clamps() {
        let displays = vec![DisplayBounds::new(0.0, 0.0, 100.0, 50.0)];
        let mut tracker = PointerTracker::new(displays, 50.0, 25.0);
        assert_eq!(tracker.apply_delta(10, -5), (60.0, 20.0));
        assert_eq!(tracker.apply_delta(500, 500), (100.0, 50.0));
        assert_eq!(tracker.apply_delta(-500, -500), (0.0, 0.0));
    }

    #[test]
    fn bridge_commands_roundtrip() {
        let commands = vec![
            MacCommand::Key {
                hid_usage: 0x04,
                pressed: true,
            },
            MacCommand::MouseMove { dx: -12, dy: 34 },
            MacCommand::MouseButton {
                button: MouseButton::Side,
                pressed: true,
            },
            MacCommand::MouseWheel {
                dx: -1,
                dy: 2,
                high_res: false,
            },
            MacCommand::ReleaseAll,
        ];
        for command in commands {
            let encoded = encode_mac_command(&command);
            assert_eq!(decode_mac_command(&encoded).unwrap(), command);
        }
        assert!(decode_mac_command(&[]).is_err());
    }
}
