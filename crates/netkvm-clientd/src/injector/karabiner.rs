//! Tier 2 macOS injection through Karabiner-DriverKit-VirtualHIDDevice.
//!
//! The injector talks to a local Unix socket helper that feeds a virtual USB
//! HID device. The boot keyboard (8-byte, 6-key rollover) and mouse report
//! builders are OS-independent and thoroughly unit-tested.

use std::collections::{BTreeSet, HashSet};

use netkvm_proto::packet::MouseButton;

use crate::injector::{InjectorError, InputInjector};

/// HID modifier bits in a boot keyboard report.
pub const MOD_LEFT_CTRL: u8 = 1 << 0;
pub const MOD_LEFT_SHIFT: u8 = 1 << 1;
pub const MOD_LEFT_ALT: u8 = 1 << 2;
pub const MOD_LEFT_GUI: u8 = 1 << 3;
pub const MOD_RIGHT_CTRL: u8 = 1 << 4;
pub const MOD_RIGHT_SHIFT: u8 = 1 << 5;
pub const MOD_RIGHT_ALT: u8 = 1 << 6;
pub const MOD_RIGHT_GUI: u8 = 1 << 7;

/// USB HID boot keyboard report (8 bytes).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BootKeyboardReport {
    pub modifiers: u8,
    pub keys: [u8; 6],
}

impl BootKeyboardReport {
    /// Build a report from the set of currently pressed HID usages.
    ///
    /// Modifier usages (`0xE0..=0xE7`) populate the modifier byte. More than
    /// six simultaneous non-modifier keys produces the USB HID phantom state
    /// (`ErrorRollOver` = `0x01` in every key slot).
    pub fn from_pressed(pressed: &BTreeSet<u16>) -> Self {
        let mut report = Self::default();
        let mut key_count = 0usize;
        let mut overflow = false;
        for &usage in pressed {
            match usage {
                0xE0..=0xE7 => {
                    report.modifiers |= 1 << (usage - 0xE0);
                }
                0x00..=0xDF => {
                    if key_count < report.keys.len() {
                        report.keys[key_count] = usage as u8;
                        key_count += 1;
                    } else {
                        overflow = true;
                    }
                }
                _ => {}
            }
        }
        if overflow {
            report.keys = [0x01; 6];
        }
        report
    }

    /// Encode into the 8-byte USB boot keyboard report.
    pub fn encode(&self) -> [u8; 8] {
        let mut out = [0u8; 8];
        out[0] = self.modifiers;
        out[1] = 0; // reserved
        out[2..8].copy_from_slice(&self.keys);
        out
    }
}

/// Stateful boot-keyboard report builder.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HidKeyboardState {
    pressed: BTreeSet<u16>,
}

impl HidKeyboardState {
    /// Create an empty keyboard state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Mark a HID usage as pressed.
    pub fn press(&mut self, hid_usage: u16) {
        self.pressed.insert(hid_usage);
    }

    /// Mark a HID usage as released.
    pub fn release(&mut self, hid_usage: u16) {
        self.pressed.remove(&hid_usage);
    }

    /// Release every key.
    pub fn clear(&mut self) {
        self.pressed.clear();
    }

    /// Return `true` if the usage is held.
    pub fn is_pressed(&self, hid_usage: u16) -> bool {
        self.pressed.contains(&hid_usage)
    }

    /// Currently pressed usages.
    pub fn pressed(&self) -> &BTreeSet<u16> {
        &self.pressed
    }

    /// Build the current boot keyboard report.
    pub fn report(&self) -> BootKeyboardReport {
        BootKeyboardReport::from_pressed(&self.pressed)
    }

    /// Build and encode the current report.
    pub fn encode(&self) -> [u8; 8] {
        self.report().encode()
    }
}

/// Convert pressed mouse buttons into the HID mouse button bitmap.
pub fn mouse_button_mask(pressed: &HashSet<MouseButton>) -> u8 {
    let mut mask = 0u8;
    for button in pressed {
        mask |= match button {
            MouseButton::Left => 1 << 0,
            MouseButton::Right => 1 << 1,
            MouseButton::Middle => 1 << 2,
            MouseButton::Side => 1 << 3,
            MouseButton::Extra => 1 << 4,
        };
    }
    mask
}

/// Relative mouse report (buttons, dx, dy, vertical wheel, horizontal pan).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MouseReport {
    pub buttons: u8,
    pub dx: i8,
    pub dy: i8,
    pub wheel: i8,
    pub pan: i8,
}

impl MouseReport {
    /// Build a report from relative motion, clamping deltas to `i8` range.
    pub fn from_motion(buttons: u8, dx: i16, dy: i16, wheel: i16, pan: i16) -> Self {
        Self {
            buttons,
            dx: clamp_i8(dx),
            dy: clamp_i8(dy),
            wheel: clamp_i8(wheel),
            pan: clamp_i8(pan),
        }
    }

    /// Encode into the 5-byte report consumed by the virtual HID helper.
    pub fn encode(&self) -> [u8; 5] {
        [
            self.buttons,
            self.dx as u8,
            self.dy as u8,
            self.wheel as u8,
            self.pan as u8,
        ]
    }
}

fn clamp_i8(value: i16) -> i8 {
    value.clamp(i8::MIN as i16, i8::MAX as i16) as i8
}

/// Environment variable overriding the Karabiner helper socket path.
pub const KARABINER_SOCKET_ENV: &str = "NETKVM_KARABINER_SOCKET";
/// Default Karabiner helper socket path.
pub const DEFAULT_KARABINER_SOCKET: &str = "/var/run/netkvm-karabiner.sock";

/// Report frame types used on the helper socket.
pub const REPORT_TYPE_KEYBOARD: u8 = 1;
/// Mouse report frame type.
pub const REPORT_TYPE_MOUSE: u8 = 2;

/// Build a length-prefixed helper frame: `[type, len_hi, len_lo, payload...]`.
pub fn encode_report_frame(report_type: u8, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(3 + payload.len());
    frame.push(report_type);
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

#[cfg(unix)]
mod unix_client {
    use super::*;
    use std::io::Write;
    use std::os::unix::net::UnixStream;
    use std::path::{Path, PathBuf};

    /// Karabiner-DriverKit-VirtualHIDDevice socket client.
    pub struct KarabinerInjector {
        path: PathBuf,
        stream: Option<UnixStream>,
        keyboard: HidKeyboardState,
        buttons: HashSet<MouseButton>,
    }

    impl KarabinerInjector {
        /// Create an injector targeting the default (or env-configured) socket.
        pub fn new() -> Result<Self, InjectorError> {
            let path = std::env::var_os(KARABINER_SOCKET_ENV)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(DEFAULT_KARABINER_SOCKET));
            Ok(Self::with_socket_path(path))
        }

        /// Connect to the default Karabiner helper socket path, failing if the
        /// helper daemon is not listening so `--backend auto` can fall back.
        pub fn connect_default() -> Result<Self, InjectorError> {
            let mut injector = Self::new()?;
            let stream = UnixStream::connect(&injector.path)?;
            injector.stream = Some(stream);
            Ok(injector)
        }

        /// Create an injector targeting an explicit socket path.
        pub fn with_socket_path(path: impl AsRef<Path>) -> Self {
            Self {
                path: path.as_ref().to_path_buf(),
                stream: None,
                keyboard: HidKeyboardState::new(),
                buttons: HashSet::new(),
            }
        }

        fn send_report(&mut self, report_type: u8, payload: &[u8]) -> Result<(), InjectorError> {
            if self.stream.is_none() {
                self.stream = Some(UnixStream::connect(&self.path)?);
            }
            let frame = encode_report_frame(report_type, payload);
            let stream = self.stream.as_mut().expect("connected above");
            let result = (|| -> std::io::Result<()> {
                stream.write_all(&frame)?;
                stream.flush()
            })();
            if let Err(e) = result {
                self.stream = None;
                return Err(InjectorError::Io(e));
            }
            Ok(())
        }

        fn send_keyboard(&mut self) -> Result<(), InjectorError> {
            let report = self.keyboard.encode();
            self.send_report(REPORT_TYPE_KEYBOARD, &report)
        }

        fn send_mouse(
            &mut self,
            dx: i16,
            dy: i16,
            wheel: i16,
            pan: i16,
        ) -> Result<(), InjectorError> {
            let report =
                MouseReport::from_motion(mouse_button_mask(&self.buttons), dx, dy, wheel, pan);
            self.send_report(REPORT_TYPE_MOUSE, &report.encode())
        }
    }

    impl InputInjector for KarabinerInjector {
        fn key_event(&mut self, hid_usage: u16, pressed: bool) -> Result<(), InjectorError> {
            if pressed {
                self.keyboard.press(hid_usage);
            } else {
                self.keyboard.release(hid_usage);
            }
            self.send_keyboard()
        }

        fn mouse_move(&mut self, dx: i16, dy: i16) -> Result<(), InjectorError> {
            self.send_mouse(dx, dy, 0, 0)
        }

        fn mouse_button(
            &mut self,
            button: MouseButton,
            pressed: bool,
        ) -> Result<(), InjectorError> {
            if pressed {
                self.buttons.insert(button);
            } else {
                self.buttons.remove(&button);
            }
            self.send_mouse(0, 0, 0, 0)
        }

        fn mouse_wheel(&mut self, dx: i16, dy: i16, _high_res: bool) -> Result<(), InjectorError> {
            self.send_mouse(0, 0, dy, dx)
        }

        fn release_all(&mut self) -> Result<(), InjectorError> {
            self.keyboard.clear();
            self.buttons.clear();
            self.send_keyboard()?;
            self.send_mouse(0, 0, 0, 0)
        }
    }
}

#[cfg(unix)]
pub use unix_client::KarabinerInjector;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boot_keyboard_report_encodes_modifiers_and_keys() {
        let mut state = HidKeyboardState::new();
        state.press(0xE0); // left ctrl
        state.press(0xE1); // left shift
        state.press(0x04); // a
        state.press(0x05); // b
        let report = state.encode();
        assert_eq!(
            report,
            [MOD_LEFT_CTRL | MOD_LEFT_SHIFT, 0, 0x04, 0x05, 0, 0, 0, 0]
        );

        state.release(0x04);
        assert_eq!(state.encode()[2..], [0x05, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn boot_keyboard_report_rollover_and_jis_keys() {
        let mut state = HidKeyboardState::new();
        for usage in [0x04, 0x05, 0x06, 0x07, 0x08, 0x09] {
            state.press(usage);
        }
        let report = state.encode();
        assert_eq!(report, [0, 0, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09]);

        // A seventh key produces the USB HID phantom/rollover state.
        state.press(0x0A);
        let report = state.encode();
        assert_eq!(report, [0, 0, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01]);

        // JIS keys use their low HID usage byte and can be mixed with
        // modifiers.
        let mut jis = HidKeyboardState::new();
        jis.press(0xE5); // right shift
        jis.press(0x87); // ろ
        jis.press(0x8A); // 変換
        jis.press(0x94); // 半角/全角
        let encoded = jis.encode();
        assert_eq!(encoded[0], MOD_RIGHT_SHIFT);
        assert_eq!(&encoded[2..5], &[0x87, 0x8A, 0x94]);
    }

    #[test]
    fn mouse_report_encodes_buttons_and_clamps_deltas() {
        let mut buttons = HashSet::new();
        buttons.insert(MouseButton::Left);
        buttons.insert(MouseButton::Side);
        assert_eq!(mouse_button_mask(&buttons), (1 << 0) | (1 << 3));

        let report = MouseReport::from_motion(0b0010_0001, 400, -400, 120, -120);
        assert_eq!(report.encode(), [0b0010_0001, 127, 128, 120, 136]);

        let report = MouseReport::from_motion(0, 3, -4, 1, 0);
        assert_eq!(report.encode(), [0, 3, 0xFC, 1, 0]);
    }

    #[test]
    fn report_frame_has_type_and_big_endian_length() {
        let frame = encode_report_frame(REPORT_TYPE_KEYBOARD, &[0, 0, 4, 0, 0, 0, 0, 0]);
        assert_eq!(frame[0], REPORT_TYPE_KEYBOARD);
        assert_eq!(&frame[1..3], &[0, 8]);
        assert_eq!(frame.len(), 11);
        assert_eq!(&frame[3..], &[0, 0, 4, 0, 0, 0, 0, 0]);
    }
}
