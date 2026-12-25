//! Input state machine, modifier remapping, and Dead-Man's Switch.
//!
//! Tracks all currently held HID keys and mouse buttons so that any disconnect,
//! I/O error, host switch, or heartbeat timeout reliably releases every held
//! input without leaving stuck keys on the client OS.

use std::collections::{BTreeSet, HashSet};
use std::time::{Duration, Instant};

use netkvm_proto::keymap::ModifierRemap;
use netkvm_proto::packet::{EventPacket, MouseButton};

use crate::injector::{InjectorError, InputInjector};

/// Default Dead-Man's Switch heartbeat timeout (3 seconds).
pub const DEFAULT_HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(3);

/// Set of currently pressed keys (canonical HID usages after remap) and mouse
/// buttons.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PressedState {
    keys: BTreeSet<u16>,
    buttons: HashSet<MouseButton>,
}

impl PressedState {
    /// Create an empty pressed state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a key press.
    pub fn press_key(&mut self, hid_usage: u16) {
        self.keys.insert(hid_usage);
    }

    /// Record a key release.
    pub fn release_key(&mut self, hid_usage: u16) {
        self.keys.remove(&hid_usage);
    }

    /// Record a mouse button press.
    pub fn press_button(&mut self, button: MouseButton) {
        self.buttons.insert(button);
    }

    /// Record a mouse button release.
    pub fn release_button(&mut self, button: MouseButton) {
        self.buttons.remove(&button);
    }

    /// Return `true` if no keys or mouse buttons are currently held.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty() && self.buttons.is_empty()
    }

    /// Currently held HID key usages.
    pub fn keys(&self) -> &BTreeSet<u16> {
        &self.keys
    }

    /// Currently held mouse buttons.
    pub fn buttons(&self) -> &HashSet<MouseButton> {
        &self.buttons
    }

    /// Drain and return all currently held keys and mouse buttons.
    pub fn take_all(&mut self) -> (BTreeSet<u16>, HashSet<MouseButton>) {
        (
            std::mem::take(&mut self.keys),
            std::mem::take(&mut self.buttons),
        )
    }
}

/// Client-side event processor driving an [`InputInjector`] with Dead-Man's
/// Switch protection.
pub struct ClientState<I: InputInjector> {
    injector: I,
    pressed: PressedState,
    remap: ModifierRemap,
    heartbeat_timeout: Duration,
    last_activity: Instant,
    last_leds: Option<(bool, bool, bool)>,
}

impl<I: InputInjector> ClientState<I> {
    /// Create a new client state machine with default 3-second heartbeat timeout.
    pub fn new(injector: I) -> Self {
        Self::with_options(injector, ModifierRemap::none(), DEFAULT_HEARTBEAT_TIMEOUT)
    }

    /// Create a client state machine with explicit remap and heartbeat timeout.
    pub fn with_options(injector: I, remap: ModifierRemap, heartbeat_timeout: Duration) -> Self {
        Self {
            injector,
            pressed: PressedState::new(),
            remap,
            heartbeat_timeout,
            last_activity: Instant::now(),
            last_leds: None,
        }
    }

    /// Borrow the underlying injector.
    pub fn injector(&self) -> &I {
        &self.injector
    }

    /// Mutably borrow the underlying injector.
    pub fn injector_mut(&mut self) -> &mut I {
        &mut self.injector
    }

    /// Borrow the currently pressed input state.
    pub fn pressed(&self) -> &PressedState {
        &self.pressed
    }

    /// Configured Dead-Man's Switch timeout.
    pub fn heartbeat_timeout(&self) -> Duration {
        self.heartbeat_timeout
    }

    /// Reset the Dead-Man's Switch activity timestamp to `now`.
    pub fn touch(&mut self, now: Instant) {
        self.last_activity = now;
    }

    /// Timestamp of the last received packet or session start.
    pub fn last_activity(&self) -> Instant {
        self.last_activity
    }

    /// Process one incoming [`EventPacket`] at `now`.
    ///
    /// Returns an optional response packet (e.g., `HeartbeatAck` for
    /// `Heartbeat`).
    pub fn handle_packet_at(
        &mut self,
        packet: EventPacket,
        now: Instant,
    ) -> Result<Option<EventPacket>, InjectorError> {
        self.last_activity = now;
        match packet {
            EventPacket::Key { hid_usage, pressed } => {
                let mapped = self.remap.apply(hid_usage);
                if pressed {
                    self.pressed.press_key(mapped);
                } else {
                    self.pressed.release_key(mapped);
                }
                self.injector.key_event(mapped, pressed)?;
                Ok(None)
            }
            EventPacket::MouseMove { dx, dy } => {
                self.injector.mouse_move(dx, dy)?;
                Ok(None)
            }
            EventPacket::MouseButton { button, pressed } => {
                if pressed {
                    self.pressed.press_button(button);
                } else {
                    self.pressed.release_button(button);
                }
                self.injector.mouse_button(button, pressed)?;
                Ok(None)
            }
            EventPacket::MouseWheel { dx, dy, high_res } => {
                self.injector.mouse_wheel(dx, dy, high_res)?;
                Ok(None)
            }
            EventPacket::ReleaseAll => {
                self.release_all()?;
                Ok(None)
            }
            EventPacket::Heartbeat { seq } => Ok(Some(EventPacket::HeartbeatAck { seq })),
            EventPacket::HeartbeatAck { .. }
            | EventPacket::LedState { .. }
            | EventPacket::ClientHello { .. } => Ok(None),
        }
    }

    /// Process one incoming [`EventPacket`] using `Instant::now()`.
    pub fn handle_packet(
        &mut self,
        packet: EventPacket,
    ) -> Result<Option<EventPacket>, InjectorError> {
        self.handle_packet_at(packet, Instant::now())
    }

    /// Dead-Man's Switch: release every currently held key and mouse button and
    /// notify the underlying injector. Best-effort releases all held inputs
    /// even if an individual call fails, returning the first error encountered.
    pub fn release_all(&mut self) -> Result<(), InjectorError> {
        let (keys, buttons) = self.pressed.take_all();
        let mut first_err: Option<InjectorError> = None;
        for key in keys {
            if let Err(err) = self.injector.key_event(key, false) {
                first_err.get_or_insert(err);
            }
        }
        for button in buttons {
            if let Err(err) = self.injector.mouse_button(button, false) {
                first_err.get_or_insert(err);
            }
        }
        if let Err(err) = self.injector.release_all() {
            first_err.get_or_insert(err);
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    /// Clear cached LED state so the next [`Self::poll_led_state`] emits the
    /// current state (e.g. when a new host connects).
    pub fn reset_led_cache(&mut self) {
        self.last_leds = None;
    }

    /// Check whether the heartbeat watchdog has expired at `now`.
    ///
    /// If expired, invokes [`Self::release_all`] and returns `Ok(true)`.
    pub fn check_heartbeat_timeout(&mut self, now: Instant) -> Result<bool, InjectorError> {
        if now.saturating_duration_since(self.last_activity) >= self.heartbeat_timeout {
            self.release_all()?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Poll the injector for keyboard LED state changes and return a
    /// [`EventPacket::LedState`] packet if the state changed.
    pub fn poll_led_state(&mut self) -> Option<EventPacket> {
        let current = self.injector.read_led_state()?;
        if self.last_leds == Some(current) {
            return None;
        }
        self.last_leds = Some(current);
        Some(EventPacket::LedState {
            caps: current.0,
            num: current.1,
            scroll: current.2,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::injector::{MockEvent, MockInjector};
    use netkvm_proto::keymap::{
        HID_A, HID_INTERNATIONAL4_HENKAN, HID_LANG1_KANA, HID_LEFT_ALT, HID_LEFT_CTRL, HID_LEFT_GUI,
    };

    #[test]
    fn dead_mans_switch_releases_held_keys_and_buttons_on_timeout() {
        let mock = MockInjector::new();
        let timeout = Duration::from_secs(3);
        let mut state = ClientState::with_options(mock, ModifierRemap::none(), timeout);

        let t0 = Instant::now();
        state
            .handle_packet_at(
                EventPacket::Key {
                    hid_usage: HID_LEFT_CTRL,
                    pressed: true,
                },
                t0,
            )
            .unwrap();
        state
            .handle_packet_at(
                EventPacket::Key {
                    hid_usage: HID_A,
                    pressed: true,
                },
                t0,
            )
            .unwrap();
        state
            .handle_packet_at(
                EventPacket::MouseButton {
                    button: MouseButton::Left,
                    pressed: true,
                },
                t0,
            )
            .unwrap();

        assert!(!state.pressed().is_empty());
        assert!(!state
            .check_heartbeat_timeout(t0 + Duration::from_secs(2))
            .unwrap());
        assert!(!state.pressed().is_empty());

        // After 3 seconds without activity, Dead-Man's Switch triggers.
        assert!(state
            .check_heartbeat_timeout(t0 + Duration::from_secs(3))
            .unwrap());
        assert!(state.pressed().is_empty());

        let events = state.injector().events();
        assert_eq!(
            events,
            vec![
                MockEvent::Key {
                    hid_usage: HID_LEFT_CTRL,
                    pressed: true,
                },
                MockEvent::Key {
                    hid_usage: HID_A,
                    pressed: true,
                },
                MockEvent::MouseButton {
                    button: MouseButton::Left,
                    pressed: true,
                },
                MockEvent::Key {
                    hid_usage: HID_A,
                    pressed: false,
                },
                MockEvent::Key {
                    hid_usage: HID_LEFT_CTRL,
                    pressed: false,
                },
                MockEvent::MouseButton {
                    button: MouseButton::Left,
                    pressed: false,
                },
                MockEvent::ReleaseAll,
            ]
        );
    }

    #[test]
    fn modifier_remap_applies_to_keys_and_release_all() {
        let mock = MockInjector::new();
        let remap = ModifierRemap {
            swap_super_cmd: true,
            swap_ctrl_cmd: false,
            jis_to_mac_ime: true,
        };
        let mut state = ClientState::with_options(mock, remap, DEFAULT_HEARTBEAT_TIMEOUT);

        state
            .handle_packet(EventPacket::Key {
                hid_usage: HID_LEFT_ALT,
                pressed: true,
            })
            .unwrap();
        state
            .handle_packet(EventPacket::Key {
                hid_usage: HID_INTERNATIONAL4_HENKAN,
                pressed: true,
            })
            .unwrap();

        assert!(state.pressed().keys().contains(&HID_LEFT_GUI));
        assert!(state.pressed().keys().contains(&HID_LANG1_KANA));

        state.handle_packet(EventPacket::ReleaseAll).unwrap();
        assert!(state.pressed().is_empty());

        let events = state.injector().events();
        assert_eq!(
            events,
            vec![
                MockEvent::Key {
                    hid_usage: HID_LEFT_GUI,
                    pressed: true,
                },
                MockEvent::Key {
                    hid_usage: HID_LANG1_KANA,
                    pressed: true,
                },
                MockEvent::Key {
                    hid_usage: HID_LANG1_KANA,
                    pressed: false,
                },
                MockEvent::Key {
                    hid_usage: HID_LEFT_GUI,
                    pressed: false,
                },
                MockEvent::ReleaseAll,
            ]
        );
    }

    #[test]
    fn heartbeat_returns_immediate_ack() {
        let mut state = ClientState::new(MockInjector::new());
        let reply = state
            .handle_packet(EventPacket::Heartbeat { seq: 42 })
            .unwrap();
        assert_eq!(reply, Some(EventPacket::HeartbeatAck { seq: 42 }));
    }

    #[test]
    fn led_state_emits_only_on_change() {
        let mock = MockInjector::new();
        mock.set_led_state(Some((true, false, false)));
        let mut state = ClientState::new(mock.clone());

        assert_eq!(
            state.poll_led_state(),
            Some(EventPacket::LedState {
                caps: true,
                num: false,
                scroll: false,
            })
        );
        // Unchanged -> None.
        assert_eq!(state.poll_led_state(), None);

        // Changed -> emits new LedState.
        mock.set_led_state(Some((true, true, false)));
        assert_eq!(
            state.poll_led_state(),
            Some(EventPacket::LedState {
                caps: true,
                num: true,
                scroll: false,
            })
        );
    }
}
