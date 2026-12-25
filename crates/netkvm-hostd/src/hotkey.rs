//! Pure hotkey state machine.
//!
//! The engine tracks the exact set of currently pressed HID keys and mouse
//! buttons, detects configured hotkeys plus the hard-coded emergency escape
//! chord (`LeftCtrl + RightCtrl + Esc`), and keeps a "suppressed" set so that
//! keys belonging to a chord never leak to either the old or new target.
//! Nothing in this module touches evdev or the network, which makes it easy to
//! unit test.

use std::collections::BTreeSet;

use netkvm_proto::keymap::{HID_ESCAPE, HID_LEFT_CTRL, HID_RIGHT_CTRL};
use netkvm_proto::packet::MouseButton;

use netkvm_ipc::{HotkeyBinding, TargetId};

/// Action the caller should take for one input event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HotkeyDecision {
    /// Forward a key event to the active target.
    ForwardKey { hid_usage: u16, pressed: bool },
    /// Forward a mouse button event to the active target.
    ForwardMouseButton { button: MouseButton, pressed: bool },
    /// Drop the event (part of a hotkey chord or a suppressed key release).
    Suppress,
    /// Switch the active target. The caller must emit `ReleaseAll` to `from`
    /// when `release_all` is set.
    Switch(SwitchDecision),
}

/// Details of a target switch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwitchDecision {
    pub from: TargetId,
    pub to: TargetId,
    pub release_all: bool,
    pub emergency: bool,
}

/// Hotkey detection and pressed-key tracking engine.
#[derive(Debug, Clone)]
pub struct HotkeyEngine {
    local_hotkey: HotkeyBinding,
    client_rules: Vec<(HotkeyBinding, TargetId)>,
    active: TargetId,
    pressed_keys: BTreeSet<u16>,
    pressed_buttons: BTreeSet<u8>,
    suppressed_keys: BTreeSet<u16>,
    suppressed_buttons: BTreeSet<u8>,
}

impl HotkeyEngine {
    /// Create an engine starting in [`TargetId::Local`].
    pub fn new(local_hotkey: HotkeyBinding, client_rules: Vec<(HotkeyBinding, TargetId)>) -> Self {
        Self {
            local_hotkey,
            client_rules,
            active: TargetId::Local,
            pressed_keys: BTreeSet::new(),
            pressed_buttons: BTreeSet::new(),
            suppressed_keys: BTreeSet::new(),
            suppressed_buttons: BTreeSet::new(),
        }
    }

    /// Currently active target.
    pub fn active_target(&self) -> &TargetId {
        &self.active
    }

    /// Replace the local hotkey and client hotkey rules.
    pub fn update_rules(
        &mut self,
        local_hotkey: HotkeyBinding,
        client_rules: Vec<(HotkeyBinding, TargetId)>,
    ) {
        self.local_hotkey = local_hotkey;
        self.client_rules = client_rules;
    }

    /// Update only the local hotkey.
    pub fn set_local_hotkey(&mut self, local_hotkey: HotkeyBinding) {
        self.local_hotkey = local_hotkey;
    }

    /// Update only the client hotkey rules.
    pub fn set_client_rules(&mut self, client_rules: Vec<(HotkeyBinding, TargetId)>) {
        self.client_rules = client_rules;
    }

    /// Keys currently physically held.
    pub fn pressed_keys(&self) -> &BTreeSet<u16> {
        &self.pressed_keys
    }

    /// Mouse buttons currently physically held.
    pub fn pressed_buttons(&self) -> &BTreeSet<u8> {
        &self.pressed_buttons
    }

    /// Keys whose press/release must be kept away from both targets.
    pub fn suppressed_keys(&self) -> &BTreeSet<u16> {
        &self.suppressed_keys
    }

    /// Mouse buttons whose press/release must be kept away from both targets.
    pub fn suppressed_buttons(&self) -> &BTreeSet<u8> {
        &self.suppressed_buttons
    }

    /// Force a target switch from outside the hotkey engine (IPC / fallback).
    ///
    /// All currently pressed keys and buttons are added to the suppressed set
    /// so their eventual release cannot leak to the new target.
    pub fn force_switch(&mut self, to: TargetId) -> Option<SwitchDecision> {
        self.suppress_all_pressed();
        let from = self.active.clone();
        self.active = to.clone();
        if from != to {
            Some(SwitchDecision {
                from,
                to,
                release_all: true,
                emergency: false,
            })
        } else {
            None
        }
    }

    /// Process one keyboard event. `hid_usage` is a USB HID page-0x07 usage.
    pub fn handle_key(&mut self, hid_usage: u16, pressed: bool) -> HotkeyDecision {
        self.handle_key_checked(hid_usage, pressed, |_| true)
    }

    /// Process one keyboard event, consulting `can_switch` before switching to
    /// a non-emergency target (e.g. to avoid switching to an offline client).
    ///
    /// The emergency escape chord (`LeftCtrl + RightCtrl + Esc`) always
    /// switches back to [`TargetId::Local`] regardless of `can_switch`.
    pub fn handle_key_checked<F>(
        &mut self,
        hid_usage: u16,
        pressed: bool,
        mut can_switch: F,
    ) -> HotkeyDecision
    where
        F: FnMut(&TargetId) -> bool,
    {
        if pressed {
            if !self.pressed_keys.insert(hid_usage) {
                // Duplicate press (e.g. auto-repeat): never re-forward it.
                return HotkeyDecision::Suppress;
            }
            if self.suppressed_keys.contains(&hid_usage) {
                return HotkeyDecision::Suppress;
            }

            if is_emergency_key(hid_usage) && self.emergency_chord_held() {
                let from = self.active.clone();
                if from != TargetId::Local {
                    self.suppress_all_pressed();
                    self.active = TargetId::Local;
                    return HotkeyDecision::Switch(SwitchDecision {
                        from,
                        to: TargetId::Local,
                        release_all: true,
                        emergency: true,
                    });
                }
                // Already on Local: suppress only the trigger key so
                // previously forwarded modifiers still emit their releases.
                self.suppressed_keys.insert(hid_usage);
                return HotkeyDecision::Suppress;
            }

            if let Some(target) = self.match_rule(hid_usage) {
                let from = self.active.clone();
                if from != target && can_switch(&target) {
                    self.suppress_all_pressed();
                    self.active = target.clone();
                    return HotkeyDecision::Switch(SwitchDecision {
                        from,
                        to: target,
                        release_all: true,
                        emergency: false,
                    });
                }
                // Same target or unavailable target: suppress only the
                // trigger key so previously forwarded modifiers are not stuck.
                self.suppressed_keys.insert(hid_usage);
                return HotkeyDecision::Suppress;
            }

            HotkeyDecision::ForwardKey {
                hid_usage,
                pressed: true,
            }
        } else {
            let was_pressed = self.pressed_keys.remove(&hid_usage);
            let was_suppressed = self.suppressed_keys.remove(&hid_usage);
            if was_suppressed || !was_pressed {
                HotkeyDecision::Suppress
            } else {
                HotkeyDecision::ForwardKey {
                    hid_usage,
                    pressed: false,
                }
            }
        }
    }

    /// Process one mouse button event.
    pub fn handle_mouse_button(&mut self, button: MouseButton, pressed: bool) -> HotkeyDecision {
        let code = button as u8;
        if pressed {
            if !self.pressed_buttons.insert(code) {
                return HotkeyDecision::Suppress;
            }
            if self.suppressed_buttons.contains(&code) {
                return HotkeyDecision::Suppress;
            }
            HotkeyDecision::ForwardMouseButton {
                button,
                pressed: true,
            }
        } else {
            let was_pressed = self.pressed_buttons.remove(&code);
            let was_suppressed = self.suppressed_buttons.remove(&code);
            if was_suppressed || !was_pressed {
                HotkeyDecision::Suppress
            } else {
                HotkeyDecision::ForwardMouseButton {
                    button,
                    pressed: false,
                }
            }
        }
    }

    fn emergency_chord_held(&self) -> bool {
        self.pressed_keys.contains(&HID_LEFT_CTRL)
            && self.pressed_keys.contains(&HID_RIGHT_CTRL)
            && self.pressed_keys.contains(&HID_ESCAPE)
    }

    fn match_rule(&self, newly_pressed: u16) -> Option<TargetId> {
        let local_matches = binding_involves(&self.local_hotkey, newly_pressed)
            && self.local_hotkey.matches(&self.pressed_keys);
        if local_matches {
            return Some(TargetId::Local);
        }
        for (binding, target) in &self.client_rules {
            if binding_involves(binding, newly_pressed) && binding.matches(&self.pressed_keys) {
                return Some(target.clone());
            }
        }
        None
    }

    fn suppress_all_pressed(&mut self) {
        self.suppressed_keys
            .extend(self.pressed_keys.iter().copied());
        self.suppressed_buttons
            .extend(self.pressed_buttons.iter().copied());
    }
}

fn binding_involves(binding: &HotkeyBinding, hid: u16) -> bool {
    binding.trigger_hid == hid || binding.modifiers.contains(&hid)
}

fn is_emergency_key(hid: u16) -> bool {
    matches!(hid, HID_LEFT_CTRL | HID_RIGHT_CTRL | HID_ESCAPE)
}

#[cfg(test)]
mod tests {
    use super::*;

    const F1: u16 = 0x3A;
    const F2: u16 = 0x3B;
    const HID_A: u16 = 0x04;

    fn engine() -> HotkeyEngine {
        HotkeyEngine::new(
            HotkeyBinding::new(vec![HID_RIGHT_CTRL], F1),
            vec![(
                HotkeyBinding::new(vec![HID_RIGHT_CTRL], F2),
                TargetId::Client("client-b".into()),
            )],
        )
    }

    #[test]
    fn hotkey_switches_target_and_suppresses_chord() {
        let mut engine = engine();

        // RightCtrl is forwarded before we know it is part of a chord.
        assert_eq!(
            engine.handle_key(HID_RIGHT_CTRL, true),
            HotkeyDecision::ForwardKey {
                hid_usage: HID_RIGHT_CTRL,
                pressed: true
            }
        );

        // F2 completes RightCtrl+F2 -> switch to client-b and release all.
        let decision = engine.handle_key(F2, true);
        match decision {
            HotkeyDecision::Switch(sw) => {
                assert_eq!(sw.from, TargetId::Local);
                assert_eq!(sw.to, TargetId::Client("client-b".into()));
                assert!(sw.release_all);
                assert!(!sw.emergency);
            }
            other => panic!("unexpected decision: {other:?}"),
        }
        assert_eq!(engine.active_target(), &TargetId::Client("client-b".into()));
        assert!(engine.suppressed_keys().contains(&HID_RIGHT_CTRL));
        assert!(engine.suppressed_keys().contains(&F2));

        // Releases of chord keys must not leak to the new target.
        assert_eq!(engine.handle_key(F2, false), HotkeyDecision::Suppress);
        assert_eq!(
            engine.handle_key(HID_RIGHT_CTRL, false),
            HotkeyDecision::Suppress
        );
        assert!(engine.pressed_keys().is_empty());
        assert!(engine.suppressed_keys().is_empty());

        // Normal keys are forwarded to the active target.
        assert_eq!(
            engine.handle_key(HID_A, true),
            HotkeyDecision::ForwardKey {
                hid_usage: HID_A,
                pressed: true
            }
        );
    }

    #[test]
    fn switching_back_to_local_releases_previous_target() {
        let mut engine = engine();
        engine.handle_key(HID_RIGHT_CTRL, true);
        engine.handle_key(F2, true);
        engine.handle_key(F2, false);
        engine.handle_key(HID_RIGHT_CTRL, false);

        engine.handle_key(HID_RIGHT_CTRL, true);
        let decision = engine.handle_key(F1, true);
        match decision {
            HotkeyDecision::Switch(sw) => {
                assert_eq!(sw.from, TargetId::Client("client-b".into()));
                assert_eq!(sw.to, TargetId::Local);
                assert!(sw.release_all);
                assert!(!sw.emergency);
            }
            other => panic!("unexpected decision: {other:?}"),
        }
        assert_eq!(engine.active_target(), &TargetId::Local);
        assert_eq!(engine.handle_key(F1, false), HotkeyDecision::Suppress);
        assert_eq!(
            engine.handle_key(HID_RIGHT_CTRL, false),
            HotkeyDecision::Suppress
        );
    }

    #[test]
    fn pressing_active_target_hotkey_suppresses_trigger_without_sticking_modifiers() {
        let mut engine = engine();
        assert_eq!(
            engine.handle_key(HID_RIGHT_CTRL, true),
            HotkeyDecision::ForwardKey {
                hid_usage: HID_RIGHT_CTRL,
                pressed: true,
            }
        );
        assert_eq!(engine.handle_key(F1, true), HotkeyDecision::Suppress);
        assert_eq!(engine.active_target(), &TargetId::Local);
        assert!(engine.suppressed_keys().contains(&F1));
        assert!(!engine.suppressed_keys().contains(&HID_RIGHT_CTRL));
        assert_eq!(engine.handle_key(F1, false), HotkeyDecision::Suppress);
        // RightCtrl was already forwarded as pressed to Local, so its release
        // MUST be forwarded instead of being stuck.
        assert_eq!(
            engine.handle_key(HID_RIGHT_CTRL, false),
            HotkeyDecision::ForwardKey {
                hid_usage: HID_RIGHT_CTRL,
                pressed: false,
            }
        );
    }

    #[test]
    fn emergency_chord_on_local_does_not_stick_modifiers() {
        let mut engine = engine();
        assert_eq!(
            engine.handle_key(HID_LEFT_CTRL, true),
            HotkeyDecision::ForwardKey {
                hid_usage: HID_LEFT_CTRL,
                pressed: true,
            }
        );
        assert_eq!(
            engine.handle_key(HID_RIGHT_CTRL, true),
            HotkeyDecision::ForwardKey {
                hid_usage: HID_RIGHT_CTRL,
                pressed: true,
            }
        );
        assert_eq!(
            engine.handle_key(HID_ESCAPE, true),
            HotkeyDecision::Suppress
        );
        assert_eq!(engine.active_target(), &TargetId::Local);
        assert_eq!(
            engine.handle_key(HID_ESCAPE, false),
            HotkeyDecision::Suppress
        );
        assert_eq!(
            engine.handle_key(HID_RIGHT_CTRL, false),
            HotkeyDecision::ForwardKey {
                hid_usage: HID_RIGHT_CTRL,
                pressed: false,
            }
        );
        assert_eq!(
            engine.handle_key(HID_LEFT_CTRL, false),
            HotkeyDecision::ForwardKey {
                hid_usage: HID_LEFT_CTRL,
                pressed: false,
            }
        );
    }

    #[test]
    fn offline_client_hotkey_does_not_switch_or_stick_modifiers() {
        let mut engine = engine();
        assert_eq!(
            engine.handle_key_checked(HID_RIGHT_CTRL, true, |_| false),
            HotkeyDecision::ForwardKey {
                hid_usage: HID_RIGHT_CTRL,
                pressed: true,
            }
        );
        // client-b is offline -> must stay on Local and suppress only F2.
        assert_eq!(
            engine.handle_key_checked(F2, true, |target| matches!(target, TargetId::Local)),
            HotkeyDecision::Suppress
        );
        assert_eq!(engine.active_target(), &TargetId::Local);
        assert_eq!(engine.handle_key(F2, false), HotkeyDecision::Suppress);
        assert_eq!(
            engine.handle_key(HID_RIGHT_CTRL, false),
            HotkeyDecision::ForwardKey {
                hid_usage: HID_RIGHT_CTRL,
                pressed: false,
            }
        );
    }

    #[test]
    fn emergency_chord_forces_local_from_client() {
        let mut engine = engine();
        engine.handle_key(HID_RIGHT_CTRL, true);
        engine.handle_key(F2, true);
        engine.handle_key(F2, false);
        engine.handle_key(HID_RIGHT_CTRL, false);
        assert_eq!(engine.active_target(), &TargetId::Client("client-b".into()));

        assert_eq!(
            engine.handle_key(HID_LEFT_CTRL, true),
            HotkeyDecision::ForwardKey {
                hid_usage: HID_LEFT_CTRL,
                pressed: true
            }
        );
        assert_eq!(
            engine.handle_key(HID_RIGHT_CTRL, true),
            HotkeyDecision::ForwardKey {
                hid_usage: HID_RIGHT_CTRL,
                pressed: true
            }
        );
        let decision = engine.handle_key(HID_ESCAPE, true);
        match decision {
            HotkeyDecision::Switch(sw) => {
                assert_eq!(sw.from, TargetId::Client("client-b".into()));
                assert_eq!(sw.to, TargetId::Local);
                assert!(sw.release_all);
                assert!(sw.emergency);
            }
            other => panic!("unexpected decision: {other:?}"),
        }
        assert_eq!(engine.active_target(), &TargetId::Local);
        assert!(engine.suppressed_keys().contains(&HID_LEFT_CTRL));
        assert!(engine.suppressed_keys().contains(&HID_RIGHT_CTRL));
        assert!(engine.suppressed_keys().contains(&HID_ESCAPE));

        // Releasing all emergency keys must be suppressed.
        for key in [HID_ESCAPE, HID_RIGHT_CTRL, HID_LEFT_CTRL] {
            assert_eq!(engine.handle_key(key, false), HotkeyDecision::Suppress);
        }
        assert!(engine.suppressed_keys().is_empty());
    }

    #[test]
    fn extra_key_during_held_chord_does_not_retrigger() {
        let mut engine = engine();
        engine.handle_key(HID_RIGHT_CTRL, true);
        engine.handle_key(F1, true);
        assert_eq!(engine.active_target(), &TargetId::Local);
        // F1 is suppressed while held; pressing A must be forwarded, not
        // re-evaluate the already-held hotkey.
        assert_eq!(
            engine.handle_key(HID_A, true),
            HotkeyDecision::ForwardKey {
                hid_usage: HID_A,
                pressed: true
            }
        );
    }

    #[test]
    fn mouse_buttons_are_suppressed_across_switch() {
        let mut engine = engine();
        assert_eq!(
            engine.handle_mouse_button(MouseButton::Left, true),
            HotkeyDecision::ForwardMouseButton {
                button: MouseButton::Left,
                pressed: true
            }
        );
        engine.handle_key(HID_RIGHT_CTRL, true);
        assert!(matches!(
            engine.handle_key(F2, true),
            HotkeyDecision::Switch(_)
        ));
        // Held button was released on the old target via ReleaseAll; its
        // physical release must not reach the new target.
        assert_eq!(
            engine.handle_mouse_button(MouseButton::Left, false),
            HotkeyDecision::Suppress
        );
        assert!(engine.suppressed_buttons().is_empty());
    }

    #[test]
    fn force_switch_suppresses_held_keys_and_reports_release() {
        let mut engine = engine();
        engine.handle_key(HID_A, true);
        let sw = engine.force_switch(TargetId::Client("c1".into())).unwrap();
        assert_eq!(sw.from, TargetId::Local);
        assert_eq!(sw.to, TargetId::Client("c1".into()));
        assert!(sw.release_all);
        assert_eq!(engine.handle_key(HID_A, false), HotkeyDecision::Suppress);
        assert!(engine.force_switch(TargetId::Client("c1".into())).is_none());
    }
}
