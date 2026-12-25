//! Hotkey chord builder and modifier remap UI helpers.

use iced::widget::text::Shaping;
use iced::widget::{button, column, pick_list, row};
use iced::{Alignment, Element};

use crate::font::ui_text as text;

use netkvm_ipc::{hid_name, HotkeyBinding, ModifierMapping, ModifierRemap};
use netkvm_proto::keymap::{
    self, HID_1, HID_F1, HID_INTERNATIONAL2_KANA, HID_INTERNATIONAL4_HENKAN,
    HID_INTERNATIONAL5_MUHENKAN, HID_LANG1_KANA, HID_LANG2_EISU, HID_LANG3_KATAKANA,
    HID_LANG4_HIRAGANA, HID_LANG5_ZENKAKU_HANKAKU, HID_LEFT_ALT, HID_LEFT_CTRL, HID_LEFT_GUI,
    HID_LEFT_SHIFT, HID_RIGHT_ALT, HID_RIGHT_CTRL, HID_RIGHT_GUI,
};

/// USB HID usage for Scroll Lock (page 0x07).
pub const HID_SCROLL_LOCK: u16 = 0x47;
/// USB HID usage for Pause (page 0x07).
pub const HID_PAUSE: u16 = 0x48;

/// Emergency escape chord displayed in the GUI header.
pub const EMERGENCY_ESCAPE_LABEL: &str = "LeftCtrl + RightCtrl + Esc";

/// Selectable modifier keys in canonical display order.
pub const MODIFIER_OPTIONS: &[(u16, &str)] = &[
    (HID_RIGHT_CTRL, "RightCtrl"),
    (HID_LEFT_CTRL, "LeftCtrl"),
    (HID_RIGHT_ALT, "RightAlt"),
    (HID_LEFT_ALT, "LeftAlt"),
    (HID_LEFT_SHIFT, "LeftShift"),
    (HID_LEFT_GUI, "LeftSuper"),
];

/// A selectable trigger key for a hotkey binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TriggerOption {
    pub hid: u16,
    pub label: &'static str,
}

impl std::fmt::Display for TriggerOption {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.label)
    }
}

/// All trigger keys offered in the hotkey editor (`F1`–`F12`, `1`–`9`, `Pause`, `ScrollLock`).
pub const TRIGGER_OPTIONS: &[TriggerOption] = &[
    TriggerOption {
        hid: HID_F1,
        label: "F1",
    },
    TriggerOption {
        hid: 0x3B,
        label: "F2",
    },
    TriggerOption {
        hid: 0x3C,
        label: "F3",
    },
    TriggerOption {
        hid: 0x3D,
        label: "F4",
    },
    TriggerOption {
        hid: 0x3E,
        label: "F5",
    },
    TriggerOption {
        hid: 0x3F,
        label: "F6",
    },
    TriggerOption {
        hid: 0x40,
        label: "F7",
    },
    TriggerOption {
        hid: 0x41,
        label: "F8",
    },
    TriggerOption {
        hid: 0x42,
        label: "F9",
    },
    TriggerOption {
        hid: 0x43,
        label: "F10",
    },
    TriggerOption {
        hid: 0x44,
        label: "F11",
    },
    TriggerOption {
        hid: 0x45,
        label: "F12",
    },
    TriggerOption {
        hid: HID_1,
        label: "1",
    },
    TriggerOption {
        hid: 0x1F,
        label: "2",
    },
    TriggerOption {
        hid: 0x20,
        label: "3",
    },
    TriggerOption {
        hid: 0x21,
        label: "4",
    },
    TriggerOption {
        hid: 0x22,
        label: "5",
    },
    TriggerOption {
        hid: 0x23,
        label: "6",
    },
    TriggerOption {
        hid: 0x24,
        label: "7",
    },
    TriggerOption {
        hid: 0x25,
        label: "8",
    },
    TriggerOption {
        hid: 0x26,
        label: "9",
    },
    TriggerOption {
        hid: HID_PAUSE,
        label: "Pause",
    },
    TriggerOption {
        hid: HID_SCROLL_LOCK,
        label: "ScrollLock",
    },
];

/// Return a human-readable label for a HID usage, with friendly names for
/// `LeftSuper`, `Pause`, and `ScrollLock`.
pub fn format_hid_label(hid: u16) -> String {
    match hid {
        HID_LEFT_GUI => "LeftSuper".to_string(),
        HID_RIGHT_GUI => "RightSuper".to_string(),
        HID_PAUSE => "Pause".to_string(),
        HID_SCROLL_LOCK => "ScrollLock".to_string(),
        other => hid_name(other),
    }
}

/// Format a [`HotkeyBinding`] for display in the GUI.
pub fn format_hotkey(binding: &HotkeyBinding) -> String {
    let mut parts: Vec<String> = binding
        .modifiers
        .iter()
        .map(|&m| format_hid_label(m))
        .collect();
    parts.push(format_hid_label(binding.trigger_hid));
    parts.join(" + ")
}

/// Editable draft state for constructing a [`HotkeyBinding`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HotkeyDraft {
    pub modifiers: Vec<u16>,
    pub trigger_hid: u16,
}

impl Default for HotkeyDraft {
    fn default() -> Self {
        Self::from_binding(&HotkeyBinding::default_local())
    }
}

impl HotkeyDraft {
    /// Create a draft initialized from an existing [`HotkeyBinding`].
    pub fn from_binding(binding: &HotkeyBinding) -> Self {
        let mut draft = Self {
            modifiers: Vec::new(),
            trigger_hid: binding.trigger_hid,
        };
        for &m in &binding.modifiers {
            if !draft.modifiers.contains(&m) {
                draft.modifiers.push(m);
            }
        }
        draft.sort_modifiers();
        draft
    }

    /// Create a default client hotkey draft (`RightCtrl + F2`).
    pub fn default_client() -> Self {
        Self {
            modifiers: vec![HID_RIGHT_CTRL],
            trigger_hid: 0x3B, // F2
        }
    }

    /// Check whether a modifier HID usage is currently enabled.
    pub fn has_modifier(&self, hid: u16) -> bool {
        self.modifiers.contains(&hid)
    }

    /// Toggle a modifier HID usage on or off.
    pub fn toggle_modifier(&mut self, hid: u16) {
        if let Some(pos) = self.modifiers.iter().position(|&m| m == hid) {
            self.modifiers.remove(pos);
        } else {
            self.modifiers.push(hid);
            self.sort_modifiers();
        }
    }

    /// Update the trigger key HID usage.
    pub fn set_trigger(&mut self, trigger_hid: u16) {
        self.trigger_hid = trigger_hid;
    }

    /// Return the currently selected [`TriggerOption`], if it is one of the
    /// built-in options.
    pub fn selected_trigger(&self) -> Option<TriggerOption> {
        TRIGGER_OPTIONS
            .iter()
            .copied()
            .find(|opt| opt.hid == self.trigger_hid)
    }

    /// Convert the draft into a [`HotkeyBinding`].
    pub fn to_binding(&self) -> HotkeyBinding {
        HotkeyBinding::new(self.modifiers.clone(), self.trigger_hid)
    }

    /// Human-readable preview of this draft.
    pub fn display_label(&self) -> String {
        format_hotkey(&self.to_binding())
    }

    fn sort_modifiers(&mut self) {
        self.modifiers.sort_by_key(|&hid| {
            MODIFIER_OPTIONS
                .iter()
                .position(|&(opt_hid, _)| opt_hid == hid)
                .unwrap_or(usize::MAX)
        });
    }
}

/// High-level boolean flags corresponding to the GUI modifier remap checkboxes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RemapFlags {
    /// Swap Super/Command (HID GUI) with Alt/Option.
    pub swap_super_cmd: bool,
    /// Swap Control with Command (HID GUI).
    pub swap_ctrl_cmd: bool,
    /// Remap PC JIS IME keys (変換/無変換/カタカナひらがな/半角全角) to macOS かな/英数.
    pub jis_to_mac_ime: bool,
}

const REMAP_CANDIDATE_KEYS: &[u16] = &[
    HID_LEFT_CTRL,
    HID_LEFT_ALT,
    HID_LEFT_GUI,
    HID_RIGHT_CTRL,
    HID_RIGHT_ALT,
    HID_RIGHT_GUI,
    HID_INTERNATIONAL2_KANA,
    HID_INTERNATIONAL4_HENKAN,
    HID_INTERNATIONAL5_MUHENKAN,
    HID_LANG3_KATAKANA,
    HID_LANG4_HIRAGANA,
    HID_LANG5_ZENKAKU_HANKAKU,
];

impl RemapFlags {
    /// Infer checkbox flags from an IPC [`ModifierRemap`].
    pub fn from_ipc(remap: &ModifierRemap) -> Self {
        let jis_to_mac_ime = remap.apply(HID_INTERNATIONAL4_HENKAN) == HID_LANG1_KANA
            && remap.apply(HID_INTERNATIONAL5_MUHENKAN) == HID_LANG2_EISU;
        let swap_super_cmd = remap.apply(HID_LEFT_GUI) == HID_LEFT_ALT;
        let swap_ctrl_cmd = remap.apply(HID_LEFT_CTRL) == HID_LEFT_GUI;
        Self {
            swap_super_cmd,
            swap_ctrl_cmd,
            jis_to_mac_ime,
        }
    }

    /// Convert checkbox flags into an IPC [`ModifierRemap`] whose `apply()`
    /// matches `netkvm_proto::keymap::ModifierRemap::apply()`.
    pub fn to_ipc(self) -> ModifierRemap {
        let proto_remap = keymap::ModifierRemap {
            swap_super_cmd: self.swap_super_cmd,
            swap_ctrl_cmd: self.swap_ctrl_cmd,
            jis_to_mac_ime: self.jis_to_mac_ime,
        };
        let mappings = REMAP_CANDIDATE_KEYS
            .iter()
            .filter_map(|&from| {
                let to = proto_remap.apply(from);
                (to != from).then_some(ModifierMapping { from, to })
            })
            .collect();
        ModifierRemap { mappings }
    }
}

/// Render an interactive hotkey editor widget for a [`HotkeyDraft`].
pub fn view_hotkey_editor<'a, Message>(
    draft: &HotkeyDraft,
    on_toggle_modifier: impl Fn(u16) -> Message + 'a,
    on_select_trigger: impl Fn(u16) -> Message + 'a,
) -> Element<'a, Message>
where
    Message: Clone + 'a,
{
    let mut mod_row = row![].spacing(6).align_y(Alignment::Center);
    for &(hid, label) in MODIFIER_OPTIONS {
        let active = draft.has_modifier(hid);
        let btn = button(text(label).size(13))
            .padding([4, 8])
            .style(if active {
                button::primary
            } else {
                button::secondary
            })
            .on_press(on_toggle_modifier(hid));
        mod_row = mod_row.push(btn);
    }

    let trigger_picker = pick_list(TRIGGER_OPTIONS, draft.selected_trigger(), move |opt| {
        on_select_trigger(opt.hid)
    })
    .placeholder("トリガーキー")
    .text_shaping(Shaping::Advanced)
    .text_size(13);

    let preview = text(format!("現在: {}", draft.display_label())).size(13);

    column![
        text("修飾キー (トグル):").size(12),
        mod_row,
        row![text("トリガーキー:").size(12), trigger_picker, preview,]
            .spacing(10)
            .align_y(Alignment::Center),
    ]
    .spacing(6)
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use netkvm_proto::keymap::HID_F12;

    #[test]
    fn hotkey_draft_toggle_and_build() {
        let mut draft = HotkeyDraft::default();
        assert_eq!(draft.to_binding(), HotkeyBinding::default_local());
        assert_eq!(draft.display_label(), "RightCtrl + F1");

        draft.toggle_modifier(HID_LEFT_ALT);
        assert!(draft.has_modifier(HID_RIGHT_CTRL));
        assert!(draft.has_modifier(HID_LEFT_ALT));
        assert_eq!(draft.display_label(), "RightCtrl + LeftAlt + F1");

        draft.set_trigger(HID_PAUSE);
        assert_eq!(draft.display_label(), "RightCtrl + LeftAlt + Pause");
        assert_eq!(
            draft.to_binding(),
            HotkeyBinding::new(vec![HID_RIGHT_CTRL, HID_LEFT_ALT], HID_PAUSE)
        );

        draft.toggle_modifier(HID_RIGHT_CTRL);
        assert!(!draft.has_modifier(HID_RIGHT_CTRL));
        assert_eq!(draft.display_label(), "LeftAlt + Pause");

        draft.set_trigger(HID_SCROLL_LOCK);
        assert_eq!(draft.display_label(), "LeftAlt + ScrollLock");
    }

    #[test]
    fn trigger_options_cover_f1_f12_digits_pause_scrolllock() {
        assert_eq!(TRIGGER_OPTIONS.len(), 12 + 9 + 2);
        assert!(TRIGGER_OPTIONS.iter().any(|t| t.hid == HID_F1));
        assert!(TRIGGER_OPTIONS.iter().any(|t| t.hid == HID_F12));
        assert!(TRIGGER_OPTIONS.iter().any(|t| t.hid == HID_1));
        assert!(TRIGGER_OPTIONS.iter().any(|t| t.hid == 0x26)); // 9
        assert!(TRIGGER_OPTIONS.iter().any(|t| t.hid == HID_PAUSE));
        assert!(TRIGGER_OPTIONS.iter().any(|t| t.hid == HID_SCROLL_LOCK));
    }

    #[test]
    fn remap_flags_roundtrip_all_combinations() {
        for swap_super_cmd in [false, true] {
            for swap_ctrl_cmd in [false, true] {
                for jis_to_mac_ime in [false, true] {
                    let flags = RemapFlags {
                        swap_super_cmd,
                        swap_ctrl_cmd,
                        jis_to_mac_ime,
                    };
                    let ipc_remap = flags.to_ipc();
                    let decoded = RemapFlags::from_ipc(&ipc_remap);
                    assert_eq!(decoded, flags);

                    let proto = keymap::ModifierRemap {
                        swap_super_cmd,
                        swap_ctrl_cmd,
                        jis_to_mac_ime,
                    };
                    for &hid in REMAP_CANDIDATE_KEYS {
                        assert_eq!(
                            ipc_remap.apply(hid),
                            proto.apply(hid),
                            "mismatch for flags={flags:?} hid={hid:#X}"
                        );
                    }
                }
            }
        }
    }
}
