//! Physical keycode conversion tables.
//!
//! USB HID Usage ID (Usage Page 0x07) is the canonical keycode used on the
//! wire. The tables below convert to/from Linux evdev keycodes, Windows
//! PS/2 Set 1 scan codes and macOS virtual key codes, including Japanese JIS
//! specific keys.

/// Windows PS/2 Set 1 scan code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct WinScanCode {
    /// Scan code byte (without the `0xE0` prefix).
    pub code: u16,
    /// Whether the `0xE0` extended prefix is required.
    pub extended: bool,
}

impl WinScanCode {
    /// Construct a scan code.
    pub const fn new(code: u16, extended: bool) -> Self {
        Self { code, extended }
    }
}

// Common HID usages (page 0x07) exposed for callers that build remaps.
pub const HID_A: u16 = 0x04;
pub const HID_Z: u16 = 0x1D;
pub const HID_1: u16 = 0x1E;
pub const HID_0: u16 = 0x27;
pub const HID_ENTER: u16 = 0x28;
pub const HID_ESCAPE: u16 = 0x29;
pub const HID_BACKSPACE: u16 = 0x2A;
pub const HID_TAB: u16 = 0x2B;
pub const HID_SPACE: u16 = 0x2C;
pub const HID_CAPS_LOCK: u16 = 0x39;
pub const HID_F1: u16 = 0x3A;
pub const HID_F12: u16 = 0x45;
pub const HID_F13: u16 = 0x68;
pub const HID_F24: u16 = 0x73;
pub const HID_RIGHT_ARROW: u16 = 0x4F;
pub const HID_LEFT_ARROW: u16 = 0x50;
pub const HID_DOWN_ARROW: u16 = 0x51;
pub const HID_UP_ARROW: u16 = 0x52;
pub const HID_NUM_LOCK: u16 = 0x53;
pub const HID_KP_ENTER: u16 = 0x58;
pub const HID_NON_US_BACKSLASH: u16 = 0x64;
pub const HID_APPLICATION: u16 = 0x65;
pub const HID_KP_EQUAL: u16 = 0x67;
pub const HID_KP_COMMA: u16 = 0x85;
pub const HID_INTERNATIONAL1_RO: u16 = 0x87;
pub const HID_INTERNATIONAL2_KANA: u16 = 0x88;
pub const HID_INTERNATIONAL3_YEN: u16 = 0x89;
pub const HID_INTERNATIONAL4_HENKAN: u16 = 0x8A;
pub const HID_INTERNATIONAL5_MUHENKAN: u16 = 0x8B;
pub const HID_INTERNATIONAL6_KPJPCOMMA: u16 = 0x8C;
pub const HID_LANG1_KANA: u16 = 0x90;
pub const HID_LANG2_EISU: u16 = 0x91;
pub const HID_LANG3_KATAKANA: u16 = 0x92;
pub const HID_LANG4_HIRAGANA: u16 = 0x93;
pub const HID_LANG5_ZENKAKU_HANKAKU: u16 = 0x94;
pub const HID_LEFT_CTRL: u16 = 0xE0;
pub const HID_LEFT_SHIFT: u16 = 0xE1;
pub const HID_LEFT_ALT: u16 = 0xE2;
pub const HID_LEFT_GUI: u16 = 0xE3;
pub const HID_RIGHT_CTRL: u16 = 0xE4;
pub const HID_RIGHT_SHIFT: u16 = 0xE5;
pub const HID_RIGHT_ALT: u16 = 0xE6;
pub const HID_RIGHT_GUI: u16 = 0xE7;

/// Mapping between USB HID Usage ID (page 0x07) and Linux evdev keycodes.
///
/// Derived from the Linux kernel `hid_keyboard` translation table. Sorted by
/// HID usage so lookup can use binary search.
const HID_TO_EVDEV: &[(u16, u16)] = &[
    (0x04, 30),  // a
    (0x05, 48),  // b
    (0x06, 46),  // c
    (0x07, 32),  // d
    (0x08, 18),  // e
    (0x09, 33),  // f
    (0x0A, 34),  // g
    (0x0B, 35),  // h
    (0x0C, 23),  // i
    (0x0D, 36),  // j
    (0x0E, 37),  // k
    (0x0F, 38),  // l
    (0x10, 50),  // m
    (0x11, 49),  // n
    (0x12, 24),  // o
    (0x13, 25),  // p
    (0x14, 16),  // q
    (0x15, 19),  // r
    (0x16, 31),  // s
    (0x17, 20),  // t
    (0x18, 22),  // u
    (0x19, 47),  // v
    (0x1A, 17),  // w
    (0x1B, 45),  // x
    (0x1C, 21),  // y
    (0x1D, 44),  // z
    (0x1E, 2),   // 1
    (0x1F, 3),   // 2
    (0x20, 4),   // 3
    (0x21, 5),   // 4
    (0x22, 6),   // 5
    (0x23, 7),   // 6
    (0x24, 8),   // 7
    (0x25, 9),   // 8
    (0x26, 10),  // 9
    (0x27, 11),  // 0
    (0x28, 28),  // Enter
    (0x29, 1),   // Escape
    (0x2A, 14),  // Backspace
    (0x2B, 15),  // Tab
    (0x2C, 57),  // Space
    (0x2D, 12),  // - _
    (0x2E, 13),  // = +
    (0x2F, 26),  // [ {
    (0x30, 27),  // ] }
    (0x31, 43),  // \ |
    (0x32, 43),  // Non-US # ~ (shares evdev code with \ |)
    (0x33, 39),  // ; :
    (0x34, 40),  // ' "
    (0x35, 41),  // ` ~
    (0x36, 51),  // , <
    (0x37, 52),  // . >
    (0x38, 53),  // / ?
    (0x39, 58),  // Caps Lock
    (0x3A, 59),  // F1
    (0x3B, 60),  // F2
    (0x3C, 61),  // F3
    (0x3D, 62),  // F4
    (0x3E, 63),  // F5
    (0x3F, 64),  // F6
    (0x40, 65),  // F7
    (0x41, 66),  // F8
    (0x42, 67),  // F9
    (0x43, 68),  // F10
    (0x44, 87),  // F11
    (0x45, 88),  // F12
    (0x46, 99),  // Print Screen
    (0x47, 70),  // Scroll Lock
    (0x48, 119), // Pause
    (0x49, 110), // Insert
    (0x4A, 102), // Home
    (0x4B, 104), // Page Up
    (0x4C, 111), // Delete Forward
    (0x4D, 107), // End
    (0x4E, 109), // Page Down
    (0x4F, 106), // Right Arrow
    (0x50, 105), // Left Arrow
    (0x51, 108), // Down Arrow
    (0x52, 103), // Up Arrow
    (0x53, 69),  // Num Lock
    (0x54, 98),  // Keypad /
    (0x55, 55),  // Keypad *
    (0x56, 74),  // Keypad -
    (0x57, 78),  // Keypad +
    (0x58, 96),  // Keypad Enter
    (0x59, 79),  // Keypad 1
    (0x5A, 80),  // Keypad 2
    (0x5B, 81),  // Keypad 3
    (0x5C, 75),  // Keypad 4
    (0x5D, 76),  // Keypad 5
    (0x5E, 77),  // Keypad 6
    (0x5F, 71),  // Keypad 7
    (0x60, 72),  // Keypad 8
    (0x61, 73),  // Keypad 9
    (0x62, 82),  // Keypad 0
    (0x63, 83),  // Keypad .
    (0x64, 86),  // Non-US \ | (ISO 102ND)
    (0x65, 127), // Application / Menu
    (0x66, 116), // Power
    (0x67, 117), // Keypad =
    (0x68, 183), // F13
    (0x69, 184), // F14
    (0x6A, 185), // F15
    (0x6B, 186), // F16
    (0x6C, 187), // F17
    (0x6D, 188), // F18
    (0x6E, 189), // F19
    (0x6F, 190), // F20
    (0x70, 191), // F21
    (0x71, 192), // F22
    (0x72, 193), // F23
    (0x73, 194), // F24
    (0x74, 134), // Execute / Open
    (0x75, 138), // Help
    (0x76, 130), // Menu / Props
    (0x77, 132), // Select / Front
    (0x78, 128), // Stop
    (0x79, 129), // Again
    (0x7A, 131), // Undo
    (0x7B, 137), // Cut
    (0x7C, 133), // Copy
    (0x7D, 135), // Paste
    (0x7E, 136), // Find
    (0x7F, 113), // Mute
    (0x80, 115), // Volume Up
    (0x81, 114), // Volume Down
    (0x85, 121), // Keypad , (JIS KPJPCOMMA)
    (0x87, 89),  // International1 ろ (Ro)
    (0x88, 93),  // International2 カタカナ/ひらがな
    (0x89, 124), // International3 ￥ (Yen)
    (0x8A, 92),  // International4 変換 (Henkan)
    (0x8B, 94),  // International5 無変換 (Muhenkan)
    (0x8C, 95),  // International6 PC9800 keypad comma
    (0x90, 122), // LANG1 (Mac かな / Hangul)
    (0x91, 123), // LANG2 (Mac 英数 / Hanja)
    (0x92, 90),  // LANG3 カタカナ (Katakana)
    (0x93, 91),  // LANG4 ひらがな (Hiragana)
    (0x94, 85),  // LANG5 半角/全角 (Zenkaku/Hankaku)
    (0xE0, 29),  // Left Ctrl
    (0xE1, 42),  // Left Shift
    (0xE2, 56),  // Left Alt
    (0xE3, 125), // Left GUI / Super / Cmd
    (0xE4, 97),  // Right Ctrl
    (0xE5, 54),  // Right Shift
    (0xE6, 100), // Right Alt
    (0xE7, 126), // Right GUI / Super / Cmd
];

/// Convert a Linux evdev keycode to a USB HID Usage ID (page 0x07).
pub fn evdev_to_hid(evdev: u16) -> Option<u16> {
    HID_TO_EVDEV
        .iter()
        .find_map(|&(hid, ev)| (ev == evdev).then_some(hid))
}

/// Convert a USB HID Usage ID (page 0x07) to a Linux evdev keycode.
pub fn hid_to_evdev(hid: u16) -> Option<u16> {
    HID_TO_EVDEV
        .binary_search_by_key(&hid, |&(usage, _)| usage)
        .ok()
        .map(|idx| HID_TO_EVDEV[idx].1)
}

/// Convert a USB HID Usage ID (page 0x07) to a Windows PS/2 Set 1 scan code.
pub fn hid_to_win_scancode(hid: u16) -> Option<WinScanCode> {
    let (code, extended) = match hid {
        0x04 => (0x1E, false),
        0x05 => (0x30, false),
        0x06 => (0x2E, false),
        0x07 => (0x20, false),
        0x08 => (0x12, false),
        0x09 => (0x21, false),
        0x0A => (0x22, false),
        0x0B => (0x23, false),
        0x0C => (0x17, false),
        0x0D => (0x24, false),
        0x0E => (0x25, false),
        0x0F => (0x26, false),
        0x10 => (0x32, false),
        0x11 => (0x31, false),
        0x12 => (0x18, false),
        0x13 => (0x19, false),
        0x14 => (0x10, false),
        0x15 => (0x13, false),
        0x16 => (0x1F, false),
        0x17 => (0x14, false),
        0x18 => (0x16, false),
        0x19 => (0x2F, false),
        0x1A => (0x11, false),
        0x1B => (0x2D, false),
        0x1C => (0x15, false),
        0x1D => (0x2C, false),
        0x1E => (0x02, false),
        0x1F => (0x03, false),
        0x20 => (0x04, false),
        0x21 => (0x05, false),
        0x22 => (0x06, false),
        0x23 => (0x07, false),
        0x24 => (0x08, false),
        0x25 => (0x09, false),
        0x26 => (0x0A, false),
        0x27 => (0x0B, false),
        0x28 => (0x1C, false),
        0x29 => (0x01, false),
        0x2A => (0x0E, false),
        0x2B => (0x0F, false),
        0x2C => (0x39, false),
        0x2D => (0x0C, false),
        0x2E => (0x0D, false),
        0x2F => (0x1A, false),
        0x30 => (0x1B, false),
        0x31 => (0x2B, false),
        0x32 => (0x2B, false),
        0x33 => (0x27, false),
        0x34 => (0x28, false),
        0x35 => (0x29, false),
        0x36 => (0x33, false),
        0x37 => (0x34, false),
        0x38 => (0x35, false),
        0x39 => (0x3A, false),
        0x3A => (0x3B, false),
        0x3B => (0x3C, false),
        0x3C => (0x3D, false),
        0x3D => (0x3E, false),
        0x3E => (0x3F, false),
        0x3F => (0x40, false),
        0x40 => (0x41, false),
        0x41 => (0x42, false),
        0x42 => (0x43, false),
        0x43 => (0x44, false),
        0x44 => (0x57, false),
        0x45 => (0x58, false),
        0x46 => (0x37, true),
        0x47 => (0x46, false),
        // Pause is the E1 1D 45 sequence; expose its final byte.
        0x48 => (0x45, false),
        0x49 => (0x52, true),
        0x4A => (0x47, true),
        0x4B => (0x49, true),
        0x4C => (0x53, true),
        0x4D => (0x4F, true),
        0x4E => (0x51, true),
        0x4F => (0x4D, true),
        0x50 => (0x4B, true),
        0x51 => (0x50, true),
        0x52 => (0x48, true),
        0x53 => (0x45, false),
        0x54 => (0x35, true),
        0x55 => (0x37, false),
        0x56 => (0x4A, false),
        0x57 => (0x4E, false),
        0x58 => (0x1C, true),
        0x59 => (0x4F, false),
        0x5A => (0x50, false),
        0x5B => (0x51, false),
        0x5C => (0x4B, false),
        0x5D => (0x4C, false),
        0x5E => (0x4D, false),
        0x5F => (0x47, false),
        0x60 => (0x48, false),
        0x61 => (0x49, false),
        0x62 => (0x52, false),
        0x63 => (0x53, false),
        0x64 => (0x56, false),
        0x65 => (0x5D, true),
        0x66 => (0x5E, true),
        0x67 => (0x59, false),
        0x68 => (0x64, false),
        0x69 => (0x65, false),
        0x6A => (0x66, false),
        0x6B => (0x67, false),
        0x6C => (0x68, false),
        0x6D => (0x69, false),
        0x6E => (0x6A, false),
        0x6F => (0x6B, false),
        0x70 => (0x6C, false),
        0x71 => (0x6D, false),
        0x72 => (0x6E, false),
        0x73 => (0x76, false),
        0x7F => (0x20, true),
        0x80 => (0x30, true),
        0x81 => (0x2E, true),
        0x85 => (0x7E, false),
        0x87 => (0x73, false),
        0x88 => (0x70, false),
        0x89 => (0x7D, false),
        0x8A => (0x79, false),
        0x8B => (0x7B, false),
        0x8C => (0x5C, false),
        0x90 => (0xF2, false),
        0x91 => (0xF1, false),
        0x92 => (0x78, false),
        0x93 => (0x77, false),
        0x94 => (0x76, false),
        0xE0 => (0x1D, false),
        0xE1 => (0x2A, false),
        0xE2 => (0x38, false),
        0xE3 => (0x5B, true),
        0xE4 => (0x1D, true),
        0xE5 => (0x36, false),
        0xE6 => (0x38, true),
        0xE7 => (0x5C, true),
        _ => return None,
    };
    Some(WinScanCode::new(code, extended))
}

/// Convert a USB HID Usage ID (page 0x07) to a macOS virtual key code.
pub fn hid_to_macos_keycode(hid: u16) -> Option<u16> {
    let code = match hid {
        0x04 => 0x00, // A
        0x05 => 0x0B, // B
        0x06 => 0x08, // C
        0x07 => 0x02, // D
        0x08 => 0x0E, // E
        0x09 => 0x03, // F
        0x0A => 0x05, // G
        0x0B => 0x04, // H
        0x0C => 0x22, // I
        0x0D => 0x26, // J
        0x0E => 0x28, // K
        0x0F => 0x25, // L
        0x10 => 0x2E, // M
        0x11 => 0x2D, // N
        0x12 => 0x1F, // O
        0x13 => 0x23, // P
        0x14 => 0x0C, // Q
        0x15 => 0x0F, // R
        0x16 => 0x01, // S
        0x17 => 0x11, // T
        0x18 => 0x20, // U
        0x19 => 0x09, // V
        0x1A => 0x0D, // W
        0x1B => 0x07, // X
        0x1C => 0x10, // Y
        0x1D => 0x06, // Z
        0x1E => 0x12, // 1
        0x1F => 0x13, // 2
        0x20 => 0x14, // 3
        0x21 => 0x15, // 4
        0x22 => 0x17, // 5
        0x23 => 0x16, // 6
        0x24 => 0x1A, // 7
        0x25 => 0x1C, // 8
        0x26 => 0x19, // 9
        0x27 => 0x1D, // 0
        0x28 => 0x24, // Return
        0x29 => 0x35, // Escape
        0x2A => 0x33, // Delete (Backspace)
        0x2B => 0x30, // Tab
        0x2C => 0x31, // Space
        0x2D => 0x1B, // - _
        0x2E => 0x18, // = +
        0x2F => 0x21, // [ {
        0x30 => 0x1E, // ] }
        0x31 => 0x2A, // \ |
        0x32 => 0x2A, // Non-US # ~
        0x33 => 0x29, // ; :
        0x34 => 0x27, // ' "
        0x35 => 0x32, // ` ~
        0x36 => 0x2B, // , <
        0x37 => 0x2F, // . >
        0x38 => 0x2C, // / ?
        0x39 => 0x39, // Caps Lock
        0x3A => 0x7A, // F1
        0x3B => 0x78, // F2
        0x3C => 0x63, // F3
        0x3D => 0x76, // F4
        0x3E => 0x60, // F5
        0x3F => 0x61, // F6
        0x40 => 0x62, // F7
        0x41 => 0x64, // F8
        0x42 => 0x65, // F9
        0x43 => 0x6D, // F10
        0x44 => 0x67, // F11
        0x45 => 0x6F, // F12
        0x49 => 0x72, // Help / Insert
        0x4A => 0x73, // Home
        0x4B => 0x74, // Page Up
        0x4C => 0x75, // Forward Delete
        0x4D => 0x77, // End
        0x4E => 0x79, // Page Down
        0x4F => 0x7C, // Right Arrow
        0x50 => 0x7B, // Left Arrow
        0x51 => 0x7D, // Down Arrow
        0x52 => 0x7E, // Up Arrow
        0x53 => 0x47, // Keypad Clear / Num Lock
        0x54 => 0x4B, // Keypad /
        0x55 => 0x43, // Keypad *
        0x56 => 0x4E, // Keypad -
        0x57 => 0x45, // Keypad +
        0x58 => 0x4C, // Keypad Enter
        0x59 => 0x53, // Keypad 1
        0x5A => 0x54, // Keypad 2
        0x5B => 0x55, // Keypad 3
        0x5C => 0x56, // Keypad 4
        0x5D => 0x57, // Keypad 5
        0x5E => 0x58, // Keypad 6
        0x5F => 0x59, // Keypad 7
        0x60 => 0x5B, // Keypad 8
        0x61 => 0x5C, // Keypad 9
        0x62 => 0x52, // Keypad 0
        0x63 => 0x41, // Keypad .
        0x64 => 0x0A, // ISO Section
        0x65 => 0x6E, // Contextual Menu
        0x67 => 0x51, // Keypad =
        0x68 => 0x69, // F13
        0x69 => 0x6B, // F14
        0x6A => 0x71, // F15
        0x6B => 0x6A, // F16
        0x6C => 0x40, // F17
        0x6D => 0x4F, // F18
        0x6E => 0x50, // F19
        0x6F => 0x5A, // F20
        0x75 => 0x72, // Help
        0x7F => 0x4A, // Mute
        0x80 => 0x48, // Volume Up
        0x81 => 0x49, // Volume Down
        0x85 => 0x5F, // JIS Keypad Comma
        0x87 => 0x5E, // JIS Underscore (ろ)
        0x88 => 0x68, // JIS Kana (カタカナ/ひらがな)
        0x89 => 0x5D, // JIS Yen (￥)
        0x8A => 0x68, // Henkan -> JIS Kana
        0x8B => 0x66, // Muhenkan -> JIS Eisu
        0x8C => 0x5F, // JIS Keypad Comma
        0x90 => 0x68, // LANG1 -> JIS Kana
        0x91 => 0x66, // LANG2 -> JIS Eisu
        0x92 => 0x68, // Katakana -> JIS Kana
        0x93 => 0x68, // Hiragana -> JIS Kana
        0x94 => 0x66, // Zenkaku/Hankaku -> JIS Eisu
        0xE0 => 0x3B, // Left Control
        0xE1 => 0x38, // Left Shift
        0xE2 => 0x3A, // Left Option
        0xE3 => 0x37, // Left Command
        0xE4 => 0x3E, // Right Control
        0xE5 => 0x3C, // Right Shift
        0xE6 => 0x3D, // Right Option
        0xE7 => 0x36, // Right Command
        _ => return None,
    };
    Some(code)
}

/// Per-client modifier remapping settings.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ModifierRemap {
    /// Swap Super/Command (HID GUI) with Alt/Option.
    pub swap_super_cmd: bool,
    /// Swap Control with Command (HID GUI).
    pub swap_ctrl_cmd: bool,
    /// Remap PC JIS IME keys (変換/無変換/カタカナひらがな/半角全角) to
    /// macOS かな (LANG1) / 英数 (LANG2) HID usages.
    pub jis_to_mac_ime: bool,
}

impl ModifierRemap {
    /// Create a remap configuration with all flags disabled.
    pub const fn none() -> Self {
        Self {
            swap_super_cmd: false,
            swap_ctrl_cmd: false,
            jis_to_mac_ime: false,
        }
    }

    /// Apply this remap to a canonical HID usage ID.
    pub fn apply(&self, hid_usage: u16) -> u16 {
        let mut usage = hid_usage;
        if self.jis_to_mac_ime {
            usage = match usage {
                HID_INTERNATIONAL2_KANA
                | HID_INTERNATIONAL4_HENKAN
                | HID_LANG3_KATAKANA
                | HID_LANG4_HIRAGANA
                | HID_LANG5_ZENKAKU_HANKAKU => HID_LANG1_KANA,
                HID_INTERNATIONAL5_MUHENKAN => HID_LANG2_EISU,
                other => other,
            };
        }
        if self.swap_super_cmd {
            usage = match usage {
                HID_LEFT_ALT => HID_LEFT_GUI,
                HID_LEFT_GUI => HID_LEFT_ALT,
                HID_RIGHT_ALT => HID_RIGHT_GUI,
                HID_RIGHT_GUI => HID_RIGHT_ALT,
                other => other,
            };
        }
        if self.swap_ctrl_cmd {
            usage = match usage {
                HID_LEFT_CTRL => HID_LEFT_GUI,
                HID_LEFT_GUI => HID_LEFT_CTRL,
                HID_RIGHT_CTRL => HID_RIGHT_GUI,
                HID_RIGHT_GUI => HID_RIGHT_CTRL,
                other => other,
            };
        }
        usage
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LETTERS_AND_DIGITS: &[u16] = &[
        0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12,
        0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F, 0x20, 0x21,
        0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
    ];

    const SYMBOLS: &[u16] = &[
        0x2D, 0x2E, 0x2F, 0x30, 0x31, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38,
    ];

    const NAVIGATION: &[u16] = &[
        0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x39, 0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E, 0x4F, 0x50, 0x51,
        0x52,
    ];

    const KEYPAD: &[u16] = &[
        0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5A, 0x5B, 0x5C, 0x5D, 0x5E, 0x5F, 0x60, 0x61,
        0x62, 0x63, 0x67,
    ];

    const MODIFIERS: &[u16] = &[0xE0, 0xE1, 0xE2, 0xE3, 0xE4, 0xE5, 0xE6, 0xE7];

    const JIS_KEYS: &[u16] = &[
        HID_INTERNATIONAL1_RO,
        HID_INTERNATIONAL2_KANA,
        HID_INTERNATIONAL3_YEN,
        HID_INTERNATIONAL4_HENKAN,
        HID_INTERNATIONAL5_MUHENKAN,
        HID_INTERNATIONAL6_KPJPCOMMA,
        HID_LANG1_KANA,
        HID_LANG2_EISU,
        HID_LANG3_KATAKANA,
        HID_LANG4_HIRAGANA,
        HID_LANG5_ZENKAKU_HANKAKU,
    ];

    #[test]
    fn all_hid_usages_have_evdev_and_roundtrip() {
        for hid in (0x04u16..=0x73)
            .chain(0x7F..=0x81)
            .chain([0x85, 0x87, 0x88, 0x89, 0x8A, 0x8B, 0x8C])
            .chain(0x90..=0x94)
            .chain(0xE0..=0xE7)
        {
            let ev = hid_to_evdev(hid).unwrap_or_else(|| panic!("missing evdev for {hid:#X}"));
            // HID 0x32 (Non-US # and ~) shares Linux evdev KEY_BACKSLASH
            // with HID 0x31, so the reverse lookup canonicalizes to 0x31.
            let expected = if hid == 0x32 { 0x31 } else { hid };
            assert_eq!(
                evdev_to_hid(ev),
                Some(expected),
                "roundtrip failed for HID {hid:#X} / evdev {ev}"
            );
            assert!(hid_to_win_scancode(hid).is_some());
        }
    }

    #[test]
    fn f1_to_f24_are_mapped() {
        for hid in 0x3A..=0x45 {
            assert!(hid_to_evdev(hid).is_some());
            assert!(hid_to_win_scancode(hid).is_some());
            assert!(hid_to_macos_keycode(hid).is_some());
        }
        for hid in 0x68..=0x73 {
            assert!(hid_to_evdev(hid).is_some());
            assert!(hid_to_win_scancode(hid).is_some());
        }
        assert_eq!(
            hid_to_win_scancode(0x68),
            Some(WinScanCode::new(0x64, false))
        );
        assert_eq!(
            hid_to_win_scancode(0x73),
            Some(WinScanCode::new(0x76, false))
        );
    }

    #[test]
    fn jis_keys_roundtrip_evdev_hid() {
        let expected = [
            (85, HID_LANG5_ZENKAKU_HANKAKU),
            (86, HID_NON_US_BACKSLASH),
            (89, HID_INTERNATIONAL1_RO),
            (90, HID_LANG3_KATAKANA),
            (91, HID_LANG4_HIRAGANA),
            (92, HID_INTERNATIONAL4_HENKAN),
            (93, HID_INTERNATIONAL2_KANA),
            (94, HID_INTERNATIONAL5_MUHENKAN),
            (95, HID_INTERNATIONAL6_KPJPCOMMA),
            (122, HID_LANG1_KANA),
            (123, HID_LANG2_EISU),
            (124, HID_INTERNATIONAL3_YEN),
        ];
        for (evdev, hid) in expected {
            assert_eq!(evdev_to_hid(evdev), Some(hid));
            assert_eq!(hid_to_evdev(hid), Some(evdev));
        }
        for &hid in JIS_KEYS {
            assert!(hid_to_win_scancode(hid).is_some());
            assert!(hid_to_macos_keycode(hid).is_some());
        }
    }

    #[test]
    fn win_scancodes_known_values() {
        assert_eq!(
            hid_to_win_scancode(0x04),
            Some(WinScanCode::new(0x1E, false))
        );
        assert_eq!(
            hid_to_win_scancode(0x1E),
            Some(WinScanCode::new(0x02, false))
        );
        assert_eq!(
            hid_to_win_scancode(0x28),
            Some(WinScanCode::new(0x1C, false))
        );
        assert_eq!(
            hid_to_win_scancode(0x46),
            Some(WinScanCode::new(0x37, true))
        );
        assert_eq!(
            hid_to_win_scancode(0x4C),
            Some(WinScanCode::new(0x53, true))
        );
        assert_eq!(
            hid_to_win_scancode(0x4F),
            Some(WinScanCode::new(0x4D, true))
        );
        assert_eq!(
            hid_to_win_scancode(0xE3),
            Some(WinScanCode::new(0x5B, true))
        );
        assert_eq!(
            hid_to_win_scancode(0xE7),
            Some(WinScanCode::new(0x5C, true))
        );
        assert_eq!(
            hid_to_win_scancode(0x8A),
            Some(WinScanCode::new(0x79, false))
        );
        assert_eq!(
            hid_to_win_scancode(0x90),
            Some(WinScanCode::new(0xF2, false))
        );
        assert_eq!(
            hid_to_win_scancode(0x91),
            Some(WinScanCode::new(0xF1, false))
        );
        assert_eq!(
            hid_to_win_scancode(0x94),
            Some(WinScanCode::new(0x76, false))
        );
        assert_eq!(hid_to_win_scancode(0xFFFF), None);
    }

    #[test]
    fn macos_keycodes_known_values() {
        assert_eq!(hid_to_macos_keycode(0x04), Some(0x00)); // A
        assert_eq!(hid_to_macos_keycode(0x28), Some(0x24)); // Return
        assert_eq!(hid_to_macos_keycode(0x29), Some(0x35)); // Escape
        assert_eq!(hid_to_macos_keycode(0x3A), Some(0x7A)); // F1
        assert_eq!(hid_to_macos_keycode(0x45), Some(0x6F)); // F12
        assert_eq!(hid_to_macos_keycode(0x68), Some(0x69)); // F13
        assert_eq!(hid_to_macos_keycode(0x6F), Some(0x5A)); // F20
        assert_eq!(hid_to_macos_keycode(0xE0), Some(0x3B)); // Left Ctrl
        assert_eq!(hid_to_macos_keycode(0xE3), Some(0x37)); // Left Command
        assert_eq!(hid_to_macos_keycode(0xE4), Some(0x3E)); // Right Ctrl
        assert_eq!(hid_to_macos_keycode(0xE7), Some(0x36)); // Right Command
                                                            // JIS specific keys, including macOS Eisu / Kana.
        assert_eq!(hid_to_macos_keycode(0x89), Some(0x5D)); // Yen
        assert_eq!(hid_to_macos_keycode(0x87), Some(0x5E)); // Ro / underscore
        assert_eq!(hid_to_macos_keycode(0x90), Some(0x68)); // Kana
        assert_eq!(hid_to_macos_keycode(0x91), Some(0x66)); // Eisu
        assert_eq!(hid_to_macos_keycode(0x88), Some(0x68)); // Katakana/Hiragana
        assert_eq!(hid_to_macos_keycode(0x8A), Some(0x68)); // Henkan
        assert_eq!(hid_to_macos_keycode(0x8B), Some(0x66)); // Muhenkan
        assert_eq!(hid_to_macos_keycode(0xFFFF), None);
    }

    #[test]
    fn all_required_groups_are_covered() {
        for &hid in LETTERS_AND_DIGITS
            .iter()
            .chain(SYMBOLS)
            .chain(NAVIGATION)
            .chain(KEYPAD)
            .chain(MODIFIERS)
            .chain(JIS_KEYS)
        {
            assert!(hid_to_evdev(hid).is_some(), "missing evdev {hid:#X}");
            assert!(
                hid_to_win_scancode(hid).is_some(),
                "missing win scancode {hid:#X}"
            );
            assert!(
                hid_to_macos_keycode(hid).is_some(),
                "missing mac keycode {hid:#X}"
            );
        }
    }

    #[test]
    fn modifier_remap_swaps_and_jis_ime() {
        let none = ModifierRemap::none();
        assert_eq!(none.apply(HID_LEFT_CTRL), HID_LEFT_CTRL);
        assert_eq!(
            none.apply(HID_INTERNATIONAL4_HENKAN),
            HID_INTERNATIONAL4_HENKAN
        );

        let super_cmd = ModifierRemap {
            swap_super_cmd: true,
            ..ModifierRemap::none()
        };
        assert_eq!(super_cmd.apply(HID_LEFT_ALT), HID_LEFT_GUI);
        assert_eq!(super_cmd.apply(HID_LEFT_GUI), HID_LEFT_ALT);
        assert_eq!(super_cmd.apply(HID_RIGHT_ALT), HID_RIGHT_GUI);
        assert_eq!(super_cmd.apply(HID_RIGHT_GUI), HID_RIGHT_ALT);
        assert_eq!(super_cmd.apply(HID_LEFT_CTRL), HID_LEFT_CTRL);

        let ctrl_cmd = ModifierRemap {
            swap_ctrl_cmd: true,
            ..ModifierRemap::none()
        };
        assert_eq!(ctrl_cmd.apply(HID_LEFT_CTRL), HID_LEFT_GUI);
        assert_eq!(ctrl_cmd.apply(HID_LEFT_GUI), HID_LEFT_CTRL);
        assert_eq!(ctrl_cmd.apply(HID_RIGHT_CTRL), HID_RIGHT_GUI);
        assert_eq!(ctrl_cmd.apply(HID_RIGHT_GUI), HID_RIGHT_CTRL);
        assert_eq!(ctrl_cmd.apply(HID_LEFT_ALT), HID_LEFT_ALT);

        let jis = ModifierRemap {
            jis_to_mac_ime: true,
            ..ModifierRemap::none()
        };
        assert_eq!(jis.apply(HID_INTERNATIONAL4_HENKAN), HID_LANG1_KANA);
        assert_eq!(jis.apply(HID_INTERNATIONAL5_MUHENKAN), HID_LANG2_EISU);
        assert_eq!(jis.apply(HID_INTERNATIONAL2_KANA), HID_LANG1_KANA);
        assert_eq!(jis.apply(HID_LANG5_ZENKAKU_HANKAKU), HID_LANG1_KANA);
        assert_eq!(jis.apply(HID_A), HID_A);
    }
}
