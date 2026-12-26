//! Linux `evdev` capture and local `uinput` passthrough.
//!
//! Physical keyboards/mice are opened under `/dev/input`, grabbed with
//! `EVIOCGRAB`, and decoded into protocol [`EventPacket`]s. When the active
//! target is the host itself, events are re-injected through a virtual
//! `uinput` device named [`VIRTUAL_DEVICE_NAME`]. That device is explicitly
//! excluded during scans by name/UNIQ so the daemon never feeds on its own
//! output.
//!
//! The pure decoding/classification helpers and the [`LocalSink`] trait are
//! separated from the Linux device plumbing so tests can run without root or
//! `/dev/uinput`.

use std::collections::BTreeSet;
use std::ffi::CString;
use std::fs;
use std::io;
use std::os::fd::RawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use tokio::sync::mpsc;

use netkvm_proto::keymap::{evdev_to_hid, hid_to_evdev};
use netkvm_proto::packet::{EventPacket, MouseButton};

/// Name given to our local passthrough uinput device.
pub const VIRTUAL_DEVICE_NAME: &str = "netkvm-host-local-passthrough";
/// UNIQ string used to recognize our virtual device.
pub const VIRTUAL_DEVICE_UNIQ: &str = "netkvm-host-local-passthrough";
/// Name given to `netkvm-clientd`'s virtual uinput device (excluded too to
/// prevent feedback loops if both daemons ever run on the same host).
const CLIENT_VIRTUAL_DEVICE_NAME: &str = "netkvm-virtual-input";

const EV_SYN: u16 = 0;
const EV_KEY: u16 = 1;
const EV_REL: u16 = 2;
const EV_LED: u16 = 17;
const SYN_REPORT: u16 = 0;

const KEY_A: u16 = 30;
const KEY_ENTER: u16 = 28;
const KEY_Z: u16 = 44;
const KEY_SPACE: u16 = 57;
const KEY_MAX: u16 = 0x2ff;

const BTN_MISC: u16 = 0x100;
const BTN_LEFT: u16 = 0x110;
const BTN_RIGHT: u16 = 0x111;
const BTN_MIDDLE: u16 = 0x112;
const BTN_SIDE: u16 = 0x113;
const BTN_EXTRA: u16 = 0x114;

const REL_X: u16 = 0;
const REL_Y: u16 = 1;
const REL_HWHEEL: u16 = 6;
const REL_WHEEL: u16 = 8;
const REL_HWHEEL_HI_RES: u16 = 0x0b;
const REL_WHEEL_HI_RES: u16 = 0x0c;

const LED_NUML: u16 = 0;
const LED_CAPSL: u16 = 1;
const LED_SCROLLL: u16 = 2;

const UINPUT_MAX_NAME_SIZE: usize = 80;
const ABS_CNT: usize = 64;

/// Decoded input event from a physical device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputEvent {
    Key { hid_usage: u16, pressed: bool },
    MouseButton { button: MouseButton, pressed: bool },
    MouseMove { dx: i16, dy: i16 },
    MouseWheel { dx: i16, dy: i16, high_res: bool },
}

/// Classification derived from evdev capability bitsets.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DeviceCapabilities {
    pub keyboard: bool,
    pub mouse: bool,
}

impl DeviceCapabilities {
    /// Return `true` if this device looks like a keyboard or mouse.
    pub fn is_input_device(self) -> bool {
        self.keyboard || self.mouse
    }
}

/// Errors from input plumbing.
#[derive(Debug, thiserror::Error)]
pub enum InputError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("input backend is not available")]
    Unavailable,
}

/// Output sink used when the active target is the local host.
pub trait LocalSink: Send {
    /// Inject a protocol packet into the local system.
    fn emit(&mut self, packet: &EventPacket) -> Result<(), InputError>;

    /// Update keyboard LEDs on the local passthrough device.
    fn set_leds(&mut self, _caps: bool, _num: bool, _scroll: bool) -> Result<(), InputError> {
        Ok(())
    }
}

/// A sink that discards everything (used in `--no-grab` test mode).
#[derive(Debug, Default)]
pub struct NullSink;

impl LocalSink for NullSink {
    fn emit(&mut self, _packet: &EventPacket) -> Result<(), InputError> {
        Ok(())
    }
}

/// Return `true` if a device name/UNIQ identifies our own virtual device.
pub fn is_own_virtual_device(name: &str, uniq: &str) -> bool {
    name.contains(VIRTUAL_DEVICE_NAME)
        || name.contains(CLIENT_VIRTUAL_DEVICE_NAME)
        || uniq.contains(VIRTUAL_DEVICE_UNIQ)
}

/// Return `true` if `bit` is set in a little-endian evdev bitset.
pub fn bit_is_set(bits: &[u8], bit: usize) -> bool {
    bits.get(bit / 8)
        .is_some_and(|byte| byte & (1u8 << (bit % 8)) != 0)
}

/// Classify a device from `EV_*`, `EV_KEY`, and `EV_REL` bitsets.
pub fn classify_capabilities(
    ev_types: &[u8],
    key_bits: &[u8],
    rel_bits: &[u8],
) -> DeviceCapabilities {
    let has_ev_key = bit_is_set(ev_types, EV_KEY as usize);
    let has_ev_rel = bit_is_set(ev_types, EV_REL as usize);
    let has_typing_keys = bit_is_set(key_bits, KEY_A as usize)
        || bit_is_set(key_bits, KEY_Z as usize)
        || bit_is_set(key_bits, KEY_ENTER as usize)
        || bit_is_set(key_bits, KEY_SPACE as usize);
    let keyboard = has_ev_key && has_typing_keys;
    let mouse = has_ev_key
        && has_ev_rel
        && bit_is_set(key_bits, BTN_LEFT as usize)
        && bit_is_set(rel_bits, REL_X as usize)
        && bit_is_set(rel_bits, REL_Y as usize);
    DeviceCapabilities { keyboard, mouse }
}

/// Decide whether a physical device should be captured.
pub fn select_device(caps: DeviceCapabilities, path: &str, captured_paths: &[String]) -> bool {
    if !caps.is_input_device() {
        return false;
    }
    captured_paths.is_empty() || captured_paths.iter().any(|p| p == path)
}

/// Decode one raw evdev event into an [`InputEvent`].
///
/// Auto-repeat key events (`value == 2`) are ignored because the protocol has
/// no repeat flag; clients synthesize their own repeat from key-down state.
pub fn decode_evdev_event(ev_type: u16, code: u16, value: i32) -> Option<InputEvent> {
    match ev_type {
        EV_KEY => {
            if code >= BTN_MISC {
                let button = evdev_to_mouse_button(code)?;
                match value {
                    0 => Some(InputEvent::MouseButton {
                        button,
                        pressed: false,
                    }),
                    1 => Some(InputEvent::MouseButton {
                        button,
                        pressed: true,
                    }),
                    _ => None,
                }
            } else {
                let hid_usage = evdev_to_hid(code)?;
                match value {
                    0 => Some(InputEvent::Key {
                        hid_usage,
                        pressed: false,
                    }),
                    1 => Some(InputEvent::Key {
                        hid_usage,
                        pressed: true,
                    }),
                    _ => None,
                }
            }
        }
        EV_REL => {
            let v = value.clamp(i16::MIN as i32, i16::MAX as i32) as i16;
            match code {
                REL_X => Some(InputEvent::MouseMove { dx: v, dy: 0 }),
                REL_Y => Some(InputEvent::MouseMove { dx: 0, dy: v }),
                REL_WHEEL => Some(InputEvent::MouseWheel {
                    dx: 0,
                    dy: v,
                    high_res: false,
                }),
                REL_HWHEEL => Some(InputEvent::MouseWheel {
                    dx: v,
                    dy: 0,
                    high_res: false,
                }),
                REL_WHEEL_HI_RES => Some(InputEvent::MouseWheel {
                    dx: 0,
                    dy: v,
                    high_res: true,
                }),
                REL_HWHEEL_HI_RES => Some(InputEvent::MouseWheel {
                    dx: v,
                    dy: 0,
                    high_res: true,
                }),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Convert a `MouseButton` to its Linux evdev key code.
pub fn mouse_button_to_evdev(button: MouseButton) -> u16 {
    match button {
        MouseButton::Left => BTN_LEFT,
        MouseButton::Right => BTN_RIGHT,
        MouseButton::Middle => BTN_MIDDLE,
        MouseButton::Side => BTN_SIDE,
        MouseButton::Extra => BTN_EXTRA,
    }
}

fn evdev_to_mouse_button(code: u16) -> Option<MouseButton> {
    match code {
        BTN_LEFT => Some(MouseButton::Left),
        BTN_RIGHT => Some(MouseButton::Right),
        BTN_MIDDLE => Some(MouseButton::Middle),
        BTN_SIDE => Some(MouseButton::Side),
        BTN_EXTRA => Some(MouseButton::Extra),
        _ => None,
    }
}

/// Build the `(type, code, value)` triples that drive keyboard LEDs.
pub fn led_events(caps: bool, num: bool, scroll: bool) -> Vec<(u16, u16, i32)> {
    vec![
        (EV_LED, LED_CAPSL, i32::from(caps)),
        (EV_LED, LED_NUML, i32::from(num)),
        (EV_LED, LED_SCROLLL, i32::from(scroll)),
    ]
}

/// Convert a non-`ReleaseAll` protocol packet into evdev events.
///
/// `ReleaseAll` needs state tracking and is handled by the sink itself.
pub fn packet_to_evdev_events(packet: &EventPacket) -> Vec<(u16, u16, i32)> {
    let mut out = Vec::new();
    match packet {
        EventPacket::Key { hid_usage, pressed } => {
            if let Some(code) = hid_to_evdev(*hid_usage) {
                out.push((EV_KEY, code, i32::from(*pressed)));
            }
        }
        EventPacket::MouseButton { button, pressed } => {
            out.push((EV_KEY, mouse_button_to_evdev(*button), i32::from(*pressed)));
        }
        EventPacket::MouseMove { dx, dy } => {
            if *dx != 0 {
                out.push((EV_REL, REL_X, i32::from(*dx)));
            }
            if *dy != 0 {
                out.push((EV_REL, REL_Y, i32::from(*dy)));
            }
        }
        EventPacket::MouseWheel { dx, dy, high_res } => {
            let (x_code, y_code) = if *high_res {
                (REL_HWHEEL_HI_RES, REL_WHEEL_HI_RES)
            } else {
                (REL_HWHEEL, REL_WHEEL)
            };
            if *dx != 0 {
                out.push((EV_REL, x_code, i32::from(*dx)));
            }
            if *dy != 0 {
                out.push((EV_REL, y_code, i32::from(*dy)));
            }
        }
        EventPacket::LedState { caps, num, scroll } => {
            out.extend(led_events(*caps, *num, *scroll));
        }
        EventPacket::ReleaseAll
        | EventPacket::Heartbeat { .. }
        | EventPacket::HeartbeatAck { .. }
        | EventPacket::ClientHello { .. } => {}
    }
    out
}

// ---------------------------------------------------------------------------
// Linux ioctl constants (asm-generic encoding, used by x86 and ARM/AArch64).
// ---------------------------------------------------------------------------

const fn ioc(dir: u32, ty: u8, nr: u8, size: u32) -> u32 {
    (dir << 30) | ((ty as u32) << 8) | (nr as u32) | (size << 16)
}

const fn eviocgstr(nr: u8, len: u32) -> u32 {
    ioc(2, b'E', nr, len)
}

const fn eviocgbit(ev: u16, len: u32) -> u32 {
    ioc(2, b'E', (0x20 + ev) as u8, len)
}

const EVIOCGRAB: u32 = ioc(1, b'E', 0x90, 4);

const UI_DEV_CREATE: u32 = ioc(0, b'U', 1, 0);
const UI_DEV_DESTROY: u32 = ioc(0, b'U', 2, 0);
const UI_SET_EVBIT: u32 = ioc(1, b'U', 100, 4);
const UI_SET_KEYBIT: u32 = ioc(1, b'U', 101, 4);
const UI_SET_RELBIT: u32 = ioc(1, b'U', 102, 4);
const UI_SET_LEDBIT: u32 = ioc(1, b'U', 105, 4);
const UI_GET_SYSNAME_LEN: u32 = 64;
const UI_GET_SYSNAME: u32 = ioc(2, b'U', 44, UI_GET_SYSNAME_LEN);

#[repr(C)]
struct UinputUserDev {
    name: [u8; UINPUT_MAX_NAME_SIZE],
    id_bustype: u16,
    id_vendor: u16,
    id_product: u16,
    id_version: u16,
    ff_effects_max: u32,
    absmax: [i32; ABS_CNT],
    absmin: [i32; ABS_CNT],
    absfuzz: [i32; ABS_CNT],
    absflat: [i32; ABS_CNT],
}

impl Default for UinputUserDev {
    fn default() -> Self {
        Self {
            name: [0u8; UINPUT_MAX_NAME_SIZE],
            id_bustype: 0x06, // BUS_VIRTUAL
            id_vendor: 0x1d6b,
            id_product: 0x4b56,
            id_version: 1,
            ff_effects_max: 0,
            absmax: [0; ABS_CNT],
            absmin: [0; ABS_CNT],
            absfuzz: [0; ABS_CNT],
            absflat: [0; ABS_CNT],
        }
    }
}

unsafe fn ioctl_arg(fd: RawFd, req: u32, arg: libc::c_ulong) -> libc::c_int {
    unsafe { libc::ioctl(fd, req as libc::Ioctl, arg) }
}

fn write_all_fd(fd: RawFd, mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        let written = unsafe { libc::write(fd, data.as_ptr().cast(), data.len()) };
        if written < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if written == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short write to device",
            ));
        }
        data = &data[written as usize..];
    }
    Ok(())
}

fn write_input_event(fd: RawFd, type_: u16, code: u16, value: i32) -> io::Result<()> {
    let event = libc::input_event {
        time: libc::timeval {
            tv_sec: 0,
            tv_usec: 0,
        },
        type_,
        code,
        value,
    };
    // SAFETY: `event` is a POD C struct; reading its bytes is valid.
    let bytes = unsafe {
        std::slice::from_raw_parts(
            (&event as *const libc::input_event).cast::<u8>(),
            std::mem::size_of::<libc::input_event>(),
        )
    };
    write_all_fd(fd, bytes)
}

fn write_syn(fd: RawFd) -> io::Result<()> {
    write_input_event(fd, EV_SYN, SYN_REPORT, 0)
}

/// Local `uinput` passthrough device.
struct LocalPassthrough {
    fd: RawFd,
    held_keys: BTreeSet<u16>,
    held_buttons: BTreeSet<u16>,
}

impl LocalPassthrough {
    fn create() -> io::Result<Self> {
        let path = CString::new("/dev/uinput").expect("static path");
        let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }

        let setup = (|| -> io::Result<()> {
            for ev in [EV_KEY, EV_REL, EV_LED] {
                if unsafe { ioctl_arg(fd, UI_SET_EVBIT, ev as libc::c_ulong) } < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            for key in 0..=KEY_MAX {
                if unsafe { ioctl_arg(fd, UI_SET_KEYBIT, key as libc::c_ulong) } < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            for rel in [
                REL_X,
                REL_Y,
                REL_WHEEL,
                REL_HWHEEL,
                REL_WHEEL_HI_RES,
                REL_HWHEEL_HI_RES,
            ] {
                if unsafe { ioctl_arg(fd, UI_SET_RELBIT, rel as libc::c_ulong) } < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            for led in [LED_NUML, LED_CAPSL, LED_SCROLLL] {
                if unsafe { ioctl_arg(fd, UI_SET_LEDBIT, led as libc::c_ulong) } < 0 {
                    return Err(io::Error::last_os_error());
                }
            }

            let mut dev = UinputUserDev::default();
            let name = VIRTUAL_DEVICE_NAME.as_bytes();
            let len = name.len().min(UINPUT_MAX_NAME_SIZE - 1);
            dev.name[..len].copy_from_slice(&name[..len]);
            // SAFETY: `dev` is a POD C struct.
            let bytes = unsafe {
                std::slice::from_raw_parts(
                    (&dev as *const UinputUserDev).cast::<u8>(),
                    std::mem::size_of::<UinputUserDev>(),
                )
            };
            write_all_fd(fd, bytes)?;
            if unsafe { ioctl_arg(fd, UI_DEV_CREATE, 0) } < 0 {
                return Err(io::Error::last_os_error());
            }
            set_uinput_uniq(fd);
            Ok(())
        })();

        if let Err(e) = setup {
            unsafe {
                libc::close(fd);
            }
            return Err(e);
        }
        Ok(Self {
            fd,
            held_keys: BTreeSet::new(),
            held_buttons: BTreeSet::new(),
        })
    }

    fn emit_packet(&mut self, packet: &EventPacket) -> io::Result<()> {
        match packet {
            EventPacket::ReleaseAll => {
                for key in std::mem::take(&mut self.held_keys) {
                    write_input_event(self.fd, EV_KEY, key, 0)?;
                }
                for button in std::mem::take(&mut self.held_buttons) {
                    write_input_event(self.fd, EV_KEY, button, 0)?;
                }
                write_syn(self.fd)
            }
            EventPacket::Key { hid_usage, pressed } => {
                let Some(code) = hid_to_evdev(*hid_usage) else {
                    return Ok(());
                };
                if *pressed {
                    self.held_keys.insert(code);
                } else {
                    self.held_keys.remove(&code);
                }
                write_input_event(self.fd, EV_KEY, code, i32::from(*pressed))?;
                write_syn(self.fd)
            }
            EventPacket::MouseButton { button, pressed } => {
                let code = mouse_button_to_evdev(*button);
                if *pressed {
                    self.held_buttons.insert(code);
                } else {
                    self.held_buttons.remove(&code);
                }
                write_input_event(self.fd, EV_KEY, code, i32::from(*pressed))?;
                write_syn(self.fd)
            }
            EventPacket::MouseMove { .. } | EventPacket::MouseWheel { .. } => {
                for (type_, code, value) in packet_to_evdev_events(packet) {
                    write_input_event(self.fd, type_, code, value)?;
                }
                write_syn(self.fd)
            }
            EventPacket::LedState { .. }
            | EventPacket::Heartbeat { .. }
            | EventPacket::HeartbeatAck { .. }
            | EventPacket::ClientHello { .. } => Ok(()),
        }
    }
}

impl Drop for LocalPassthrough {
    fn drop(&mut self) {
        unsafe {
            ioctl_arg(self.fd, UI_DEV_DESTROY, 0);
            libc::close(self.fd);
        }
    }
}

impl LocalSink for LocalPassthrough {
    fn emit(&mut self, packet: &EventPacket) -> Result<(), InputError> {
        self.emit_packet(packet).map_err(InputError::Io)
    }
}

fn set_uinput_uniq(fd: RawFd) {
    let mut buf = [0u8; UI_GET_SYSNAME_LEN as usize];
    let rc = unsafe {
        libc::ioctl(
            fd,
            UI_GET_SYSNAME as libc::Ioctl,
            buf.as_mut_ptr().cast::<libc::c_char>(),
        )
    };
    if rc < 0 {
        return;
    }
    let nul = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let Ok(sysname) = std::str::from_utf8(&buf[..nul]) else {
        return;
    };
    if sysname.is_empty() {
        return;
    }
    let path = format!("/sys/devices/virtual/input/{sysname}/uniq");
    let _ = fs::write(path, VIRTUAL_DEVICE_UNIQ);
}

fn ioctl_string(fd: RawFd, nr: u8, len: usize) -> String {
    let mut buf = vec![0u8; len];
    let rc = unsafe {
        libc::ioctl(
            fd,
            eviocgstr(nr, len as u32) as libc::Ioctl,
            buf.as_mut_ptr().cast::<libc::c_char>(),
        )
    };
    if rc < 0 {
        return String::new();
    }
    let nul = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..nul]).into_owned()
}

fn query_bits(fd: RawFd, ev: u16, len: usize) -> Vec<u8> {
    let mut bits = vec![0u8; len];
    let rc = unsafe {
        libc::ioctl(
            fd,
            eviocgbit(ev, len as u32) as libc::Ioctl,
            bits.as_mut_ptr().cast::<libc::c_char>(),
        )
    };
    if rc < 0 {
        bits.fill(0);
    }
    bits
}

fn open_evdev(path: &Path) -> io::Result<RawFd> {
    let cpath = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))?;
    let fd = unsafe {
        libc::open(
            cpath.as_ptr(),
            libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd >= 0 {
        return Ok(fd);
    }
    let fd = unsafe {
        libc::open(
            cpath.as_ptr(),
            libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd >= 0 {
        Ok(fd)
    } else {
        Err(io::Error::last_os_error())
    }
}

struct OpenDevice {
    info: netkvm_ipc::InputDeviceInfo,
    fd: RawFd,
    grabbed: bool,
}

impl Drop for OpenDevice {
    fn drop(&mut self) {
        unsafe {
            if self.grabbed {
                ioctl_arg(self.fd, EVIOCGRAB, 0);
            }
            libc::close(self.fd);
        }
    }
}

enum ScannedDevice {
    Captured(OpenDevice),
    AvailableOnly(netkvm_ipc::InputDeviceInfo),
}

fn inspect_device(path: &Path, captured_paths: &[String], no_grab: bool) -> Option<ScannedDevice> {
    let path_str = path.to_string_lossy().into_owned();
    let fd = match open_evdev(path) {
        Ok(fd) => fd,
        Err(e) => {
            eprintln!("netkvm-hostd: cannot open {}: {e}", path.display());
            return None;
        }
    };

    let name = ioctl_string(fd, 0x06, 256);
    let uniq = ioctl_string(fd, 0x08, 256);
    if is_own_virtual_device(&name, &uniq) {
        unsafe {
            libc::close(fd);
        }
        return None;
    }

    let ev_types = query_bits(fd, 0, 8);
    let key_bits = query_bits(fd, EV_KEY, 128);
    let rel_bits = query_bits(fd, EV_REL, 8);
    let caps = classify_capabilities(&ev_types, &key_bits, &rel_bits);
    if !caps.is_input_device() {
        unsafe {
            libc::close(fd);
        }
        return None;
    }

    let info = netkvm_ipc::InputDeviceInfo {
        path: path_str.clone(),
        name: name.clone(),
        is_keyboard: caps.keyboard,
        is_mouse: caps.mouse,
    };

    if !select_device(caps, &path_str, captured_paths) {
        unsafe {
            libc::close(fd);
        }
        return Some(ScannedDevice::AvailableOnly(info));
    }

    let mut grabbed = false;
    if !no_grab {
        let rc = unsafe { ioctl_arg(fd, EVIOCGRAB, 1) };
        if rc < 0 {
            eprintln!(
                "netkvm-hostd: EVIOCGRAB failed for {} ({}): {}",
                path.display(),
                name,
                io::Error::last_os_error()
            );
            unsafe {
                libc::close(fd);
            }
            return Some(ScannedDevice::AvailableOnly(info));
        }
        grabbed = true;
    }

    Some(ScannedDevice::Captured(OpenDevice { info, fd, grabbed }))
}

fn scan_devices(
    input_dir: &Path,
    captured_paths: &[String],
    no_grab: bool,
) -> (Vec<OpenDevice>, Vec<netkvm_ipc::InputDeviceInfo>) {
    let entries = match fs::read_dir(input_dir) {
        Ok(entries) => entries,
        Err(_) => return (Vec::new(), Vec::new()),
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("event"))
        })
        .collect();
    paths.sort();

    let mut open_devices = Vec::new();
    let mut available_devices = Vec::new();
    for path in &paths {
        match inspect_device(path, captured_paths, no_grab) {
            Some(ScannedDevice::Captured(dev)) => {
                available_devices.push(dev.info.clone());
                open_devices.push(dev);
            }
            Some(ScannedDevice::AvailableOnly(info)) => {
                available_devices.push(info);
            }
            None => {}
        }
    }
    (open_devices, available_devices)
}

fn apply_leds(devices: &[OpenDevice], caps: bool, num: bool, scroll: bool) {
    let events = led_events(caps, num, scroll);
    for dev in devices {
        if !dev.info.is_keyboard {
            continue;
        }
        let mut ok = true;
        for &(type_, code, value) in &events {
            if write_input_event(dev.fd, type_, code, value).is_err() {
                ok = false;
                break;
            }
        }
        if ok {
            let _ = write_syn(dev.fd);
        }
    }
}

fn read_device_events(fd: RawFd, tx: &mpsc::UnboundedSender<InputEvent>) {
    let event_size = std::mem::size_of::<libc::input_event>();
    let mut buf = vec![0u8; event_size * 64];
    loop {
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock {
                break;
            }
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if n == 0 {
            break;
        }
        let n = n as usize;
        for chunk in buf[..n].chunks_exact(event_size) {
            // SAFETY: `chunks_exact` yields slices of `size_of::<input_event>()`;
            // use an unaligned read because the backing buffer is `Vec<u8>`.
            let event = unsafe { chunk.as_ptr().cast::<libc::input_event>().read_unaligned() };
            if let Some(decoded) = decode_evdev_event(event.type_, event.code, event.value) {
                let _ = tx.send(decoded);
            }
        }
        if n < buf.len() {
            break;
        }
    }
}

fn setup_inotify(dir: &Path) -> Option<RawFd> {
    if !dir.is_dir() {
        return None;
    }
    let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
    if fd < 0 {
        return None;
    }
    let cpath = CString::new(dir.as_os_str().as_bytes()).ok()?;
    let mask = libc::IN_CREATE
        | libc::IN_DELETE
        | libc::IN_MOVED_TO
        | libc::IN_MOVED_FROM
        | libc::IN_DELETE_SELF
        | libc::IN_MOVE_SELF
        | libc::IN_ATTRIB;
    let wd = unsafe { libc::inotify_add_watch(fd, cpath.as_ptr(), mask) };
    if wd < 0 {
        unsafe {
            libc::close(fd);
        }
        return None;
    }
    Some(fd)
}

fn drain_inotify(fd: RawFd) {
    let mut buf = [0u8; 4096];
    loop {
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n <= 0 {
            break;
        }
    }
}

/// Options for starting the input subsystem.
#[derive(Debug, Clone)]
pub struct InputOptions {
    pub input_dir: PathBuf,
    pub captured_devices: Vec<String>,
    pub no_grab: bool,
}

impl Default for InputOptions {
    fn default() -> Self {
        Self {
            input_dir: PathBuf::from("/dev/input"),
            captured_devices: Vec::new(),
            no_grab: false,
        }
    }
}

enum Command {
    SetCaptured(Vec<String>),
    EmitLocal(EventPacket),
    SetLeds { caps: bool, num: bool, scroll: bool },
    Rescan,
    Shutdown,
}

/// Handle to the background input thread.
pub struct InputService {
    events: Option<mpsc::UnboundedReceiver<InputEvent>>,
    commands: mpsc::UnboundedSender<Command>,
    devices: Arc<Mutex<Vec<netkvm_ipc::InputDeviceInfo>>>,
    wake_tx: Option<RawFd>,
    shutdown: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl InputService {
    /// Start the input thread. Missing devices or `/dev/uinput` are tolerated.
    pub fn start(options: InputOptions) -> Self {
        let (event_tx, events) = mpsc::unbounded_channel();
        let (commands, command_rx) = mpsc::unbounded_channel();
        let devices = Arc::new(Mutex::new(Vec::new()));
        let shutdown = Arc::new(AtomicBool::new(false));

        let mut pipe_fds = [-1 as RawFd; 2];
        let pipe_ok =
            unsafe { libc::pipe2(pipe_fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) } == 0;
        let (wake_rx, wake_tx) = if pipe_ok {
            (Some(pipe_fds[0]), Some(pipe_fds[1]))
        } else {
            (None, None)
        };

        let devices_thread = Arc::clone(&devices);
        let shutdown_thread = Arc::clone(&shutdown);
        let join = std::thread::Builder::new()
            .name("netkvm-input".into())
            .spawn(move || {
                input_thread(
                    options,
                    event_tx,
                    command_rx,
                    devices_thread,
                    shutdown_thread,
                    wake_rx,
                );
            })
            .ok();

        Self {
            events: Some(events),
            commands,
            devices,
            wake_tx,
            shutdown,
            join,
        }
    }

    /// Take the event receiver out of the service (useful for `select!` loops
    /// that keep the service itself for issuing commands).
    pub fn take_events(&mut self) -> Option<mpsc::UnboundedReceiver<InputEvent>> {
        self.events.take()
    }

    /// Receive the next decoded input event.
    pub async fn recv(&mut self) -> Option<InputEvent> {
        match self.events.as_mut() {
            Some(events) => events.recv().await,
            None => None,
        }
    }

    /// Currently available physical keyboards/mice.
    pub fn devices(&self) -> Vec<netkvm_ipc::InputDeviceInfo> {
        self.devices
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn send(&self, command: Command) {
        if self.commands.send(command).is_ok() {
            if let Some(fd) = self.wake_tx {
                let byte = [1u8];
                let _ = unsafe { libc::write(fd, byte.as_ptr().cast(), 1) };
            }
        }
    }

    /// Update which device paths should be captured (empty = all).
    pub fn set_captured_devices(&self, paths: Vec<String>) {
        self.send(Command::SetCaptured(paths));
    }

    /// Request a rescan of `/dev/input`.
    pub fn rescan(&self) {
        self.send(Command::Rescan);
    }

    /// Inject a packet into the local passthrough device.
    pub fn emit_local(&self, packet: EventPacket) {
        self.send(Command::EmitLocal(packet));
    }

    /// Mirror keyboard LED state to physical keyboards.
    pub fn set_leds(&self, caps: bool, num: bool, scroll: bool) {
        self.send(Command::SetLeds { caps, num, scroll });
    }

    /// Stop the input thread, closing all fds and releasing every grab.
    pub fn shutdown(&mut self) {
        if self.join.is_some() {
            self.shutdown.store(true, Ordering::SeqCst);
            self.send(Command::Shutdown);
            if let Some(join) = self.join.take() {
                let _ = join.join();
            }
        }
        if let Some(fd) = self.wake_tx.take() {
            unsafe {
                libc::close(fd);
            }
        }
    }
}

impl Drop for InputService {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn input_thread(
    options: InputOptions,
    event_tx: mpsc::UnboundedSender<InputEvent>,
    mut command_rx: mpsc::UnboundedReceiver<Command>,
    devices_shared: Arc<Mutex<Vec<netkvm_ipc::InputDeviceInfo>>>,
    shutdown: Arc<AtomicBool>,
    wake_rx: Option<RawFd>,
) {
    let mut captured = options.captured_devices;
    let mut open_devices: Vec<OpenDevice> = Vec::new();
    let mut local: Option<LocalPassthrough> = if options.no_grab {
        None
    } else {
        match LocalPassthrough::create() {
            Ok(device) => Some(device),
            Err(e) => {
                eprintln!(
                    "netkvm-hostd: /dev/uinput unavailable ({e}); disabling EVIOCGRAB to prevent host lockout"
                );
                None
            }
        }
    };
    // Never grab physical keyboards/mice if local uinput passthrough is unavailable,
    // otherwise the user would lose all input on the host PC.
    let effective_no_grab = options.no_grab || local.is_none();
    let mut inotify_fd = setup_inotify(&options.input_dir);
    let mut need_rescan = true;
    let mut running = true;

    while running {
        while let Ok(command) = command_rx.try_recv() {
            match command {
                Command::SetCaptured(paths) => {
                    captured = paths;
                    need_rescan = true;
                }
                Command::EmitLocal(packet) => {
                    if let Some(sink) = &mut local {
                        if let Err(e) = sink.emit_packet(&packet) {
                            eprintln!("netkvm-hostd: local uinput write failed: {e}");
                        }
                    }
                }
                Command::SetLeds { caps, num, scroll } => {
                    apply_leds(&open_devices, caps, num, scroll);
                    if let Some(sink) = &mut local {
                        let _ = sink.set_leds(caps, num, scroll);
                    }
                }
                Command::Rescan => need_rescan = true,
                Command::Shutdown => running = false,
            }
        }
        if !running || shutdown.load(Ordering::SeqCst) {
            break;
        }

        if need_rescan {
            open_devices.clear();
            let (captured_devs, available_devs) =
                scan_devices(&options.input_dir, &captured, effective_no_grab);
            open_devices = captured_devs;
            *devices_shared.lock().unwrap_or_else(|e| e.into_inner()) = available_devs;
            if inotify_fd.is_none() {
                inotify_fd = setup_inotify(&options.input_dir);
            }
            need_rescan = false;
        }

        let mut pollfds: Vec<libc::pollfd> = Vec::new();
        if let Some(fd) = wake_rx {
            pollfds.push(libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            });
        }
        let inotify_index = inotify_fd.map(|fd| {
            let idx = pollfds.len();
            pollfds.push(libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            });
            idx
        });
        let device_start = pollfds.len();
        for dev in &open_devices {
            pollfds.push(libc::pollfd {
                fd: dev.fd,
                events: libc::POLLIN,
                revents: 0,
            });
        }

        let rc = unsafe { libc::poll(pollfds.as_mut_ptr(), pollfds.len() as libc::nfds_t, 100) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            eprintln!("netkvm-hostd: poll failed: {err}");
            std::thread::sleep(Duration::from_millis(100));
            continue;
        }
        if rc == 0 {
            continue;
        }

        if let Some(fd) = wake_rx {
            if pollfds[0].revents & libc::POLLIN != 0 {
                let mut drain = [0u8; 64];
                loop {
                    let n = unsafe { libc::read(fd, drain.as_mut_ptr().cast(), drain.len()) };
                    if n <= 0 {
                        break;
                    }
                }
            }
        }
        if let Some(idx) = inotify_index {
            if pollfds[idx].revents & libc::POLLIN != 0 {
                drain_inotify(inotify_fd.expect("inotify fd present"));
                need_rescan = true;
            }
        }
        for (i, dev) in open_devices.iter().enumerate() {
            let revents = pollfds[device_start + i].revents;
            if revents & libc::POLLIN != 0 {
                read_device_events(dev.fd, &event_tx);
            }
            if revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
                need_rescan = true;
            }
        }
    }

    // Dropping devices closes fds, which deterministically releases grabs.
    open_devices.clear();
    drop(local);
    if let Some(fd) = inotify_fd {
        unsafe {
            libc::close(fd);
        }
    }
    if let Some(fd) = wake_rx {
        unsafe {
            libc::close(fd);
        }
    }
    devices_shared
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn own_virtual_device_is_excluded_by_name_or_uniq() {
        assert!(is_own_virtual_device(VIRTUAL_DEVICE_NAME, ""));
        assert!(is_own_virtual_device("", VIRTUAL_DEVICE_UNIQ));
        assert!(is_own_virtual_device(
            "Some Prefix netkvm-host-local-passthrough suffix",
            ""
        ));
        assert!(!is_own_virtual_device("AT Translated Set 2 keyboard", ""));
        assert!(!is_own_virtual_device("Logitech USB Mouse", "usb-0000"));
    }

    fn set_bit(bits: &mut [u8], bit: usize) {
        bits[bit / 8] |= 1 << (bit % 8);
    }

    #[test]
    fn classifies_keyboard_and_mouse_capabilities() {
        let mut ev_keyboard = vec![0u8; 8];
        set_bit(&mut ev_keyboard, EV_KEY as usize);
        let mut key_kb = vec![0u8; 128];
        set_bit(&mut key_kb, KEY_A as usize);
        set_bit(&mut key_kb, KEY_ENTER as usize);
        let rel_empty = vec![0u8; 8];
        let kb = classify_capabilities(&ev_keyboard, &key_kb, &rel_empty);
        assert_eq!(
            kb,
            DeviceCapabilities {
                keyboard: true,
                mouse: false
            }
        );

        let mut ev_mouse = vec![0u8; 8];
        set_bit(&mut ev_mouse, EV_KEY as usize);
        set_bit(&mut ev_mouse, EV_REL as usize);
        let mut key_mouse = vec![0u8; 128];
        set_bit(&mut key_mouse, BTN_LEFT as usize);
        let mut rel = vec![0u8; 8];
        set_bit(&mut rel, REL_X as usize);
        set_bit(&mut rel, REL_Y as usize);
        let mouse = classify_capabilities(&ev_mouse, &key_mouse, &rel);
        assert_eq!(
            mouse,
            DeviceCapabilities {
                keyboard: false,
                mouse: true
            }
        );

        let none = classify_capabilities(&[0; 8], &[0; 128], &[0; 8]);
        assert!(!none.is_input_device());
    }

    #[test]
    fn decodes_keys_buttons_and_relative_axes() {
        assert_eq!(
            decode_evdev_event(EV_KEY, KEY_A, 1),
            Some(InputEvent::Key {
                hid_usage: 0x04,
                pressed: true
            })
        );
        assert_eq!(
            decode_evdev_event(EV_KEY, KEY_A, 0),
            Some(InputEvent::Key {
                hid_usage: 0x04,
                pressed: false
            })
        );
        // Auto-repeat ignored.
        assert_eq!(decode_evdev_event(EV_KEY, KEY_A, 2), None);
        assert_eq!(
            decode_evdev_event(EV_KEY, BTN_LEFT, 1),
            Some(InputEvent::MouseButton {
                button: MouseButton::Left,
                pressed: true
            })
        );
        assert_eq!(
            decode_evdev_event(EV_REL, REL_X, -5),
            Some(InputEvent::MouseMove { dx: -5, dy: 0 })
        );
        assert_eq!(
            decode_evdev_event(EV_REL, REL_WHEEL, 120),
            Some(InputEvent::MouseWheel {
                dx: 0,
                dy: 120,
                high_res: false
            })
        );
        assert_eq!(
            decode_evdev_event(EV_REL, REL_WHEEL_HI_RES, 120),
            Some(InputEvent::MouseWheel {
                dx: 0,
                dy: 120,
                high_res: true
            })
        );
        assert_eq!(decode_evdev_event(EV_SYN, 0, 0), None);
        assert_eq!(decode_evdev_event(EV_KEY, 0x2ff, 1), None);
    }

    #[test]
    fn device_selection_uses_captured_paths_and_fallback_all() {
        let kb = DeviceCapabilities {
            keyboard: true,
            mouse: false,
        };
        assert!(select_device(kb, "/dev/input/event0", &[]));
        assert!(select_device(
            kb,
            "/dev/input/event0",
            &["/dev/input/event0".into()]
        ));
        assert!(!select_device(
            kb,
            "/dev/input/event0",
            &["/dev/input/event1".into()]
        ));
        assert!(!select_device(
            DeviceCapabilities::default(),
            "/dev/input/event0",
            &[]
        ));
    }

    #[test]
    fn converts_packets_and_led_state() {
        let events = packet_to_evdev_events(&EventPacket::Key {
            hid_usage: 0x04,
            pressed: true,
        });
        assert_eq!(events, vec![(EV_KEY, 30, 1)]);

        let events = packet_to_evdev_events(&EventPacket::MouseMove { dx: 3, dy: -2 });
        assert_eq!(events, vec![(EV_REL, REL_X, 3), (EV_REL, REL_Y, -2)]);

        let events = packet_to_evdev_events(&EventPacket::LedState {
            caps: true,
            num: false,
            scroll: true,
        });
        assert_eq!(
            events,
            vec![
                (EV_LED, LED_CAPSL, 1),
                (EV_LED, LED_NUML, 0),
                (EV_LED, LED_SCROLLL, 1),
            ]
        );
    }

    #[test]
    fn null_sink_accepts_packets() {
        let mut sink = NullSink;
        assert!(sink.emit(&EventPacket::ReleaseAll).is_ok());
    }
}
