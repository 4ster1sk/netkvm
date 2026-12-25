//! Linux `/dev/uinput` kernel-level virtual keyboard and mouse injector.
//!
//! Operates directly on `/dev/uinput` via `libc` ioctls (mirroring
//! `netkvm-hostd/src/input.rs`), requiring no X11/Wayland/GUI libraries and
//! working identically on TTYs, login managers, X11, and Wayland compositors.

use std::collections::BTreeSet;
use std::ffi::CString;
use std::io;
use std::os::fd::RawFd;

use netkvm_proto::keymap::hid_to_evdev;
use netkvm_proto::packet::MouseButton;

use crate::injector::{InjectorError, InputInjector};

/// Device name registered with the Linux uinput subsystem.
pub const UINPUT_DEVICE_NAME: &str = "netkvm-virtual-input";

const EV_SYN: u16 = 0;
const EV_KEY: u16 = 1;
const EV_REL: u16 = 2;
const EV_LED: u16 = 17;
const SYN_REPORT: u16 = 0;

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

const fn ioc(dir: u32, ty: u8, nr: u8, size: u32) -> u32 {
    (dir << 30) | ((ty as u32) << 8) | (nr as u32) | (size << 16)
}

const UI_DEV_CREATE: u32 = ioc(0, b'U', 1, 0);
const UI_DEV_DESTROY: u32 = ioc(0, b'U', 2, 0);
const UI_SET_EVBIT: u32 = ioc(1, b'U', 100, 4);
const UI_SET_KEYBIT: u32 = ioc(1, b'U', 101, 4);
const UI_SET_RELBIT: u32 = ioc(1, b'U', 102, 4);
const UI_SET_LEDBIT: u32 = ioc(1, b'U', 105, 4);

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
            id_product: 0x4b57,
            id_version: 1,
            ff_effects_max: 0,
            absmax: [0; ABS_CNT],
            absmin: [0; ABS_CNT],
            absfuzz: [0; ABS_CNT],
            absflat: [0; ABS_CNT],
        }
    }
}

/// Convert a protocol [`MouseButton`] to its Linux evdev button code.
pub fn mouse_button_to_evdev(button: MouseButton) -> u16 {
    match button {
        MouseButton::Left => BTN_LEFT,
        MouseButton::Right => BTN_RIGHT,
        MouseButton::Middle => BTN_MIDDLE,
        MouseButton::Side => BTN_SIDE,
        MouseButton::Extra => BTN_EXTRA,
    }
}

/// Collect all Linux evdev keycodes that should be registered on the virtual
/// keyboard (every standard and JIS key supported by `netkvm-proto::keymap`).
pub fn registered_evdev_keycodes() -> Vec<u16> {
    let mut keys = BTreeSet::new();
    for hid in 0x00u16..=0xFF {
        if let Some(evdev_code) = hid_to_evdev(hid) {
            keys.insert(evdev_code);
        }
    }
    for btn in [BTN_LEFT, BTN_RIGHT, BTN_MIDDLE, BTN_SIDE, BTN_EXTRA] {
        keys.insert(btn);
    }
    keys.into_iter().collect()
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
                "short write to /dev/uinput",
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
    // SAFETY: `libc::input_event` is a plain C struct; reading its byte representation is sound.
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

/// Linux `/dev/uinput` virtual keyboard and mouse.
pub struct UinputInjector {
    fd: RawFd,
    held_keys: BTreeSet<u16>,
    held_buttons: BTreeSet<u16>,
    leds: (bool, bool, bool),
}

impl UinputInjector {
    /// Open `/dev/uinput` and create the virtual input device.
    pub fn new() -> Result<Self, InjectorError> {
        Self::open_path("/dev/uinput")
    }

    /// Open a uinput device node at `path` and register keyboard/mouse/LED bits.
    pub fn open_path(path: &str) -> Result<Self, InjectorError> {
        let cpath = CString::new(path)
            .map_err(|e| InjectorError::Backend(format!("invalid uinput path: {e}")))?;
        let fd = unsafe {
            libc::open(
                cpath.as_ptr(),
                libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(InjectorError::Io(io::Error::last_os_error()));
        }

        let setup = (|| -> io::Result<()> {
            for ev in [EV_KEY, EV_REL, EV_LED] {
                if unsafe { ioctl_arg(fd, UI_SET_EVBIT, ev as libc::c_ulong) } < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            for key in registered_evdev_keycodes() {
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
            let name = UINPUT_DEVICE_NAME.as_bytes();
            let len = name.len().min(UINPUT_MAX_NAME_SIZE - 1);
            dev.name[..len].copy_from_slice(&name[..len]);
            // SAFETY: `UinputUserDev` is a POD C struct.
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
            Ok(())
        })();

        if let Err(err) = setup {
            unsafe {
                libc::close(fd);
            }
            return Err(InjectorError::Io(err));
        }

        Ok(Self {
            fd,
            held_keys: BTreeSet::new(),
            held_buttons: BTreeSet::new(),
            leds: (false, false, false),
        })
    }
}

impl InputInjector for UinputInjector {
    fn key_event(&mut self, hid_usage: u16, pressed: bool) -> Result<(), InjectorError> {
        let Some(code) = hid_to_evdev(hid_usage) else {
            return Ok(());
        };
        if pressed {
            self.held_keys.insert(code);
        } else {
            self.held_keys.remove(&code);
        }
        write_input_event(self.fd, EV_KEY, code, i32::from(pressed))?;
        write_syn(self.fd)?;
        Ok(())
    }

    fn mouse_move(&mut self, dx: i16, dy: i16) -> Result<(), InjectorError> {
        if dx == 0 && dy == 0 {
            return Ok(());
        }
        if dx != 0 {
            write_input_event(self.fd, EV_REL, REL_X, i32::from(dx))?;
        }
        if dy != 0 {
            write_input_event(self.fd, EV_REL, REL_Y, i32::from(dy))?;
        }
        write_syn(self.fd)?;
        Ok(())
    }

    fn mouse_button(&mut self, button: MouseButton, pressed: bool) -> Result<(), InjectorError> {
        let code = mouse_button_to_evdev(button);
        if pressed {
            self.held_buttons.insert(code);
        } else {
            self.held_buttons.remove(&code);
        }
        write_input_event(self.fd, EV_KEY, code, i32::from(pressed))?;
        write_syn(self.fd)?;
        Ok(())
    }

    fn mouse_wheel(&mut self, dx: i16, dy: i16, high_res: bool) -> Result<(), InjectorError> {
        if dx == 0 && dy == 0 {
            return Ok(());
        }
        let (x_code, y_code) = if high_res {
            (REL_HWHEEL_HI_RES, REL_WHEEL_HI_RES)
        } else {
            (REL_HWHEEL, REL_WHEEL)
        };
        if dx != 0 {
            write_input_event(self.fd, EV_REL, x_code, i32::from(dx))?;
        }
        if dy != 0 {
            write_input_event(self.fd, EV_REL, y_code, i32::from(dy))?;
        }
        write_syn(self.fd)?;
        Ok(())
    }

    fn release_all(&mut self) -> Result<(), InjectorError> {
        let mut emitted = false;
        for key in std::mem::take(&mut self.held_keys) {
            write_input_event(self.fd, EV_KEY, key, 0)?;
            emitted = true;
        }
        for button in std::mem::take(&mut self.held_buttons) {
            write_input_event(self.fd, EV_KEY, button, 0)?;
            emitted = true;
        }
        if emitted {
            write_syn(self.fd)?;
        }
        Ok(())
    }

    fn read_led_state(&mut self) -> Option<(bool, bool, bool)> {
        loop {
            let mut ev = libc::input_event {
                time: libc::timeval {
                    tv_sec: 0,
                    tv_usec: 0,
                },
                type_: 0,
                code: 0,
                value: 0,
            };
            let n = unsafe {
                libc::read(
                    self.fd,
                    (&mut ev as *mut libc::input_event).cast(),
                    std::mem::size_of::<libc::input_event>(),
                )
            };
            if n != std::mem::size_of::<libc::input_event>() as isize {
                break;
            }
            if ev.type_ == EV_LED {
                let on = ev.value != 0;
                match ev.code {
                    LED_CAPSL => self.leds.0 = on,
                    LED_NUML => self.leds.1 = on,
                    LED_SCROLLL => self.leds.2 = on,
                    _ => {}
                }
            }
        }
        Some(self.leds)
    }
}

impl Drop for UinputInjector {
    fn drop(&mut self) {
        let _ = self.release_all();
        unsafe {
            let _ = ioctl_arg(self.fd, UI_DEV_DESTROY, 0);
            libc::close(self.fd);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netkvm_proto::keymap::{
        HID_A, HID_INTERNATIONAL1_RO, HID_INTERNATIONAL3_YEN, HID_INTERNATIONAL4_HENKAN,
        HID_INTERNATIONAL5_MUHENKAN, HID_LANG5_ZENKAKU_HANKAKU,
    };

    #[test]
    fn registered_keycodes_cover_standard_jis_and_mouse_buttons() {
        let keys = registered_evdev_keycodes();
        for hid in [
            HID_A,
            HID_INTERNATIONAL1_RO,
            HID_INTERNATIONAL3_YEN,
            HID_INTERNATIONAL4_HENKAN,
            HID_INTERNATIONAL5_MUHENKAN,
            HID_LANG5_ZENKAKU_HANKAKU,
        ] {
            let ev = hid_to_evdev(hid).unwrap();
            assert!(keys.contains(&ev), "missing evdev {ev} for HID {hid:#X}");
        }
        for btn in [BTN_LEFT, BTN_RIGHT, BTN_MIDDLE, BTN_SIDE, BTN_EXTRA] {
            assert!(keys.contains(&btn), "missing mouse button {btn:#X}");
        }
    }
}
