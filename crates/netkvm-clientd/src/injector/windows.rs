//! Windows Tier 1 input injector (`SendInput` with Hardware ScanCodes),
//! `Ctrl+Alt+Del` -> `SendSAS(FALSE)` handling, Windows Service entry point,
//! and Session 0 -> Active Console Session Named Pipe helper IPC.
//!
//! Pure scan-code / SAS-detection / Named Pipe framing helpers are compiled on
//! all platforms so they are covered by `cargo test` on Linux as well.

use std::collections::BTreeSet;

use netkvm_proto::keymap::{
    hid_to_win_scancode, HID_LEFT_ALT, HID_LEFT_CTRL, HID_RIGHT_ALT, HID_RIGHT_CTRL,
};
use netkvm_proto::packet::{EventPacket, ProtocolError};

/// USB HID Usage ID for Delete Forward (Page 0x07).
pub const HID_DELETE_FORWARD: u16 = 0x4C;
/// Windows Named Pipe used between the Session 0 service and the interactive
/// console-session injector helper.
pub const SESSION_HELPER_PIPE_NAME: &str = r"\\.\pipe\netkvm-clientd-input";
/// Windows service name registered with SCM.
pub const WINDOWS_SERVICE_NAME: &str = "netkvm-clientd";

/// Platform-independent description of a Windows `KEYBDINPUT` hardware scan
/// code event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WinKeySpec {
    pub scan_code: u16,
    pub extended: bool,
    pub key_up: bool,
}

/// Convert a canonical USB HID usage and press state into a [`WinKeySpec`].
pub fn build_win_key_spec(hid_usage: u16, pressed: bool) -> Option<WinKeySpec> {
    let sc = hid_to_win_scancode(hid_usage)?;
    Some(WinKeySpec {
        scan_code: sc.code,
        extended: sc.extended,
        key_up: !pressed,
    })
}

/// Return `true` if pressing `newly_pressed` completes a `Ctrl+Alt+Del`
/// Secure Attention Sequence (SAS) chord.
pub fn is_ctrl_alt_del(held_keys: &BTreeSet<u16>, newly_pressed: u16) -> bool {
    if newly_pressed != HID_DELETE_FORWARD {
        return false;
    }
    let has_ctrl = held_keys.contains(&HID_LEFT_CTRL) || held_keys.contains(&HID_RIGHT_CTRL);
    let has_alt = held_keys.contains(&HID_LEFT_ALT) || held_keys.contains(&HID_RIGHT_ALT);
    has_ctrl && has_alt
}

/// Encode an [`EventPacket`] for transmission over the Session 0 Named Pipe.
pub fn encode_pipe_message(packet: &EventPacket) -> Result<Vec<u8>, ProtocolError> {
    packet.encode()
}

/// Decode an [`EventPacket`] received from the Session 0 Named Pipe.
pub fn decode_pipe_message(frame: &[u8]) -> Result<EventPacket, ProtocolError> {
    EventPacket::decode(frame)
}

#[cfg(target_os = "windows")]
mod native {
    use std::collections::BTreeSet;
    use std::ffi::OsString;
    use std::io::{Read, Write};
    use std::mem::size_of;
    use std::net::SocketAddr;
    use std::os::windows::io::FromRawHandle;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use netkvm_proto::packet::{EventPacket, MouseButton, MAX_FRAME_LEN};
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{CloseHandle, BOOL, HANDLE, HMODULE};
    use windows::Win32::Security::Authentication::Identity::SendSAS;
    use windows::Win32::Security::{
        DuplicateTokenEx, SecurityImpersonation, TokenPrimary, TOKEN_ALL_ACCESS,
    };
    use windows::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
    use windows::Win32::System::LibraryLoader::GetModuleFileNameW;
    use windows::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_WAIT,
    };
    use windows::Win32::System::RemoteDesktop::{WTSGetActiveConsoleSessionId, WTSQueryUserToken};
    use windows::Win32::System::Threading::{
        CreateProcessAsUserW, CREATE_NO_WINDOW, PROCESS_INFORMATION, STARTUPINFOW,
    };
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT, KEYBD_EVENT_FLAGS,
        KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP, KEYEVENTF_SCANCODE, MOUSEEVENTF_HWHEEL,
        MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP,
        MOUSEEVENTF_MOVE, MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP, MOUSEEVENTF_WHEEL,
        MOUSEEVENTF_XDOWN, MOUSEEVENTF_XUP, MOUSEINPUT, MOUSE_EVENT_FLAGS, VIRTUAL_KEY,
    };
    use windows_service::service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::{define_windows_service, service_dispatcher};

    use super::{
        build_win_key_spec, decode_pipe_message, encode_pipe_message, is_ctrl_alt_del,
        SESSION_HELPER_PIPE_NAME, WINDOWS_SERVICE_NAME,
    };
    use crate::injector::{InjectorError, InputInjector};

    const WHEEL_DELTA: i32 = 120;
    const XBUTTON1: u32 = 0x0001;
    const XBUTTON2: u32 = 0x0002;
    const ERROR_PIPE_CONNECTED: u32 = 535;

    /// Tier 1 Windows injector using Hardware ScanCode `SendInput` and
    /// `SendSAS(FALSE)` for `Ctrl+Alt+Del`.
    pub struct SendInputInjector {
        held_keys: BTreeSet<u16>,
        held_buttons: BTreeSet<MouseButton>,
    }

    impl SendInputInjector {
        /// Create a new `SendInput` injector.
        pub fn new() -> Self {
            Self {
                held_keys: BTreeSet::new(),
                held_buttons: BTreeSet::new(),
            }
        }

        fn send_keyboard_spec(&self, hid_usage: u16, pressed: bool) -> Result<(), InjectorError> {
            let Some(spec) = build_win_key_spec(hid_usage, pressed) else {
                return Ok(());
            };
            let mut flags = KEYEVENTF_SCANCODE;
            if spec.extended {
                flags |= KEYEVENTF_EXTENDEDKEY;
            }
            if spec.key_up {
                flags |= KEYEVENTF_KEYUP;
            }
            let input = INPUT {
                r#type: INPUT_KEYBOARD,
                Anonymous: INPUT_0 {
                    ki: KEYBDINPUT {
                        wVk: VIRTUAL_KEY(0),
                        wScan: spec.scan_code,
                        dwFlags: KEYBD_EVENT_FLAGS(flags.0),
                        time: 0,
                        dwExtraInfo: 0,
                    },
                },
            };
            let sent = unsafe { SendInput(&[input], size_of::<INPUT>() as i32) };
            if sent == 0 {
                return Err(InjectorError::Io(std::io::Error::last_os_error()));
            }
            Ok(())
        }

        fn send_mouse(
            &self,
            dx: i32,
            dy: i32,
            mouse_data: u32,
            flags: MOUSE_EVENT_FLAGS,
        ) -> Result<(), InjectorError> {
            let input = INPUT {
                r#type: INPUT_MOUSE,
                Anonymous: INPUT_0 {
                    mi: MOUSEINPUT {
                        dx,
                        dy,
                        mouseData: mouse_data,
                        dwFlags: flags,
                        time: 0,
                        dwExtraInfo: 0,
                    },
                },
            };
            let sent = unsafe { SendInput(&[input], size_of::<INPUT>() as i32) };
            if sent == 0 {
                return Err(InjectorError::Io(std::io::Error::last_os_error()));
            }
            Ok(())
        }
    }

    impl Default for SendInputInjector {
        fn default() -> Self {
            Self::new()
        }
    }

    /// Invoke `sas.dll!SendSAS(FALSE)` to synthesize a Secure Attention Sequence
    /// (`Ctrl+Alt+Del`) from a Windows service or uiAccess process.
    pub fn send_sas() -> Result<(), InjectorError> {
        // SAFETY: SendSAS has no pointer arguments.
        unsafe { SendSAS(BOOL(0)) };
        Ok(())
    }

    impl InputInjector for SendInputInjector {
        fn key_event(&mut self, hid_usage: u16, pressed: bool) -> Result<(), InjectorError> {
            if pressed {
                if is_ctrl_alt_del(&self.held_keys, hid_usage) {
                    self.held_keys.insert(hid_usage);
                    return send_sas();
                }
                self.held_keys.insert(hid_usage);
            } else {
                self.held_keys.remove(&hid_usage);
            }
            self.send_keyboard_spec(hid_usage, pressed)
        }

        fn mouse_move(&mut self, dx: i16, dy: i16) -> Result<(), InjectorError> {
            if dx == 0 && dy == 0 {
                return Ok(());
            }
            self.send_mouse(i32::from(dx), i32::from(dy), 0, MOUSEEVENTF_MOVE)
        }

        fn mouse_button(
            &mut self,
            button: MouseButton,
            pressed: bool,
        ) -> Result<(), InjectorError> {
            if pressed {
                self.held_buttons.insert(button);
            } else {
                self.held_buttons.remove(&button);
            }
            let (flags, data) = match (button, pressed) {
                (MouseButton::Left, true) => (MOUSEEVENTF_LEFTDOWN, 0),
                (MouseButton::Left, false) => (MOUSEEVENTF_LEFTUP, 0),
                (MouseButton::Right, true) => (MOUSEEVENTF_RIGHTDOWN, 0),
                (MouseButton::Right, false) => (MOUSEEVENTF_RIGHTUP, 0),
                (MouseButton::Middle, true) => (MOUSEEVENTF_MIDDLEDOWN, 0),
                (MouseButton::Middle, false) => (MOUSEEVENTF_MIDDLEUP, 0),
                (MouseButton::Side, true) => (MOUSEEVENTF_XDOWN, XBUTTON1),
                (MouseButton::Side, false) => (MOUSEEVENTF_XUP, XBUTTON1),
                (MouseButton::Extra, true) => (MOUSEEVENTF_XDOWN, XBUTTON2),
                (MouseButton::Extra, false) => (MOUSEEVENTF_XUP, XBUTTON2),
            };
            self.send_mouse(0, 0, data, flags)
        }

        fn mouse_wheel(&mut self, dx: i16, dy: i16, high_res: bool) -> Result<(), InjectorError> {
            let scale = if high_res { 1 } else { WHEEL_DELTA };
            if dy != 0 {
                let amount = (i32::from(dy) * scale) as u32;
                self.send_mouse(0, 0, amount, MOUSEEVENTF_WHEEL)?;
            }
            if dx != 0 {
                let amount = (i32::from(dx) * scale) as u32;
                self.send_mouse(0, 0, amount, MOUSEEVENTF_HWHEEL)?;
            }
            Ok(())
        }

        fn release_all(&mut self) -> Result<(), InjectorError> {
            for key in std::mem::take(&mut self.held_keys) {
                let _ = self.send_keyboard_spec(key, false);
            }
            for button in std::mem::take(&mut self.held_buttons) {
                let _ = self.mouse_button(button, false);
            }
            Ok(())
        }
    }

    /// Query the currently active interactive console session ID (used by the
    /// Session 0 Windows Service to route input to the active desktop).
    pub fn active_console_session_id() -> Option<u32> {
        let id = unsafe { WTSGetActiveConsoleSessionId() };
        if id == 0xFFFF_FFFF {
            None
        } else {
            Some(id)
        }
    }

    /// Create the Session 0 <-> Console Session Named Pipe server instance.
    pub fn create_session_helper_pipe() -> Result<HANDLE, InjectorError> {
        let wide: Vec<u16> = SESSION_HELPER_PIPE_NAME
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let handle = unsafe {
            CreateNamedPipeW(
                PCWSTR(wide.as_ptr()),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                1,
                64 * 1024,
                64 * 1024,
                0,
                None,
            )
        };
        if handle.is_invalid() {
            return Err(InjectorError::Io(std::io::Error::last_os_error()));
        }
        if let Err(e) = unsafe { ConnectNamedPipe(handle, None) } {
            // ERROR_PIPE_CONNECTED means the helper connected before we called
            // ConnectNamedPipe, which is a successful connection.
            if (e.code().0 as u32 & 0xFFFF) != ERROR_PIPE_CONNECTED {
                unsafe {
                    let _ = CloseHandle(handle);
                }
                return Err(InjectorError::Backend(format!(
                    "ConnectNamedPipe failed: {e}"
                )));
            }
        }
        Ok(handle)
    }

    /// Close a Win32 pipe handle.
    pub fn close_pipe_handle(handle: HANDLE) {
        unsafe {
            let _ = CloseHandle(handle);
        }
    }

    fn wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// Spawn the active-session helper process using the logged-in user's token
    /// (Session 0 services cannot directly inject into an interactive desktop).
    fn spawn_session_helper(pipe_name: &str, session_id: u32) -> Result<(), InjectorError> {
        let mut token = HANDLE::default();
        unsafe { WTSQueryUserToken(session_id, &mut token) }
            .map_err(|e| InjectorError::Backend(format!("WTSQueryUserToken failed: {e}")))?;

        let mut primary = HANDLE::default();
        let dup = unsafe {
            DuplicateTokenEx(
                token,
                TOKEN_ALL_ACCESS,
                None,
                SecurityImpersonation,
                TokenPrimary,
                &mut primary,
            )
        };
        unsafe {
            let _ = CloseHandle(token);
        }
        dup.map_err(|e| InjectorError::Backend(format!("DuplicateTokenEx failed: {e}")))?;

        let mut exe_buf = vec![0u16; 32768];
        let len =
            unsafe { GetModuleFileNameW(HMODULE(std::ptr::null_mut()), &mut exe_buf) } as usize;
        if len == 0 {
            unsafe {
                let _ = CloseHandle(primary);
            }
            return Err(InjectorError::Io(std::io::Error::last_os_error()));
        }
        let exe = String::from_utf16_lossy(&exe_buf[..len]);
        let command = format!("\"{exe}\" session-helper --pipe \"{pipe_name}\"");
        let mut command_w = wide_null(&command);

        let startup = STARTUPINFOW {
            cb: size_of::<STARTUPINFOW>() as u32,
            ..Default::default()
        };
        let mut info = PROCESS_INFORMATION::default();
        let created = unsafe {
            CreateProcessAsUserW(
                primary,
                PCWSTR::null(),
                PWSTR(command_w.as_mut_ptr()),
                None,
                None,
                BOOL(0),
                CREATE_NO_WINDOW,
                None,
                PCWSTR::null(),
                &startup,
                &mut info,
            )
        };
        unsafe {
            let _ = CloseHandle(primary);
            if !info.hProcess.is_invalid() {
                let _ = CloseHandle(info.hProcess);
            }
            if !info.hThread.is_invalid() {
                let _ = CloseHandle(info.hThread);
            }
        }
        created.map_err(|e| InjectorError::Backend(format!("CreateProcessAsUserW failed: {e}")))
    }

    /// Service-side injector that forwards protocol packets to the active
    /// console-session helper over the Named Pipe.
    pub struct NamedPipeInjector {
        pipe: std::fs::File,
    }

    impl NamedPipeInjector {
        /// Wrap a connected Named Pipe server handle.
        pub fn from_handle(handle: HANDLE) -> Self {
            // SAFETY: ownership of the valid pipe HANDLE moves into `File`.
            let pipe = unsafe { std::fs::File::from_raw_handle(handle.0) };
            Self { pipe }
        }

        fn send(&mut self, packet: &EventPacket) -> Result<(), InjectorError> {
            let frame = encode_pipe_message(packet)
                .map_err(|e| InjectorError::Backend(format!("pipe encode failed: {e}")))?;
            let len = (frame.len() as u16).to_be_bytes();
            self.pipe.write_all(&len)?;
            self.pipe.write_all(&frame)?;
            self.pipe.flush()?;
            Ok(())
        }
    }

    impl InputInjector for NamedPipeInjector {
        fn key_event(&mut self, hid_usage: u16, pressed: bool) -> Result<(), InjectorError> {
            self.send(&EventPacket::Key { hid_usage, pressed })
        }

        fn mouse_move(&mut self, dx: i16, dy: i16) -> Result<(), InjectorError> {
            self.send(&EventPacket::MouseMove { dx, dy })
        }

        fn mouse_button(
            &mut self,
            button: MouseButton,
            pressed: bool,
        ) -> Result<(), InjectorError> {
            self.send(&EventPacket::MouseButton { button, pressed })
        }

        fn mouse_wheel(&mut self, dx: i16, dy: i16, high_res: bool) -> Result<(), InjectorError> {
            self.send(&EventPacket::MouseWheel { dx, dy, high_res })
        }

        fn release_all(&mut self) -> Result<(), InjectorError> {
            self.send(&EventPacket::ReleaseAll)
        }
    }

    /// Session helper process entry point. Connects to the service's Named
    /// Pipe and applies received packets with `SendInput` in the active user
    /// session.
    pub fn run_session_helper(pipe_name: &str) -> Result<(), InjectorError> {
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut pipe = loop {
            match std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(pipe_name)
            {
                Ok(file) => break file,
                Err(e) if Instant::now() < deadline => {
                    let _ = e;
                    std::thread::sleep(Duration::from_millis(100));
                }
                Err(e) => return Err(InjectorError::Io(e)),
            }
        };

        let mut injector = SendInputInjector::new();
        loop {
            let mut len_bytes = [0u8; 2];
            match pipe.read_exact(&mut len_bytes) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
                Err(e) => return Err(InjectorError::Io(e)),
            }
            let len = u16::from_be_bytes(len_bytes) as usize;
            if len == 0 || len > MAX_FRAME_LEN {
                return Err(InjectorError::Backend(format!(
                    "invalid pipe frame length: {len}"
                )));
            }
            let mut frame = vec![0u8; len];
            pipe.read_exact(&mut frame)?;
            let packet = decode_pipe_message(&frame)
                .map_err(|e| InjectorError::Backend(format!("pipe protocol error: {e}")))?;
            match packet {
                EventPacket::Key { hid_usage, pressed } => {
                    injector.key_event(hid_usage, pressed)?;
                }
                EventPacket::MouseMove { dx, dy } => {
                    injector.mouse_move(dx, dy)?;
                }
                EventPacket::MouseButton { button, pressed } => {
                    injector.mouse_button(button, pressed)?;
                }
                EventPacket::MouseWheel { dx, dy, high_res } => {
                    injector.mouse_wheel(dx, dy, high_res)?;
                }
                EventPacket::ReleaseAll => {
                    injector.release_all()?;
                }
                EventPacket::LedState { .. }
                | EventPacket::Heartbeat { .. }
                | EventPacket::HeartbeatAck { .. }
                | EventPacket::ClientHello { .. } => {}
            }
        }
    }

    define_windows_service!(ffi_service_main, windows_service_main);

    /// Start the Windows Service Control Manager dispatcher.
    pub fn run_windows_service() -> Result<(), InjectorError> {
        service_dispatcher::start(WINDOWS_SERVICE_NAME, ffi_service_main)
            .map_err(|e| InjectorError::Backend(format!("service dispatcher failed: {e}")))
    }

    fn parse_arg(arguments: &[OsString], flag: &str) -> Option<String> {
        let mut iter = arguments.iter();
        while let Some(arg) = iter.next() {
            if arg == flag {
                return iter.next().map(|v| v.to_string_lossy().into_owned());
            }
            if let Some(text) = arg.to_str() {
                if let Some(rest) = text.strip_prefix(&format!("{flag}=")) {
                    return Some(rest.to_owned());
                }
            }
        }
        None
    }

    fn service_worker(stop: Arc<AtomicBool>) -> Result<(), crate::ClientdError> {
        let args: Vec<OsString> = std::env::args_os().collect();
        let config_dir = parse_arg(&args, "--config-dir")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData\netkvm"));
        let bind: SocketAddr = parse_arg(&args, "--bind")
            .and_then(|s| s.parse().ok())
            .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 24800)));

        let identity = crate::config::load_or_create_identity(&config_dir, "netkvm-client")?;
        let trust_store =
            netkvm_crypto::trust::TrustStore::load(&crate::config::trust_store_path(&config_dir))?;

        let session_id = active_console_session_id()
            .ok_or_else(|| InjectorError::Backend("no active console session available".into()))?;
        spawn_session_helper(SESSION_HELPER_PIPE_NAME, session_id)?;
        let handle = create_session_helper_pipe()?;
        let injector = NamedPipeInjector::from_handle(handle);

        let server_config = crate::server::ServerConfig {
            client_name: "netkvm-client".into(),
            heartbeat_timeout: crate::state::DEFAULT_HEARTBEAT_TIMEOUT,
            remap: netkvm_proto::keymap::ModifierRemap::none(),
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let shutdown = async move {
            while !stop.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        };
        runtime.block_on(crate::server::run_server(
            bind,
            identity,
            trust_store,
            injector,
            server_config,
            shutdown,
        ))
    }

    fn windows_service_main(_arguments: Vec<OsString>) {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_handler = Arc::clone(&stop);
        let status_handle =
            match service_control_handler::register(WINDOWS_SERVICE_NAME, move |control_event| {
                match control_event {
                    ServiceControl::Stop | ServiceControl::Shutdown => {
                        stop_handler.store(true, Ordering::SeqCst);
                        ServiceControlHandlerResult::NoError
                    }
                    ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                    _ => ServiceControlHandlerResult::NotImplemented,
                }
            }) {
                Ok(handle) => handle,
                Err(_) => return,
            };

        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Running,
            controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        });

        let result = service_worker(Arc::clone(&stop));
        let exit_code = if result.is_ok() { 0 } else { 1 };

        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Stopped,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: ServiceExitCode::Win32(exit_code),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        });
    }
}

#[cfg(target_os = "windows")]
pub use native::{
    active_console_session_id, close_pipe_handle, create_session_helper_pipe, run_session_helper,
    run_windows_service, send_sas, NamedPipeInjector, SendInputInjector,
};

#[cfg(test)]
mod tests {
    use super::*;
    use netkvm_proto::keymap::{HID_A, HID_RIGHT_ARROW};
    use netkvm_proto::packet::MouseButton;

    #[test]
    fn builds_hardware_scancode_specs() {
        let a_down = build_win_key_spec(HID_A, true).unwrap();
        assert_eq!(
            a_down,
            WinKeySpec {
                scan_code: 0x1E,
                extended: false,
                key_up: false,
            }
        );

        let right_up = build_win_key_spec(HID_RIGHT_ARROW, false).unwrap();
        assert_eq!(
            right_up,
            WinKeySpec {
                scan_code: 0x4D,
                extended: true,
                key_up: true,
            }
        );

        assert_eq!(build_win_key_spec(0xFFFF, true), None);
    }

    #[test]
    fn detects_ctrl_alt_del_chord() {
        let mut held = BTreeSet::new();
        held.insert(HID_LEFT_CTRL);
        assert!(!is_ctrl_alt_del(&held, HID_DELETE_FORWARD));

        held.insert(HID_LEFT_ALT);
        assert!(is_ctrl_alt_del(&held, HID_DELETE_FORWARD));
        assert!(!is_ctrl_alt_del(&held, HID_A));

        let mut right_held = BTreeSet::new();
        right_held.insert(HID_RIGHT_CTRL);
        right_held.insert(HID_RIGHT_ALT);
        assert!(is_ctrl_alt_del(&right_held, HID_DELETE_FORWARD));
    }

    #[test]
    fn named_pipe_message_roundtrip() {
        let packets = [
            EventPacket::Key {
                hid_usage: HID_A,
                pressed: true,
            },
            EventPacket::MouseMove { dx: 12, dy: -8 },
            EventPacket::MouseButton {
                button: MouseButton::Left,
                pressed: false,
            },
            EventPacket::MouseWheel {
                dx: 0,
                dy: 2,
                high_res: false,
            },
            EventPacket::ReleaseAll,
        ];
        for packet in packets {
            let encoded = encode_pipe_message(&packet).unwrap();
            assert_eq!(decode_pipe_message(&encoded).unwrap(), packet);
        }
    }
}
