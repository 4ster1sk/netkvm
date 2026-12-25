//! Cross-platform input injection backends.
//!
//! Each platform provides a native [`InputInjector`] implementation behind
//! `#[cfg(target_os = ...)]` gates, while OS-independent helpers (HID report
//! building, scan code / modifier checks, cursor clamping, and [`MockInjector`])
//! are always compiled and tested.

use std::sync::{Arc, Mutex};

use clap::ValueEnum;
use netkvm_proto::packet::MouseButton;

pub mod karabiner;
#[cfg(target_os = "linux")]
pub mod linux;
pub mod macos;
pub mod windows;

/// Errors returned by input injectors.
#[derive(Debug, thiserror::Error)]
pub enum InjectorError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("injector backend '{0}' is not supported on this platform")]
    UnsupportedBackend(&'static str),
    #[error("injector error: {0}")]
    Backend(String),
}

/// Abstract input injection interface implemented by all platform backends.
pub trait InputInjector: Send {
    /// Inject a key press or release for a canonical USB HID usage (page 0x07).
    fn key_event(&mut self, hid_usage: u16, pressed: bool) -> Result<(), InjectorError>;

    /// Inject a relative mouse motion delta.
    fn mouse_move(&mut self, dx: i16, dy: i16) -> Result<(), InjectorError>;

    /// Inject a mouse button press or release.
    fn mouse_button(&mut self, button: MouseButton, pressed: bool) -> Result<(), InjectorError>;

    /// Inject horizontal/vertical mouse wheel movement.
    fn mouse_wheel(&mut self, dx: i16, dy: i16, high_res: bool) -> Result<(), InjectorError>;

    /// Release all currently held keys and mouse buttons (Dead-Man's Switch).
    fn release_all(&mut self) -> Result<(), InjectorError>;

    /// Poll current keyboard LED state `(caps, num, scroll)` if supported.
    fn read_led_state(&mut self) -> Option<(bool, bool, bool)> {
        None
    }
}

impl InputInjector for Box<dyn InputInjector> {
    fn key_event(&mut self, hid_usage: u16, pressed: bool) -> Result<(), InjectorError> {
        (**self).key_event(hid_usage, pressed)
    }

    fn mouse_move(&mut self, dx: i16, dy: i16) -> Result<(), InjectorError> {
        (**self).mouse_move(dx, dy)
    }

    fn mouse_button(&mut self, button: MouseButton, pressed: bool) -> Result<(), InjectorError> {
        (**self).mouse_button(button, pressed)
    }

    fn mouse_wheel(&mut self, dx: i16, dy: i16, high_res: bool) -> Result<(), InjectorError> {
        (**self).mouse_wheel(dx, dy, high_res)
    }

    fn release_all(&mut self) -> Result<(), InjectorError> {
        (**self).release_all()
    }

    fn read_led_state(&mut self) -> Option<(bool, bool, bool)> {
        (**self).read_led_state()
    }
}

/// Selectable input injection backend.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum InjectorBackend {
    /// Automatically choose the best backend for the current OS.
    #[default]
    Auto,
    /// Linux kernel `/dev/uinput` virtual keyboard and mouse.
    Uinput,
    /// Windows Hardware ScanCode `SendInput` (Tier 1).
    SendInput,
    /// macOS CoreGraphics `CGEventPost` (Tier 1).
    CgEvent,
    /// macOS Karabiner-DriverKit-VirtualHIDDevice Unix socket (Tier 2).
    Karabiner,
    /// In-memory mock backend for tests and dry runs.
    Mock,
}

/// Instantiate an [`InputInjector`] for the requested backend.
pub fn create_injector(backend: InjectorBackend) -> Result<Box<dyn InputInjector>, InjectorError> {
    match backend {
        InjectorBackend::Auto => create_auto_injector(),
        InjectorBackend::Uinput => {
            #[cfg(target_os = "linux")]
            {
                Ok(Box::new(linux::UinputInjector::new()?))
            }
            #[cfg(not(target_os = "linux"))]
            {
                Err(InjectorError::UnsupportedBackend("uinput"))
            }
        }
        InjectorBackend::SendInput => {
            #[cfg(target_os = "windows")]
            {
                Ok(Box::new(windows::SendInputInjector::new()))
            }
            #[cfg(not(target_os = "windows"))]
            {
                Err(InjectorError::UnsupportedBackend("send-input"))
            }
        }
        InjectorBackend::CgEvent => {
            #[cfg(target_os = "macos")]
            {
                if let Some(socket) = macos::agent_socket_from_env() {
                    Ok(Box::new(macos::MacosBridgeInjector::new(socket)))
                } else {
                    Ok(Box::new(macos::CgEventInjector::new()?))
                }
            }
            #[cfg(not(target_os = "macos"))]
            {
                Err(InjectorError::UnsupportedBackend("cg-event"))
            }
        }
        InjectorBackend::Karabiner => {
            #[cfg(unix)]
            {
                Ok(Box::new(karabiner::KarabinerInjector::new()?))
            }
            #[cfg(not(unix))]
            {
                Err(InjectorError::UnsupportedBackend("karabiner"))
            }
        }
        InjectorBackend::Mock => Ok(Box::new(MockInjector::new())),
    }
}

fn create_auto_injector() -> Result<Box<dyn InputInjector>, InjectorError> {
    #[cfg(target_os = "linux")]
    {
        Ok(Box::new(linux::UinputInjector::new()?))
    }
    #[cfg(target_os = "windows")]
    {
        Ok(Box::new(windows::SendInputInjector::new()))
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(kb) = karabiner::KarabinerInjector::connect_default() {
            return Ok(Box::new(kb));
        }
        if let Some(socket) = macos::agent_socket_from_env() {
            return Ok(Box::new(macos::MacosBridgeInjector::new(socket)));
        }
        Ok(Box::new(macos::CgEventInjector::new()?))
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        Ok(Box::new(MockInjector::new()))
    }
}

/// Recorded operation performed against [`MockInjector`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MockEvent {
    Key { hid_usage: u16, pressed: bool },
    MouseMove { dx: i16, dy: i16 },
    MouseButton { button: MouseButton, pressed: bool },
    MouseWheel { dx: i16, dy: i16, high_res: bool },
    ReleaseAll,
}

/// In-memory [`InputInjector`] for unit and integration tests.
#[derive(Debug, Clone, Default)]
pub struct MockInjector {
    events: Arc<Mutex<Vec<MockEvent>>>,
    led_state: Arc<Mutex<Option<(bool, bool, bool)>>>,
}

impl MockInjector {
    /// Create a new empty mock injector.
    pub fn new() -> Self {
        Self::default()
    }

    /// Return a shared handle to the recorded events vector.
    pub fn events_handle(&self) -> Arc<Mutex<Vec<MockEvent>>> {
        Arc::clone(&self.events)
    }

    /// Return a snapshot of all recorded events.
    pub fn events(&self) -> Vec<MockEvent> {
        self.events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Clear recorded events.
    pub fn clear(&self) {
        self.events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    /// Configure the LED state returned by [`InputInjector::read_led_state`].
    pub fn set_led_state(&self, state: Option<(bool, bool, bool)>) {
        *self.led_state.lock().unwrap_or_else(|e| e.into_inner()) = state;
    }

    fn push(&self, event: MockEvent) {
        self.events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(event);
    }
}

impl InputInjector for MockInjector {
    fn key_event(&mut self, hid_usage: u16, pressed: bool) -> Result<(), InjectorError> {
        self.push(MockEvent::Key { hid_usage, pressed });
        Ok(())
    }

    fn mouse_move(&mut self, dx: i16, dy: i16) -> Result<(), InjectorError> {
        self.push(MockEvent::MouseMove { dx, dy });
        Ok(())
    }

    fn mouse_button(&mut self, button: MouseButton, pressed: bool) -> Result<(), InjectorError> {
        self.push(MockEvent::MouseButton { button, pressed });
        Ok(())
    }

    fn mouse_wheel(&mut self, dx: i16, dy: i16, high_res: bool) -> Result<(), InjectorError> {
        self.push(MockEvent::MouseWheel { dx, dy, high_res });
        Ok(())
    }

    fn release_all(&mut self) -> Result<(), InjectorError> {
        self.push(MockEvent::ReleaseAll);
        Ok(())
    }

    fn read_led_state(&mut self) -> Option<(bool, bool, bool)> {
        *self.led_state.lock().unwrap_or_else(|e| e.into_inner())
    }
}
