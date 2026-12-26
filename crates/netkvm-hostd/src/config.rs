//! Persistent host daemon configuration (`config.toml`).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use netkvm_ipc::{ClientStatus, HotkeyBinding, ModifierRemap, TargetId};

/// Name of the configuration file inside the config directory.
pub const CONFIG_FILE: &str = "config.toml";
/// PEM certificate file for the host identity.
pub const IDENTITY_CERT_FILE: &str = "cert.pem";
/// PEM private key file for the host identity.
pub const IDENTITY_KEY_FILE: &str = "key.pem";
/// Trust store file inside the config directory.
pub const TRUST_STORE_FILE: &str = "truststore.toml";

/// Default mouse sensitivity multiplier.
pub const DEFAULT_MOUSE_SENSITIVITY: f32 = 1.0;
/// Default mouse coalescing window in milliseconds.
pub const DEFAULT_MOUSE_COALESCE_MS: u8 = 2;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn default_local_hotkey() -> HotkeyBinding {
    HotkeyBinding::default_local()
}

fn default_mouse_sensitivity() -> f32 {
    DEFAULT_MOUSE_SENSITIVITY
}

fn default_mouse_coalesce_ms() -> u8 {
    DEFAULT_MOUSE_COALESCE_MS
}

fn default_platform() -> String {
    "unknown".to_string()
}

/// Configuration for one paired client.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClientConfig {
    pub id: String,
    #[serde(default)]
    pub name: String,
    pub addr: String,
    #[serde(default)]
    pub platform: String,
    #[serde(default)]
    pub fingerprint: String,
    #[serde(default)]
    pub hotkey: Option<HotkeyBinding>,
    #[serde(default = "default_mouse_sensitivity")]
    pub mouse_sensitivity: f32,
    #[serde(default = "default_mouse_coalesce_ms")]
    pub mouse_coalesce_ms: u8,
    #[serde(default)]
    pub modifier_remap: ModifierRemap,
}

impl ClientConfig {
    /// Create a client configuration with default mouse settings.
    pub fn new(id: impl Into<String>, name: impl Into<String>, addr: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            addr: addr.into(),
            platform: default_platform(),
            fingerprint: String::new(),
            hotkey: None,
            mouse_sensitivity: default_mouse_sensitivity(),
            mouse_coalesce_ms: default_mouse_coalesce_ms(),
            modifier_remap: ModifierRemap::default(),
        }
    }

    /// Convert to the IPC status representation.
    pub fn to_status(
        &self,
        connected: bool,
        rtt_ms: u32,
        last_error: Option<String>,
    ) -> ClientStatus {
        ClientStatus {
            id: self.id.clone(),
            name: self.name.clone(),
            addr: self.addr.clone(),
            platform: self.platform.clone(),
            fingerprint: self.fingerprint.clone(),
            connected,
            rtt_ms,
            last_error,
            hotkey: self.hotkey.clone(),
            mouse_sensitivity: self.mouse_sensitivity,
            mouse_coalesce_ms: self.mouse_coalesce_ms,
            modifier_remap: self.modifier_remap.clone(),
        }
    }
}

/// Top-level host daemon configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HostConfig {
    #[serde(default = "default_local_hotkey")]
    pub local_hotkey: HotkeyBinding,
    /// Empty means all physical keyboards and mice.
    #[serde(default)]
    pub captured_devices: Vec<String>,
    #[serde(default)]
    pub clients: Vec<ClientConfig>,
}

impl Default for HostConfig {
    fn default() -> Self {
        Self {
            local_hotkey: default_local_hotkey(),
            captured_devices: Vec::new(),
            clients: Vec::new(),
        }
    }
}

impl HostConfig {
    /// Load configuration from `path`. A missing file yields defaults.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        match fs::read_to_string(path) {
            Ok(contents) => Ok(toml::from_str(&contents)?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(ConfigError::Io(e)),
        }
    }

    /// Atomically save configuration to `path`.
    pub fn save(&self, path: &Path) -> Result<(), ConfigError> {
        let contents = toml::to_string_pretty(self)?;
        atomic_write(path, contents.as_bytes())?;
        Ok(())
    }

    /// Find a client by ID.
    pub fn find_client(&self, id: &str) -> Option<&ClientConfig> {
        self.clients.iter().find(|c| c.id == id)
    }

    /// Find a mutable client by ID.
    pub fn find_client_mut(&mut self, id: &str) -> Option<&mut ClientConfig> {
        self.clients.iter_mut().find(|c| c.id == id)
    }

    /// Insert a client or replace an existing entry with the same ID.
    pub fn upsert_client(&mut self, client: ClientConfig) {
        if let Some(existing) = self.find_client_mut(&client.id) {
            *existing = client;
        } else {
            self.clients.push(client);
        }
    }

    /// Remove a client by ID. Returns `true` if one was removed.
    pub fn remove_client(&mut self, id: &str) -> bool {
        let before = self.clients.len();
        self.clients.retain(|c| c.id != id);
        self.clients.len() != before
    }

    /// The configured client hotkey rules, excluding entries without hotkeys.
    pub fn client_hotkey_rules(&self) -> Vec<(HotkeyBinding, TargetId)> {
        self.clients
            .iter()
            .filter_map(|c| {
                c.hotkey
                    .clone()
                    .map(|binding| (binding, TargetId::Client(c.id.clone())))
            })
            .collect()
    }
}

/// Errors returned by configuration operations.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("TOML serialization error: {0}")]
    Serialize(#[from] toml::ser::Error),
    #[error("TOML deserialization error: {0}")]
    Deserialize(#[from] toml::de::Error),
}

/// Resolve the config directory from the CLI flag, environment, or defaults.
pub fn resolve_config_dir(explicit: Option<PathBuf>) -> PathBuf {
    if let Some(dir) = explicit {
        return dir;
    }
    if let Some(dir) = std::env::var_os("NETKVM_CONFIG_DIR") {
        if !dir.is_empty() {
            return PathBuf::from(dir);
        }
    }
    if let Some(dir) = std::env::var_os("XDG_CONFIG_HOME") {
        if !dir.is_empty() {
            return PathBuf::from(dir).join("netkvm");
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        if !home.is_empty() {
            return PathBuf::from(home).join(".config").join("netkvm");
        }
    }
    PathBuf::from("/etc/netkvm")
}

fn atomic_write(path: &Path, contents: &[u8]) -> Result<(), std::io::Error> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "config.toml".to_string());
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temp_path = parent.join(format!(
        ".{file_name}.tmp.{}.{}",
        std::process::id(),
        counter
    ));

    let result = (|| -> Result<(), std::io::Error> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temp_path)?;
        file.write_all(contents)?;
        file.sync_all()?;
        drop(file);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&temp_path, fs::Permissions::from_mode(0o600))?;
        }
        fs::rename(&temp_path, path)?;
        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use netkvm_ipc::ModifierMapping;
    use netkvm_proto::keymap::{HID_LEFT_CTRL, HID_LEFT_GUI};

    #[test]
    fn missing_config_file_is_default() {
        let dir = tempfile::tempdir().unwrap();
        let config = HostConfig::load(&dir.path().join(CONFIG_FILE)).unwrap();
        assert_eq!(config, HostConfig::default());
        assert_eq!(config.local_hotkey, HotkeyBinding::default_local());
        assert_eq!(config.local_hotkey.to_string(), "RightCtrl+F1");
        assert_eq!(config.local_hotkey, HotkeyBinding::new(vec![0xE4], 0x3A));
        assert!(config.captured_devices.is_empty());
        assert!(config.clients.is_empty());
    }

    #[test]
    fn save_and_load_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(CONFIG_FILE);
        let mut config = HostConfig {
            captured_devices: vec!["/dev/input/event3".into()],
            ..HostConfig::default()
        };
        let mut client = ClientConfig::new("client-1", "Laptop", "192.168.1.20:47654");
        client.platform = "linux".into();
        client.fingerprint = "cd".repeat(32);
        client.hotkey = Some(HotkeyBinding::new(vec![0xE4], 0x3B));
        client.mouse_sensitivity = 1.75;
        client.mouse_coalesce_ms = 4;
        client.modifier_remap = ModifierRemap {
            mappings: vec![ModifierMapping {
                from: HID_LEFT_CTRL,
                to: HID_LEFT_GUI,
            }],
        };
        config.clients.push(client.clone());

        config.save(&path).unwrap();
        let loaded = HostConfig::load(&path).unwrap();
        assert_eq!(loaded, config);
        assert_eq!(loaded.find_client("client-1"), Some(&client));
        assert_eq!(loaded.client_hotkey_rules().len(), 1);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }

        // Atomic save leaves no temporary files behind.
        let entries: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec![CONFIG_FILE.to_string()]);
    }

    #[test]
    fn upsert_and_remove_clients() {
        let mut config = HostConfig::default();
        config.upsert_client(ClientConfig::new("a", "A", "1.2.3.4:1"));
        config.upsert_client(ClientConfig::new("b", "B", "1.2.3.5:1"));
        let mut updated = ClientConfig::new("a", "A2", "1.2.3.4:1");
        updated.mouse_sensitivity = 2.0;
        config.upsert_client(updated);
        assert_eq!(config.clients.len(), 2);
        assert_eq!(config.find_client("a").unwrap().name, "A2");
        assert!(config.remove_client("a"));
        assert!(!config.remove_client("a"));
        assert_eq!(config.clients.len(), 1);
    }

    #[test]
    fn config_dir_resolution_prefers_explicit_argument() {
        let explicit = PathBuf::from("/tmp/netkvm-explicit");
        assert_eq!(resolve_config_dir(Some(explicit.clone())), explicit);
    }
}
