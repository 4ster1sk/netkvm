//! Persistent trust store for pinned certificate fingerprints.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::fsutil::write_private_file;
use crate::identity::CertFingerprint;
use crate::CryptoError;

/// A single trusted peer entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustEntry {
    /// SHA-256 fingerprint of the peer certificate.
    pub fingerprint: CertFingerprint,
    /// Human-readable peer name.
    pub name: String,
}

/// A set of pinned peer certificates persisted as TOML.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustStore {
    #[serde(default)]
    peers: Vec<TrustEntry>,
}

impl TrustStore {
    /// Create an empty trust store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Load a trust store from `path`. A missing file yields an empty store.
    pub fn load(path: &Path) -> Result<Self, CryptoError> {
        match std::fs::read_to_string(path) {
            Ok(contents) => Ok(toml::from_str(&contents)?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(CryptoError::Io(e)),
        }
    }

    /// Atomically save the trust store to `path`. On Unix the file is created
    /// with mode 0600.
    pub fn save(&self, path: &Path) -> Result<(), CryptoError> {
        let contents = toml::to_string_pretty(self)?;
        write_private_file(path, contents.as_bytes())?;
        Ok(())
    }

    /// Add or update a trusted peer. Returns `true` if the peer was newly
    /// inserted, `false` if an existing entry was updated.
    pub fn add(&mut self, fingerprint: CertFingerprint, name: impl Into<String>) -> bool {
        let name = name.into();
        if let Some(entry) = self
            .peers
            .iter_mut()
            .find(|entry| entry.fingerprint == fingerprint)
        {
            entry.name = name;
            false
        } else {
            self.peers.push(TrustEntry { fingerprint, name });
            true
        }
    }

    /// Return `true` if `fingerprint` is trusted.
    pub fn verify(&self, fingerprint: &CertFingerprint) -> bool {
        self.peers
            .iter()
            .any(|entry| &entry.fingerprint == fingerprint)
    }

    /// Alias for [`TrustStore::verify`].
    pub fn contains(&self, fingerprint: &CertFingerprint) -> bool {
        self.verify(fingerprint)
    }

    /// Remove a trusted peer. Returns `true` if an entry was removed.
    pub fn remove(&mut self, fingerprint: &CertFingerprint) -> bool {
        let before = self.peers.len();
        self.peers.retain(|entry| &entry.fingerprint != fingerprint);
        self.peers.len() != before
    }

    /// List all trusted entries.
    pub fn list(&self) -> &[TrustEntry] {
        &self.peers
    }

    /// Number of trusted peers.
    pub fn len(&self) -> usize {
        self.peers.len()
    }

    /// Return `true` if no peers are trusted.
    pub fn is_empty(&self) -> bool {
        self.peers.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fp(byte: u8) -> CertFingerprint {
        CertFingerprint([byte; 32])
    }

    #[test]
    fn add_verify_remove_list() {
        let mut store = TrustStore::new();
        assert!(store.is_empty());
        assert!(store.add(fp(1), "laptop"));
        assert!(!store.add(fp(1), "laptop-renamed"));
        assert!(store.add(fp(2), "server"));
        assert!(store.verify(&fp(1)));
        assert!(store.contains(&fp(2)));
        assert!(!store.verify(&fp(3)));
        assert_eq!(store.len(), 2);
        assert_eq!(store.list()[0].name, "laptop-renamed");
        assert!(store.remove(&fp(1)));
        assert!(!store.remove(&fp(1)));
        assert!(!store.verify(&fp(1)));
        assert_eq!(store.list().len(), 1);
    }

    #[test]
    fn saves_and_loads_atomically_with_0600_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("truststore.toml");
        let mut store = TrustStore::new();
        store.add(fp(0xAB), "raspberry-pi");
        store.save(&path).unwrap();

        let loaded = TrustStore::load(&path).unwrap();
        assert_eq!(loaded, store);
        assert!(loaded.verify(&fp(0xAB)));

        let contents = std::fs::read_to_string(&path).unwrap();
        assert!(contents.contains("raspberry-pi"));
        assert!(contents.contains(&fp(0xAB).to_hex()));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }

        // No temporary files left behind.
        let entries: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["truststore.toml".to_string()]);
    }

    #[test]
    fn missing_file_is_empty_store() {
        let dir = tempfile::tempdir().unwrap();
        let store = TrustStore::load(&dir.path().join("missing.toml")).unwrap();
        assert!(store.is_empty());
    }
}
