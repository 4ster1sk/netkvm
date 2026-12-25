//! Ed25519 self-signed X.509 identity and certificate fingerprints.

use std::fmt;
use std::path::Path;
use std::str::FromStr;

use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, PKCS_ED25519,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

use crate::fsutil::write_private_file;
use crate::CryptoError;

/// SHA-256 fingerprint of a DER-encoded X.509 certificate.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CertFingerprint(pub [u8; 32]);

impl CertFingerprint {
    /// Compute the SHA-256 fingerprint of a DER-encoded certificate.
    pub fn from_der(cert_der: &[u8]) -> Self {
        let digest = Sha256::digest(cert_der);
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&digest);
        Self(bytes)
    }

    /// Raw 32-byte fingerprint.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Lower-case hexadecimal representation (64 characters).
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
}

impl From<[u8; 32]> for CertFingerprint {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl fmt::Display for CertFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for CertFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("CertFingerprint")
            .field(&self.to_hex())
            .finish()
    }
}

impl FromStr for CertFingerprint {
    type Err = CryptoError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        if trimmed.len() != 64 {
            return Err(CryptoError::InvalidFingerprint(format!(
                "expected 64 hex characters, got {}",
                trimmed.len()
            )));
        }
        let decoded = hex::decode(trimmed).map_err(|e| {
            CryptoError::InvalidFingerprint(format!("invalid hexadecimal fingerprint: {e}"))
        })?;
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&decoded);
        Ok(Self(bytes))
    }
}

impl Serialize for CertFingerprint {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for CertFingerprint {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        value.parse().map_err(serde::de::Error::custom)
    }
}

/// Ed25519 self-signed certificate and its private key.
#[derive(Clone)]
pub struct Identity {
    cert_der: Vec<u8>,
    key_der: Vec<u8>,
    cert_pem: String,
    key_pem: String,
    fingerprint: CertFingerprint,
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("fingerprint", &self.fingerprint)
            .finish_non_exhaustive()
    }
}

impl Identity {
    /// Generate a fresh Ed25519 self-signed X.509 identity.
    pub fn generate(common_name: &str) -> Result<Self, CryptoError> {
        let key_pair = KeyPair::generate_for(&PKCS_ED25519)?;

        let mut params =
            CertificateParams::new(vec!["netkvm.local".to_string(), "localhost".to_string()])?;
        let mut dn = DistinguishedName::new();
        let cn = if common_name.trim().is_empty() {
            "netkvm"
        } else {
            common_name
        };
        dn.push(DnType::CommonName, cn);
        params.distinguished_name = dn;
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];

        let cert = params.self_signed(&key_pair)?;
        let cert_der = cert.der().to_vec();
        let cert_pem = cert.pem();
        let key_der = key_pair.serialize_der();
        let key_pem = key_pair.serialize_pem();
        let fingerprint = CertFingerprint::from_der(&cert_der);

        Ok(Self {
            cert_der,
            key_der,
            cert_pem,
            key_pem,
            fingerprint,
        })
    }

    /// Construct an identity from DER-encoded certificate and PKCS#8 key.
    pub fn from_der(cert_der: Vec<u8>, key_der: Vec<u8>) -> Self {
        let fingerprint = CertFingerprint::from_der(&cert_der);
        let cert_pem = pem::encode(&pem::Pem::new("CERTIFICATE", cert_der.clone()));
        let key_pem = pem::encode(&pem::Pem::new("PRIVATE KEY", key_der.clone()));
        Self {
            cert_der,
            key_der,
            cert_pem,
            key_pem,
            fingerprint,
        }
    }

    /// DER-encoded X.509 certificate.
    pub fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    /// DER-encoded PKCS#8 private key.
    pub fn key_der(&self) -> &[u8] {
        &self.key_der
    }

    /// PEM-encoded X.509 certificate.
    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }

    /// PEM-encoded PKCS#8 private key.
    pub fn key_pem(&self) -> &str {
        &self.key_pem
    }

    /// SHA-256 fingerprint of the certificate.
    pub fn fingerprint(&self) -> CertFingerprint {
        self.fingerprint
    }

    /// Save the certificate and private key as PEM files. On Unix both files
    /// are written with mode 0600 using atomic rename.
    pub fn save_to_files(&self, cert_path: &Path, key_path: &Path) -> Result<(), CryptoError> {
        write_private_file(cert_path, self.cert_pem.as_bytes())?;
        write_private_file(key_path, self.key_pem.as_bytes())?;
        Ok(())
    }

    /// Load an identity from PEM certificate and private key files.
    pub fn load_from_files(cert_path: &Path, key_path: &Path) -> Result<Self, CryptoError> {
        let cert_pem = std::fs::read_to_string(cert_path)?;
        let key_pem = std::fs::read_to_string(key_path)?;

        let cert = pem::parse(cert_pem.as_bytes())
            .map_err(|e| CryptoError::InvalidPem(format!("certificate: {e}")))?;
        if cert.tag() != "CERTIFICATE" {
            return Err(CryptoError::InvalidPem(format!(
                "unexpected certificate PEM tag: {}",
                cert.tag()
            )));
        }
        let key = pem::parse(key_pem.as_bytes())
            .map_err(|e| CryptoError::InvalidPem(format!("private key: {e}")))?;
        if key.tag() != "PRIVATE KEY" {
            return Err(CryptoError::InvalidPrivateKey(format!(
                "unexpected private key PEM tag: {}",
                key.tag()
            )));
        }

        Ok(Self::from_der(
            cert.contents().to_vec(),
            key.contents().to_vec(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_ed25519_identity_and_fingerprint() {
        let a = Identity::generate("client-a").unwrap();
        let b = Identity::generate("server-b").unwrap();
        assert_ne!(a.fingerprint(), b.fingerprint());
        assert_eq!(a.fingerprint().to_hex().len(), 64);
        assert_eq!(a.cert_pem(), a.cert_pem());
        assert!(a.cert_pem().contains("BEGIN CERTIFICATE"));
        assert!(a.key_pem().contains("BEGIN PRIVATE KEY"));

        let parsed: CertFingerprint = a.fingerprint().to_string().parse().unwrap();
        assert_eq!(parsed, a.fingerprint());
        let upper = a.fingerprint().to_hex().to_uppercase();
        assert_eq!(upper.parse::<CertFingerprint>().unwrap(), a.fingerprint());
    }

    #[test]
    fn rejects_invalid_fingerprints() {
        assert!("".parse::<CertFingerprint>().is_err());
        assert!("zz".repeat(32).parse::<CertFingerprint>().is_err());
        assert!("00".repeat(31).parse::<CertFingerprint>().is_err());
        assert!("00".repeat(33).parse::<CertFingerprint>().is_err());
    }

    #[test]
    fn saves_and_loads_identity_with_0600_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        let identity = Identity::generate("netkvm-test").unwrap();
        identity.save_to_files(&cert_path, &key_path).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&cert_path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }

        let loaded = Identity::load_from_files(&cert_path, &key_path).unwrap();
        assert_eq!(loaded.fingerprint(), identity.fingerprint());
        assert_eq!(loaded.cert_der(), identity.cert_der());
        assert_eq!(loaded.key_der(), identity.key_der());
    }
}
