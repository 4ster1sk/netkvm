//! Cryptographic building blocks for netkvm: identities, trust store, TLS
//! configuration and SPAKE2 based pairing.

pub mod identity;
pub mod pairing;
pub mod tls;
pub mod trust;

mod fsutil;

use thiserror::Error;

/// Errors returned by netkvm-crypto operations.
#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("certificate generation error: {0}")]
    CertificateGeneration(#[from] rcgen::Error),
    #[error("TLS error: {0}")]
    Tls(#[from] rustls::Error),
    #[error("TOML serialization error: {0}")]
    TomlSerialize(#[from] toml::ser::Error),
    #[error("TOML deserialization error: {0}")]
    TomlDeserialize(#[from] toml::de::Error),
    #[error("invalid certificate fingerprint: {0}")]
    InvalidFingerprint(String),
    #[error("invalid PEM data: {0}")]
    InvalidPem(String),
    #[error("invalid private key: {0}")]
    InvalidPrivateKey(String),
    #[error("cryptographic operation failed: {0}")]
    Crypto(String),
}
