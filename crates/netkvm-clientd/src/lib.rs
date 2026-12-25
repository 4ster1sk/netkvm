//! Cross-platform netkvm client daemon (Phase 2B).
//!
//! The daemon keeps a small, GUI-free footprint suitable for a 512 MB
//! Raspberry Pi: it uses a single-threaded Tokio runtime, Linux `/dev/uinput`
//! for injection and mTLS 1.3 for the host connection.

pub mod config;
pub mod injector;
pub mod server;
pub mod state;

/// Errors returned by client daemon operations.
#[derive(Debug, thiserror::Error)]
pub enum ClientdError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("cryptography error: {0}")]
    Crypto(#[from] netkvm_crypto::CryptoError),
    #[error("protocol error: {0}")]
    Protocol(#[from] netkvm_proto::packet::ProtocolError),
    #[error("injector error: {0}")]
    Injector(#[from] injector::InjectorError),
    #[error("pairing error: {0}")]
    Pairing(String),
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
}
