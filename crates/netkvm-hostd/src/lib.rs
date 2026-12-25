//! Linux host daemon implementation for netkvm (Phase 2A).

pub mod coalesce;
pub mod config;
pub mod hotkey;
pub mod input;
pub mod ipc_server;
pub mod network;

/// Errors returned by host daemon operations.
#[derive(Debug, thiserror::Error)]
pub enum HostdError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("configuration error: {0}")]
    Config(#[from] config::ConfigError),
    #[error("cryptography error: {0}")]
    Crypto(#[from] netkvm_crypto::CryptoError),
    #[error("IPC error: {0}")]
    Ipc(#[from] netkvm_ipc::IpcError),
    #[error("protocol error: {0}")]
    Protocol(#[from] netkvm_proto::packet::ProtocolError),
    #[error("pairing error: {0}")]
    Pairing(String),
}
