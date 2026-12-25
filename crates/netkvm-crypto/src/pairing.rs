//! PIN-based pairing over a dedicated TLS 1.3 connection.
//!
//! The pairing handshake combines:
//!
//! * SPAKE2 over [`Ed25519Group`] keyed by the 6-digit PIN,
//! * TLS exporter keying material (`export_keying_material`) bound to both
//!   peers' certificate SHA-256 fingerprints, and
//! * mutually verified HMAC-SHA256 confirmation tags.
//!
//! Peer certificates are only added to the [`TrustStore`] after both sides
//! have proven knowledge of the PIN and the channel binding has been verified.

use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::Rng;
use sha2::Sha256;
use spake2::{Ed25519Group, Identity as SpakeIdentity, Password, Spake2};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_rustls::{client, server};

use crate::identity::{CertFingerprint, Identity};
use crate::trust::TrustStore;
use crate::CryptoError;

/// Number of decimal digits in a pairing PIN.
pub const PIN_LENGTH: usize = 6;
/// Largest possible PIN value (inclusive).
const PIN_MAX: u32 = 999_999;
/// Maximum length of a single pairing protocol frame.
const MAX_FRAME_LEN: usize = 256;

const EXPORTER_LABEL: &[u8] = b"netkvm pairing channel binding v1";
const CONFIRM_KEY_LABEL: &[u8] = b"netkvm pairing confirm key v1";
const CLIENT_ID_LABEL: &[u8] = b"netkvm-pairing-client:";
const SERVER_ID_LABEL: &[u8] = b"netkvm-pairing-server:";

/// Generate a fresh 6-digit pairing PIN using the operating system CSPRNG.
///
/// The returned string is always exactly [`PIN_LENGTH`] ASCII digits,
/// including leading zeros.
pub fn generate_pin() -> String {
    let value: u32 = OsRng.gen_range(0..=PIN_MAX);
    format!("{value:0width$}", width = PIN_LENGTH)
}

/// Transport abstraction required by the pairing handshake.
///
/// Implemented for `tokio-rustls` client, server and unified TLS streams.
pub trait PairingTransport: AsyncRead + AsyncWrite + Unpin {
    /// Derive keying material from the TLS 1.3 connection.
    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: Option<&[u8]>,
    ) -> Result<(), CryptoError>;

    /// SHA-256 fingerprint of the peer's leaf certificate.
    fn peer_fingerprint(&self) -> Result<CertFingerprint, CryptoError>;
}

fn peer_fingerprint_from_certificates(
    certificates: Option<&[rustls::pki_types::CertificateDer<'static>]>,
) -> Result<CertFingerprint, CryptoError> {
    let certificates = certificates
        .ok_or_else(|| CryptoError::Crypto("pairing peer did not present a certificate".into()))?;
    let leaf = certificates.first().ok_or_else(|| {
        CryptoError::Crypto("pairing peer presented an empty certificate chain".into())
    })?;
    Ok(CertFingerprint::from_der(leaf.as_ref()))
}

impl<T> PairingTransport for client::TlsStream<T>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: Option<&[u8]>,
    ) -> Result<(), CryptoError> {
        let (_, connection) = self.get_ref();
        connection.export_keying_material(output, label, context)?;
        Ok(())
    }

    fn peer_fingerprint(&self) -> Result<CertFingerprint, CryptoError> {
        let (_, connection) = self.get_ref();
        peer_fingerprint_from_certificates(connection.peer_certificates())
    }
}

impl<T> PairingTransport for server::TlsStream<T>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: Option<&[u8]>,
    ) -> Result<(), CryptoError> {
        let (_, connection) = self.get_ref();
        connection.export_keying_material(output, label, context)?;
        Ok(())
    }

    fn peer_fingerprint(&self) -> Result<CertFingerprint, CryptoError> {
        let (_, connection) = self.get_ref();
        peer_fingerprint_from_certificates(connection.peer_certificates())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Client,
    Server,
}

impl Role {
    fn own_tag_label(self) -> &'static [u8] {
        match self {
            Self::Client => b"client",
            Self::Server => b"server",
        }
    }

    fn peer_tag_label(self) -> &'static [u8] {
        match self {
            Self::Client => b"server",
            Self::Server => b"client",
        }
    }
}

/// Perform the client half of pairing over an established pairing TLS stream.
///
/// On success, the server certificate is added to `trust_store` under
/// `peer_name` and its fingerprint is returned. On any failure the trust store
/// is left untouched.
pub async fn pair_client<S>(
    stream: &mut S,
    pin: &str,
    local_identity: &Identity,
    trust_store: &mut TrustStore,
    peer_name: impl Into<String>,
) -> Result<CertFingerprint, CryptoError>
where
    S: PairingTransport,
{
    let peer_fingerprint = stream.peer_fingerprint()?;
    pair_with_fingerprints(
        stream,
        pin,
        local_identity.fingerprint(),
        peer_fingerprint,
        Role::Client,
        trust_store,
        peer_name.into(),
    )
    .await
}

/// Perform the server half of pairing over an established pairing TLS stream.
///
/// On success, the client certificate is added to `trust_store` under
/// `peer_name` and its fingerprint is returned. On any failure the trust store
/// is left untouched.
pub async fn pair_server<S>(
    stream: &mut S,
    pin: &str,
    local_identity: &Identity,
    trust_store: &mut TrustStore,
    peer_name: impl Into<String>,
) -> Result<CertFingerprint, CryptoError>
where
    S: PairingTransport,
{
    let peer_fingerprint = stream.peer_fingerprint()?;
    pair_with_fingerprints(
        stream,
        pin,
        local_identity.fingerprint(),
        peer_fingerprint,
        Role::Server,
        trust_store,
        peer_name.into(),
    )
    .await
}

async fn pair_with_fingerprints<S>(
    stream: &mut S,
    pin: &str,
    local_fingerprint: CertFingerprint,
    peer_fingerprint: CertFingerprint,
    role: Role,
    trust_store: &mut TrustStore,
    peer_name: String,
) -> Result<CertFingerprint, CryptoError>
where
    S: PairingTransport,
{
    let (client_fingerprint, server_fingerprint) = match role {
        Role::Client => (local_fingerprint, peer_fingerprint),
        Role::Server => (peer_fingerprint, local_fingerprint),
    };

    let mut client_identity_bytes = CLIENT_ID_LABEL.to_vec();
    client_identity_bytes.extend_from_slice(client_fingerprint.as_bytes());
    let mut server_identity_bytes = SERVER_ID_LABEL.to_vec();
    server_identity_bytes.extend_from_slice(server_fingerprint.as_bytes());
    let id_a = SpakeIdentity::new(&client_identity_bytes);
    let id_b = SpakeIdentity::new(&server_identity_bytes);
    let password = Password::new(pin.as_bytes());

    let (spake_state, outbound_message) = match role {
        Role::Client => Spake2::<Ed25519Group>::start_a(&password, &id_a, &id_b),
        Role::Server => Spake2::<Ed25519Group>::start_b(&password, &id_a, &id_b),
    };

    write_frame(stream, &outbound_message).await?;
    let inbound_message = read_frame(stream).await?;
    let spake_key = spake_state
        .finish(&inbound_message)
        .map_err(|e| CryptoError::Crypto(format!("SPAKE2 key exchange failed: {e}")))?;

    let mut context = Vec::with_capacity(64);
    context.extend_from_slice(client_fingerprint.as_bytes());
    context.extend_from_slice(server_fingerprint.as_bytes());
    let mut exporter = [0u8; 32];
    stream.export_keying_material(&mut exporter, EXPORTER_LABEL, Some(&context))?;

    let confirm_key = derive_confirm_key(
        &spake_key,
        &exporter,
        &client_fingerprint,
        &server_fingerprint,
    )?;

    let own_tag = compute_tag(
        &confirm_key,
        role.own_tag_label(),
        &exporter,
        &client_fingerprint,
        &server_fingerprint,
    )?;
    write_frame(stream, &own_tag).await?;

    let peer_tag = read_frame(stream).await?;
    let mut verifier = Hmac::<Sha256>::new_from_slice(&confirm_key)
        .map_err(|e| CryptoError::Crypto(format!("HMAC initialization failed: {e}")))?;
    update_tag_input(
        &mut verifier,
        role.peer_tag_label(),
        &exporter,
        &client_fingerprint,
        &server_fingerprint,
    );
    verifier
        .verify_slice(&peer_tag)
        .map_err(|_| CryptoError::Crypto("pairing confirmation tag verification failed".into()))?;

    // Only mutate the trust store after the peer has been fully authenticated.
    trust_store.add(peer_fingerprint, peer_name);
    Ok(peer_fingerprint)
}

fn derive_confirm_key(
    spake_key: &[u8],
    exporter: &[u8; 32],
    client_fingerprint: &CertFingerprint,
    server_fingerprint: &CertFingerprint,
) -> Result<[u8; 32], CryptoError> {
    let mut mac = Hmac::<Sha256>::new_from_slice(spake_key)
        .map_err(|e| CryptoError::Crypto(format!("HMAC initialization failed: {e}")))?;
    mac.update(CONFIRM_KEY_LABEL);
    mac.update(exporter);
    mac.update(client_fingerprint.as_bytes());
    mac.update(server_fingerprint.as_bytes());
    Ok(mac.finalize().into_bytes().into())
}

fn compute_tag(
    confirm_key: &[u8],
    role_label: &[u8],
    exporter: &[u8; 32],
    client_fingerprint: &CertFingerprint,
    server_fingerprint: &CertFingerprint,
) -> Result<[u8; 32], CryptoError> {
    let mut mac = Hmac::<Sha256>::new_from_slice(confirm_key)
        .map_err(|e| CryptoError::Crypto(format!("HMAC initialization failed: {e}")))?;
    update_tag_input(
        &mut mac,
        role_label,
        exporter,
        client_fingerprint,
        server_fingerprint,
    );
    Ok(mac.finalize().into_bytes().into())
}

fn update_tag_input(
    mac: &mut Hmac<Sha256>,
    role_label: &[u8],
    exporter: &[u8; 32],
    client_fingerprint: &CertFingerprint,
    server_fingerprint: &CertFingerprint,
) {
    mac.update(b"netkvm-pairing-tag-v1");
    mac.update(role_label);
    mac.update(exporter);
    mac.update(client_fingerprint.as_bytes());
    mac.update(server_fingerprint.as_bytes());
}

async fn write_frame<W>(writer: &mut W, data: &[u8]) -> Result<(), CryptoError>
where
    W: AsyncWrite + Unpin,
{
    if data.len() > MAX_FRAME_LEN {
        return Err(CryptoError::Crypto(format!(
            "pairing frame too large: {} bytes",
            data.len()
        )));
    }
    writer.write_all(&(data.len() as u32).to_be_bytes()).await?;
    writer.write_all(data).await?;
    writer.flush().await?;
    Ok(())
}

async fn read_frame<R>(reader: &mut R) -> Result<Vec<u8>, CryptoError>
where
    R: AsyncRead + Unpin,
{
    let mut len_bytes = [0u8; 4];
    reader.read_exact(&mut len_bytes).await?;
    let len = u32::from_be_bytes(len_bytes) as usize;
    if len > MAX_FRAME_LEN {
        return Err(CryptoError::Crypto(format!(
            "pairing frame too large: {len} bytes"
        )));
    }
    let mut data = vec![0u8; len];
    reader.read_exact(&mut data).await?;
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_is_six_ascii_digits() {
        let mut pins = std::collections::HashSet::new();
        for _ in 0..64 {
            let pin = generate_pin();
            assert_eq!(pin.len(), PIN_LENGTH);
            assert!(pin.bytes().all(|b| b.is_ascii_digit()));
            pins.insert(pin);
        }
        assert!(pins.len() > 1, "CSPRNG should not return a constant PIN");
    }
}
