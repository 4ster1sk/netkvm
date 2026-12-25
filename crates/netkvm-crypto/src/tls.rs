//! TLS 1.3 configuration with ChaCha20-Poly1305 preferred, certificate
//! pinning verifiers for normal mTLS and permissive-but-capturing verifiers
//! for first-time pairing.

use std::sync::{Arc, Mutex};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CipherSuite, DigitallySignedStruct, DistinguishedName, Error as TlsError, SignatureScheme,
};

use crate::identity::{CertFingerprint, Identity};
use crate::trust::TrustStore;
use crate::CryptoError;

/// Build the process-wide rustls [`CryptoProvider`] backed by *ring*.
///
/// Only TLS 1.3 cipher suites are kept, and
/// `TLS13_CHACHA20_POLY1305_SHA256` is placed first for software-only ARMv7 /
/// ARM64 devices such as Raspberry Pi.
#[allow(deprecated)]
pub fn crypto_provider() -> Arc<CryptoProvider> {
    let mut provider = rustls::crypto::ring::default_provider();
    let mut suites: Vec<_> = provider
        .cipher_suites
        .into_iter()
        .filter(|suite| suite.tls13().is_some())
        .collect();
    suites.sort_by_key(|suite| {
        if suite.suite() == CipherSuite::TLS13_CHACHA20_POLY1305_SHA256 {
            0u8
        } else {
            1u8
        }
    });
    provider.cipher_suites = suites;
    Arc::new(provider)
}

fn verify_tls12_signature_with_provider(
    provider: &CryptoProvider,
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
) -> Result<HandshakeSignatureValid, TlsError> {
    rustls::crypto::verify_tls12_signature(
        message,
        cert,
        dss,
        &provider.signature_verification_algorithms,
    )
}

fn verify_tls13_signature_with_provider(
    provider: &CryptoProvider,
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
) -> Result<HandshakeSignatureValid, TlsError> {
    rustls::crypto::verify_tls13_signature(
        message,
        cert,
        dss,
        &provider.signature_verification_algorithms,
    )
}

fn supported_verify_schemes_with_provider(provider: &CryptoProvider) -> Vec<SignatureScheme> {
    provider
        .signature_verification_algorithms
        .supported_schemes()
}

/// Server certificate verifier that accepts only certificates whose SHA-256
/// fingerprint is present in the supplied [`TrustStore`].
#[derive(Debug, Clone)]
pub struct PinnedServerCertVerifier {
    trust_store: TrustStore,
    provider: Arc<CryptoProvider>,
}

impl PinnedServerCertVerifier {
    /// Create a pinned server verifier.
    pub fn new(trust_store: TrustStore, provider: Arc<CryptoProvider>) -> Self {
        Self {
            trust_store,
            provider,
        }
    }

    /// Create a pinned server verifier using the netkvm crypto provider.
    pub fn with_default_provider(trust_store: TrustStore) -> Self {
        Self::new(trust_store, crypto_provider())
    }
}

impl ServerCertVerifier for PinnedServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let fingerprint = CertFingerprint::from_der(end_entity.as_ref());
        if self.trust_store.verify(&fingerprint) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(TlsError::General(format!(
                "server certificate fingerprint {fingerprint} is not trusted"
            )))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature_with_provider(&self.provider, message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature_with_provider(&self.provider, message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        supported_verify_schemes_with_provider(&self.provider)
    }
}

/// Client certificate verifier that accepts only certificates whose SHA-256
/// fingerprint is present in the supplied [`TrustStore`].
#[derive(Debug, Clone)]
pub struct PinnedClientCertVerifier {
    trust_store: TrustStore,
    provider: Arc<CryptoProvider>,
}

impl PinnedClientCertVerifier {
    /// Create a pinned client verifier.
    pub fn new(trust_store: TrustStore, provider: Arc<CryptoProvider>) -> Self {
        Self {
            trust_store,
            provider,
        }
    }

    /// Create a pinned client verifier using the netkvm crypto provider.
    pub fn with_default_provider(trust_store: TrustStore) -> Self {
        Self::new(trust_store, crypto_provider())
    }
}

impl ClientCertVerifier for PinnedClientCertVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        let fingerprint = CertFingerprint::from_der(end_entity.as_ref());
        if self.trust_store.verify(&fingerprint) {
            Ok(ClientCertVerified::assertion())
        } else {
            Err(TlsError::General(format!(
                "client certificate fingerprint {fingerprint} is not trusted"
            )))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature_with_provider(&self.provider, message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature_with_provider(&self.provider, message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        supported_verify_schemes_with_provider(&self.provider)
    }
}

/// Slot where pairing-mode verifiers record the raw DER certificate sent by
/// the peer during the TLS handshake. The raw bytes are required for channel
/// binding after the handshake.
#[derive(Debug, Clone, Default)]
pub struct CapturedCert {
    inner: Arc<Mutex<Option<Vec<u8>>>>,
}

impl CapturedCert {
    /// Create an empty capture slot.
    pub fn new() -> Self {
        Self::default()
    }

    fn set(&self, der: &[u8]) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some(der.to_vec());
    }

    /// Return the captured raw DER certificate, if any.
    pub fn get(&self) -> Option<Vec<u8>> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Return the fingerprint of the captured certificate, if any.
    pub fn fingerprint(&self) -> Option<CertFingerprint> {
        self.get().as_deref().map(CertFingerprint::from_der)
    }
}

/// Pairing-mode server verifier: bypasses certificate-chain validation on the
/// first connection but always records the raw peer certificate for later
/// channel binding.
#[derive(Debug, Clone)]
pub struct PairingServerCertVerifier {
    provider: Arc<CryptoProvider>,
    captured: CapturedCert,
}

impl PairingServerCertVerifier {
    /// Create a pairing server verifier.
    pub fn new(provider: Arc<CryptoProvider>, captured: CapturedCert) -> Self {
        Self { provider, captured }
    }

    /// Return the capture slot used by this verifier.
    pub fn captured(&self) -> &CapturedCert {
        &self.captured
    }
}

impl ServerCertVerifier for PairingServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        if end_entity.is_empty() {
            return Err(TlsError::General(
                "pairing peer sent an empty certificate".into(),
            ));
        }
        self.captured.set(end_entity.as_ref());
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature_with_provider(&self.provider, message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature_with_provider(&self.provider, message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        supported_verify_schemes_with_provider(&self.provider)
    }
}

/// Pairing-mode client verifier: bypasses certificate-chain validation on the
/// first connection but always records the raw peer certificate for later
/// channel binding.
#[derive(Debug, Clone)]
pub struct PairingClientCertVerifier {
    provider: Arc<CryptoProvider>,
    captured: CapturedCert,
}

impl PairingClientCertVerifier {
    /// Create a pairing client verifier.
    pub fn new(provider: Arc<CryptoProvider>, captured: CapturedCert) -> Self {
        Self { provider, captured }
    }

    /// Return the capture slot used by this verifier.
    pub fn captured(&self) -> &CapturedCert {
        &self.captured
    }
}

impl ClientCertVerifier for PairingClientCertVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        if end_entity.is_empty() {
            return Err(TlsError::General(
                "pairing peer sent an empty certificate".into(),
            ));
        }
        self.captured.set(end_entity.as_ref());
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature_with_provider(&self.provider, message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature_with_provider(&self.provider, message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        supported_verify_schemes_with_provider(&self.provider)
    }
}

fn cert_chain(identity: &Identity) -> Vec<CertificateDer<'static>> {
    vec![CertificateDer::from(identity.cert_der().to_vec())]
}

fn private_key(identity: &Identity) -> PrivateKeyDer<'static> {
    PrivatePkcs8KeyDer::from(identity.key_der().to_vec()).into()
}

/// Build a TLS 1.3-only, mutually authenticated server configuration with
/// strict certificate fingerprint pinning against `trust_store`.
pub fn build_server_config(
    identity: &Identity,
    trust_store: &TrustStore,
) -> Result<rustls::ServerConfig, CryptoError> {
    let provider = crypto_provider();
    let verifier = Arc::new(PinnedClientCertVerifier::new(
        trust_store.clone(),
        provider.clone(),
    ));
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(cert_chain(identity), private_key(identity))?;
    Ok(config)
}

/// Build a TLS 1.3-only, mutually authenticated client configuration with
/// strict certificate fingerprint pinning against `trust_store`.
pub fn build_client_config(
    identity: &Identity,
    trust_store: &TrustStore,
) -> Result<rustls::ClientConfig, CryptoError> {
    let provider = crypto_provider();
    let verifier = Arc::new(PinnedServerCertVerifier::new(
        trust_store.clone(),
        provider.clone(),
    ));
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(cert_chain(identity), private_key(identity))?;
    Ok(config)
}

/// Build a pairing-only TLS 1.3 server configuration. Certificate-chain
/// validation is bypassed, but the raw client certificate is always captured.
pub fn build_pairing_server_config(
    identity: &Identity,
) -> Result<(rustls::ServerConfig, CapturedCert), CryptoError> {
    let provider = crypto_provider();
    let captured = CapturedCert::new();
    let verifier = Arc::new(PairingClientCertVerifier::new(
        provider.clone(),
        captured.clone(),
    ));
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(cert_chain(identity), private_key(identity))?;
    Ok((config, captured))
}

/// Build a pairing-only TLS 1.3 client configuration. Certificate-chain
/// validation is bypassed, but the raw server certificate is always captured.
pub fn build_pairing_client_config(
    identity: &Identity,
) -> Result<(rustls::ClientConfig, CapturedCert), CryptoError> {
    let provider = crypto_provider();
    let captured = CapturedCert::new();
    let verifier = Arc::new(PairingServerCertVerifier::new(
        provider.clone(),
        captured.clone(),
    ));
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(cert_chain(identity), private_key(identity))?;
    Ok((config, captured))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::ProtocolVersion;
    use tokio::io::duplex;
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    #[test]
    fn provider_prefers_chacha20_and_only_tls13() {
        let provider = crypto_provider();
        assert!(!provider.cipher_suites.is_empty());
        assert!(provider
            .cipher_suites
            .iter()
            .all(|suite| suite.tls13().is_some()));
        assert_eq!(
            provider.cipher_suites[0].suite(),
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
        );
    }

    #[tokio::test]
    async fn mtls_rejects_unpaired_server_and_negotiates_chacha20() {
        let server_identity = Identity::generate("server").unwrap();
        let client_identity = Identity::generate("client").unwrap();

        // Unpaired client: empty trust store must reject the server cert.
        let empty = TrustStore::new();
        let server_cfg = build_server_config(&server_identity, &empty).unwrap();
        let client_cfg = build_client_config(&client_identity, &TrustStore::new()).unwrap();
        let (client_io, server_io) = duplex(64 * 1024);
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
        let connector = TlsConnector::from(Arc::new(client_cfg));
        let server_task = tokio::spawn(async move { acceptor.accept(server_io).await });
        let client_result = connector
            .connect(ServerName::try_from("netkvm.local").unwrap(), client_io)
            .await;
        assert!(client_result.is_err(), "unpaired server must be rejected");
        let server_result = server_task.await.unwrap();
        assert!(server_result.is_err(), "server handshake must fail too");

        // Unpaired server: client is trusted by itself but server does not
        // trust the client cert.
        let mut client_trust = TrustStore::new();
        client_trust.add(server_identity.fingerprint(), "server");
        let server_cfg = build_server_config(&server_identity, &TrustStore::new()).unwrap();
        let client_cfg = build_client_config(&client_identity, &client_trust).unwrap();
        let (client_io, server_io) = duplex(64 * 1024);
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
        let connector = TlsConnector::from(Arc::new(client_cfg));
        let server_task = tokio::spawn(async move { acceptor.accept(server_io).await });
        let client_result = connector
            .connect(ServerName::try_from("netkvm.local").unwrap(), client_io)
            .await;
        // The client may finish its side of TLS 1.3 before the server verifies
        // the client certificate, but the server must reject it.
        if let Ok(mut stream) = client_result {
            let _ = tokio::io::AsyncWriteExt::write_all(&mut stream, b"x").await;
        }
        let server_result = server_task.await.unwrap();
        assert!(server_result.is_err(), "unpaired client must be rejected");

        // Paired: both trust each other, TLS 1.3 + ChaCha20-Poly1305.
        let mut server_trust = TrustStore::new();
        server_trust.add(client_identity.fingerprint(), "client");
        let mut client_trust = TrustStore::new();
        client_trust.add(server_identity.fingerprint(), "server");
        let server_cfg = build_server_config(&server_identity, &server_trust).unwrap();
        let client_cfg = build_client_config(&client_identity, &client_trust).unwrap();
        let (client_io, server_io) = duplex(64 * 1024);
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
        let connector = TlsConnector::from(Arc::new(client_cfg));
        let server_task = tokio::spawn(async move { acceptor.accept(server_io).await });
        let mut client_stream = connector
            .connect(ServerName::try_from("netkvm.local").unwrap(), client_io)
            .await
            .unwrap();
        let mut server_stream = server_task.await.unwrap().unwrap();

        let (_, client_conn) = client_stream.get_ref();
        let (_, server_conn) = server_stream.get_ref();
        assert_eq!(
            client_conn.protocol_version(),
            Some(ProtocolVersion::TLSv1_3)
        );
        assert_eq!(
            server_conn.protocol_version(),
            Some(ProtocolVersion::TLSv1_3)
        );
        assert_eq!(
            client_conn.negotiated_cipher_suite().map(|s| s.suite()),
            Some(CipherSuite::TLS13_CHACHA20_POLY1305_SHA256)
        );
        assert_eq!(
            server_conn.negotiated_cipher_suite().map(|s| s.suite()),
            Some(CipherSuite::TLS13_CHACHA20_POLY1305_SHA256)
        );

        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        client_stream.write_all(b"ping").await.unwrap();
        client_stream.flush().await.unwrap();
        let mut buf = [0u8; 4];
        server_stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
    }

    #[tokio::test]
    async fn pairing_config_bypasses_chain_but_captures_certificate() {
        let server_identity = Identity::generate("server").unwrap();
        let client_identity = Identity::generate("client").unwrap();
        let (server_cfg, server_captured) = build_pairing_server_config(&server_identity).unwrap();
        let (client_cfg, client_captured) = build_pairing_client_config(&client_identity).unwrap();
        let (client_io, server_io) = duplex(64 * 1024);
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
        let connector = TlsConnector::from(Arc::new(client_cfg));
        let server_task = tokio::spawn(async move { acceptor.accept(server_io).await });
        let client_stream = connector
            .connect(ServerName::try_from("netkvm.local").unwrap(), client_io)
            .await
            .unwrap();
        let server_stream = server_task.await.unwrap().unwrap();

        assert_eq!(
            client_captured.fingerprint(),
            Some(server_identity.fingerprint())
        );
        assert_eq!(
            server_captured.fingerprint(),
            Some(client_identity.fingerprint())
        );
        let (_, client_conn) = client_stream.get_ref();
        assert_eq!(
            client_conn.negotiated_cipher_suite().map(|s| s.suite()),
            Some(CipherSuite::TLS13_CHACHA20_POLY1305_SHA256)
        );
        drop(server_stream);
    }
}
