use std::sync::Arc;

use netkvm_crypto::identity::{CertFingerprint, Identity};
use netkvm_crypto::pairing::{generate_pin, pair_client, pair_server};
use netkvm_crypto::tls::{
    build_client_config, build_pairing_client_config, build_pairing_server_config,
    build_server_config,
};
use netkvm_crypto::trust::TrustStore;
use netkvm_crypto::CryptoError;
use rustls::pki_types::ServerName;
use rustls::{CipherSuite, ProtocolVersion};
use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const SERVER_NAME: &str = "netkvm.local";

async fn perform_pairing(
    server_identity: &Identity,
    client_identity: &Identity,
    client_pin: &str,
    server_pin: &str,
    client_trust: &mut TrustStore,
    server_trust: &mut TrustStore,
) -> (
    Result<CertFingerprint, CryptoError>,
    Result<CertFingerprint, CryptoError>,
) {
    let (server_cfg, _server_captured) = build_pairing_server_config(server_identity).unwrap();
    let (client_cfg, _client_captured) = build_pairing_client_config(client_identity).unwrap();
    let (client_io, server_io) = duplex(64 * 1024);
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
    let connector = TlsConnector::from(Arc::new(client_cfg));

    let server_fut = async {
        let mut stream = acceptor
            .accept(server_io)
            .await
            .expect("pairing server TLS handshake");
        pair_server(
            &mut stream,
            server_pin,
            server_identity,
            server_trust,
            "client",
        )
        .await
    };
    let client_fut = async {
        let mut stream = connector
            .connect(ServerName::try_from(SERVER_NAME).unwrap(), client_io)
            .await
            .expect("pairing client TLS handshake");
        pair_client(
            &mut stream,
            client_pin,
            client_identity,
            client_trust,
            "server",
        )
        .await
    };

    tokio::join!(client_fut, server_fut)
}

async fn mtls_attempt(
    server_cfg: rustls::ServerConfig,
    client_cfg: rustls::ClientConfig,
) -> (Result<(), std::io::Error>, Result<(), std::io::Error>) {
    let (client_io, server_io) = duplex(64 * 1024);
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
    let connector = TlsConnector::from(Arc::new(client_cfg));

    let server_fut = async move {
        let mut stream = acceptor.accept(server_io).await?;
        stream.write_all(b"ok").await?;
        stream.flush().await?;
        Ok(())
    };
    let client_fut = async move {
        let mut stream = connector
            .connect(ServerName::try_from(SERVER_NAME).unwrap(), client_io)
            .await?;
        stream.write_all(b"ok").await?;
        stream.flush().await?;
        Ok(())
    };

    tokio::join!(client_fut, server_fut)
}

#[tokio::test]
async fn pairing_success_pins_peers_and_mtls_negotiates_chacha20() {
    let server_identity = Identity::generate("server").unwrap();
    let client_identity = Identity::generate("client").unwrap();
    let pin = generate_pin();
    let mut client_trust = TrustStore::new();
    let mut server_trust = TrustStore::new();

    let (client_result, server_result) = perform_pairing(
        &server_identity,
        &client_identity,
        &pin,
        &pin,
        &mut client_trust,
        &mut server_trust,
    )
    .await;

    assert_eq!(client_result.unwrap(), server_identity.fingerprint());
    assert_eq!(server_result.unwrap(), client_identity.fingerprint());
    assert!(client_trust.verify(&server_identity.fingerprint()));
    assert!(server_trust.verify(&client_identity.fingerprint()));
    assert_eq!(client_trust.list().len(), 1);
    assert_eq!(server_trust.list().len(), 1);
    assert_eq!(client_trust.list()[0].name, "server");
    assert_eq!(server_trust.list()[0].name, "client");

    let server_cfg = build_server_config(&server_identity, &server_trust).unwrap();
    let client_cfg = build_client_config(&client_identity, &client_trust).unwrap();
    let (client_io, server_io) = duplex(64 * 1024);
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
    let connector = TlsConnector::from(Arc::new(client_cfg));

    let server_task = tokio::spawn(async move { acceptor.accept(server_io).await });
    let mut client_stream = connector
        .connect(ServerName::try_from(SERVER_NAME).unwrap(), client_io)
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

    client_stream.write_all(b"ping").await.unwrap();
    client_stream.flush().await.unwrap();
    let mut buf = [0u8; 4];
    server_stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ping");
}

#[tokio::test]
async fn wrong_pin_rejects_pairing_without_modifying_trust_stores() {
    let server_identity = Identity::generate("server").unwrap();
    let client_identity = Identity::generate("client").unwrap();
    let existing = CertFingerprint([0x42; 32]);

    let mut client_trust = TrustStore::new();
    client_trust.add(existing, "existing");
    let mut server_trust = TrustStore::new();
    server_trust.add(existing, "existing");
    let client_before = client_trust.clone();
    let server_before = server_trust.clone();

    let (client_result, server_result) = perform_pairing(
        &server_identity,
        &client_identity,
        "123456",
        "654321",
        &mut client_trust,
        &mut server_trust,
    )
    .await;

    assert!(client_result.is_err(), "wrong PIN must fail on client");
    assert!(server_result.is_err(), "wrong PIN must fail on server");
    assert_eq!(client_trust, client_before);
    assert_eq!(server_trust, server_before);
    assert!(!client_trust.verify(&server_identity.fingerprint()));
    assert!(!server_trust.verify(&client_identity.fingerprint()));
}

#[tokio::test]
async fn mtls_rejects_unpaired_and_revoked_peers() {
    let server_identity = Identity::generate("server").unwrap();
    let client_identity = Identity::generate("client").unwrap();

    // Unpaired client: server trusts nobody.
    let mut client_trust = TrustStore::new();
    client_trust.add(server_identity.fingerprint(), "server");
    let server_trust = TrustStore::new();
    let (_client_res, server_res) = mtls_attempt(
        build_server_config(&server_identity, &server_trust).unwrap(),
        build_client_config(&client_identity, &client_trust).unwrap(),
    )
    .await;
    assert!(server_res.is_err(), "server must reject unpaired client");

    // Unpaired server: client trusts nobody.
    let server_trust_with_client = {
        let mut store = TrustStore::new();
        store.add(client_identity.fingerprint(), "client");
        store
    };
    let (client_res, server_res) = mtls_attempt(
        build_server_config(&server_identity, &server_trust_with_client).unwrap(),
        build_client_config(&client_identity, &TrustStore::new()).unwrap(),
    )
    .await;
    assert!(client_res.is_err(), "client must reject unpaired server");
    assert!(
        server_res.is_err(),
        "server must not complete mTLS with a rejecting client"
    );

    // Establish a valid pairing first.
    let pin = generate_pin();
    let mut paired_client_trust = TrustStore::new();
    let mut paired_server_trust = TrustStore::new();
    let (client_result, server_result) = perform_pairing(
        &server_identity,
        &client_identity,
        &pin,
        &pin,
        &mut paired_client_trust,
        &mut paired_server_trust,
    )
    .await;
    assert!(client_result.is_ok());
    assert!(server_result.is_ok());

    // Revoked client certificate: server no longer trusts the client.
    let mut revoked_server_trust = paired_server_trust.clone();
    assert!(revoked_server_trust.remove(&client_identity.fingerprint()));
    let (_client_res, server_res) = mtls_attempt(
        build_server_config(&server_identity, &revoked_server_trust).unwrap(),
        build_client_config(&client_identity, &paired_client_trust).unwrap(),
    )
    .await;
    assert!(server_res.is_err(), "revoked client must be rejected");

    // Revoked server certificate: client no longer trusts the server.
    let mut revoked_client_trust = paired_client_trust.clone();
    assert!(revoked_client_trust.remove(&server_identity.fingerprint()));
    let (client_res, server_res) = mtls_attempt(
        build_server_config(&server_identity, &paired_server_trust).unwrap(),
        build_client_config(&client_identity, &revoked_client_trust).unwrap(),
    )
    .await;
    assert!(client_res.is_err(), "revoked server must be rejected");
    assert!(server_res.is_err());
}
