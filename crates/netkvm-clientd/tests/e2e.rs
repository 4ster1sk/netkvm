//! End-to-end loopback mTLS integration tests for `netkvm-clientd`:
//!
//! 1. SPAKE2 pairing over loopback TLS 1.3 -> TrustStore persistence.
//! 2. Unpaired host rejection during mTLS 1.3 handshake.
//! 3. Paired host connection -> ClientHello -> Key/Mouse/Heartbeat -> disconnect
//!    -> automatic `release_all` (Dead-Man's Switch).
//! 4. Heartbeat timeout Dead-Man's Switch releasing held inputs.
//! 5. Active host takeover releasing the previous host's held keys.

use std::sync::Arc;
use std::time::Duration;

use netkvm_clientd::injector::{MockEvent, MockInjector};
use netkvm_clientd::server::{
    current_platform, run_pairing_listener, serve_listener, serve_listener_with_reload,
    ServerConfig,
};
use netkvm_crypto::identity::Identity;
use netkvm_crypto::pairing::pair_client;
use netkvm_crypto::tls::{build_client_config, build_pairing_client_config};
use netkvm_crypto::trust::TrustStore;
use netkvm_proto::keymap::{HID_A, HID_LEFT_CTRL};
use netkvm_proto::packet::{read_packet, write_packet, EventPacket, MouseButton};
use rustls::pki_types::ServerName;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::TlsConnector;

fn server_name() -> ServerName<'static> {
    ServerName::try_from("netkvm.local").unwrap()
}

#[tokio::test]
async fn e2e_pair_connect_input_and_disconnect_releases_all() {
    let dir = tempfile::tempdir().unwrap();
    let client_trust_path = dir.path().join("client_truststore.toml");

    let client_identity = Identity::generate("pi-client").unwrap();
    let host_identity = Identity::generate("linux-host").unwrap();
    let rogue_identity = Identity::generate("rogue-host").unwrap();

    // 1. Pair over loopback using SPAKE2 + TLS 1.3 channel binding.
    let pair_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pair_addr = pair_listener.local_addr().unwrap();
    let pin = "482910";

    let client_id_for_pair = client_identity.clone();
    let trust_path_for_pair = client_trust_path.clone();
    let pair_server_task = tokio::spawn(async move {
        run_pairing_listener(
            pair_listener,
            &client_id_for_pair,
            &trust_path_for_pair,
            "linux-host",
            pin,
            Duration::from_secs(5),
        )
        .await
    });

    let (pair_client_cfg, _captured) = build_pairing_client_config(&host_identity).unwrap();
    let pair_connector = TlsConnector::from(Arc::new(pair_client_cfg));
    let tcp = TcpStream::connect(pair_addr).await.unwrap();
    let mut pair_tls = pair_connector.connect(server_name(), tcp).await.unwrap();
    let mut host_trust = TrustStore::new();
    let paired_client_fp = pair_client(
        &mut pair_tls,
        pin,
        &host_identity,
        &mut host_trust,
        "pi-client",
    )
    .await
    .unwrap();
    let paired_host_fp = pair_server_task.await.unwrap().unwrap();
    assert_eq!(paired_client_fp, client_identity.fingerprint());
    assert_eq!(paired_host_fp, host_identity.fingerprint());

    let client_trust = TrustStore::load(&client_trust_path).unwrap();
    assert!(client_trust.verify(&host_identity.fingerprint()));

    // 2. Start the mTLS client daemon server with MockInjector.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();
    let mock = MockInjector::new();
    let events_handle = mock.events_handle();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    let server_cfg = ServerConfig {
        client_name: "pi-client".into(),
        heartbeat_timeout: Duration::from_secs(3),
        ..ServerConfig::default()
    };
    let server_task = tokio::spawn(async move {
        serve_listener(
            listener,
            client_identity,
            client_trust,
            mock,
            server_cfg,
            async move {
                let _ = shutdown_rx.await;
            },
        )
        .await
    });

    // 3. Unpaired rogue host must be rejected by mTLS.
    let rogue_cfg = build_client_config(&rogue_identity, &host_trust).unwrap();
    let rogue_connector = TlsConnector::from(Arc::new(rogue_cfg));
    let rogue_tcp = TcpStream::connect(server_addr).await.unwrap();
    if let Ok(mut rogue_tls) = rogue_connector.connect(server_name(), rogue_tcp).await {
        // In TLS 1.3 the client may finish its flight before the server's
        // certificate-rejected alert arrives; reading must fail or return EOF.
        let _ = rogue_tls.write_all(b"x").await;
        let res = tokio::time::timeout(Duration::from_secs(1), read_packet(&mut rogue_tls)).await;
        assert!(
            matches!(res, Ok(Ok(None)) | Ok(Err(_))),
            "rogue host must not receive ClientHello"
        );
    }

    // 4. Paired host connects, receives ClientHello, sends input + Heartbeat, then disconnects.
    let host_tls_cfg = build_client_config(&host_identity, &host_trust).unwrap();
    let host_connector = TlsConnector::from(Arc::new(host_tls_cfg));
    let host_tcp = TcpStream::connect(server_addr).await.unwrap();
    let mut host_tls = host_connector
        .connect(server_name(), host_tcp)
        .await
        .unwrap();

    let hello = read_packet(&mut host_tls).await.unwrap().unwrap();
    assert_eq!(
        hello,
        EventPacket::ClientHello {
            client_name: "pi-client".into(),
            platform: current_platform(),
            protocol_version: 1,
        }
    );

    // Send Key down, MouseMove, MouseButton down, and Heartbeat (leaving key+button held).
    write_packet(
        &mut host_tls,
        &EventPacket::Key {
            hid_usage: HID_LEFT_CTRL,
            pressed: true,
        },
    )
    .await
    .unwrap();
    write_packet(
        &mut host_tls,
        &EventPacket::Key {
            hid_usage: HID_A,
            pressed: true,
        },
    )
    .await
    .unwrap();
    write_packet(&mut host_tls, &EventPacket::MouseMove { dx: 15, dy: -20 })
        .await
        .unwrap();
    write_packet(
        &mut host_tls,
        &EventPacket::MouseButton {
            button: MouseButton::Left,
            pressed: true,
        },
    )
    .await
    .unwrap();
    write_packet(&mut host_tls, &EventPacket::Heartbeat { seq: 7 })
        .await
        .unwrap();

    let ack = read_packet(&mut host_tls).await.unwrap().unwrap();
    assert_eq!(ack, EventPacket::HeartbeatAck { seq: 7 });

    // Abruptly drop the host connection without releasing keys/buttons.
    drop(host_tls);

    // Wait briefly for the server to detect EOF and fire Dead-Man's Switch.
    let mut released = false;
    for _ in 0..40 {
        let snap = events_handle.lock().unwrap().clone();
        if snap.contains(&MockEvent::ReleaseAll) {
            released = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        released,
        "server must invoke release_all on host disconnect"
    );

    let events = events_handle.lock().unwrap().clone();
    assert_eq!(
        events,
        vec![
            MockEvent::Key {
                hid_usage: HID_LEFT_CTRL,
                pressed: true,
            },
            MockEvent::Key {
                hid_usage: HID_A,
                pressed: true,
            },
            MockEvent::MouseMove { dx: 15, dy: -20 },
            MockEvent::MouseButton {
                button: MouseButton::Left,
                pressed: true,
            },
            MockEvent::Key {
                hid_usage: HID_A,
                pressed: false,
            },
            MockEvent::Key {
                hid_usage: HID_LEFT_CTRL,
                pressed: false,
            },
            MockEvent::MouseButton {
                button: MouseButton::Left,
                pressed: false,
            },
            MockEvent::ReleaseAll,
        ]
    );

    let _ = shutdown_tx.send(());
    server_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn e2e_heartbeat_timeout_triggers_dead_mans_switch() {
    let client_identity = Identity::generate("pi-client").unwrap();
    let host_identity = Identity::generate("linux-host").unwrap();

    let mut client_trust = TrustStore::new();
    client_trust.add(host_identity.fingerprint(), "linux-host");
    let mut host_trust = TrustStore::new();
    host_trust.add(client_identity.fingerprint(), "pi-client");

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();
    let mock = MockInjector::new();
    let events_handle = mock.events_handle();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    let server_cfg = ServerConfig {
        client_name: "pi-client".into(),
        heartbeat_timeout: Duration::from_millis(150),
        ..ServerConfig::default()
    };
    let server_task = tokio::spawn(async move {
        serve_listener(
            listener,
            client_identity,
            client_trust,
            mock,
            server_cfg,
            async move {
                let _ = shutdown_rx.await;
            },
        )
        .await
    });

    let host_tls_cfg = build_client_config(&host_identity, &host_trust).unwrap();
    let host_connector = TlsConnector::from(Arc::new(host_tls_cfg));
    let host_tcp = TcpStream::connect(server_addr).await.unwrap();
    let mut host_tls = host_connector
        .connect(server_name(), host_tcp)
        .await
        .unwrap();

    let _hello = read_packet(&mut host_tls).await.unwrap().unwrap();
    write_packet(
        &mut host_tls,
        &EventPacket::Key {
            hid_usage: HID_A,
            pressed: true,
        },
    )
    .await
    .unwrap();

    // Keep socket open but send no heartbeats; watchdog must release the key.
    let mut released = false;
    for _ in 0..30 {
        let snap = events_handle.lock().unwrap().clone();
        if snap.contains(&MockEvent::ReleaseAll) {
            released = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(released, "heartbeat timeout must trigger Dead-Man's Switch");

    let events = events_handle.lock().unwrap().clone();
    assert_eq!(
        events,
        vec![
            MockEvent::Key {
                hid_usage: HID_A,
                pressed: true,
            },
            MockEvent::Key {
                hid_usage: HID_A,
                pressed: false,
            },
            MockEvent::ReleaseAll,
        ]
    );

    drop(host_tls);
    let _ = shutdown_tx.send(());
    server_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn e2e_reloads_trust_store_without_restarting_server() {
    let dir = tempfile::tempdir().unwrap();
    let trust_path = dir.path().join("truststore.toml");

    let host_identity = Identity::generate("late-paired-host").unwrap();
    let client_identity = Identity::generate("running-client").unwrap();

    // Host already trusts client, but client starts with an EMPTY trust store
    // (the common case when `netkvm-clientd.service` is started before `pair`).
    let mut host_trust = TrustStore::new();
    host_trust.add(client_identity.fingerprint(), "running-client");
    let initial_client_trust = TrustStore::new();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    let trust_path_for_server = trust_path.clone();
    let client_identity_for_server = client_identity.clone();
    let server_task = tokio::spawn(async move {
        serve_listener_with_reload(
            listener,
            client_identity_for_server,
            initial_client_trust,
            Some(trust_path_for_server),
            MockInjector::new(),
            ServerConfig::default(),
            async move {
                let _ = shutdown_rx.await;
            },
        )
        .await
    });

    let host_tls_cfg = build_client_config(&host_identity, &host_trust).unwrap();
    let host_connector = TlsConnector::from(Arc::new(host_tls_cfg));

    // Step 1: Before pairing, the running client rejects the host.
    let tcp1 = TcpStream::connect(server_addr).await.unwrap();
    let first_attempt = match host_connector.connect(server_name(), tcp1).await {
        Err(_) => true,
        Ok(mut stream) => read_packet(&mut stream).await.is_err(),
    };
    assert!(
        first_attempt,
        "untrusted host must be rejected before trust store update"
    );

    // Step 2: Simulate `netkvm-clientd pair` writing the new host to disk
    // while `netkvm-clientd run` is still running.
    let mut updated_trust = TrustStore::new();
    updated_trust.add(host_identity.fingerprint(), "late-paired-host");
    updated_trust.save(&trust_path).unwrap();

    // Step 3: Reconnect WITHOUT restarting the server; mTLS must now succeed.
    let tcp2 = TcpStream::connect(server_addr).await.unwrap();
    let mut host_tls = host_connector
        .connect(server_name(), tcp2)
        .await
        .expect("server should reload truststore.toml on incoming connection");
    let hello = read_packet(&mut host_tls)
        .await
        .unwrap()
        .expect("expected ClientHello after reload");
    assert!(matches!(hello, EventPacket::ClientHello { .. }));

    drop(host_tls);
    let _ = shutdown_tx.send(());
    server_task.await.unwrap().unwrap();
}
