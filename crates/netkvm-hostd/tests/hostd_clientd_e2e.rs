//! End-to-end integration test between `netkvm-hostd` and `netkvm-clientd`.
//!
//! Verifies that the real `netkvm-hostd` pairing & `NetworkManager` connect
//! cleanly to `netkvm-clientd`'s pairing listener and mTLS 1.3 server,
//! exchange `ClientHello`, forward input packets, exchange `Heartbeat`/
//! `HeartbeatAck`, and emit `ReleaseAll` on shutdown.

use std::time::Duration;

use netkvm_clientd::injector::{MockEvent, MockInjector};
use netkvm_clientd::server::{
    current_platform, run_pairing_listener, serve_listener, ServerConfig,
};
use netkvm_crypto::identity::Identity;
use netkvm_crypto::trust::TrustStore;
use netkvm_hostd::config::TRUST_STORE_FILE;
use netkvm_hostd::network::{perform_pairing, NetworkEvent, NetworkManager};
use netkvm_proto::keymap::HID_A;
use netkvm_proto::packet::EventPacket;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

#[tokio::test]
async fn hostd_pairs_and_communicates_with_clientd_over_mtls() {
    let host_dir = tempfile::tempdir().unwrap();
    let client_dir = tempfile::tempdir().unwrap();
    let client_trust_path = client_dir.path().join("truststore.toml");

    let host_identity = Identity::generate("linux-host").unwrap();
    let client_identity = Identity::generate("pi-client").unwrap();

    // 1. Pair hostd (`perform_pairing`) with clientd (`run_pairing_listener`).
    let pair_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pair_addr = pair_listener.local_addr().unwrap();
    let pin = "135790";

    let client_id_pair = client_identity.clone();
    let client_trust_pair = client_trust_path.clone();
    let pair_server = tokio::spawn(async move {
        run_pairing_listener(
            pair_listener,
            &client_id_pair,
            &client_trust_pair,
            "linux-host",
            pin,
            Duration::from_secs(5),
        )
        .await
    });

    let outcome = perform_pairing(
        host_dir.path(),
        &host_identity,
        pair_addr.to_string(),
        pin.to_string(),
        "Raspberry Pi".to_string(),
        None,
    )
    .await
    .unwrap();
    let paired_host_fp = pair_server.await.unwrap().unwrap();
    assert_eq!(outcome.fingerprint, client_identity.fingerprint());
    assert_eq!(paired_host_fp, host_identity.fingerprint());

    let client_trust = TrustStore::load(&client_trust_path).unwrap();
    assert!(client_trust.verify(&host_identity.fingerprint()));

    // 2. Start clientd mTLS server on an ephemeral port and connect hostd's NetworkManager.
    let serve_tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let serve_addr = serve_tcp.local_addr().unwrap();
    let mock = MockInjector::new();
    let events_handle = mock.events_handle();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    let server_task = tokio::spawn(async move {
        serve_listener(
            serve_tcp,
            client_identity,
            client_trust,
            mock,
            ServerConfig {
                client_name: "pi-client".into(),
                heartbeat_timeout: Duration::from_secs(3),
                ..ServerConfig::default()
            },
            async move {
                let _ = shutdown_rx.await;
            },
        )
        .await
    });

    let mut client_cfg = outcome.client.clone();
    client_cfg.addr = serve_addr.to_string();

    let (mut manager, mut net_rx) =
        NetworkManager::new(host_identity, host_dir.path().join(TRUST_STORE_FILE));
    manager.start_client(client_cfg.clone());

    // Wait for Connected and ClientHello from clientd.
    let mut saw_connected = false;
    let mut saw_hello = false;
    tokio::time::timeout(Duration::from_secs(5), async {
        while !(saw_connected && saw_hello) {
            match net_rx.recv().await.expect("network channel open") {
                NetworkEvent::Connected { client_id } => {
                    assert_eq!(client_id, client_cfg.id);
                    saw_connected = true;
                }
                NetworkEvent::Packet {
                    client_id,
                    packet:
                        EventPacket::ClientHello {
                            client_name,
                            platform,
                            protocol_version,
                        },
                } => {
                    assert_eq!(client_id, client_cfg.id);
                    assert_eq!(client_name, "pi-client");
                    assert_eq!(platform, current_platform());
                    assert_eq!(protocol_version, 1);
                    saw_hello = true;
                }
                _ => {}
            }
        }
    })
    .await
    .expect("hostd must connect and receive ClientHello from clientd");

    // 3. Forward a Key press from hostd and verify clientd injects it.
    assert!(manager.send(
        &client_cfg.id,
        EventPacket::Key {
            hid_usage: HID_A,
            pressed: true,
        }
    ));

    let mut saw_key = false;
    for _ in 0..40 {
        if events_handle.lock().unwrap().contains(&MockEvent::Key {
            hid_usage: HID_A,
            pressed: true,
        }) {
            saw_key = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(saw_key, "clientd must receive forwarded Key event");

    // 4. Wait for at least one Heartbeat/HeartbeatAck RTT measurement.
    let mut saw_rtt = false;
    tokio::time::timeout(Duration::from_secs(3), async {
        while !saw_rtt {
            if let Some(NetworkEvent::Rtt { client_id, .. }) = net_rx.recv().await {
                if client_id == client_cfg.id {
                    saw_rtt = true;
                }
            }
        }
    })
    .await
    .expect("hostd must receive HeartbeatAck RTT from clientd");

    // 5. Clean shutdown sends ReleaseAll to clientd.
    manager.shutdown().await;
    let mut saw_release = false;
    for _ in 0..40 {
        if events_handle
            .lock()
            .unwrap()
            .contains(&MockEvent::ReleaseAll)
        {
            saw_release = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(saw_release, "clientd must receive ReleaseAll on shutdown");

    let _ = shutdown_tx.send(());
    server_task.await.unwrap().unwrap();
}
