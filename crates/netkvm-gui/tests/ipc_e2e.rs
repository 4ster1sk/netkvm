//! End-to-end IPC integration test between `netkvm-hostd::ipc_server` and
//! `netkvm-gui::ipc_client`.

use std::time::Duration;

use iced::futures::StreamExt;
use netkvm_gui::ipc_client::{send_request, subscribe_stream, ConnectionStatus, IpcStreamEvent};
use netkvm_hostd::ipc_server::{bind_socket, serve, IncomingRequest};
use netkvm_ipc::{HotkeyBinding, IpcEvent, IpcRequest, IpcResponse, StateSnapshot, TargetId};
use tokio::sync::{broadcast, mpsc};

fn sample_snapshot(active: TargetId) -> StateSnapshot {
    StateSnapshot {
        active_target: active,
        local_hotkey: HotkeyBinding::default_local(),
        clients: vec![],
        captured_devices: vec![],
        available_devices: vec![],
    }
}

#[tokio::test]
async fn gui_ipc_client_interoperates_with_hostd_ipc_server() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("hostd.sock");
    let listener = bind_socket(&sock).await.unwrap();

    let (req_tx, mut req_rx) = mpsc::unbounded_channel::<IncomingRequest>();
    let (event_tx, _) = broadcast::channel::<IpcEvent>(16);

    let server_task = tokio::spawn(serve(listener, req_tx, event_tx.clone()));

    let responder_task = tokio::spawn(async move {
        while let Some(incoming) = req_rx.recv().await {
            let response = match incoming.request {
                IpcRequest::GetState => {
                    IpcResponse::StateSnapshot(sample_snapshot(TargetId::Local))
                }
                _ => IpcResponse::Ok,
            };
            let _ = incoming.reply.send(response);
        }
    });

    // 1. One-shot request roundtrip.
    let resp = send_request(sock.clone(), IpcRequest::GetState)
        .await
        .unwrap();
    assert_eq!(
        resp,
        IpcResponse::StateSnapshot(sample_snapshot(TargetId::Local))
    );

    // 2. Persistent subscription stream: Connecting -> Connected -> Snapshot -> pushed StateChanged.
    let mut stream = Box::pin(subscribe_stream(sock));

    let ev1 = tokio::time::timeout(Duration::from_secs(2), stream.next())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        ev1,
        IpcStreamEvent::StatusChanged(ConnectionStatus::Connecting)
    );

    let ev2 = tokio::time::timeout(Duration::from_secs(2), stream.next())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        ev2,
        IpcStreamEvent::StatusChanged(ConnectionStatus::Connected)
    );

    let ev3 = tokio::time::timeout(Duration::from_secs(2), stream.next())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        ev3,
        IpcStreamEvent::Snapshot(sample_snapshot(TargetId::Local))
    );

    // Push a StateChanged event from hostd and ensure gui receives it.
    let updated = sample_snapshot(TargetId::Client("client-01".into()));
    // Wait briefly so Subscribe is processed on the server before broadcasting.
    tokio::time::sleep(Duration::from_millis(30)).await;
    event_tx
        .send(IpcEvent::StateChanged(updated.clone()))
        .unwrap();

    let ev4 = tokio::time::timeout(Duration::from_secs(2), stream.next())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ev4, IpcStreamEvent::Snapshot(updated));

    server_task.abort();
    responder_task.abort();
}
