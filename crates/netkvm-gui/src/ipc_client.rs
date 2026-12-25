//! Asynchronous Unix domain socket IPC client for `netkvm-hostd`.
//!
//! Maintains a persistent subscription stream (`GetState` + `Subscribe`) with
//! exponential backoff reconnection, and sends one-shot requests on separate
//! connections so long-running operations like `StartPairing` do not block
//! state updates or target switching.

use std::path::PathBuf;
use std::time::Duration;

use iced::futures::{SinkExt, Stream};
use tokio::net::UnixStream;
use tokio::time::{sleep, timeout};

use netkvm_ipc::{read_message, write_message, IpcEvent, IpcRequest, IpcResponse, StateSnapshot};

/// Default Unix domain socket path exposed by `netkvm-hostd`.
pub const DEFAULT_SOCKET_PATH: &str = "/run/netkvm/hostd.sock";

/// Initial reconnection delay after a disconnect.
pub const INITIAL_BACKOFF: Duration = Duration::from_secs(1);
/// Maximum reconnection delay.
pub const MAX_BACKOFF: Duration = Duration::from_secs(15);

/// Connection status between `netkvm-gui` and `netkvm-hostd`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionStatus {
    Connecting,
    Connected,
    Disconnected { reason: String, retry_in_secs: u64 },
}

/// Events produced by the background IPC subscription stream.
#[derive(Debug, Clone, PartialEq)]
pub enum IpcStreamEvent {
    StatusChanged(ConnectionStatus),
    Snapshot(StateSnapshot),
}

/// Compute the next exponential backoff duration, capped at [`MAX_BACKOFF`].
pub fn next_backoff(current: Duration) -> Duration {
    let doubled = current.saturating_mul(2);
    if doubled > MAX_BACKOFF {
        MAX_BACKOFF
    } else if doubled.is_zero() {
        INITIAL_BACKOFF
    } else {
        doubled
    }
}

/// Create a subscription stream that connects to `netkvm-hostd`, fetches the
/// initial snapshot, subscribes to `StateChanged` events, and automatically
/// reconnects with exponential backoff when the daemon is unavailable or
/// restarts.
pub fn subscribe_stream(socket_path: PathBuf) -> impl Stream<Item = IpcStreamEvent> {
    iced::stream::channel(32, move |mut output| async move {
        let mut backoff = INITIAL_BACKOFF;
        loop {
            let _ = output
                .send(IpcStreamEvent::StatusChanged(ConnectionStatus::Connecting))
                .await;

            match run_subscription_session(&socket_path, &mut output, &mut backoff).await {
                Ok(()) => {
                    let wait = backoff;
                    let _ = output
                        .send(IpcStreamEvent::StatusChanged(
                            ConnectionStatus::Disconnected {
                                reason: "デーモンとの接続が切断されました".to_string(),
                                retry_in_secs: wait.as_secs(),
                            },
                        ))
                        .await;
                    sleep(wait).await;
                    backoff = next_backoff(backoff);
                }
                Err(reason) => {
                    let wait = backoff;
                    let _ = output
                        .send(IpcStreamEvent::StatusChanged(
                            ConnectionStatus::Disconnected {
                                reason,
                                retry_in_secs: wait.as_secs(),
                            },
                        ))
                        .await;
                    sleep(wait).await;
                    backoff = next_backoff(backoff);
                }
            }
        }
    })
}

async fn run_subscription_session(
    socket_path: &PathBuf,
    output: &mut iced::futures::channel::mpsc::Sender<IpcStreamEvent>,
    backoff: &mut Duration,
) -> Result<(), String> {
    let stream = UnixStream::connect(socket_path)
        .await
        .map_err(|e| format!("ソケット接続失敗 ({}): {e}", socket_path.display()))?;
    let (mut reader, mut writer) = tokio::io::split(stream);

    // 1. Fetch initial snapshot.
    write_message(&mut writer, &IpcRequest::GetState)
        .await
        .map_err(|e| format!("GetState 送信失敗: {e}"))?;

    match read_message::<_, IpcResponse>(&mut reader)
        .await
        .map_err(|e| format!("GetState 応答受信失敗: {e}"))?
    {
        Some(IpcResponse::StateSnapshot(snapshot)) => {
            *backoff = INITIAL_BACKOFF;
            let _ = output
                .send(IpcStreamEvent::StatusChanged(ConnectionStatus::Connected))
                .await;
            let _ = output.send(IpcStreamEvent::Snapshot(snapshot)).await;
        }
        Some(IpcResponse::Error(err)) => {
            return Err(format!("デーモンエラー: {}", err.message));
        }
        Some(other) => {
            return Err(format!("予期しない応答: {other:?}"));
        }
        None => {
            return Err("初期状態の取得前に接続が閉じられました".to_string());
        }
    }

    // 2. Subscribe to push events.
    write_message(&mut writer, &IpcRequest::Subscribe)
        .await
        .map_err(|e| format!("Subscribe 送信失敗: {e}"))?;

    match read_message::<_, IpcResponse>(&mut reader)
        .await
        .map_err(|e| format!("Subscribe 応答受信失敗: {e}"))?
    {
        Some(IpcResponse::Ok) => {}
        Some(IpcResponse::Error(err)) => {
            return Err(format!("Subscribe エラー: {}", err.message));
        }
        Some(other) => {
            return Err(format!("Subscribe への予期しない応答: {other:?}"));
        }
        None => {
            return Err("Subscribe 前に接続が閉じられました".to_string());
        }
    }

    // 3. Stream pushed StateChanged events until EOF or error.
    loop {
        match read_message::<_, IpcEvent>(&mut reader).await {
            Ok(Some(IpcEvent::StateChanged(snapshot))) => {
                let _ = output.send(IpcStreamEvent::Snapshot(snapshot)).await;
            }
            Ok(None) => return Ok(()),
            Err(e) => return Err(format!("イベント受信エラー: {e}")),
        }
    }
}

/// Send a single [`IpcRequest`] to `netkvm-hostd` and await its [`IpcResponse`].
pub async fn send_request(
    socket_path: PathBuf,
    request: IpcRequest,
) -> Result<IpcResponse, String> {
    let op_timeout = match &request {
        IpcRequest::StartPairing { .. } => Duration::from_secs(70),
        _ => Duration::from_secs(5),
    };

    timeout(op_timeout, async move {
        let stream = UnixStream::connect(&socket_path)
            .await
            .map_err(|e| format!("デーモンに接続できません ({}): {e}", socket_path.display()))?;
        let (mut reader, mut writer) = tokio::io::split(stream);

        write_message(&mut writer, &request)
            .await
            .map_err(|e| format!("リクエスト送信失敗: {e}"))?;

        match read_message::<_, IpcResponse>(&mut reader)
            .await
            .map_err(|e| format!("レスポンス受信失敗: {e}"))?
        {
            Some(resp) => Ok(resp),
            None => Err("デーモンが応答前に接続を閉じました".to_string()),
        }
    })
    .await
    .map_err(|_| "デーモンからの応答がタイムアウトしました".to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;
    use netkvm_ipc::{HotkeyBinding, TargetId};
    use tokio::net::UnixListener;

    #[test]
    fn exponential_backoff_caps_at_max() {
        let mut d = INITIAL_BACKOFF;
        assert_eq!(d, Duration::from_secs(1));
        d = next_backoff(d);
        assert_eq!(d, Duration::from_secs(2));
        d = next_backoff(d);
        assert_eq!(d, Duration::from_secs(4));
        d = next_backoff(d);
        assert_eq!(d, Duration::from_secs(8));
        d = next_backoff(d);
        assert_eq!(d, Duration::from_secs(15));
        d = next_backoff(d);
        assert_eq!(d, Duration::from_secs(15));
    }

    #[tokio::test]
    async fn send_request_roundtrip_over_unix_socket() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("hostd.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        let expected_snapshot = StateSnapshot {
            active_target: TargetId::Local,
            local_hotkey: HotkeyBinding::default_local(),
            clients: vec![],
            captured_devices: vec![],
            available_devices: vec![],
        };
        let server_snapshot = expected_snapshot.clone();

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (mut reader, mut writer) = tokio::io::split(stream);
            let req: IpcRequest = read_message(&mut reader).await.unwrap().unwrap();
            assert_eq!(req, IpcRequest::GetState);
            write_message(&mut writer, &IpcResponse::StateSnapshot(server_snapshot))
                .await
                .unwrap();
        });

        let resp = send_request(sock, IpcRequest::GetState).await.unwrap();
        assert_eq!(resp, IpcResponse::StateSnapshot(expected_snapshot));
        server.await.unwrap();
    }
}
