//! Unix domain socket IPC server for `netkvm-gui`.

use std::io;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::Path;

use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{broadcast, mpsc, oneshot};

use netkvm_ipc::{read_message, write_message, Error, IpcEvent, IpcRequest, IpcResponse};

use crate::HostdError;

/// Default Unix socket path.
pub const DEFAULT_SOCKET_PATH: &str = "/run/netkvm/hostd.sock";
/// Socket permissions (owner + group read/write).
pub const SOCKET_MODE: u32 = 0o660;

/// A request forwarded to the daemon with a channel for its response.
pub struct IncomingRequest {
    pub request: IpcRequest,
    pub reply: oneshot::Sender<IpcResponse>,
}

/// Bind the Unix domain socket, replacing a stale socket file if necessary.
pub async fn bind_socket(path: &Path) -> Result<UnixListener, HostdError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_socket() {
                return Err(HostdError::Io(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("{} exists and is not a socket", path.display()),
                )));
            }
            if UnixStream::connect(path).await.is_ok() {
                return Err(HostdError::Io(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    format!("socket {} is already in use", path.display()),
                )));
            }
            std::fs::remove_file(path)?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(HostdError::Io(e)),
    }

    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(SOCKET_MODE))?;
    Ok(listener)
}

/// Accept IPC connections forever, dispatching requests to `request_tx` and
/// pushing [`IpcEvent`]s from `event_tx` to subscribed clients.
pub async fn serve(
    listener: UnixListener,
    request_tx: mpsc::UnboundedSender<IncomingRequest>,
    event_tx: broadcast::Sender<IpcEvent>,
) {
    loop {
        match listener.accept().await {
            Ok((stream, _addr)) => {
                let request_tx = request_tx.clone();
                let event_tx = event_tx.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_connection(stream, request_tx, event_tx).await {
                        eprintln!("netkvm-hostd: IPC connection ended: {e}");
                    }
                });
            }
            Err(e) => {
                eprintln!("netkvm-hostd: IPC accept failed: {e}");
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        }
    }
}

async fn handle_connection(
    stream: UnixStream,
    request_tx: mpsc::UnboundedSender<IncomingRequest>,
    event_tx: broadcast::Sender<IpcEvent>,
) -> Result<(), HostdError> {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let mut events = event_tx.subscribe();
    let mut subscribed = false;

    loop {
        tokio::select! {
            message = read_message::<_, IpcRequest>(&mut reader) => {
                match message {
                    Ok(Some(IpcRequest::Subscribe)) => {
                        subscribed = true;
                        write_message(&mut writer, &IpcResponse::Ok).await?;
                    }
                    Ok(Some(request)) => {
                        let (reply_tx, reply_rx) = oneshot::channel();
                        if request_tx
                            .send(IncomingRequest {
                                request,
                                reply: reply_tx,
                            })
                            .is_err()
                        {
                            let _ = write_message(
                                &mut writer,
                                &IpcResponse::Error(Error::new("daemon is shutting down")),
                            )
                            .await;
                            return Ok(());
                        }
                        let response = match reply_rx.await {
                            Ok(response) => response,
                            Err(_) => IpcResponse::Error(Error::new("request handler dropped")),
                        };
                        write_message(&mut writer, &response).await?;
                    }
                    Ok(None) => return Ok(()),
                    Err(e) => {
                        let _ = write_message(
                            &mut writer,
                            &IpcResponse::Error(Error::new(format!("invalid request: {e}"))),
                        )
                        .await;
                        return Ok(());
                    }
                }
            }
            event = events.recv(), if subscribed => {
                match event {
                    Ok(event) => write_message(&mut writer, &event).await?,
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => return Ok(()),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netkvm_ipc::{
        read_message, write_message, HotkeyBinding, IpcEvent, IpcRequest, IpcResponse,
        StateSnapshot, TargetId,
    };
    use tokio::net::UnixStream;

    fn snapshot() -> StateSnapshot {
        StateSnapshot {
            active_target: TargetId::Local,
            local_hotkey: HotkeyBinding::default_local(),
            clients: vec![],
            captured_devices: vec![],
            available_devices: vec![],
        }
    }

    #[tokio::test]
    async fn serves_request_and_pushes_events() {
        let dir = tempfile::tempdir().unwrap();
        let socket_path = dir.path().join("hostd.sock");
        let listener = bind_socket(&socket_path).await.unwrap();

        #[cfg(unix)]
        {
            let mode = std::fs::metadata(&socket_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, SOCKET_MODE);
        }

        let (request_tx, mut request_rx) = mpsc::unbounded_channel();
        let (event_tx, _) = broadcast::channel(16);
        let server = tokio::spawn(serve(listener, request_tx, event_tx.clone()));

        let stream = UnixStream::connect(&socket_path).await.unwrap();
        let (mut reader, mut writer) = tokio::io::split(stream);

        // Normal request/response.
        write_message(&mut writer, &IpcRequest::GetState)
            .await
            .unwrap();
        let incoming = request_rx.recv().await.unwrap();
        assert_eq!(incoming.request, IpcRequest::GetState);
        incoming
            .reply
            .send(IpcResponse::StateSnapshot(snapshot()))
            .unwrap();
        let response: IpcResponse = read_message(&mut reader).await.unwrap().unwrap();
        assert_eq!(response, IpcResponse::StateSnapshot(snapshot()));

        // Subscribe and receive pushed state changes.
        write_message(&mut writer, &IpcRequest::Subscribe)
            .await
            .unwrap();
        let response: IpcResponse = read_message(&mut reader).await.unwrap().unwrap();
        assert_eq!(response, IpcResponse::Ok);
        let event = IpcEvent::StateChanged(snapshot());
        event_tx.send(event.clone()).unwrap();
        let pushed: IpcEvent = read_message(&mut reader).await.unwrap().unwrap();
        assert_eq!(pushed, event);

        server.abort();
    }
}
