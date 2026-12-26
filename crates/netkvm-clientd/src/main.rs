//! `netkvm-clientd` CLI entry point.
//!
//! Uses a single-threaded Tokio runtime (`new_current_thread`) to minimize
//! memory footprint on 512 MB Raspberry Pi devices.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use clap::{Parser, Subcommand};
use netkvm_crypto::trust::TrustStore;
use netkvm_proto::keymap::ModifierRemap;

use netkvm_clientd::config::{
    load_or_create_identity, local_ip_addresses, resolve_config_dir, trust_store_path,
    DEFAULT_BIND, DEFAULT_PAIR_BIND,
};
use netkvm_clientd::injector::{create_injector, InjectorBackend};
use netkvm_clientd::server::{
    default_client_name, run_pairing_server, run_server_with_reload, ServerConfig,
};
use netkvm_clientd::ClientdError;

#[derive(Debug, Parser)]
#[command(
    name = "netkvm-clientd",
    version,
    about = "Cross-platform netkvm client daemon"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the mTLS 1.3 client daemon.
    Run {
        /// Configuration directory (stores cert.pem, key.pem, truststore.toml).
        #[arg(long)]
        config_dir: Option<PathBuf>,

        /// Socket address to listen on.
        #[arg(long, default_value = DEFAULT_BIND)]
        bind: SocketAddr,

        /// Human-readable client name sent in ClientHello.
        #[arg(long)]
        name: Option<String>,

        /// Input injection backend.
        #[arg(long, value_enum, default_value_t = InjectorBackend::Auto)]
        backend: InjectorBackend,

        /// Dead-Man's Switch heartbeat timeout in milliseconds.
        #[arg(long, default_value_t = 3000)]
        heartbeat_timeout_ms: u64,

        /// Swap Super/Command with Alt/Option.
        #[arg(long)]
        swap_super_cmd: bool,

        /// Swap Control with Command/Super.
        #[arg(long)]
        swap_ctrl_cmd: bool,

        /// Remap PC JIS IME keys to macOS Kana/Eisu.
        #[arg(long)]
        jis_to_mac_ime: bool,
    },

    /// Start a one-shot SPAKE2 pairing listener and display a 6-digit PIN.
    Pair {
        /// Configuration directory.
        #[arg(long)]
        config_dir: Option<PathBuf>,

        /// Socket address to listen on for pairing.
        #[arg(long, default_value = DEFAULT_PAIR_BIND)]
        bind: SocketAddr,

        /// Pairing timeout in seconds.
        #[arg(long, default_value_t = 60)]
        timeout_secs: u64,

        /// Label to store for the paired host.
        #[arg(long, default_value = "netkvm-host")]
        name: String,
    },

    /// List all paired/trusted hosts in the trust store.
    ListHosts {
        /// Configuration directory.
        #[arg(long)]
        config_dir: Option<PathBuf>,
    },

    /// Revoke a paired host by name or SHA-256 certificate fingerprint (full or prefix).
    Revoke {
        /// Host name or certificate fingerprint (or unique hex prefix).
        id_or_fingerprint: String,

        /// Configuration directory.
        #[arg(long)]
        config_dir: Option<PathBuf>,
    },

    /// Internal macOS LaunchAgent CGEvent bridge server.
    #[command(hide = true)]
    MacosAgent {
        /// Unix socket shared with the LaunchDaemon.
        #[arg(long, default_value = netkvm_clientd::injector::macos::DEFAULT_AGENT_SOCKET)]
        socket: PathBuf,
    },

    /// Internal Windows Service Control Manager entry point.
    #[command(hide = true)]
    Service {
        /// Configuration directory.
        #[arg(long)]
        config_dir: Option<PathBuf>,

        /// Socket address to listen on.
        #[arg(long, default_value = DEFAULT_BIND)]
        bind: SocketAddr,
    },

    /// Internal Windows active-session helper process.
    #[command(hide = true)]
    SessionHelper {
        /// Named pipe created by the Session 0 service.
        #[arg(long, default_value = netkvm_clientd::injector::windows::SESSION_HELPER_PIPE_NAME)]
        pipe: String,
    },
}

fn main() {
    if let Err(err) = run_cli() {
        eprintln!("netkvm-clientd error: {err}");
        std::process::exit(1);
    }
}

fn run_cli() -> Result<(), ClientdError> {
    let cli = Cli::parse();

    // The Windows SCM dispatcher must run on the main thread outside of a
    // Tokio runtime; the service worker creates its own current-thread runtime.
    #[cfg(target_os = "windows")]
    if let Command::Service { .. } = &cli.command {
        netkvm_clientd::injector::windows::run_windows_service()?;
        return Ok(());
    }

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;

    runtime.block_on(async_main(cli))
}

async fn async_main(cli: Cli) -> Result<(), ClientdError> {
    match cli.command {
        Command::Run {
            config_dir,
            bind,
            name,
            backend,
            heartbeat_timeout_ms,
            swap_super_cmd,
            swap_ctrl_cmd,
            jis_to_mac_ime,
        } => {
            let dir = resolve_config_dir(config_dir);
            let client_name = name.unwrap_or_else(default_client_name);
            let identity = load_or_create_identity(&dir, &client_name)?;
            let trust_path = trust_store_path(&dir);
            let trust_store = TrustStore::load(&trust_path)?;
            let injector = create_injector(backend)?;

            eprintln!(
                "netkvm-clientd listening on {bind} (name={client_name}, backend={backend:?}, trusted_hosts={}, fingerprint={})",
                trust_store.len(),
                identity.fingerprint()
            );

            let server_config = ServerConfig {
                client_name,
                heartbeat_timeout: Duration::from_millis(heartbeat_timeout_ms.max(100)),
                remap: ModifierRemap {
                    swap_super_cmd,
                    swap_ctrl_cmd,
                    jis_to_mac_ime,
                },
            };

            run_server_with_reload(
                bind,
                identity,
                trust_store,
                trust_path,
                injector,
                server_config,
                shutdown_signal(),
            )
            .await
        }

        Command::Pair {
            config_dir,
            bind,
            timeout_secs,
            name,
        } => {
            let dir = resolve_config_dir(config_dir);
            let local_name = default_client_name();
            let identity = load_or_create_identity(&dir, &local_name)?;
            let trust_path = trust_store_path(&dir);

            let fingerprint = run_pairing_server(
                bind,
                &identity,
                &trust_path,
                &name,
                Duration::from_secs(timeout_secs.max(1)),
                |local_addr, pin| {
                    println!("=== netkvm pairing mode ===");
                    println!("PIN: {pin}");
                    println!("Listening on: {local_addr}");
                    let ips = local_ip_addresses();
                    if ips.is_empty() {
                        println!("Local IPs: (none detected)");
                    } else {
                        println!("Local IPs:");
                        for ip in ips {
                            println!("  {ip}:{}", local_addr.port());
                        }
                    }
                    println!("Waiting up to {timeout_secs}s for host...");
                },
            )
            .await?;

            println!("Paired successfully with host '{name}' ({fingerprint})");
            Ok(())
        }

        Command::ListHosts { config_dir } => {
            let dir = resolve_config_dir(config_dir);
            let trust_store = TrustStore::load(&trust_store_path(&dir))?;
            if trust_store.is_empty() {
                println!("No trusted hosts.");
            } else {
                for entry in trust_store.list() {
                    println!("{}\t{}", entry.name, entry.fingerprint);
                }
            }
            Ok(())
        }

        Command::Revoke {
            id_or_fingerprint,
            config_dir,
        } => {
            let dir = resolve_config_dir(config_dir);
            let trust_path = trust_store_path(&dir);
            let mut trust_store = TrustStore::load(&trust_path)?;
            let query = id_or_fingerprint.trim();
            if query.is_empty() {
                return Err(ClientdError::InvalidArgument(
                    "host identifier or fingerprint must not be empty".into(),
                ));
            }
            let query_lower = query.to_ascii_lowercase();
            let matches: Vec<_> = trust_store
                .list()
                .iter()
                .filter(|entry| {
                    entry.name == query || entry.fingerprint.to_hex().starts_with(&query_lower)
                })
                .cloned()
                .collect();

            match matches.len() {
                0 => Err(ClientdError::InvalidArgument(format!(
                    "no trusted host matches '{query}'"
                ))),
                1 => {
                    let target = &matches[0];
                    trust_store.remove(&target.fingerprint);
                    trust_store.save(&trust_path)?;
                    println!("Revoked host '{}' ({})", target.name, target.fingerprint);
                    Ok(())
                }
                n => Err(ClientdError::InvalidArgument(format!(
                    "ambiguous identifier '{query}' matched {n} hosts; specify a longer fingerprint"
                ))),
            }
        }

        Command::MacosAgent { socket } => {
            #[cfg(target_os = "macos")]
            {
                netkvm_clientd::injector::macos::run_agent_server(&socket).await?;
                Ok(())
            }
            #[cfg(not(target_os = "macos"))]
            {
                let _ = socket;
                Err(ClientdError::InvalidArgument(
                    "macos-agent is only supported on macOS".into(),
                ))
            }
        }

        Command::Service { config_dir, bind } => {
            #[cfg(target_os = "windows")]
            {
                let _ = (config_dir, bind);
                netkvm_clientd::injector::windows::run_windows_service()?;
                Ok(())
            }
            #[cfg(not(target_os = "windows"))]
            {
                let _ = (config_dir, bind);
                Err(ClientdError::InvalidArgument(
                    "service is only supported on Windows".into(),
                ))
            }
        }

        Command::SessionHelper { pipe } => {
            #[cfg(target_os = "windows")]
            {
                netkvm_clientd::injector::windows::run_session_helper(&pipe)?;
                Ok(())
            }
            #[cfg(not(target_os = "windows"))]
            {
                let _ = pipe;
                Err(ClientdError::InvalidArgument(
                    "session-helper is only supported on Windows".into(),
                ))
            }
        }
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
