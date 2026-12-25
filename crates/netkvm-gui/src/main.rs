//! `netkvm-gui` CLI entry point.

use std::path::PathBuf;

use clap::Parser;

use netkvm_gui::app::{App, AppConfig};
use netkvm_gui::font::detect_japanese_font;
use netkvm_gui::ipc_client::DEFAULT_SOCKET_PATH;

#[derive(Debug, Parser)]
#[command(
    name = "netkvm-gui",
    version,
    about = "netkvm Linux host GUI and system tray controller"
)]
struct Args {
    /// Path to the `netkvm-hostd` Unix domain socket.
    #[arg(
        long,
        env = "NETKVM_HOSTD_SOCKET",
        default_value = DEFAULT_SOCKET_PATH
    )]
    socket: PathBuf,

    /// Start minimized to the system tray without opening the main window.
    #[arg(long)]
    start_minimized: bool,
}

fn main() -> iced::Result {
    let args = Args::parse();
    let config = AppConfig {
        socket_path: args.socket,
        start_minimized: args.start_minimized,
    };

    iced::daemon(App::title, App::update, App::view)
        .default_font(detect_japanese_font())
        .subscription(App::subscription)
        .theme(App::theme)
        .run_with(move || App::new(config))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_defaults_and_flags() {
        let args = Args::parse_from(["netkvm-gui"]);
        assert_eq!(args.socket, PathBuf::from(DEFAULT_SOCKET_PATH));
        assert!(!args.start_minimized);

        let args = Args::parse_from([
            "netkvm-gui",
            "--socket",
            "/tmp/custom.sock",
            "--start-minimized",
        ]);
        assert_eq!(args.socket, PathBuf::from("/tmp/custom.sock"));
        assert!(args.start_minimized);
    }
}
