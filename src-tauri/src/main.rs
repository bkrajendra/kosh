//! Desktop shell: runs the same Axum app as the server binary on a random
//! loopback port inside this process, and shows it in a native webview.
//!
//! The webview is a plain browser view of `http://127.0.0.1:<port>/`. It gets
//! no Tauri IPC access (no capabilities are granted), so the page keeps the
//! same security model as the web build: CSP, CSRF tokens, origin checks.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::error::Error;
use std::net::{IpAddr, Ipv4Addr, TcpListener};

use clap::Parser;
use ldap_explorer::{build_app, config::Config, state::AppState};
use tauri::{Url, WebviewUrl, WebviewWindowBuilder};
use tracing_subscriber::EnvFilter;

fn main() {
    tauri::Builder::default()
        .setup(|app| {
            let url = start_server()?;
            WebviewWindowBuilder::new(app, "main", WebviewUrl::External(url))
                .title("LDAP Explorer")
                .inner_size(1280.0, 820.0)
                .min_inner_size(900.0, 600.0)
                .build()?;
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("error while running LDAP Explorer");
}

/// Binds the embedded server before the window opens, so the first page load
/// never races the listener. Returns the URL the webview should open.
fn start_server() -> Result<Url, Box<dyn Error>> {
    // Same settings and environment variables as the server binary, except the
    // listen address: always loopback, always an OS-assigned free port.
    let mut config = Config::parse_from(["ldap-explorer"]);
    config.host = IpAddr::V4(Ipv4Addr::LOCALHOST);
    config.allow_remote = false;

    let _ = tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_new(&config.log_level).unwrap_or_else(|_| EnvFilter::new("info")))
        .try_init();

    let listener = TcpListener::bind((config.host, 0))?;
    listener.set_nonblocking(true)?;
    let addr = listener.local_addr()?;
    config.port = addr.port();

    let state = AppState::new(config);
    tauri::async_runtime::spawn(async move {
        state.spawn_sweeper();
        let listener = match tokio::net::TcpListener::from_std(listener) {
            Ok(l) => l,
            Err(e) => {
                tracing::error!("cannot start embedded server: {e}");
                return;
            }
        };
        tracing::info!("embedded server on http://{addr}");
        if let Err(e) = axum::serve(listener, build_app(state)).await {
            tracing::error!("embedded server stopped: {e}");
        }
    });

    Ok(format!("http://{addr}/").parse()?)
}
