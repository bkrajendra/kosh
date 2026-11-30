//! Desktop shell: runs the same Axum app as the server binary on a loopback
//! port inside this process, and shows it in a native webview.
//!
//! The webview is a plain browser view of `http://127.0.0.1:<port>/`. It gets
//! no Tauri IPC access (no capabilities are granted), so the page keeps the
//! same security model as the web build: CSP, CSRF tokens, origin checks.
//! Updates are driven from Rust: a check at startup with a native prompt, and
//! the Settings page reaches the updater through `kosh::updates::UpdateService`.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::error::Error;
use std::net::{IpAddr, Ipv4Addr, TcpListener};
use std::sync::{Arc, Mutex};

use clap::Parser;
use kosh::ldap::connection::BoxFuture;
use kosh::updates::{UpdateService, UpdateStatus};
use kosh::{build_app, config::Config, state::AppState};
use tauri::{AppHandle, Url, WebviewUrl, WebviewWindowBuilder};
use tauri_plugin_dialog::{DialogExt, MessageDialogButtons, MessageDialogKind};
use tauri_plugin_updater::{Update, UpdaterExt};
use tracing_subscriber::EnvFilter;

/// Fixed so the page's origin (and with it localStorage: theme, saved
/// connections, search history) stays the same across launches. Falls back
/// to a random port when something else holds it.
const PREFERRED_PORT: u16 = 47390;

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .setup(|app| {
            let handle = app.handle().clone();
            let updates = Arc::new(DesktopUpdates { app: handle.clone(), pending: Mutex::new(None) });
            let url = start_server(updates.clone())?;
            WebviewWindowBuilder::new(app, "main", WebviewUrl::External(url))
                .title("Kosh")
                .inner_size(1280.0, 820.0)
                .min_inner_size(900.0, 600.0)
                .build()?;
            tauri::async_runtime::spawn(async move { prompt_if_update(updates).await });
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("error while running Kosh");
}

/// Binds the embedded server before the window opens, so the first page load
/// never races the listener. Returns the URL the webview should open.
fn start_server(updates: Arc<DesktopUpdates>) -> Result<Url, Box<dyn Error>> {
    // Same settings and environment variables as the server binary, except the
    // listen address: always loopback.
    let mut config = Config::parse_from(["kosh"]);
    config.host = IpAddr::V4(Ipv4Addr::LOCALHOST);
    config.allow_remote = false;

    let _ = tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_new(&config.log_level).unwrap_or_else(|_| EnvFilter::new("info")))
        .try_init();

    let listener = TcpListener::bind((config.host, PREFERRED_PORT)).or_else(|e| {
        tracing::warn!("port {PREFERRED_PORT} unavailable ({e}); using a random port, saved preferences will not apply");
        TcpListener::bind((config.host, 0))
    })?;
    listener.set_nonblocking(true)?;
    let addr = listener.local_addr()?;
    config.port = addr.port();

    let state = AppState::new(config).with_updates(updates);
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

/// Tauri updater behind the web UI's update hook.
struct DesktopUpdates {
    app: AppHandle,
    /// The update found by the last check, reused by `install`.
    pending: Mutex<Option<Update>>,
}

impl DesktopUpdates {
    async fn find(&self) -> Result<Option<Update>, String> {
        let update = self.app.updater().map_err(|e| e.to_string())?.check().await.map_err(|e| e.to_string())?;
        *self.pending.lock().unwrap() = update.clone();
        Ok(update)
    }
}

impl UpdateService for DesktopUpdates {
    fn check(&self) -> BoxFuture<'_, Result<UpdateStatus, String>> {
        Box::pin(async move {
            Ok(match self.find().await? {
                Some(u) => UpdateStatus::Available { version: u.version.clone(), notes: u.body.clone() },
                None => UpdateStatus::UpToDate,
            })
        })
    }

    fn install(&self) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let cached = self.pending.lock().unwrap().take();
            let update = match cached {
                Some(u) => u,
                None => self.find().await?.ok_or("Kosh is already up to date")?,
            };
            let app = self.app.clone();
            tauri::async_runtime::spawn(async move { install_and_restart(app, update).await });
            Ok(())
        })
    }
}

async fn install_and_restart(app: AppHandle, update: Update) {
    tracing::info!(version = %update.version, "downloading update");
    match update.download_and_install(|_, _| {}, || {}).await {
        Ok(()) => {
            tracing::info!("update installed; restarting");
            app.restart();
        }
        Err(e) => {
            tracing::error!("update failed: {e}");
            app.dialog()
                .message(format!("The update could not be installed.\n\n{e}"))
                .title("Update failed")
                .kind(MessageDialogKind::Error)
                .show(|_| {});
        }
    }
}

/// On launch: if a newer release exists, offer to install it.
async fn prompt_if_update(updates: Arc<DesktopUpdates>) {
    let update = match updates.find().await {
        Ok(Some(u)) => u,
        Ok(None) => return,
        Err(e) => {
            tracing::info!("update check skipped: {e}");
            return;
        }
    };
    let current = updates.app.package_info().version.to_string();
    let mut text = format!("Kosh {} is available. You have {current}.", update.version);
    if let Some(notes) = update.body.as_deref().map(str::trim).filter(|n| !n.is_empty()) {
        let short: String = notes.chars().take(600).collect();
        text.push_str("\n\n");
        text.push_str(&short);
    }
    text.push_str("\n\nInstall it now? Kosh will restart.");
    let app = updates.app.clone();
    updates
        .app
        .dialog()
        .message(text)
        .title("Update available")
        .kind(MessageDialogKind::Info)
        .buttons(MessageDialogButtons::OkCancelCustom("Install and Restart".into(), "Later".into()))
        .show(move |install| {
            if install {
                tauri::async_runtime::spawn(install_and_restart(app, update));
            }
        });
}
