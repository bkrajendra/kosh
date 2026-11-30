//! Application version and the optional self-update hook.
//!
//! The web server build has no updater: new versions are deployed by hand.
//! The desktop app plugs in an implementation backed by the Tauri updater,
//! so the server-rendered Settings page can check for and install releases.
use crate::ldap::connection::BoxFuture;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const RELEASES_URL: &str = "https://github.com/bkrajendra/kosh/releases";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateStatus {
    UpToDate,
    Available { version: String, notes: Option<String> },
}

pub trait UpdateService: Send + Sync {
    /// Ask the release feed whether a newer version exists.
    fn check(&self) -> BoxFuture<'_, Result<UpdateStatus, String>>;
    /// Start downloading and installing the newest version in the background.
    /// Returns once the work has started; the app restarts when it finishes.
    fn install(&self) -> BoxFuture<'_, Result<(), String>>;
}
