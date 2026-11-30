//! Shared application state.
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::config::Config;
use crate::ldap::connection::{Authenticator, DirectBind, LdapLimits};
use crate::session::SessionStore;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub sessions: Arc<SessionStore>,
    pub auth: Arc<dyn Authenticator>,
    pub limits: LdapLimits,
}

impl AppState {
    /// Production state: direct simple bind.
    pub fn new(config: Config) -> Self {
        let limits = LdapLimits::from_config(&config);
        Self::with_auth(config, Arc::new(DirectBind::new(limits)))
    }

    pub fn with_auth(config: Config, auth: Arc<dyn Authenticator>) -> Self {
        let limits = LdapLimits::from_config(&config);
        let sessions = Arc::new(SessionStore::new(config.session_idle(), config.session_absolute()));
        AppState { config: Arc::new(config), sessions, auth, limits }
    }

    /// Periodically expire sessions and close their LDAP connections.
    pub fn spawn_sweeper(&self) -> tokio::task::JoinHandle<()> {
        let sessions = self.sessions.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(60));
            loop {
                tick.tick().await;
                for s in sessions.sweep(Instant::now()) {
                    tracing::info!(bind_dn = %s.bind_dn, "session expired");
                    s.close().await;
                }
            }
        })
    }
}
