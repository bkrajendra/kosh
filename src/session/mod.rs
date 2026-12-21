//! Web sessions. Each session owns one authenticated LDAP connection.
//!
//! Only an opaque random ID goes to the browser. The LDAP connection, bind DN
//! and CSRF token stay on the server; the password is never stored at all.

pub mod store;

use std::fmt;
use std::sync::{Mutex, RwLock};
use std::time::Instant;

use crate::membership::MemberChange;
use crate::mutate::ModSpec;

pub use store::SessionStore;

/// 32 bytes of OS randomness, hex encoded.
pub fn new_token() -> String {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).expect("OS random number generator unavailable");
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Constant-time string comparison for secrets.
pub fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SessionId(String);

impl SessionId {
    fn generate() -> Self {
        SessionId(new_token())
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionId(<redacted>)")
    }
}

/// A write operation awaiting the user's confirmation. Stored server-side so
/// the confirm request cannot alter what was previewed.
#[derive(Debug, Clone)]
pub enum PendingOp {
    Modify { dn: String, mods: Vec<ModSpec> },
    Rename { dn: String, new_rdn: String, new_parent: Option<String>, delete_old: bool },
    /// Group membership changes made from the entry `dn` (a group or a user).
    Membership { dn: String, changes: Vec<MemberChange> },
}

/// Connection facts captured at login.
#[derive(Debug, Clone)]
pub struct SessionInfo {
    pub url: String,
    pub host: String,
    pub bind_dn: String,
    pub naming_contexts: Vec<String>,
    pub base_dn: Option<String>,
    pub paged_supported: bool,
    /// Root DSE lists the Password Modify extended operation.
    pub passmod_supported: bool,
}

pub struct Session {
    pub id: SessionId,
    /// Serializes all LDAP operations of this session. `None` once closed.
    pub ldap: tokio::sync::Mutex<Option<ldap3::Ldap>>,
    pub url: String,
    pub host: String,
    pub bind_dn: String,
    pub naming_contexts: Vec<String>,
    pub base_dn: RwLock<Option<String>>,
    pub paged_supported: bool,
    pub passmod_supported: bool,
    pub csrf: String,
    pub created: Instant,
    pub last_seen: Mutex<Instant>,
    pending: Mutex<Option<(String, PendingOp)>>,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("id", &self.id)
            .field("host", &self.host)
            .field("bind_dn", &self.bind_dn)
            .finish_non_exhaustive()
    }
}

impl Session {
    pub fn new(ldap: Option<ldap3::Ldap>, info: SessionInfo, now: Instant) -> Self {
        Session {
            id: SessionId::generate(),
            ldap: tokio::sync::Mutex::new(ldap),
            url: info.url,
            host: info.host,
            bind_dn: info.bind_dn,
            naming_contexts: info.naming_contexts,
            base_dn: RwLock::new(info.base_dn),
            paged_supported: info.paged_supported,
            passmod_supported: info.passmod_supported,
            csrf: new_token(),
            created: now,
            last_seen: Mutex::new(now),
            pending: Mutex::new(None),
        }
    }

    pub fn base_dn(&self) -> Option<String> {
        self.base_dn.read().unwrap().clone()
    }

    pub fn set_base_dn(&self, dn: String) {
        *self.base_dn.write().unwrap() = Some(dn);
    }

    /// Store an operation for confirmation; returns its one-time token.
    pub fn set_pending(&self, op: PendingOp) -> String {
        let token = new_token();
        *self.pending.lock().unwrap() = Some((token.clone(), op));
        token
    }

    /// Take the pending operation if the token matches (one-time use).
    pub fn take_pending(&self, token: &str) -> Option<PendingOp> {
        let mut guard = self.pending.lock().unwrap();
        match guard.as_ref() {
            Some((t, _)) if ct_eq(t, token) => guard.take().map(|(_, op)| op),
            _ => None,
        }
    }

    /// Unbind and drop the LDAP connection. Errors are ignored: the session is
    /// going away regardless.
    pub async fn close(&self) {
        if let Some(mut ldap) = self.ldap.lock().await.take() {
            let _ = ldap.unbind().await;
        }
    }
}
