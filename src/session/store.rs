//! In-memory, server-side session store with idle and absolute timeouts.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use super::Session;

pub struct SessionStore {
    idle: Duration,
    absolute: Duration,
    map: RwLock<HashMap<String, Arc<Session>>>,
}

impl SessionStore {
    pub fn new(idle: Duration, absolute: Duration) -> Self {
        SessionStore { idle, absolute, map: RwLock::new(HashMap::new()) }
    }

    fn expired(&self, s: &Session, now: Instant) -> bool {
        let last = *s.last_seen.lock().unwrap();
        now.saturating_duration_since(last) > self.idle || now.saturating_duration_since(s.created) >= self.absolute
    }

    pub fn insert(&self, session: Session) -> Arc<Session> {
        let s = Arc::new(session);
        self.map.write().unwrap().insert(s.id.as_str().to_string(), s.clone());
        s
    }

    /// Look up a live session and record activity. An expired session is
    /// removed, its LDAP connection closed in the background, and `None` returned.
    pub fn get(&self, id: &str, now: Instant) -> Option<Arc<Session>> {
        let s = self.map.read().unwrap().get(id).cloned()?;
        if self.expired(&s, now) {
            if let Some(s) = self.remove(id) {
                tokio_close(s);
            }
            return None;
        }
        let mut last = s.last_seen.lock().unwrap();
        if now > *last {
            *last = now;
        }
        drop(last);
        Some(s)
    }

    pub fn remove(&self, id: &str) -> Option<Arc<Session>> {
        self.map.write().unwrap().remove(id)
    }

    /// Remove and return all expired sessions.
    pub fn sweep(&self, now: Instant) -> Vec<Arc<Session>> {
        let mut map = self.map.write().unwrap();
        let ids: Vec<String> = map.iter().filter(|(_, s)| self.expired(s, now)).map(|(k, _)| k.clone()).collect();
        ids.iter().filter_map(|k| map.remove(k)).collect()
    }

    pub fn len(&self) -> usize {
        self.map.read().unwrap().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Close an expired session's LDAP connection in the background when a Tokio
/// runtime is available (it always is inside the server).
fn tokio_close(s: Arc<Session>) {
    if let Ok(rt) = tokio::runtime::Handle::try_current() {
        rt.spawn(async move { s.close().await });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::{Session, SessionInfo};
    use std::time::{Duration, Instant};

    fn info() -> SessionInfo {
        SessionInfo {
            url: "ldap://h:389".into(),
            host: "h:389".into(),
            bind_dn: "cn=admin".into(),
            naming_contexts: vec![],
            base_dn: None,
            paged_supported: false,
            passmod_supported: false,
        }
    }

    fn store() -> SessionStore {
        SessionStore::new(Duration::from_secs(30 * 60), Duration::from_secs(8 * 3600))
    }

    #[test]
    fn ids_are_unique_and_64_hex() {
        let now = Instant::now();
        let a = Session::new(None, info(), now);
        let b = Session::new(None, info(), now);
        assert_ne!(a.id.as_str(), b.id.as_str());
        assert_eq!(a.id.as_str().len(), 64);
        assert!(a.id.as_str().chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a.csrf, b.csrf);
    }

    #[test]
    fn get_refreshes_and_finds_live_session() {
        let s = store();
        let now = Instant::now();
        let id = s.insert(Session::new(None, info(), now)).id.as_str().to_string();
        assert!(s.get(&id, now + Duration::from_secs(29 * 60)).is_some());
        // activity at 29m pushes idle expiry to 59m
        assert!(s.get(&id, now + Duration::from_secs(58 * 60)).is_some());
        assert!(s.get("nope", now).is_none());
    }

    #[test]
    fn get_expires_after_idle() {
        let s = store();
        let now = Instant::now();
        let id = s.insert(Session::new(None, info(), now)).id.as_str().to_string();
        assert!(s.get(&id, now + Duration::from_secs(31 * 60)).is_none());
        // and it was removed
        assert!(s.get(&id, now).is_none());
    }

    #[test]
    fn get_expires_after_absolute_even_if_active() {
        let s = store();
        let now = Instant::now();
        let id = s.insert(Session::new(None, info(), now)).id.as_str().to_string();
        let mut t = now;
        for _ in 0..(8 * 3) {
            t += Duration::from_secs(20 * 60);
            if t < now + Duration::from_secs(8 * 3600) {
                assert!(s.get(&id, t).is_some());
            }
        }
        assert!(s.get(&id, now + Duration::from_secs(8 * 3600 + 1)).is_none());
    }

    #[test]
    fn sweep_returns_expired() {
        let s = store();
        let now = Instant::now();
        s.insert(Session::new(None, info(), now));
        let later = now + Duration::from_secs(10);
        let keep = s.insert(Session::new(None, info(), later)).id.as_str().to_string();
        let gone = s.sweep(now + Duration::from_secs(30 * 60 + 5));
        assert_eq!(gone.len(), 1);
        assert!(s.get(&keep, now + Duration::from_secs(30 * 60 + 5)).is_some());
    }

    #[test]
    fn remove_returns_session() {
        let s = store();
        let id = s.insert(Session::new(None, info(), Instant::now())).id.as_str().to_string();
        assert!(s.remove(&id).is_some());
        assert!(s.remove(&id).is_none());
    }

    #[test]
    fn debug_redacts_id() {
        let sess = Session::new(None, info(), Instant::now());
        let dbg = format!("{:?}", sess.id);
        assert_eq!(dbg, "SessionId(<redacted>)");
        assert!(!format!("{sess:?}").contains(sess.id.as_str()));
        assert!(!format!("{sess:?}").contains(&sess.csrf));
    }

    #[test]
    fn ct_eq_works() {
        assert!(crate::session::ct_eq("abc", "abc"));
        assert!(!crate::session::ct_eq("abc", "abd"));
        assert!(!crate::session::ct_eq("abc", "ab"));
    }
}
