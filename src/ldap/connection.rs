//! LDAP URL validation, connection setup and the authentication interface.
//!
//! Authentication sits behind [`Authenticator`] so a later release can add an
//! end-user bind mode without touching the direct-manager flow (spec §8.4).

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use ldap3::{Ldap, LdapConnAsync, LdapConnSettings};
use secrecy::{ExposeSecret, SecretString};

use super::discovery::{RootDse, read_root_dse};
use crate::config::Config;
use crate::error::AppError;

/// Timeouts and limits applied to every LDAP operation.
#[derive(Debug, Clone, Copy)]
pub struct LdapLimits {
    pub connect_timeout: Duration,
    pub op_timeout: Duration,
    pub size_limit: i32,
    pub time_limit: i32,
}

impl Default for LdapLimits {
    /// The spec's default values (§12).
    fn default() -> Self {
        LdapLimits {
            connect_timeout: Duration::from_secs(5),
            op_timeout: Duration::from_secs(15),
            size_limit: 500,
            time_limit: 15,
        }
    }
}

impl LdapLimits {
    pub fn from_config(c: &Config) -> Self {
        LdapLimits {
            connect_timeout: Duration::from_secs(c.ldap_connect_timeout_seconds),
            op_timeout: Duration::from_secs(c.ldap_operation_timeout_seconds),
            size_limit: c.ldap_search_size_limit.max(1),
            time_limit: c.ldap_search_time_limit_seconds.max(0),
        }
    }
}

/// Validate an `ldap://` URL. Returns (normalized URL, `host:port` for display).
pub fn validate_url(url: &str) -> Result<(String, String), AppError> {
    let url = url.trim();
    let bad = || AppError::InvalidInput("Invalid LDAP URL. Use the form ldap://host:port".into());
    let (scheme, rest) = url.split_once("://").ok_or_else(bad)?;
    match scheme.to_ascii_lowercase().as_str() {
        "ldap" => {}
        "ldaps" => {
            return Err(AppError::InvalidInput(
                "TLS (ldaps://) is not supported in this release; use ldap://".into(),
            ));
        }
        _ => return Err(bad()),
    }
    let hostport = rest.split('/').next().unwrap_or("");
    if hostport.contains('@') || hostport.contains('?') {
        return Err(bad());
    }
    let (host, port) = if let Some(v6) = hostport.strip_prefix('[') {
        let (h, after) = v6.split_once(']').ok_or_else(bad)?;
        (format!("[{h}]"), after.strip_prefix(':'))
    } else {
        match hostport.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), Some(p)),
            None => (hostport.to_string(), None),
        }
    };
    if host.is_empty() || host == "[]" {
        return Err(bad());
    }
    let port: u16 = match port {
        None => 389,
        Some(p) => p.parse().map_err(|_| bad())?,
    };
    if port == 0 {
        return Err(bad());
    }
    let hp = format!("{host}:{port}");
    Ok((format!("ldap://{hp}"), hp))
}

/// What the login form submits. The password is wrapped so it cannot be
/// printed by accident and is zeroized on drop.
pub struct LoginRequest {
    pub url: String,
    pub bind_dn: String,
    pub password: SecretString,
    pub base_dn: Option<String>,
}

impl std::fmt::Debug for LoginRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginRequest").field("url", &self.url).field("bind_dn", &self.bind_dn).finish_non_exhaustive()
    }
}

impl LoginRequest {
    pub fn new(url: &str, bind_dn: &str, password: &str, base_dn: Option<&str>) -> Self {
        LoginRequest {
            url: url.to_string(),
            bind_dn: bind_dn.to_string(),
            password: SecretString::from(password.to_string()),
            base_dn: base_dn.map(String::from),
        }
    }
}

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// An authenticated connection plus what the server told us about itself.
pub struct Authenticated {
    pub ldap: Ldap,
    pub root_dse: RootDse,
}

impl std::fmt::Debug for Authenticated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Authenticated").field("root_dse", &self.root_dse).finish_non_exhaustive()
    }
}

/// Produces an authenticated LDAP connection for a login attempt.
pub trait Authenticator: Send + Sync {
    fn authenticate<'a>(&'a self, req: &'a LoginRequest) -> BoxFuture<'a, Result<Authenticated, AppError>>;
}

/// Initial mode: simple bind with exactly the DN and password the admin typed.
pub struct DirectBind {
    limits: LdapLimits,
}

impl DirectBind {
    pub fn new(limits: LdapLimits) -> Self {
        DirectBind { limits }
    }

    async fn bind(&self, req: &LoginRequest) -> Result<Authenticated, AppError> {
        let (url, _) = validate_url(&req.url)?;
        if req.bind_dn.trim().is_empty() {
            return Err(AppError::InvalidInput("Bind DN is required".into()));
        }
        // An empty password would be an unauthenticated bind that many servers accept.
        if req.password.expose_secret().is_empty() {
            return Err(AppError::InvalidInput("A password is required".into()));
        }
        let settings = LdapConnSettings::new().set_conn_timeout(self.limits.connect_timeout);
        let (conn, mut ldap) = LdapConnAsync::with_settings(settings, &url).await.map_err(AppError::from_connect)?;
        ldap3::drive!(conn);
        let res = ldap
            .with_timeout(self.limits.op_timeout)
            .simple_bind(req.bind_dn.trim(), req.password.expose_secret())
            .await
            .map_err(AppError::from_ldap)?;
        if res.rc != 0 {
            let _ = ldap.unbind().await;
            return Err(AppError::from_result(&res));
        }
        let root_dse = read_root_dse(&mut ldap, &self.limits).await;
        Ok(Authenticated { ldap, root_dse })
    }
}

impl Authenticator for DirectBind {
    fn authenticate<'a>(&'a self, req: &'a LoginRequest) -> BoxFuture<'a, Result<Authenticated, AppError>> {
        Box::pin(self.bind(req))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_url_rejects_ldaps() {
        let e = validate_url("ldaps://h:636").unwrap_err();
        assert!(e.to_string().contains("not supported"));
        assert!(validate_url("http://h").is_err());
        assert!(validate_url("h:389").is_err());
    }

    #[test]
    fn validate_url_requires_host() {
        assert!(validate_url("ldap://").is_err());
        assert!(validate_url("ldap://:389").is_err());
        assert!(validate_url("ldap://h:notaport").is_err());
    }

    #[test]
    fn validate_url_default_port() {
        assert_eq!(validate_url("ldap://dir.example").unwrap(), ("ldap://dir.example:389".into(), "dir.example:389".into()));
        assert_eq!(
            validate_url(" LDAP://10.1.27.18:1389/ ").unwrap(),
            ("ldap://10.1.27.18:1389".into(), "10.1.27.18:1389".into())
        );
        assert_eq!(validate_url("ldap://[::1]:1389").unwrap().1, "[::1]:1389");
    }

    #[tokio::test]
    async fn direct_bind_rejects_empty_password_without_connecting() {
        let auth = DirectBind::new(LdapLimits::default());
        // unroutable address: if we tried to connect the test would hang/timeout
        let req = LoginRequest::new("ldap://192.0.2.1:389", "cn=admin", "", None);
        let e = auth.authenticate(&req).await.unwrap_err();
        assert!(e.to_string().contains("password"), "{e}");
    }
}
