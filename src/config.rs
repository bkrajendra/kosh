//! Runtime configuration from environment variables and command-line options.
//!
//! No configuration file is needed. The LDAP password is never configurable:
//! the administrator types it at login.

use std::net::IpAddr;
use std::time::Duration;

#[derive(Debug, Clone, clap::Parser)]
#[command(name = "ldap-explorer", version, about = "Browser-based LDAP directory explorer")]
pub struct Config {
    /// Interface to listen on. Non-loopback addresses also need --allow-remote.
    #[arg(long, env = "APP_HOST", default_value = "127.0.0.1")]
    pub host: IpAddr,
    #[arg(long, env = "APP_PORT", default_value_t = 8080)]
    pub port: u16,
    /// tracing filter, e.g. `info` or `ldap_explorer=debug`.
    #[arg(long, env = "APP_LOG_LEVEL", default_value = "info")]
    pub log_level: String,
    /// Explicitly allow listening on a non-loopback interface (plain HTTP, plain LDAP).
    #[arg(long, env = "APP_ALLOW_REMOTE", default_value_t = false)]
    pub allow_remote: bool,
    #[arg(long, env = "SESSION_IDLE_TIMEOUT_MINUTES", default_value_t = 30)]
    pub session_idle_timeout_minutes: u64,
    #[arg(long, env = "SESSION_ABSOLUTE_TIMEOUT_HOURS", default_value_t = 8)]
    pub session_absolute_timeout_hours: u64,
    #[arg(long, env = "LDAP_CONNECT_TIMEOUT_SECONDS", default_value_t = 5)]
    pub ldap_connect_timeout_seconds: u64,
    #[arg(long, env = "LDAP_OPERATION_TIMEOUT_SECONDS", default_value_t = 15)]
    pub ldap_operation_timeout_seconds: u64,
    #[arg(long, env = "LDAP_SEARCH_SIZE_LIMIT", default_value_t = 500)]
    pub ldap_search_size_limit: i32,
    #[arg(long, env = "LDAP_SEARCH_TIME_LIMIT_SECONDS", default_value_t = 15)]
    pub ldap_search_time_limit_seconds: i32,
    /// Prefills the login form only; never used to authenticate automatically.
    #[arg(long, env = "DEFAULT_LDAP_URL")]
    pub default_ldap_url: Option<String>,
    /// Prefills the login form only.
    #[arg(long, env = "DEFAULT_BASE_DN")]
    pub default_base_dn: Option<String>,
}

impl Config {
    /// Refuse non-loopback listeners unless explicitly allowed (spec §12, §13).
    pub fn validate_bind(&self) -> Result<(), String> {
        if self.host.is_loopback() || self.allow_remote {
            Ok(())
        } else {
            Err(format!(
                "refusing to listen on non-loopback address {}: this release uses plain HTTP and plain LDAP. \
                 Set APP_ALLOW_REMOTE=true (or --allow-remote) only on a trusted, isolated network.",
                self.host
            ))
        }
    }

    pub fn session_idle(&self) -> Duration {
        Duration::from_secs(self.session_idle_timeout_minutes * 60)
    }

    pub fn session_absolute(&self) -> Duration {
        Duration::from_secs(self.session_absolute_timeout_hours * 3600)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    fn parse(args: &[&str]) -> Config {
        let mut v = vec!["ldap-explorer"];
        v.extend_from_slice(args);
        Config::parse_from(v)
    }

    #[test]
    fn defaults_match_spec() {
        let c = parse(&[]);
        assert_eq!(c.host.to_string(), "127.0.0.1");
        assert_eq!(c.port, 8080);
        assert_eq!(c.log_level, "info");
        assert!(!c.allow_remote);
        assert_eq!(c.session_idle_timeout_minutes, 30);
        assert_eq!(c.session_absolute_timeout_hours, 8);
        assert_eq!(c.ldap_connect_timeout_seconds, 5);
        assert_eq!(c.ldap_operation_timeout_seconds, 15);
        assert_eq!(c.ldap_search_size_limit, 500);
        assert_eq!(c.ldap_search_time_limit_seconds, 15);
        assert!(c.default_ldap_url.is_none());
        assert!(c.default_base_dn.is_none());
    }

    #[test]
    fn non_loopback_requires_allow_remote() {
        assert!(parse(&[]).validate_bind().is_ok());
        assert!(parse(&["--host", "0.0.0.0"]).validate_bind().is_err());
        assert!(parse(&["--host", "10.0.0.5"]).validate_bind().is_err());
        assert!(parse(&["--host", "0.0.0.0", "--allow-remote"]).validate_bind().is_ok());
        assert!(parse(&["--host", "::1"]).validate_bind().is_ok());
    }
}
