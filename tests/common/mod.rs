#![allow(dead_code)]
use axum::body::Body;
use axum::http::Request;
use clap::Parser;
use http_body_util::BodyExt;
use ldap_explorer::{build_app, config::Config, state::AppState};

pub fn config(args: &[&str]) -> Config {
    let mut v = vec!["ldap-explorer"];
    v.extend_from_slice(args);
    Config::parse_from(v)
}

pub fn app() -> axum::Router {
    build_app(AppState::new(config(&[])))
}

pub fn get(uri: &str) -> Request<Body> {
    Request::builder().uri(uri).body(Body::empty()).unwrap()
}

pub async fn body_string(res: axum::response::Response) -> String {
    let b = res.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8_lossy(&b).into_owned()
}

pub struct LdapEnv {
    pub url: String,
    pub bind_dn: String,
    pub password: String,
    pub base: String,
}

/// Test LDAP server settings, or None (test skipped) when LDAP_TEST_URL is unset.
pub fn ldap_env() -> Option<LdapEnv> {
    let url = std::env::var("LDAP_TEST_URL").ok()?;
    Some(LdapEnv {
        url,
        bind_dn: std::env::var("LDAP_TEST_BIND_DN").expect("LDAP_TEST_BIND_DN"),
        password: std::env::var("LDAP_TEST_PASSWORD").expect("LDAP_TEST_PASSWORD"),
        base: std::env::var("LDAP_TEST_BASE").expect("LDAP_TEST_BASE"),
    })
}

impl LdapEnv {
    pub async fn bind(&self) -> ldap3::Ldap {
        use ldap_explorer::ldap::connection::{Authenticator, DirectBind, LdapLimits, LoginRequest};
        let req = LoginRequest::new(&self.url, &self.bind_dn, &self.password, None);
        DirectBind::new(LdapLimits::default()).authenticate(&req).await.expect("bind")
    }
}
