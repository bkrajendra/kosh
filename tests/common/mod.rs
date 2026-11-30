#![allow(dead_code)]
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, header};
use clap::Parser;
use http_body_util::BodyExt;
use ldap_explorer::error::AppError;
use ldap_explorer::ldap::connection::{Authenticated, Authenticator, BoxFuture, LdapLimits, LoginRequest};
use ldap_explorer::ldap::discovery::RootDse;
use ldap_explorer::{build_app, config::Config, state::AppState};
use secrecy::ExposeSecret;

pub fn config(args: &[&str]) -> Config {
    let mut v = vec!["ldap-explorer"];
    v.extend_from_slice(args);
    Config::parse_from(v)
}

pub fn app() -> axum::Router {
    build_app(AppState::new(config(&[])))
}

/// Authenticator double: hands out an `Ldap` handle connected to a silent TCP
/// listener (no LDAP traffic is answered). Password "bad" fails with rc 49;
/// bind DN "cn=nodse" yields an empty Root DSE.
pub struct FakeAuth {
    addr: std::net::SocketAddr,
}

impl FakeAuth {
    pub async fn start() -> Arc<FakeAuth> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { return };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    use tokio::io::AsyncReadExt;
                    while matches!(sock.read(&mut buf).await, Ok(n) if n > 0) {}
                });
            }
        });
        Arc::new(FakeAuth { addr })
    }
}

impl Authenticator for FakeAuth {
    fn authenticate<'a>(&'a self, req: &'a LoginRequest) -> BoxFuture<'a, Result<Authenticated, AppError>> {
        Box::pin(async move {
            if req.password.expose_secret() == "bad" {
                return Err(AppError::from_result(&ldap3::LdapResult {
                    rc: 49,
                    matched: String::new(),
                    text: String::new(),
                    refs: vec![],
                    ctrls: vec![],
                }));
            }
            let (conn, ldap) = ldap3::LdapConnAsync::new(&format!("ldap://{}", self.addr)).await.unwrap();
            ldap3::drive!(conn);
            let root_dse = if req.bind_dn == "cn=nodse" {
                RootDse::default()
            } else {
                RootDse { naming_contexts: vec!["dc=example,dc=org".into()], ..Default::default() }
            };
            Ok(Authenticated { ldap, root_dse })
        })
    }
}

/// The fake socket never answers LDAP requests, so pages that query the
/// directory wait for the operation timeout; keep it short in tests.
pub async fn fake_app(args: &[&str]) -> axum::Router {
    let auth = FakeAuth::start().await;
    let mut all = vec!["--ldap-operation-timeout-seconds", "1"];
    all.extend_from_slice(args);
    build_app(AppState::with_auth(config(&all), auth))
}

pub fn get(uri: &str) -> Request<Body> {
    Request::builder().uri(uri).header(header::HOST, "localhost:8080").body(Body::empty()).unwrap()
}

pub fn get_with_cookie(uri: &str, cookie: &str) -> Request<Body> {
    Request::builder()
        .uri(uri)
        .header(header::HOST, "localhost:8080")
        .header(header::COOKIE, cookie)
        .body(Body::empty())
        .unwrap()
}

fn enc(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
            b' ' => "+".into(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

pub fn form_body(pairs: &[(&str, &str)]) -> String {
    pairs.iter().map(|(k, v)| format!("{}={}", enc(k), enc(v))).collect::<Vec<_>>().join("&")
}

pub fn post_form(uri: &str, cookie: Option<&str>, pairs: &[(&str, &str)]) -> Request<Body> {
    let mut b = Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::HOST, "localhost:8080")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    b.body(Body::from(form_body(pairs))).unwrap()
}

pub async fn body_string(res: axum::response::Response) -> String {
    let b = res.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8_lossy(&b).into_owned()
}

/// `name=value` of the session cookie from a Set-Cookie response header.
pub fn session_cookie(res: &axum::response::Response) -> Option<String> {
    res.headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with("ldapx_sid=") && !v.contains("Max-Age=0"))
        .map(|v| v.split(';').next().unwrap().to_string())
}

pub fn csrf_from(html: &str) -> String {
    let marker = "name=\"csrf\" value=\"";
    let i = html.find(marker).expect("csrf field") + marker.len();
    html[i..].split('"').next().unwrap().to_string()
}

pub fn location(res: &axum::response::Response) -> String {
    res.headers()[header::LOCATION].to_str().unwrap().to_string()
}

/// Log in through the router with the fake authenticator; returns the cookie.
pub async fn login(app: &axum::Router) -> String {
    use tower::ServiceExt;
    let res = app
        .clone()
        .oneshot(post_form(
            "/connect",
            None,
            &[("url", "ldap://dir.example:389"), ("bind_dn", "cn=admin"), ("password", "pw"), ("base_dn", "")],
        ))
        .await
        .unwrap();
    session_cookie(&res).expect("login cookie")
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
        use ldap_explorer::ldap::connection::DirectBind;
        let req = LoginRequest::new(&self.url, &self.bind_dn, &self.password, None);
        DirectBind::new(LdapLimits::default()).authenticate(&req).await.expect("bind").ldap
    }
}
