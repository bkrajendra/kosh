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
