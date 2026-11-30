//! Router-level tests that do not need an LDAP server.
mod common;
use axum::http::StatusCode;
use common::*;
use tower::ServiceExt;

#[tokio::test]
async fn healthz_ok() {
    let res = app().oneshot(get("/healthz")).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(body_string(res).await, "ok");
}

#[tokio::test]
async fn css_is_embedded() {
    let res = app().oneshot(get("/static/app.css")).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert!(res.headers()["content-type"].to_str().unwrap().starts_with("text/css"));
    assert!(body_string(res).await.contains("--"));
}

#[tokio::test]
async fn security_headers_present() {
    let res = app().oneshot(get("/healthz")).await.unwrap();
    let h = res.headers();
    assert!(h["content-security-policy"].to_str().unwrap().contains("default-src 'self'"));
    assert_eq!(h["x-content-type-options"], "nosniff");
    assert_eq!(h["referrer-policy"], "no-referrer");
    assert_eq!(h["cache-control"], "no-store");
}
