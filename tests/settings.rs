//! Settings page, update flow, logo and theme assets.
mod common;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::http::StatusCode;
use common::*;
use kosh::ldap::connection::BoxFuture;
use kosh::state::AppState;
use kosh::updates::{UpdateService, UpdateStatus};
use tower::ServiceExt;

const VERSION: &str = env!("CARGO_PKG_VERSION");

struct FakeUpdates {
    latest: Option<&'static str>,
    installs: AtomicUsize,
}

impl UpdateService for FakeUpdates {
    fn check(&self) -> BoxFuture<'_, Result<UpdateStatus, String>> {
        Box::pin(async move {
            Ok(match self.latest {
                Some(v) => UpdateStatus::Available { version: v.into(), notes: Some("Fixes <b>things</b>".into()) },
                None => UpdateStatus::UpToDate,
            })
        })
    }
    fn install(&self) -> BoxFuture<'_, Result<(), String>> {
        self.installs.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(()) })
    }
}

fn app_with_updates(latest: Option<&'static str>) -> (axum::Router, Arc<FakeUpdates>) {
    let fake = Arc::new(FakeUpdates { latest, installs: AtomicUsize::new(0) });
    let state = AppState::new(config(&[])).with_updates(fake.clone());
    (kosh::build_app(state), fake)
}

#[tokio::test]
async fn settings_page_is_public_and_shows_version_theme_and_about() {
    let res = app().oneshot(get("/settings")).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let html = body_string(res).await;
    assert!(html.contains(&format!("Version {VERSION}")), "{html}");
    assert!(html.contains(r#"name="theme" value="system""#));
    assert!(html.contains(r#"name="theme" value="light""#));
    assert!(html.contains(r#"name="theme" value="dark""#));
    assert!(html.contains("About"));
}

#[tokio::test]
async fn web_build_without_updater_links_to_releases() {
    let html = body_string(app().oneshot(get("/settings")).await.unwrap()).await;
    assert!(html.contains("https://github.com/bkrajendra/kosh/releases"));
    assert!(!html.contains(r#"action="/settings/update/check""#));
}

#[tokio::test]
async fn check_without_updater_is_not_found() {
    let res = app().oneshot(post_form("/settings/update/check", None, &[])).await.unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn desktop_build_offers_check_and_reports_available_update() {
    let (app, _) = app_with_updates(Some("9.9.9"));
    let html = body_string(app.clone().oneshot(get("/settings")).await.unwrap()).await;
    assert!(html.contains(r#"action="/settings/update/check""#), "{html}");

    let res = app.clone().oneshot(post_form("/settings/update/check", None, &[])).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let html = body_string(res).await;
    assert!(html.contains("Kosh 9.9.9 is available"), "{html}");
    assert!(html.contains("Fixes "), "release notes shown");
    assert!(!html.contains("<b>things</b>"), "release notes must be escaped");
    assert!(html.contains(r#"action="/settings/update/install""#));
}

#[tokio::test]
async fn check_reports_up_to_date() {
    let (app, _) = app_with_updates(None);
    let html = body_string(app.oneshot(post_form("/settings/update/check", None, &[])).await.unwrap()).await;
    assert!(html.contains("Kosh is up to date"), "{html}");
    assert!(!html.contains(r#"action="/settings/update/install""#));
}

#[tokio::test]
async fn install_starts_update_and_says_it_will_restart() {
    let (app, fake) = app_with_updates(Some("9.9.9"));
    let res = app.oneshot(post_form("/settings/update/install", None, &[])).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert!(body_string(res).await.contains("Kosh will restart"));
    assert_eq!(fake.installs.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn cross_site_install_is_refused() {
    let (app, fake) = app_with_updates(Some("9.9.9"));
    let mut req = post_form("/settings/update/install", None, &[]);
    req.headers_mut().insert("origin", "http://evil.example".parse().unwrap());
    let res = app.oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert_eq!(fake.installs.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn logged_in_settings_keep_the_toolbar() {
    let app = fake_app(&[]).await;
    let cookie = login(&app).await;
    let html = body_string(app.oneshot(get_with_cookie("/settings", &cookie)).await.unwrap()).await;
    assert!(html.contains("Log out"), "{html}");
}

#[tokio::test]
async fn logo_and_theme_script_are_served_and_linked() {
    let res = app().oneshot(get("/static/logo.png")).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()["content-type"], "image/png");
    let res = app().oneshot(get("/static/theme.js")).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert!(res.headers()["content-type"].to_str().unwrap().starts_with("text/javascript"));

    let html = body_string(app().oneshot(get("/")).await.unwrap()).await;
    assert!(html.contains(r#"<link rel="icon" href="/static/logo.png">"#), "{html}");
    assert!(html.contains(r#"<script src="/static/theme.js"></script>"#));
    assert!(html.contains(r#"<img class="brand-mark" src="/static/logo.png" alt="">"#));
    assert!(html.contains(r#"href="/settings""#));
}
