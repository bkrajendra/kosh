//! Settings: appearance, version information and (desktop only) updates.
//!
//! Public: reachable before login, so the theme and version can be seen from
//! the login screen. Update actions are POSTs, covered by the origin guard.
use std::time::Instant;

use askama::Template;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};

use crate::error::{Alert, render};
use crate::state::AppState;
use crate::updates::{RELEASES_URL, UpdateStatus, VERSION};
use crate::web::middleware::cookie_session_id;
use crate::web::view::HeaderView;

/// What the update section shows after an action.
pub enum UpdateView {
    Idle,
    UpToDate,
    Available { version: String, notes: Option<String> },
    Installing,
}

#[derive(Template)]
#[template(path = "settings.html")]
pub struct SettingsPage {
    pub header: Option<HeaderView>,
    pub version: &'static str,
    pub releases_url: &'static str,
    pub can_update: bool,
    pub update: UpdateView,
    pub alerts: Vec<Alert>,
}

fn page_for(state: &AppState, headers: &HeaderMap, update: UpdateView, alerts: Vec<Alert>) -> SettingsPage {
    let header = cookie_session_id(headers)
        .and_then(|id| state.sessions.get(&id, Instant::now()))
        .map(|s| HeaderView::from(&s).section("settings"));
    SettingsPage {
        header,
        version: VERSION,
        releases_url: RELEASES_URL,
        can_update: state.updates.is_some(),
        update,
        alerts,
    }
}

pub async fn page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    render(&page_for(&state, &headers, UpdateView::Idle, vec![]))
}

pub async fn check_update(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(updates) = state.updates.clone() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let (view, alerts) = match updates.check().await {
        Ok(UpdateStatus::UpToDate) => (UpdateView::UpToDate, vec![]),
        Ok(UpdateStatus::Available { version, notes }) => (UpdateView::Available { version, notes }, vec![]),
        Err(e) => {
            tracing::warn!(error = %e, "update check failed");
            (UpdateView::Idle, vec![Alert { kind: "error", text: "Could not check for updates".into(), detail: Some(e) }])
        }
    };
    render(&page_for(&state, &headers, view, alerts))
}

pub async fn install_update(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(updates) = state.updates.clone() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let (view, alerts) = match updates.install().await {
        Ok(()) => (UpdateView::Installing, vec![]),
        Err(e) => {
            tracing::warn!(error = %e, "update install failed");
            (UpdateView::Idle, vec![Alert { kind: "error", text: "Could not install the update".into(), detail: Some(e) }])
        }
    };
    render(&page_for(&state, &headers, view, alerts))
}
