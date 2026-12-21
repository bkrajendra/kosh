//! HTTP layer: router assembly and cross-cutting middleware.
pub mod handlers;
pub mod middleware;
pub mod view;

use axum::Router;
use axum::extract::{DefaultBodyLimit, Request};
use axum::http::{HeaderValue, header};
use axum::middleware::{self as mw, Next};
use axum::response::Response;
use axum::routing::{get, post};

use crate::assets;
use crate::state::AppState;
use handlers::{auth, entry, membership, mutation, password, search, settings, tree};

/// Maximum accepted request body (forms only; no uploads).
pub const BODY_LIMIT: usize = 256 * 1024;

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(auth::index))
        .route("/connect", post(auth::connect))
        .route("/logout", post(auth::logout))
        .route("/choose-base", get(auth::choose_base))
        .route("/base", post(auth::set_base))
        .route("/explorer", get(tree::explorer))
        .route("/tree/children", get(tree::children))
        .route("/entry", get(entry::entry))
        .route("/entry/binary", get(entry::binary))
        .route("/search", get(search::search))
        .route("/entries/new", get(mutation::new_form))
        .route("/entries", post(mutation::create))
        .route("/entry/edit", get(mutation::edit_form))
        .route("/entry/modify", post(mutation::modify))
        .route("/entry/rename", get(mutation::rename_form).post(mutation::rename))
        .route("/entry/delete", get(mutation::delete_form).post(mutation::delete))
        .route("/entry/password", get(password::form).post(password::set))
        .route("/entry/members", get(membership::members_form).post(membership::members_post))
        .route("/entry/members/lookup", get(membership::members_lookup))
        .route("/entry/groups", get(membership::groups_form).post(membership::groups_post))
        .route("/entry/groups/lookup", get(membership::groups_lookup))
        .route("/settings", get(settings::page))
        .route("/settings/update/check", post(settings::check_update))
        .route("/settings/update/install", post(settings::install_update))
        .route("/healthz", get(healthz))
        .route("/static/app.css", get(assets::css))
        .route("/static/app.js", get(assets::js))
        .route("/static/icons.svg", get(assets::icons))
        .route("/static/logo.png", get(assets::logo))
        .route("/static/theme.js", get(assets::theme_js))
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
        .layer(mw::from_fn(middleware::origin_guard))
        .layer(mw::from_fn(security_headers))
        .layer(mw::from_fn(middleware::log_requests))
        .with_state(state)
}

async fn healthz() -> &'static str {
    "ok"
}

async fn security_headers(req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'"),
    );
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("same-origin"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}
