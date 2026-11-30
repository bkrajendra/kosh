//! Explorer page and lazy tree loading.
use askama::Template;
use axum::response::{IntoResponse, Redirect, Response};

use crate::error::{Alert, render};
use crate::web::middleware::SessionCtx;
use crate::web::view::HeaderView;

#[derive(Template)]
#[template(path = "explorer.html")]
pub struct ExplorerPage {
    pub header: HeaderView,
    pub alerts: Vec<Alert>,
}

pub async fn explorer(ctx: SessionCtx) -> Response {
    if ctx.session.base_dn().is_none() {
        return Redirect::to("/choose-base").into_response();
    }
    render(&ExplorerPage { header: HeaderView::from(&ctx.session), alerts: vec![] })
}
