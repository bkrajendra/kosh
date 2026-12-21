//! Login, logout and base-DN selection.
use std::time::Instant;

use askama::Template;
use axum::extract::{Form, State};
use axum::http::{HeaderMap, header};
use axum::response::{IntoResponse, Redirect, Response};
use serde::Deserialize;

use crate::error::{Alert, AppError, render};
use crate::ldap::connection::{LoginRequest, validate_url};
use crate::ldap::discovery::resolve_base;
use crate::ldap::dn::validate_dn;
use crate::session::{Session, SessionInfo};
use crate::state::AppState;
use crate::web::middleware::{SessionCtx, clear_cookie, cookie_session_id, session_cookie};
use crate::web::view::HeaderView;

#[derive(Template)]
#[template(path = "login.html")]
pub struct LoginPage {
    pub url: String,
    pub bind_dn: String,
    pub base_dn: String,
    pub alerts: Vec<Alert>,
}

pub async fn index(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(id) = cookie_session_id(&headers)
        && state.sessions.get(&id, Instant::now()).is_some()
    {
        return Redirect::to("/explorer").into_response();
    }
    let page = LoginPage {
        url: state.config.default_ldap_url.clone().unwrap_or_default(),
        bind_dn: String::new(),
        base_dn: state.config.default_base_dn.clone().unwrap_or_default(),
        alerts: vec![],
    };
    render(&page)
}

#[derive(Deserialize)]
pub struct ConnectForm {
    #[serde(default)]
    url: String,
    #[serde(default)]
    bind_dn: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    base_dn: String,
}

pub async fn connect(State(state): State<AppState>, headers: HeaderMap, Form(form): Form<ConnectForm>) -> Response {
    let ConnectForm { url, bind_dn, password, base_dn } = form;
    let req = LoginRequest::new(&url, &bind_dn, &password, None);
    drop(password);
    let fail = |e: AppError| {
        let status = e.status();
        let page = LoginPage { url: url.clone(), bind_dn: bind_dn.clone(), base_dn: base_dn.clone(), alerts: vec![e.alert()] };
        (status, render(&page)).into_response()
    };

    let (norm_url, host) = match validate_url(&url) {
        Ok(v) => v,
        Err(e) => return fail(e),
    };
    if req.bind_dn.trim().is_empty() {
        return fail(AppError::InvalidInput("Bind DN is required".into()));
    }
    let user_base = match base_dn.trim() {
        "" => None,
        b => match validate_dn(b) {
            Ok(b) => Some(b),
            Err(e) => return fail(e),
        },
    };
    let authed = match state.auth.authenticate(&req).await {
        Ok(a) => a,
        Err(e) => {
            tracing::info!(%host, bind_dn = %req.bind_dn, "bind failed");
            return fail(e);
        }
    };

    // Drop any previous session presented by this browser.
    if let Some(old) = cookie_session_id(&headers).and_then(|id| state.sessions.remove(&id)) {
        old.close().await;
    }
    let base = resolve_base(user_base.as_deref(), &authed.root_dse);
    let info = SessionInfo {
        url: norm_url,
        host: host.clone(),
        bind_dn: req.bind_dn.trim().to_string(),
        naming_contexts: authed.root_dse.naming_contexts.clone(),
        base_dn: base.clone(),
        paged_supported: authed.root_dse.supports_paging(),
        passmod_supported: authed.root_dse.supports_password_modify(),
    };
    let session = state.sessions.insert(Session::new(Some(authed.ldap), info, Instant::now()));
    tracing::info!(%host, bind_dn = %session.bind_dn, "bind succeeded; session created");
    let target = if base.is_some() { "/explorer" } else { "/choose-base" };
    ([(header::SET_COOKIE, session_cookie(session.id.as_str()))], Redirect::to(target)).into_response()
}

#[derive(Deserialize)]
pub struct CsrfForm {
    #[serde(default)]
    csrf: String,
}

pub async fn logout(ctx: SessionCtx, Form(form): Form<CsrfForm>) -> Response {
    if let Err(e) = ctx.check_csrf(&form.csrf) {
        return e.into_response();
    }
    if let Some(s) = ctx.state.sessions.remove(ctx.session.id.as_str()) {
        s.close().await;
    }
    tracing::info!(bind_dn = %ctx.session.bind_dn, "logged out");
    ([(header::SET_COOKIE, clear_cookie())], Redirect::to("/")).into_response()
}

#[derive(Template)]
#[template(path = "choose_base.html")]
pub struct ChooseBasePage {
    pub header: HeaderView,
    pub naming_contexts: Vec<String>,
    pub current: String,
    pub alerts: Vec<Alert>,
}

fn choose_page(ctx: &SessionCtx, alerts: Vec<Alert>, current: String) -> ChooseBasePage {
    ChooseBasePage {
        header: HeaderView::from(&ctx.session),
        naming_contexts: ctx.session.naming_contexts.clone(),
        current,
        alerts,
    }
}

pub async fn choose_base(ctx: SessionCtx) -> Response {
    let mut alerts = vec![];
    if ctx.session.naming_contexts.is_empty() {
        alerts.push(Alert::info(
            "The server did not report any naming contexts (the Root DSE may be restricted). Enter a base DN to browse.",
        ));
    }
    let current = ctx.session.base_dn().unwrap_or_default();
    render(&choose_page(&ctx, alerts, current))
}

#[derive(Deserialize)]
pub struct BaseForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    base_dn: String,
    #[serde(default)]
    base_choice: String,
}

pub async fn set_base(ctx: SessionCtx, Form(form): Form<BaseForm>) -> Response {
    if let Err(e) = ctx.check_csrf(&form.csrf) {
        return e.into_response();
    }
    let chosen = if form.base_dn.trim().is_empty() { &form.base_choice } else { &form.base_dn };
    match validate_dn(chosen) {
        Ok(dn) => {
            ctx.session.set_base_dn(dn);
            Redirect::to("/explorer").into_response()
        }
        Err(e) => {
            let status = e.status();
            (status, render(&choose_page(&ctx, vec![e.alert()], form.base_dn))).into_response()
        }
    }
}
