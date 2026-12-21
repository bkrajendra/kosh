//! Set or change a user's password (`/entry/password`).
//!
//! The password goes from the form straight to the LDAP server: it is never
//! logged, stored in the session, put in a URL, or echoed back into a page.

use askama::Template;
use axum::extract::{Form, Query};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect, Response};
use serde::Deserialize;

use crate::error::{Alert, AppError, AppResult, render};
use crate::ldap::dn;
use crate::ldap::mutations;
use crate::web::middleware::SessionCtx;
use crate::web::view::{HeaderView, q};

/// Longest password accepted from the form.
const MAX_LEN: usize = 1024;

#[derive(Template)]
#[template(path = "forms/password.html")]
pub struct PasswordPage {
    pub header: HeaderView,
    pub alerts: Vec<Alert>,
    pub dn: String,
    pub dn_q: String,
    pub label: String,
    /// The bound user is changing their own password: ask for the current one.
    pub is_self: bool,
    /// Password Modify extended operation, else a plain userPassword replace.
    pub uses_exop: bool,
}

#[derive(Deserialize)]
pub struct DnParam {
    #[serde(default)]
    dn: String,
}

#[derive(Deserialize)]
pub struct PasswordForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    dn: String,
    #[serde(default)]
    current: String,
    #[serde(default)]
    new: String,
    #[serde(default)]
    confirm: String,
}

impl std::fmt::Debug for PasswordForm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasswordForm").field("dn", &self.dn).finish_non_exhaustive()
    }
}

fn page(ctx: &SessionCtx, target: &str, alerts: Vec<Alert>) -> PasswordPage {
    PasswordPage {
        header: HeaderView::from(&ctx.session),
        alerts,
        dn: target.to_string(),
        dn_q: q(target),
        label: dn::label(target),
        is_self: dn::eq_ignore_case(target, &ctx.session.bind_dn),
        uses_exop: ctx.session.passmod_supported,
    }
}

pub async fn form(ctx: SessionCtx, Query(p): Query<DnParam>) -> Response {
    match dn::validate_dn(&p.dn) {
        Ok(target) => render(&page(&ctx, &target, vec![])),
        Err(e) => e.into_response(),
    }
}

/// Checks on the typed passwords, before anything is sent to the server.
pub fn check_new_password(new: &str, confirm: &str) -> AppResult<()> {
    if new.is_empty() {
        return Err(AppError::InvalidInput("Enter the new password.".into()));
    }
    if new != confirm {
        return Err(AppError::InvalidInput("The two new passwords do not match.".into()));
    }
    if new.len() > MAX_LEN {
        return Err(AppError::InvalidInput(format!("The password is longer than {MAX_LEN} characters.")));
    }
    if new.chars().any(|c| c == '\n' || c == '\r') {
        return Err(AppError::InvalidInput("The password cannot contain line breaks.".into()));
    }
    Ok(())
}

pub async fn set(ctx: SessionCtx, Form(f): Form<PasswordForm>) -> Response {
    if let Err(e) = ctx.check_csrf(&f.csrf) {
        return e.into_response();
    }
    let target = match dn::validate_dn(&f.dn) {
        Ok(d) => d,
        Err(e) => return e.into_response(),
    };
    let is_self = dn::eq_ignore_case(&target, &ctx.session.bind_dn);
    let result = async {
        check_new_password(&f.new, &f.confirm)?;
        if is_self && f.current.is_empty() {
            return Err(AppError::InvalidInput("Enter your current password.".into()));
        }
        let old = (is_self && !f.current.is_empty()).then_some(f.current.as_str());
        let mut ldap = ctx.ldap().await?;
        ctx.check(
            mutations::set_password(&mut ldap, &ctx.state.limits, &target, old, &f.new, ctx.session.passmod_supported).await,
        )
    }
    .await;
    match result {
        Ok(()) => {
            tracing::info!(bind_dn = %ctx.session.bind_dn, dn = %target, "password changed");
            Redirect::to(&format!("/explorer?dn={}&msg=password", q(&target))).into_response()
        }
        Err(e) if e.needs_relogin() => e.into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, render(&page(&ctx, &target, vec![e.alert()]))).into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_password_checks() {
        assert!(check_new_password("", "").is_err());
        assert!(check_new_password("abc", "abd").unwrap_err().to_string().contains("do not match"));
        assert!(check_new_password("a\nb", "a\nb").is_err());
        assert!(check_new_password(&"x".repeat(MAX_LEN + 1), &"x".repeat(MAX_LEN + 1)).is_err());
        assert!(check_new_password(" s3cret pass ", " s3cret pass ").is_ok(), "spaces are kept as typed");
    }

    #[test]
    fn debug_never_shows_passwords() {
        let f = PasswordForm { csrf: "c".into(), dn: "uid=a,dc=x".into(), current: "OLD-SECRET".into(), new: "NEW-SECRET".into(), confirm: "NEW-SECRET".into() };
        let s = format!("{f:?}");
        assert!(!s.contains("SECRET"), "{s}");
    }
}
