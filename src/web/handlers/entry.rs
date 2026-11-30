//! Entry details and binary value download.
use axum::extract::Query;
use axum::http::{HeaderMap, header};
use axum::response::{IntoResponse, Redirect, Response};
use ldap3::Scope;
use serde::Deserialize;

use crate::error::{AppError, render};
use crate::ldap::dn::{is_valid_attr_name, validate_dn};
use crate::ldap::entry::read_entry;
use crate::ldap::search;
use crate::web::handlers::tree::DnQuery;
use crate::web::middleware::{SessionCtx, is_fragment};
use crate::web::view::{AlertsFragment, EntryFragment, EntryView, is_password_attr, q};

pub async fn entry(ctx: SessionCtx, headers: HeaderMap, Query(qry): Query<DnQuery>) -> Response {
    if !is_fragment(&headers) {
        return Redirect::to(&format!("/explorer?dn={}", q(&qry.dn))).into_response();
    }
    let result = async {
        let target = validate_dn(&qry.dn)?;
        let mut ldap = ctx.ldap().await?;
        ctx.check(read_entry(&mut ldap, &ctx.state.limits, &target).await)
    }
    .await;
    match result {
        Ok(d) => render(&EntryFragment { entry: Some(EntryView::from_data(&d, &ctx.session.naming_contexts)), alerts: vec![] }),
        Err(e) => (e.status(), render(&AlertsFragment { alerts: vec![e.alert()] })).into_response(),
    }
}

#[derive(Deserialize)]
pub struct BinaryQuery {
    #[serde(default)]
    dn: String,
    #[serde(default)]
    attr: String,
    #[serde(default)]
    i: usize,
}

pub async fn binary(ctx: SessionCtx, Query(qry): Query<BinaryQuery>) -> Response {
    let result = async {
        let target = validate_dn(&qry.dn)?;
        if !is_valid_attr_name(&qry.attr) || is_password_attr(&qry.attr) {
            return Err(AppError::InvalidInput("This attribute cannot be downloaded".into()));
        }
        let mut ldap = ctx.ldap().await?;
        let out = ctx.check(
            search::run(&mut ldap, &ctx.state.limits, &target, Scope::Base, "(objectClass=*)", &[qry.attr.as_str()], false, 1).await,
        )?;
        let e = out.entries.into_iter().next().ok_or(AppError::NotFound)?;
        let bin = e.bin_attrs.into_iter().find(|(k, _)| k.eq_ignore_ascii_case(&qry.attr)).map(|(_, v)| v);
        let txt = e
            .attrs
            .into_iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(&qry.attr))
            .map(|(_, v)| v.into_iter().map(String::into_bytes).collect::<Vec<_>>());
        bin.or(txt).and_then(|v| v.into_iter().nth(qry.i)).ok_or(AppError::NotFound)
    }
    .await;
    match result {
        Ok(bytes) => {
            let safe_name: String = qry.attr.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').collect();
            (
                [
                    (header::CONTENT_TYPE, "application/octet-stream".to_string()),
                    (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{safe_name}-{}.bin\"", qry.i)),
                ],
                bytes,
            )
                .into_response()
        }
        Err(e) => e.into_response(),
    }
}
