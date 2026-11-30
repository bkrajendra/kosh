//! Search page: simple attribute search or an arbitrary LDAP filter.

use askama::Template;
use axum::extract::Query;
use axum::response::Response;
use serde::Deserialize;

use crate::error::{Alert, AppError, AppResult, render};
use crate::ldap::dn::{self, validate_dn};
use crate::ldap::entry::node_kind;
use crate::ldap::filter::{SimpleMatch, build_simple};
use crate::ldap::search::{self, parse_scope};
use crate::web::middleware::SessionCtx;
use crate::web::view::{HeaderView, q};

/// Attributes offered in the picker. Suggestions only: any attribute name is accepted.
pub const SUGGESTED_ATTRS: &[&str] = &["uid", "cn", "sn", "mail", "givenName", "displayName", "sAMAccountName", "ou", "o"];

#[derive(Deserialize, Default)]
pub struct SearchQuery {
    #[serde(default)]
    pub base: String,
    #[serde(default)]
    pub scope: String,
    #[serde(default)]
    pub attr: String,
    #[serde(default, rename = "match")]
    pub match_: String,
    #[serde(default)]
    pub value: String,
    #[serde(default)]
    pub filter: String,
    #[serde(default)]
    pub limit: Option<i32>,
}

pub fn clamp_limit(limit: Option<i32>, max: i32) -> i32 {
    limit.unwrap_or(max).clamp(1, max.max(1))
}

/// The filter to run: a raw filter if given (wrapped in parentheses when
/// needed), else an escaped simple filter, else `None` (show the form only).
pub fn effective_filter(qry: &SearchQuery) -> AppResult<Option<String>> {
    let raw = qry.filter.trim();
    if !raw.is_empty() {
        return Ok(Some(if raw.starts_with('(') { raw.to_string() } else { format!("({raw})") }));
    }
    if qry.value.trim().is_empty() {
        return Ok(None);
    }
    let attr = if qry.attr.trim().is_empty() { "cn" } else { qry.attr.trim() };
    build_simple(attr, SimpleMatch::parse(&qry.match_), &qry.value).map(Some)
}

pub struct ResultRow {
    pub dn: String,
    pub label: String,
    pub href: String,
    pub kind_class: &'static str,
    pub kind_label: &'static str,
    pub kind_icon: &'static str,
}

#[derive(Template)]
#[template(path = "search.html")]
pub struct SearchPage {
    pub header: HeaderView,
    pub alerts: Vec<Alert>,
    pub base: String,
    pub scope: String,
    pub attr: String,
    pub match_: String,
    pub value: String,
    pub filter: String,
    pub limit: i32,
    pub max_limit: i32,
    pub suggested: &'static [&'static str],
    pub ran_filter: Option<String>,
    pub results: Vec<ResultRow>,
    pub truncated: bool,
}

pub async fn search(ctx: SessionCtx, Query(qry): Query<SearchQuery>) -> Response {
    let max = ctx.state.limits.size_limit;
    let limit = clamp_limit(qry.limit, max);
    let scope = match qry.scope.as_str() {
        "base" | "one" | "sub" => qry.scope.clone(),
        _ => "sub".to_string(),
    };
    let base = if qry.base.trim().is_empty() { ctx.session.base_dn().unwrap_or_default() } else { qry.base.trim().to_string() };
    let mut page = SearchPage {
        header: HeaderView::from(&ctx.session).section("search"),
        alerts: vec![],
        base: base.clone(),
        scope: scope.clone(),
        attr: if qry.attr.is_empty() { "cn".into() } else { qry.attr.clone() },
        match_: if qry.match_.is_empty() { "contains".into() } else { qry.match_.clone() },
        value: qry.value.clone(),
        filter: qry.filter.clone(),
        limit,
        max_limit: max,
        suggested: SUGGESTED_ATTRS,
        ran_filter: None,
        results: vec![],
        truncated: false,
    };

    let outcome = async {
        let Some(filter) = effective_filter(&qry)? else { return Ok(None) };
        let base = validate_dn(&base).map_err(|_| AppError::InvalidInput("Enter a valid search base DN".into()))?;
        let mut ldap = ctx.ldap().await?;
        let out = ctx.check(
            search::run(&mut ldap, &ctx.state.limits, &base, parse_scope(&scope), &filter, &["objectClass"], ctx.session.paged_supported, limit)
                .await,
        )?;
        Ok::<_, AppError>(Some((filter, out)))
    }
    .await;

    match outcome {
        Ok(None) => {}
        Ok(Some((filter, out))) => {
            page.ran_filter = Some(filter);
            page.truncated = out.truncated;
            page.results = out
                .entries
                .iter()
                .map(|e| {
                    let ocs = e.attrs.iter().find(|(k, _)| k.eq_ignore_ascii_case("objectClass")).map(|(_, v)| v.clone()).unwrap_or_default();
                    let kind = node_kind(&ocs);
                    ResultRow {
                        dn: e.dn.clone(),
                        label: dn::label(&e.dn),
                        href: format!("/explorer?dn={}", q(&e.dn)),
                        kind_class: kind.css(),
                        kind_label: kind.label(),
                        kind_icon: kind.icon(),
                    }
                })
                .collect();
        }
        Err(e) if e.needs_relogin() => return axum::response::IntoResponse::into_response(e),
        Err(e) => page.alerts.push(e.alert()),
    }
    render(&page)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn q(pairs: &[(&str, &str)]) -> SearchQuery {
        let s: String = pairs.iter().map(|(k, v)| format!("{k}={}&", crate::web::view::q(v))).collect();
        serde_urlencoded_from(&s)
    }

    fn serde_urlencoded_from(s: &str) -> SearchQuery {
        axum::extract::Query::<SearchQuery>::try_from_uri(&format!("/search?{s}").parse().unwrap()).unwrap().0
    }

    #[test]
    fn limit_clamped() {
        assert_eq!(clamp_limit(None, 500), 500);
        assert_eq!(clamp_limit(Some(0), 500), 1);
        assert_eq!(clamp_limit(Some(10_000), 500), 500);
        assert_eq!(clamp_limit(Some(25), 500), 25);
    }

    #[test]
    fn raw_filter_wins_and_is_wrapped() {
        assert_eq!(effective_filter(&q(&[("filter", "uid=jdoe"), ("value", "x")])).unwrap().as_deref(), Some("(uid=jdoe)"));
        assert_eq!(effective_filter(&q(&[("filter", " (&(a=1)(b=2)) ")])).unwrap().as_deref(), Some("(&(a=1)(b=2))"));
    }

    #[test]
    fn simple_search_is_escaped() {
        let f = effective_filter(&q(&[("attr", "cn"), ("match", "contains"), ("value", "a*(")])).unwrap();
        assert_eq!(f.as_deref(), Some(r"(cn=*a\2a\28*)"));
    }

    #[test]
    fn empty_form_means_no_search() {
        assert_eq!(effective_filter(&q(&[])).unwrap(), None);
        assert!(effective_filter(&q(&[("attr", "bad attr"), ("value", "x")])).is_err());
    }
}
