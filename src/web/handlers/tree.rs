//! Explorer page and lazy tree loading.
use askama::Template;
use axum::extract::Query;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Redirect, Response};
use ldap3::{Ldap, Scope};
use serde::Deserialize;

use crate::error::{Alert, AppResult, render};
use crate::ldap::connection::LdapLimits;
use crate::ldap::entry::{has_subordinates_hint, read_entry};
use crate::ldap::{dn, search};
use crate::web::middleware::{SessionCtx, is_fragment};
use crate::web::view::{EntryView, HeaderView, TreeList, TreeNodeView, q};

#[derive(Template)]
#[template(path = "explorer.html")]
pub struct ExplorerPage {
    pub header: HeaderView,
    pub alerts: Vec<Alert>,
    pub tree_html: String,
    pub entry: Option<EntryView>,
    pub refresh_href: String,
}

#[derive(Deserialize, Default)]
pub struct ExplorerQuery {
    #[serde(default)]
    dn: Option<String>,
    #[serde(default)]
    msg: Option<String>,
}

/// Fixed flash messages (never reflect arbitrary query text).
fn flash(msg: Option<&str>) -> Option<Alert> {
    Some(Alert::success(match msg? {
        "created" => "Entry created.",
        "modified" => "Entry modified.",
        "renamed" => "Entry renamed / moved. References to the old DN elsewhere are not updated automatically.",
        "deleted" => "Entry deleted.",
        "membership" => "Group membership updated.",
        "password" => "Password changed.",
        _ => return None,
    }))
}

/// Ancestors of `target` from `base` down to `target`'s parent (always starts
/// with `base`). A target outside `base` yields just `[base]`.
pub fn tree_path(base: &str, target: &str) -> Vec<String> {
    let mut path = vec![base.to_string()];
    let (Ok(b), Ok(t)) = (dn::split_rdns(base), dn::split_rdns(target)) else { return path };
    if t.len() <= b.len() || !dn::eq_ignore_case(&t[t.len() - b.len()..].join(","), base) {
        return path;
    }
    for depth in (b.len() + 1)..t.len() {
        path.push(t[t.len() - depth..].join(","));
    }
    path
}

async fn child_nodes(ldap: &mut Ldap, limits: &LdapLimits, dn: &str, paged: bool) -> AppResult<(Vec<TreeNodeView>, bool)> {
    let out = search::children(ldap, limits, dn, paged).await?;
    let nodes = out
        .entries
        .iter()
        .map(|e| {
            let ocs = e.attrs.iter().find(|(k, _)| k.eq_ignore_ascii_case("objectClass")).map(|(_, v)| v.clone()).unwrap_or_default();
            TreeNodeView::new(&e.dn, &ocs, has_subordinates_hint(&e.attrs))
        })
        .collect();
    Ok((nodes, out.truncated))
}

fn render_list(nodes: Vec<TreeNodeView>, truncated: bool, limits: &LdapLimits) -> String {
    TreeList { nodes, truncated, limit: limits.size_limit }.render().unwrap_or_default()
}

pub async fn explorer(ctx: SessionCtx, Query(qry): Query<ExplorerQuery>) -> Response {
    let Some(base) = ctx.session.base_dn() else { return Redirect::to("/choose-base").into_response() };
    let limits = ctx.state.limits;
    let paged = ctx.session.paged_supported;
    let mut alerts: Vec<Alert> = flash(qry.msg.as_deref()).into_iter().collect();
    let selected = match qry.dn.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None => base.clone(),
        Some(d) => match dn::validate_dn(d) {
            Ok(d) => d,
            Err(e) => {
                alerts.push(e.alert());
                base.clone()
            }
        },
    };

    let mut ldap = match ctx.ldap().await {
        Ok(l) => l,
        Err(e) => return e.into_response(),
    };

    // Root node for the base itself.
    let root_hint = ctx.check(
        search::run(&mut ldap, &limits, &base, Scope::Base, "(objectClass=*)", &["objectClass", "hasSubordinates", "numSubordinates"], false, 1)
            .await,
    );
    let root_hint = match root_hint {
        Err(e) if e.needs_relogin() => return e.into_response(),
        other => other,
    };
    let root_ocs = root_hint
        .as_ref()
        .ok()
        .and_then(|o| o.entries.first())
        .and_then(|e| e.attrs.iter().find(|(k, _)| k.eq_ignore_ascii_case("objectClass")).map(|(_, v)| v.clone()))
        .unwrap_or_default();
    let mut root = TreeNodeView::new(&base, &root_ocs, None);
    root.selected = dn::eq_ignore_case(&base, &selected);

    // Expand the path from base to the selected entry, deepest level first.
    let path = tree_path(&base, &selected);
    let mut levels = Vec::with_capacity(path.len());
    for p in &path {
        match ctx.check(child_nodes(&mut ldap, &limits, p, paged).await) {
            Ok(l) => levels.push(l),
            Err(e) => {
                if e.needs_relogin() {
                    return e.into_response();
                }
                alerts.push(e.alert());
                break;
            }
        }
    }
    let mut below: Option<String> = None;
    for (i, (mut nodes, truncated)) in levels.into_iter().enumerate().rev() {
        for n in nodes.iter_mut() {
            n.selected = dn::eq_ignore_case(&n.dn, &selected);
            if let Some(next) = path.get(i + 1)
                && dn::eq_ignore_case(&n.dn, next)
            {
                n.children_html = below.take();
            }
        }
        below = Some(render_list(nodes, truncated, &limits));
    }
    root.children_html = below;
    let tree_html = render_list(vec![root], false, &limits);

    let entry = match ctx.check(read_entry(&mut ldap, &limits, &selected).await) {
        Ok(d) => Some(EntryView::from_data(&d, &ctx.session.naming_contexts)),
        Err(e) => {
            if e.needs_relogin() {
                return e.into_response();
            }
            alerts.push(e.alert());
            None
        }
    };
    drop(ldap);
    render(&ExplorerPage {
        header: HeaderView::from(&ctx.session),
        alerts,
        tree_html,
        entry,
        refresh_href: format!("/explorer?dn={}", q(&selected)),
    })
}

#[derive(Deserialize)]
pub struct DnQuery {
    #[serde(default)]
    pub dn: String,
}

pub async fn children(ctx: SessionCtx, headers: HeaderMap, Query(qry): Query<DnQuery>) -> Response {
    if !is_fragment(&headers) {
        return Redirect::to(&format!("/explorer?dn={}", q(&qry.dn))).into_response();
    }
    let result = async {
        let target = dn::validate_dn(&qry.dn)?;
        let mut ldap = ctx.ldap().await?;
        ctx.check(child_nodes(&mut ldap, &ctx.state.limits, &target, ctx.session.paged_supported).await)
    }
    .await;
    match result {
        Ok((nodes, truncated)) => render(&TreeList { nodes, truncated, limit: ctx.state.limits.size_limit }),
        Err(e) => (e.status(), render(&crate::web::view::AlertsFragment { alerts: vec![e.alert()] })).into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tree_path_lists_ancestors() {
        assert_eq!(tree_path("dc=x", "dc=x"), vec!["dc=x"]);
        assert_eq!(tree_path("dc=x", "uid=a,ou=p,dc=x"), vec!["dc=x", "ou=p,dc=x"]);
        assert_eq!(tree_path("DC=X", "uid=a,ou=p,dc=x"), vec!["DC=X", "ou=p,dc=x"]);
        assert_eq!(tree_path("dc=x", "uid=a,dc=y"), vec!["dc=x"]);
        assert_eq!(tree_path("ou=p,dc=x", "dc=x"), vec!["ou=p,dc=x"]);
    }

    #[test]
    fn flash_only_known_messages() {
        assert!(flash(Some("created")).is_some());
        assert!(flash(Some("<script>")).is_none());
        assert!(flash(None).is_none());
    }
}
