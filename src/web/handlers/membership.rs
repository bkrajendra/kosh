//! Group membership pages: a group's members (`/entry/members`) and a user's
//! groups (`/entry/groups`). Both search the directory so nobody has to type
//! a DN, and both write to the group entries (preview → confirm), because
//! `isMemberOf` / `memberOf` on a user is computed by the server.

use askama::Template;
use axum::extract::{Form, Query};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect, Response};
use ldap3::{Scope, SearchEntry};
use serde::Deserialize;

use crate::error::{Alert, AppError, AppResult, MessagePage, render};
use crate::ldap::dn;
use crate::ldap::entry::{EntryData, read_entry};
use crate::ldap::{mutations, search};
use crate::membership::{
    MemberAttr, MemberChange, group_search_filter, groups_of_filter, member_attr, mods_by_group, same_member,
    user_search_filter,
};
use crate::session::PendingOp;
use crate::web::middleware::SessionCtx;
use crate::web::view::{AlertsFragment, HeaderView, q};

/// Search results offered for adding at once.
const PICK_LIMIT: i32 = 25;
const EXPIRED: &str = "This confirmation has expired or was already used. Review the changes again.";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// Managing the members of a group.
    Members,
    /// Managing the groups a user belongs to.
    Groups,
}

impl Mode {
    fn path(self) -> &'static str {
        match self {
            Mode::Members => "/entry/members",
            Mode::Groups => "/entry/groups",
        }
    }
}

/// The entry whose membership is being managed.
struct Target {
    data: EntryData,
    mode: Mode,
    /// Members mode: where this group keeps its members.
    attr: Option<MemberAttr>,
}

impl Target {
    fn uids(&self) -> Vec<String> {
        attr_values(&self.data.user, "uid")
    }
}

fn attr_values(attrs: &[(String, Vec<String>)], name: &str) -> Vec<String> {
    attrs.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.clone()).unwrap_or_default()
}

fn entry_values(e: &SearchEntry, name: &str) -> Vec<String> {
    e.attrs.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.clone()).unwrap_or_default()
}

/// One person or group in a list, with a checkbox.
pub struct PickRow {
    pub value: String,
    pub label: String,
    pub detail: String,
    pub href: Option<String>,
    pub checked: bool,
}

impl PickRow {
    fn from_dn(dn_str: &str, label: Option<String>, checked: bool) -> Self {
        PickRow {
            value: dn_str.to_string(),
            label: label.unwrap_or_else(|| dn::label(dn_str)),
            detail: dn_str.to_string(),
            href: Some(format!("/explorer?dn={}", q(dn_str))),
            checked,
        }
    }
    /// A stored member value: a DN, or a bare uid for posix groups.
    fn from_member(attr: MemberAttr, value: &str, checked: bool) -> Self {
        if attr.dn_valued {
            PickRow::from_dn(value, None, checked)
        } else {
            PickRow { value: value.to_string(), label: value.to_string(), detail: "memberUid".into(), href: None, checked }
        }
    }
}

#[derive(Template)]
#[template(path = "partials/member_results.html")]
pub struct ResultsFragment {
    pub results: Vec<PickRow>,
    pub truncated: bool,
    pub query: String,
    pub empty_results: &'static str,
}

#[derive(Template)]
#[template(path = "forms/membership.html")]
pub struct MembershipPage {
    pub header: HeaderView,
    pub alerts: Vec<Alert>,
    pub path: &'static str,
    pub dn: String,
    pub dn_q: String,
    pub label: String,
    pub heading: String,
    pub intro: String,
    pub current_caption: &'static str,
    pub empty_current: &'static str,
    pub add_caption: &'static str,
    pub placeholder: &'static str,
    pub empty_results: &'static str,
    pub current: Vec<PickRow>,
    pub current_truncated: bool,
    pub selected: Vec<PickRow>,
    pub results: Vec<PickRow>,
    pub truncated: bool,
    pub query: String,
}

pub struct ConfirmRow {
    pub group_label: String,
    pub group_dn: String,
    pub add: bool,
    pub member: String,
}

#[derive(Template)]
#[template(path = "forms/confirm_membership.html")]
pub struct ConfirmMembershipPage {
    pub header: HeaderView,
    pub path: &'static str,
    pub dn: String,
    pub dn_q: String,
    pub label: String,
    pub rows: Vec<ConfirmRow>,
    pub token: String,
}

#[derive(Deserialize)]
pub struct LookupQuery {
    #[serde(default)]
    dn: String,
    #[serde(default)]
    q: String,
}

/// Where to search for users and groups: the browse base, else the first naming context.
fn search_base(ctx: &SessionCtx) -> AppResult<String> {
    ctx.session
        .base_dn()
        .or_else(|| ctx.session.naming_contexts.first().cloned())
        .filter(|b| !b.is_empty())
        .ok_or_else(|| AppError::InvalidInput("Choose a base DN first, so Kosh knows where to search.".into()))
}

async fn load_target(ctx: &SessionCtx, dn_str: &str, mode: Mode) -> AppResult<Target> {
    let target = dn::validate_dn(dn_str)?;
    let data = {
        let mut ldap = ctx.ldap().await?;
        ctx.check(read_entry(&mut ldap, &ctx.state.limits, &target).await)?
    };
    let attr = match mode {
        Mode::Groups => None,
        Mode::Members => Some(member_attr(&data.object_classes()).ok_or_else(|| {
            AppError::InvalidInput(
                "This entry is not a group Kosh can manage (groupOfUniqueNames, groupOfNames, group or posixGroup).".into(),
            )
        })?),
    };
    Ok(Target { data, mode, attr })
}

/// The current members (Members mode) or groups (Groups mode), and whether the list was cut short.
async fn current_rows(ctx: &SessionCtx, t: &Target, removing: &[&str]) -> AppResult<(Vec<PickRow>, bool)> {
    match (t.mode, t.attr) {
        (Mode::Members, Some(attr)) => {
            let mut rows: Vec<PickRow> = attr_values(&t.data.user, attr.name)
                .iter()
                .map(|v| PickRow::from_member(attr, v, removing.contains(&v.as_str())))
                .collect();
            rows.sort_by_key(|r| r.label.to_lowercase());
            Ok((rows, false))
        }
        _ => {
            let base = search_base(ctx)?;
            let filter = groups_of_filter(&t.data.dn, &t.uids());
            let out = {
                let mut ldap = ctx.ldap().await?;
                let limits = &ctx.state.limits;
                ctx.check(search::run(&mut ldap, limits, &base, Scope::Subtree, &filter, &["cn"], false, limits.size_limit).await)?
            };
            let mut rows: Vec<PickRow> = out
                .entries
                .iter()
                .map(|e| PickRow::from_dn(&e.dn, None, removing.iter().any(|r| dn::eq_ignore_case(r, &e.dn))))
                .collect();
            rows.sort_by_key(|r| r.label.to_lowercase());
            Ok((rows, out.truncated))
        }
    }
}

/// Users or groups matching `text`, minus those already listed in `exclude`.
async fn candidates(ctx: &SessionCtx, t: &Target, text: &str, exclude: &[String]) -> AppResult<(Vec<PickRow>, bool)> {
    let base = search_base(ctx)?;
    let (filter, attrs): (String, &[&str]) = match t.mode {
        Mode::Members => (user_search_filter(text), &["uid", "cn", "displayName", "mail"]),
        Mode::Groups => (group_search_filter(text), &["cn", "description"]),
    };
    let out = {
        let mut ldap = ctx.ldap().await?;
        ctx.check(search::run(&mut ldap, &ctx.state.limits, &base, Scope::Subtree, &filter, attrs, false, PICK_LIMIT).await)?
    };
    let mut rows = vec![];
    for e in &out.entries {
        if dn::eq_ignore_case(&e.dn, &t.data.dn) {
            continue;
        }
        let row = match (t.mode, t.attr) {
            (Mode::Members, Some(attr)) if !attr.dn_valued => {
                let Some(uid) = entry_values(e, "uid").into_iter().next() else { continue };
                let label = entry_values(e, "cn").into_iter().next().map(|cn| format!("{cn} ({uid})")).unwrap_or(uid.clone());
                PickRow { value: uid, label, detail: e.dn.clone(), href: Some(format!("/explorer?dn={}", q(&e.dn))), checked: false }
            }
            (Mode::Members, _) => {
                let name = entry_values(e, "displayName").into_iter().next().or_else(|| entry_values(e, "cn").into_iter().next());
                let mail = entry_values(e, "mail").into_iter().next();
                let mut row = PickRow::from_dn(&e.dn, name, false);
                if let Some(m) = mail {
                    row.detail = format!("{m} · {}", e.dn);
                }
                row
            }
            (Mode::Groups, _) => PickRow::from_dn(&e.dn, None, false),
        };
        let attr = t.attr.unwrap_or(MemberAttr { name: "member", dn_valued: true });
        if exclude.iter().any(|x| same_member(attr, x, &row.value)) {
            continue;
        }
        rows.push(row);
    }
    rows.sort_by_key(|r| r.label.to_lowercase());
    Ok((rows, out.truncated))
}

const fn empty_results(mode: Mode) -> &'static str {
    match mode {
        Mode::Members => "No other users match.",
        Mode::Groups => "No other groups match.",
    }
}

/// Build the page: current list, rows already picked to add, and search results.
async fn page(
    ctx: &SessionCtx,
    t: &Target,
    removing: &[&str],
    adding: &[&str],
    query: &str,
    alerts: Vec<Alert>,
) -> AppResult<MembershipPage> {
    let (current, current_truncated) = current_rows(ctx, t, removing).await?;
    let attr = t.attr.unwrap_or(MemberAttr { name: "member", dn_valued: true });
    let selected: Vec<PickRow> = adding.iter().map(|v| PickRow::from_member(attr, v, true)).collect();
    let exclude: Vec<String> = current.iter().chain(&selected).map(|r| r.value.clone()).collect();
    let (results, truncated) = candidates(ctx, t, query, &exclude).await?;
    let label = dn::label(&t.data.dn);
    let (heading, intro, current_caption, empty_current, add_caption, placeholder) = match t.mode {
        Mode::Members => (
            format!("Members of {label}"),
            format!("Members are stored in the group's {} attribute.", attr.name),
            "Current members",
            "This group has no members yet.",
            "Add members",
            "Search users by name, uid or email",
        ),
        Mode::Groups => (
            format!("Groups of {label}"),
            "Changes are saved on each group entry; the user's isMemberOf / memberOf is computed by the server from them."
                .to_string(),
            "Member of",
            "Not a member of any group.",
            "Add to groups",
            "Search groups by name",
        ),
    };
    Ok(MembershipPage {
        header: HeaderView::from(&ctx.session),
        alerts,
        path: t.mode.path(),
        dn: t.data.dn.clone(),
        dn_q: q(&t.data.dn),
        label,
        heading,
        intro,
        current_caption,
        empty_current,
        add_caption,
        placeholder,
        empty_results: empty_results(t.mode),
        current,
        current_truncated,
        selected,
        results,
        truncated,
        query: query.to_string(),
    })
}

async fn show(ctx: SessionCtx, dn_str: &str, mode: Mode) -> Response {
    let result = async {
        let t = load_target(&ctx, dn_str, mode).await?;
        page(&ctx, &t, &[], &[], "", vec![]).await
    }
    .await;
    match result {
        Ok(p) => render(&p),
        Err(e) => e.into_response(),
    }
}

pub async fn members_form(ctx: SessionCtx, Query(p): Query<LookupQuery>) -> Response {
    show(ctx, &p.dn, Mode::Members).await
}

pub async fn groups_form(ctx: SessionCtx, Query(p): Query<LookupQuery>) -> Response {
    show(ctx, &p.dn, Mode::Groups).await
}

/// Live search results (HTML fragment) for the page's search box.
async fn lookup(ctx: SessionCtx, p: LookupQuery, mode: Mode) -> Response {
    let result = async {
        let t = load_target(&ctx, &p.dn, mode).await?;
        let (current, _) = current_rows(&ctx, &t, &[]).await?;
        let exclude: Vec<String> = current.into_iter().map(|r| r.value).collect();
        let (results, truncated) = candidates(&ctx, &t, &p.q, &exclude).await?;
        Ok::<_, AppError>(ResultsFragment { results, truncated, query: p.q.clone(), empty_results: empty_results(mode) })
    }
    .await;
    match result {
        Ok(f) => render(&f),
        Err(e) if e.needs_relogin() => e.into_response(),
        Err(e) => (e.status(), render(&AlertsFragment { alerts: vec![e.alert()] })).into_response(),
    }
}

pub async fn members_lookup(ctx: SessionCtx, Query(p): Query<LookupQuery>) -> Response {
    lookup(ctx, p, Mode::Members).await
}

pub async fn groups_lookup(ctx: SessionCtx, Query(p): Query<LookupQuery>) -> Response {
    lookup(ctx, p, Mode::Groups).await
}

pub async fn members_post(ctx: SessionCtx, Form(pairs): Form<Vec<(String, String)>>) -> Response {
    post(ctx, pairs, Mode::Members).await
}

pub async fn groups_post(ctx: SessionCtx, Form(pairs): Form<Vec<(String, String)>>) -> Response {
    post(ctx, pairs, Mode::Groups).await
}

fn field<'a>(pairs: &'a [(String, String)], key: &str) -> &'a str {
    pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str()).unwrap_or("")
}

/// All values of `key`, trimmed, blank and duplicate values dropped.
fn fields<'a>(pairs: &'a [(String, String)], key: &str) -> Vec<&'a str> {
    let mut out: Vec<&str> = vec![];
    for (_, v) in pairs.iter().filter(|(k, _)| k == key) {
        let v = v.trim();
        if !v.is_empty() && !out.contains(&v) {
            out.push(v);
        }
    }
    out
}

async fn post(ctx: SessionCtx, pairs: Vec<(String, String)>, mode: Mode) -> Response {
    if let Err(e) = ctx.check_csrf(field(&pairs, "csrf")) {
        return e.into_response();
    }
    if field(&pairs, "step") == "confirm" {
        return confirm(ctx, &pairs).await;
    }
    let removing = fields(&pairs, "remove");
    let adding = fields(&pairs, "add");
    let query = field(&pairs, "q").trim().to_string();
    let result = async {
        let t = load_target(&ctx, field(&pairs, "dn"), mode).await?;
        if field(&pairs, "step") != "preview" {
            return page(&ctx, &t, &removing, &adding, &query, vec![]).await.map(|p| render(&p));
        }
        match plan(&ctx, &t, &removing, &adding).await {
            Ok(changes) if changes.is_empty() => {
                let info = Alert::info("Nothing to change: tick members to remove, or search and tick entries to add.");
                page(&ctx, &t, &removing, &adding, &query, vec![info]).await.map(|p| render(&p))
            }
            Ok(changes) => Ok(confirm_page(&ctx, &t, changes)),
            Err(e) if e.needs_relogin() => Err(e),
            Err(e) => {
                let p = page(&ctx, &t, &removing, &adding, &query, vec![e.alert()]).await?;
                Ok((StatusCode::BAD_REQUEST, render(&p)).into_response())
            }
        }
    }
    .await;
    result.unwrap_or_else(IntoResponse::into_response)
}

/// The group changes for the ticked rows. Values already in (or absent from)
/// a group are skipped, and removals use the value exactly as stored.
async fn plan(ctx: &SessionCtx, t: &Target, removing: &[&str], adding: &[&str]) -> AppResult<Vec<MemberChange>> {
    let mut changes = vec![];
    match (t.mode, t.attr) {
        (Mode::Members, Some(attr)) => {
            let stored = attr_values(&t.data.user, attr.name);
            for v in adding {
                if attr.dn_valued {
                    dn::validate_dn(v)?;
                }
                if !stored.iter().any(|s| same_member(attr, s, v)) {
                    changes.push(MemberChange { group: t.data.dn.clone(), attr: attr.name, add: true, value: v.to_string() });
                }
            }
            for v in removing {
                if let Some(s) = stored.iter().find(|s| same_member(attr, s, v)) {
                    changes.push(MemberChange { group: t.data.dn.clone(), attr: attr.name, add: false, value: s.clone() });
                }
            }
        }
        _ => {
            let uid = t.uids().into_iter().next();
            let ops = adding.iter().map(|g| (*g, true)).chain(removing.iter().map(|g| (*g, false)));
            for (group, add) in ops {
                let group = dn::validate_dn(group)?;
                let entry = {
                    let mut ldap = ctx.ldap().await?;
                    let attrs = ["objectClass", "member", "uniqueMember", "memberUid"];
                    let out =
                        ctx.check(search::run(&mut ldap, &ctx.state.limits, &group, Scope::Base, "(objectClass=*)", &attrs, false, 1).await)?;
                    out.entries.into_iter().next().ok_or(AppError::NotFound)?
                };
                let Some(attr) = member_attr(&entry_values(&entry, "objectClass")) else {
                    return Err(AppError::InvalidInput(format!("{} is not a group Kosh can manage.", dn::label(&group))));
                };
                let me = if attr.dn_valued {
                    t.data.dn.clone()
                } else {
                    uid.clone().ok_or_else(|| {
                        AppError::InvalidInput(format!("{} is a posix group, which lists members by uid, and this entry has no uid.", dn::label(&group)))
                    })?
                };
                let stored = entry_values(&entry, attr.name);
                let found = stored.iter().find(|s| same_member(attr, s, &me));
                match (add, found) {
                    (true, None) => changes.push(MemberChange { group: entry.dn.clone(), attr: attr.name, add: true, value: me }),
                    (false, Some(s)) => changes.push(MemberChange { group: entry.dn.clone(), attr: attr.name, add: false, value: s.clone() }),
                    _ => {}
                }
            }
        }
    }
    Ok(changes)
}

fn confirm_rows(changes: &[MemberChange]) -> Vec<ConfirmRow> {
    changes
        .iter()
        .map(|c| ConfirmRow {
            group_label: dn::label(&c.group),
            group_dn: c.group.clone(),
            add: c.add,
            member: if c.value.contains('=') { format!("{} ({})", dn::label(&c.value), c.value) } else { c.value.clone() },
        })
        .collect()
}

fn confirm_page(ctx: &SessionCtx, t: &Target, changes: Vec<MemberChange>) -> Response {
    let rows = confirm_rows(&changes);
    let token = ctx.session.set_pending(PendingOp::Membership { dn: t.data.dn.clone(), changes });
    render(&ConfirmMembershipPage {
        header: HeaderView::from(&ctx.session),
        path: t.mode.path(),
        dn: t.data.dn.clone(),
        dn_q: q(&t.data.dn),
        label: dn::label(&t.data.dn),
        rows,
        token,
    })
}

async fn confirm(ctx: SessionCtx, pairs: &[(String, String)]) -> Response {
    let Some(PendingOp::Membership { dn: target, changes }) = ctx.session.take_pending(field(pairs, "token")) else {
        return AppError::InvalidInput(EXPIRED.into()).into_response();
    };
    if !dn::eq_ignore_case(&target, field(pairs, "dn")) {
        return AppError::InvalidInput(EXPIRED.into()).into_response();
    }
    // One Modify per group. Groups are separate entries, so this is not atomic:
    // each group's result is reported.
    let mut alerts = vec![];
    let mut failed = false;
    for (group, mods) in mods_by_group(&changes) {
        let r = async {
            let mut ldap = ctx.ldap().await?;
            ctx.check(mutations::modify(&mut ldap, &ctx.state.limits, &group, &mods).await)
        }
        .await;
        match r {
            Ok(()) => {
                tracing::info!(bind_dn = %ctx.session.bind_dn, group = %group, changes = mods.len(), "group membership modified");
                alerts.push(Alert::success(format!("{}: updated.", dn::label(&group))));
            }
            Err(e) if e.needs_relogin() => return e.into_response(),
            Err(e) => {
                failed = true;
                let mut a = e.alert();
                a.text = format!("{}: {}", dn::label(&group), a.text);
                alerts.push(a);
            }
        }
    }
    if !failed {
        return Redirect::to(&format!("/explorer?dn={}&msg=membership", q(&target))).into_response();
    }
    (
        StatusCode::BAD_REQUEST,
        render(&MessagePage { title: "Some membership changes failed".into(), alerts, relogin: false }),
    )
        .into_response()
}
