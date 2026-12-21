//! Write operations: create, modify (preview → confirm), rename/move
//! (preview → confirm) and leaf-only delete (explicit confirmation).
//!
//! Forms are decoded as ordered key/value pairs so repeated rows keep their
//! order. Every POST checks the session's CSRF token first.

use askama::Template;
use axum::extract::{Form, Query};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect, Response};
use serde::Deserialize;

use crate::error::{Alert, AppError, AppResult, render};
use crate::ldap::dn;
use crate::ldap::entry::{EntryData, read_entry};
use crate::ldap::mutations;
use crate::mutate::{EditedAttr, ModKind, ModSpec, diff_attributes, is_protected_root, line_editable, new_dn, parse_create, parse_values, rdn_values_removed};
use crate::session::PendingOp;
use crate::web::middleware::SessionCtx;
use crate::web::view::{HeaderView, is_password_attr, q};

const EXPIRED: &str = "This confirmation has expired or was already used. Review the changes again.";
const HAS_CHILDREN: &str =
    "This entry has child entries. Delete or move them first — recursive deletion is not supported.";
const ROOT_GUARD: &str = "This is a naming-context root (or the current browse base) and cannot be deleted from this tool.";
const PASSWORD_DEFERRED: &str = "Password attributes cannot be set here; password changes are not supported in this release.";
const DN_WARNING: &str = "Changing an entry's DN can break references to it elsewhere — group memberships, \
     application configuration (for example ForgeRock AM), and anything else that stores the old DN. \
     Those references are not updated by this tool.";

/// Ordered form fields.
struct Fields(Vec<(String, String)>);

impl Fields {
    fn get(&self, key: &str) -> &str {
        self.0.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str()).unwrap_or("")
    }
    fn all(&self, key: &str) -> Vec<&str> {
        self.0.iter().filter(|(k, _)| k == key).map(|(_, v)| v.as_str()).collect()
    }
    /// Pair `name_key` fields with the `values_key` field that follows each.
    fn rows(&self, name_key: &str, values_key: &str) -> Vec<(String, String)> {
        let mut rows: Vec<(String, String, bool)> = vec![];
        for (k, v) in &self.0 {
            if k == name_key {
                rows.push((v.clone(), String::new(), false));
            } else if k == values_key {
                match rows.last_mut() {
                    Some(last) if !last.2 => {
                        last.1 = v.clone();
                        last.2 = true;
                    }
                    _ => rows.push((String::new(), v.clone(), true)),
                }
            }
        }
        rows.into_iter().map(|(n, v, _)| (n, v)).collect()
    }
}

fn csrf(ctx: &SessionCtx, f: &Fields) -> AppResult<()> {
    ctx.check_csrf(f.get("csrf"))
}

fn explorer_url(dn: &str, msg: &str) -> String {
    format!("/explorer?dn={}&msg={msg}", q(dn))
}

fn page_error(e: AppError) -> Response {
    e.into_response()
}

#[derive(Deserialize)]
pub struct DnParam {
    #[serde(default)]
    dn: String,
}

#[derive(Deserialize)]
pub struct ParentParam {
    #[serde(default)]
    parent: String,
}

// ---------------------------------------------------------------- create

#[derive(Template)]
#[template(path = "forms/entry_create.html")]
pub struct CreatePage {
    pub header: HeaderView,
    pub alerts: Vec<Alert>,
    pub parent: String,
    pub parent_q: String,
    pub dn: String,
    pub object_classes: String,
    pub rows: Vec<(String, String)>,
}

fn blank_rows(mut rows: Vec<(String, String)>, at_least: usize) -> Vec<(String, String)> {
    rows.retain(|(n, v)| !(n.trim().is_empty() && v.trim().is_empty()));
    let want = rows.len().max(at_least) + 1;
    rows.resize(want, (String::new(), String::new()));
    rows
}

pub async fn new_form(ctx: SessionCtx, Query(p): Query<ParentParam>) -> Response {
    let parent = match dn::validate_dn(&p.parent) {
        Ok(d) => d,
        Err(e) => return page_error(e),
    };
    render(&CreatePage {
        header: HeaderView::from(&ctx.session),
        alerts: vec![],
        parent_q: q(&parent),
        dn: format!("cn=,{parent}"),
        parent,
        object_classes: "top\n".into(),
        rows: blank_rows(vec![], 3),
    })
}

pub async fn create(ctx: SessionCtx, Form(pairs): Form<Vec<(String, String)>>) -> Response {
    let f = Fields(pairs);
    if let Err(e) = csrf(&ctx, &f) {
        return e.into_response();
    }
    let rows = f.rows("attr", "values");
    let result = async {
        let (new, attrs) = parse_create(f.get("dn"), f.get("object_classes"), &rows)?;
        if attrs.iter().any(|(k, _)| is_password_attr(k)) {
            return Err(AppError::InvalidInput(PASSWORD_DEFERRED.into()));
        }
        let mut ldap = ctx.ldap().await?;
        ctx.check(mutations::add(&mut ldap, &ctx.state.limits, &new, &attrs).await)?;
        tracing::info!(bind_dn = %ctx.session.bind_dn, dn = %new, "entry created");
        Ok(new)
    }
    .await;
    match result {
        Ok(new) => Redirect::to(&explorer_url(&new, "created")).into_response(),
        Err(e) if e.needs_relogin() => e.into_response(),
        Err(e) => {
            let parent = dn::parent(f.get("dn")).unwrap_or_default();
            let page = CreatePage {
                header: HeaderView::from(&ctx.session),
                alerts: vec![e.alert()],
                parent_q: q(&parent),
                parent,
                dn: f.get("dn").to_string(),
                object_classes: f.get("object_classes").to_string(),
                rows: blank_rows(rows, 0),
            };
            (e.status(), render(&page)).into_response()
        }
    }
}

// ---------------------------------------------------------------- modify

pub struct EditAttr {
    pub name: String,
    pub text: String,
    pub lines: usize,
    pub replace: bool,
}

#[derive(Template)]
#[template(path = "forms/entry_edit.html")]
pub struct EditPage {
    pub header: HeaderView,
    pub alerts: Vec<Alert>,
    pub dn: String,
    pub dn_q: String,
    pub label: String,
    pub attrs: Vec<EditAttr>,
    pub readonly: Vec<(String, &'static str)>,
    pub new_rows: Vec<(String, String)>,
}

fn edit_page(ctx: &SessionCtx, data: &EntryData, overrides: Option<&Fields>, alerts: Vec<Alert>) -> EditPage {
    let mut attrs = vec![];
    let mut readonly = vec![];
    let submitted = overrides.map(|f| f.rows("e.attr", "e.values"));
    let replace: Vec<String> = overrides.map(|f| f.all("replace").iter().map(|s| s.to_string()).collect()).unwrap_or_default();
    for (name, values) in &data.user {
        if is_password_attr(name) {
            readonly.push((name.clone(), "password — not editable"));
            continue;
        }
        if !line_editable(values) {
            readonly.push((name.clone(), "multi-line or blank value — not editable here"));
            continue;
        }
        let text = submitted
            .as_ref()
            .and_then(|rows| rows.iter().find(|(n, _)| n == name).map(|(_, v)| v.clone()))
            .unwrap_or_else(|| values.join("\n"));
        let lines = text.lines().count().clamp(1, 12);
        attrs.push(EditAttr { name: name.clone(), lines, text, replace: replace.iter().any(|r| r == name) });
    }
    for (name, _) in &data.binary {
        readonly.push((name.clone(), "binary — not editable"));
    }
    let new_rows = blank_rows(overrides.map(|f| f.rows("attr", "values")).unwrap_or_default(), 2);
    EditPage {
        header: HeaderView::from(&ctx.session),
        alerts,
        dn: data.dn.clone(),
        dn_q: q(&data.dn),
        label: dn::label(&data.dn),
        attrs,
        readonly,
        new_rows,
    }
}

pub async fn edit_form(ctx: SessionCtx, Query(p): Query<DnParam>) -> Response {
    let result = async {
        let target = dn::validate_dn(&p.dn)?;
        let mut ldap = ctx.ldap().await?;
        ctx.check(read_entry(&mut ldap, &ctx.state.limits, &target).await)
    }
    .await;
    match result {
        Ok(data) => render(&edit_page(&ctx, &data, None, vec![])),
        Err(e) => page_error(e),
    }
}

pub struct ValueMark {
    pub text: String,
    pub changed: bool,
}

pub struct ChangeRow {
    pub attr: String,
    pub ops: Vec<(&'static str, &'static str)>,
    pub before: Vec<ValueMark>,
    pub after: Vec<ValueMark>,
}

#[derive(Template)]
#[template(path = "forms/confirm_modify.html")]
pub struct ConfirmModifyPage {
    pub header: HeaderView,
    pub dn: String,
    pub dn_q: String,
    pub label: String,
    pub rows: Vec<ChangeRow>,
    pub token: String,
}

fn op_view(k: ModKind) -> (&'static str, &'static str) {
    match k {
        ModKind::Add => ("op-add", "add"),
        ModKind::Delete => ("op-delete", "remove"),
        ModKind::Replace => ("op-replace", "replace"),
    }
}

/// Before/after summary per attribute for the confirmation page.
pub fn change_rows(before: &[(String, Vec<String>)], mods: &[ModSpec]) -> Vec<ChangeRow> {
    let mut rows: Vec<ChangeRow> = vec![];
    for m in mods {
        if !rows.iter().any(|r| r.attr.eq_ignore_ascii_case(&m.attr)) {
            let old = before.iter().find(|(k, _)| k.eq_ignore_ascii_case(&m.attr)).map(|(_, v)| v.clone()).unwrap_or_default();
            rows.push(ChangeRow { attr: m.attr.clone(), ops: vec![], before: old.into_iter().map(|t| ValueMark { text: t, changed: false }).collect(), after: vec![] });
        }
        let row = rows.iter_mut().find(|r| r.attr.eq_ignore_ascii_case(&m.attr)).unwrap();
        row.ops.push(op_view(m.op));
    }
    for row in rows.iter_mut() {
        let mut after: Vec<String> = row.before.iter().map(|v| v.text.clone()).collect();
        for m in mods.iter().filter(|m| m.attr.eq_ignore_ascii_case(&row.attr)) {
            match m.op {
                ModKind::Add => after.extend(m.values.iter().cloned()),
                ModKind::Delete if m.values.is_empty() => after.clear(),
                ModKind::Delete => after.retain(|v| !m.values.contains(v)),
                ModKind::Replace => after = m.values.clone(),
            }
        }
        for b in row.before.iter_mut() {
            b.changed = !after.contains(&b.text);
        }
        let old: Vec<String> = row.before.iter().map(|v| v.text.clone()).collect();
        row.after = after.into_iter().map(|t| ValueMark { changed: !old.contains(&t), text: t }).collect();
    }
    rows
}

pub async fn modify(ctx: SessionCtx, Form(pairs): Form<Vec<(String, String)>>) -> Response {
    let f = Fields(pairs);
    if let Err(e) = csrf(&ctx, &f) {
        return e.into_response();
    }
    if f.get("step") == "confirm" {
        return modify_confirm(ctx, &f).await;
    }
    let target = match dn::validate_dn(f.get("dn")) {
        Ok(d) => d,
        Err(e) => return page_error(e),
    };
    let data = {
        let mut ldap = match ctx.ldap().await {
            Ok(l) => l,
            Err(e) => return e.into_response(),
        };
        match ctx.check(read_entry(&mut ldap, &ctx.state.limits, &target).await) {
            Ok(d) => d,
            Err(e) => return page_error(e),
        }
    };
    let replace: Vec<&str> = f.all("replace");
    let mut edited: Vec<EditedAttr> = vec![];
    let mut problems = vec![];
    // Never touch attributes whose current values cannot round-trip through a textarea.
    let locked = |name: &str| data.user.iter().any(|(k, v)| k.eq_ignore_ascii_case(name) && !line_editable(v));
    for (name, text) in f.rows("e.attr", "e.values").into_iter().chain(f.rows("attr", "values")) {
        let name = name.trim().to_string();
        if locked(&name) {
            problems.push(format!("{name} has multi-line or blank values and cannot be edited here"));
            continue;
        }
        let values = parse_values(&text);
        if name.is_empty() {
            if !values.is_empty() {
                problems.push("A new attribute row has values but no attribute name".to_string());
            }
            continue;
        }
        if !dn::is_valid_attr_name(&name) {
            problems.push(format!("\"{name}\" is not a valid attribute name"));
        } else if is_password_attr(&name) {
            problems.push(PASSWORD_DEFERRED.into());
        } else if let Some(existing) = edited.iter_mut().find(|e| e.name.eq_ignore_ascii_case(&name)) {
            existing.values.extend(values.into_iter().filter(|v| !existing.values.contains(v)).collect::<Vec<_>>());
        } else {
            edited.push(EditedAttr { replace: replace.contains(&name.as_str()), name, values });
        }
    }
    if !problems.is_empty() {
        let alerts = problems.into_iter().map(|p| AppError::InvalidInput(p).alert()).collect();
        return (StatusCode::BAD_REQUEST, render(&edit_page(&ctx, &data, Some(&f), alerts))).into_response();
    }
    let mods = diff_attributes(&data.user, &edited);
    let naming = rdn_values_removed(&dn::rdn_avas(&data.dn), &mods);
    if !naming.is_empty() {
        let alerts = naming
            .into_iter()
            .map(|(a, v)| {
                AppError::InvalidInput(format!(
                    "{a} \"{v}\" is part of this entry's DN, so it can't be removed or changed here. \
                     Keep \"{v}\" in the {a} box, and use Rename or Move to change it."
                ))
                .alert()
            })
            .collect();
        return (StatusCode::BAD_REQUEST, render(&edit_page(&ctx, &data, Some(&f), alerts))).into_response();
    }
    if mods.is_empty() {
        return render(&edit_page(&ctx, &data, Some(&f), vec![Alert::info("No changes to apply.")]));
    }
    let rows = change_rows(&data.user, &mods);
    let token = ctx.session.set_pending(PendingOp::Modify { dn: data.dn.clone(), mods });
    render(&ConfirmModifyPage {
        header: HeaderView::from(&ctx.session),
        dn_q: q(&data.dn),
        label: dn::label(&data.dn),
        dn: data.dn,
        rows,
        token,
    })
}

async fn modify_confirm(ctx: SessionCtx, f: &Fields) -> Response {
    let Some(PendingOp::Modify { dn: target, mods }) = ctx.session.take_pending(f.get("token")) else {
        return AppError::InvalidInput(EXPIRED.into()).into_response();
    };
    if !dn::eq_ignore_case(&target, f.get("dn")) {
        return AppError::InvalidInput(EXPIRED.into()).into_response();
    }
    let result = async {
        let mut ldap = ctx.ldap().await?;
        ctx.check(mutations::modify(&mut ldap, &ctx.state.limits, &target, &mods).await)
    }
    .await;
    match result {
        Ok(()) => {
            tracing::info!(bind_dn = %ctx.session.bind_dn, dn = %target, changes = mods.len(), "entry modified");
            Redirect::to(&explorer_url(&target, "modified")).into_response()
        }
        Err(e) => page_error(e),
    }
}

// ---------------------------------------------------------------- rename / move

pub struct RenamePreview {
    pub new_dn: String,
    pub token: String,
}

#[derive(Template)]
#[template(path = "forms/entry_rename.html")]
pub struct RenamePage {
    pub header: HeaderView,
    pub alerts: Vec<Alert>,
    pub dn: String,
    pub dn_q: String,
    pub label: String,
    pub new_rdn: String,
    pub new_parent: String,
    pub delete_old: bool,
    pub warning: &'static str,
    pub preview: Option<RenamePreview>,
}

fn rename_page(ctx: &SessionCtx, dn_str: &str, new_rdn: &str, new_parent: &str, delete_old: bool) -> RenamePage {
    RenamePage {
        header: HeaderView::from(&ctx.session),
        alerts: vec![],
        dn: dn_str.to_string(),
        dn_q: q(dn_str),
        label: dn::label(dn_str),
        new_rdn: new_rdn.to_string(),
        new_parent: new_parent.to_string(),
        delete_old,
        warning: DN_WARNING,
        preview: None,
    }
}

pub async fn rename_form(ctx: SessionCtx, Query(p): Query<DnParam>) -> Response {
    match dn::validate_dn(&p.dn) {
        Ok(d) => {
            let rdn = dn::rdn(&d).unwrap_or_default();
            let parent = dn::parent(&d).unwrap_or_default();
            render(&rename_page(&ctx, &d, &rdn, &parent, true))
        }
        Err(e) => page_error(e),
    }
}

pub async fn rename(ctx: SessionCtx, Form(pairs): Form<Vec<(String, String)>>) -> Response {
    let f = Fields(pairs);
    if let Err(e) = csrf(&ctx, &f) {
        return e.into_response();
    }
    if f.get("step") == "confirm" {
        return rename_confirm(ctx, &f).await;
    }
    let target = match dn::validate_dn(f.get("dn")) {
        Ok(d) => d,
        Err(e) => return page_error(e),
    };
    let delete_old = f.get("delete_old") == "on";
    let mut page = rename_page(&ctx, &target, f.get("new_rdn"), f.get("new_parent"), delete_old);
    let planned: AppResult<(String, String, Option<String>)> = (|| {
        let rdn = dn::validate_rdn_str(f.get("new_rdn"))?;
        let parent_in = f.get("new_parent").trim();
        let current_parent = dn::parent(&target);
        let new_parent = match parent_in {
            "" => None,
            p if current_parent.as_deref().is_some_and(|c| dn::eq_ignore_case(c, p)) => None,
            p => Some(dn::validate_dn(p)?),
        };
        let result = new_dn(&target, &rdn, new_parent.as_deref())?;
        if dn::eq_ignore_case(&result, &target) {
            return Err(AppError::InvalidInput("The new DN is the same as the current one.".into()));
        }
        Ok((rdn, result, new_parent))
    })();
    match planned {
        Ok((rdn, result, new_parent)) => {
            let token = ctx.session.set_pending(PendingOp::Rename { dn: target.clone(), new_rdn: rdn, new_parent, delete_old });
            page.preview = Some(RenamePreview { new_dn: result, token });
            render(&page)
        }
        Err(e) => {
            page.alerts.push(e.alert());
            (e.status(), render(&page)).into_response()
        }
    }
}

async fn rename_confirm(ctx: SessionCtx, f: &Fields) -> Response {
    let Some(PendingOp::Rename { dn: target, new_rdn, new_parent, delete_old }) = ctx.session.take_pending(f.get("token")) else {
        return AppError::InvalidInput(EXPIRED.into()).into_response();
    };
    if !dn::eq_ignore_case(&target, f.get("dn")) {
        return AppError::InvalidInput(EXPIRED.into()).into_response();
    }
    let result = async {
        let mut ldap = ctx.ldap().await?;
        ctx.check(
            mutations::modify_dn(&mut ldap, &ctx.state.limits, &target, &new_rdn, delete_old, new_parent.as_deref()).await,
        )?;
        new_dn(&target, &new_rdn, new_parent.as_deref())
    }
    .await;
    match result {
        Ok(result) => {
            tracing::info!(bind_dn = %ctx.session.bind_dn, from = %target, to = %result, "entry renamed");
            Redirect::to(&explorer_url(&result, "renamed")).into_response()
        }
        Err(e) => page_error(e),
    }
}

// ---------------------------------------------------------------- delete

#[derive(Template)]
#[template(path = "forms/entry_delete.html")]
pub struct DeletePage {
    pub header: HeaderView,
    pub alerts: Vec<Alert>,
    pub dn: String,
    pub dn_q: String,
    pub label: String,
    pub blocked: bool,
}

/// Why `target` must not be deleted, if anything (root guard, then leaf check).
async fn delete_blocker(ctx: &SessionCtx, target: &str) -> AppResult<Option<&'static str>> {
    if is_protected_root(target, &ctx.session.naming_contexts, ctx.session.base_dn().as_deref()) {
        return Ok(Some(ROOT_GUARD));
    }
    let mut ldap = ctx.ldap().await?;
    let children = ctx.check(mutations::has_children(&mut ldap, &ctx.state.limits, target).await)?;
    Ok(children.then_some(HAS_CHILDREN))
}

fn delete_page(ctx: &SessionCtx, target: &str, alerts: Vec<Alert>, blocked: bool) -> DeletePage {
    DeletePage {
        header: HeaderView::from(&ctx.session),
        alerts,
        dn: target.to_string(),
        dn_q: q(target),
        label: dn::label(target),
        blocked,
    }
}

pub async fn delete_form(ctx: SessionCtx, Query(p): Query<DnParam>) -> Response {
    let target = match dn::validate_dn(&p.dn) {
        Ok(d) => d,
        Err(e) => return page_error(e),
    };
    match delete_blocker(&ctx, &target).await {
        Ok(Some(why)) => render(&delete_page(&ctx, &target, vec![Alert { kind: "warn", text: why.into(), detail: None }], true)),
        Ok(None) => render(&delete_page(&ctx, &target, vec![], false)),
        Err(e) => page_error(e),
    }
}

pub async fn delete(ctx: SessionCtx, Form(pairs): Form<Vec<(String, String)>>) -> Response {
    let f = Fields(pairs);
    if let Err(e) = csrf(&ctx, &f) {
        return e.into_response();
    }
    let target = match dn::validate_dn(f.get("dn")) {
        Ok(d) => d,
        Err(e) => return page_error(e),
    };
    let refuse = |why: &str, blocked: bool| {
        let alert = Alert { kind: if blocked { "warn" } else { "error" }, text: why.to_string(), detail: None };
        (StatusCode::BAD_REQUEST, render(&delete_page(&ctx, &target, vec![alert], blocked))).into_response()
    };
    match delete_blocker(&ctx, &target).await {
        Ok(Some(why)) => return refuse(why, true),
        Ok(None) => {}
        Err(e) => return page_error(e),
    }
    if f.get("confirm") != "yes" {
        return refuse("Tick the confirmation box to delete this entry.", false);
    }
    let result = async {
        let mut ldap = ctx.ldap().await?;
        ctx.check(mutations::delete(&mut ldap, &ctx.state.limits, &target).await)
    }
    .await;
    match result {
        Ok(()) => {
            tracing::info!(bind_dn = %ctx.session.bind_dn, dn = %target, "entry deleted");
            let parent = dn::parent(&target).unwrap_or_default();
            Redirect::to(&explorer_url(&parent, "deleted")).into_response()
        }
        Err(AppError::Ldap { code: 66, .. }) => refuse(HAS_CHILDREN, true),
        Err(e) => page_error(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn rows_pair_names_with_following_values() {
        let f = Fields(vec![
            ("attr".into(), "cn".into()),
            ("values".into(), "a".into()),
            ("attr".into(), "sn".into()),
            ("attr".into(), "mail".into()),
            ("values".into(), "m".into()),
            ("values".into(), "orphan".into()),
        ]);
        assert_eq!(
            f.rows("attr", "values"),
            vec![("cn".into(), "a".into()), ("sn".into(), "".into()), ("mail".into(), "m".into()), ("".into(), "orphan".into())]
        );
    }

    #[test]
    fn change_rows_mark_removed_and_added() {
        let before = vec![("mail".to_string(), s(&["a", "b"]))];
        let mods = vec![
            ModSpec { op: ModKind::Delete, attr: "mail".into(), values: s(&["a"]) },
            ModSpec { op: ModKind::Add, attr: "mail".into(), values: s(&["c"]) },
        ];
        let rows = change_rows(&before, &mods);
        assert_eq!(rows.len(), 1);
        let r = &rows[0];
        assert_eq!(r.ops.iter().map(|o| o.1).collect::<Vec<_>>(), vec!["remove", "add"]);
        assert!(r.before.iter().any(|v| v.text == "a" && v.changed));
        assert!(r.before.iter().any(|v| v.text == "b" && !v.changed));
        assert!(r.after.iter().any(|v| v.text == "c" && v.changed));
        assert_eq!(r.after.len(), 2);
    }
}
