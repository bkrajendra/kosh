//! View models shared by templates. All LDAP data is escaped by Askama when
//! rendered; nothing here marks LDAP-derived text as safe HTML.
use askama::Template;

use crate::error::Alert;
use crate::ldap::dn;
use crate::ldap::entry::{EntryData, NodeKind, node_kind};
use crate::session::Session;

/// Percent-encode for a query-string value.
pub fn q(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Attributes whose values are never shown (spec §7.5).
pub fn is_password_attr(name: &str) -> bool {
    let base = name.split(';').next().unwrap_or(name);
    ["userPassword", "unicodePwd", "authPassword", "sambaNTPassword", "sambaLMPassword", "ntPwdHistory", "lmPwdHistory"]
        .iter()
        .any(|p| base.eq_ignore_ascii_case(p))
}

/// Link target if `v` looks like a DN (e.g. `member`, `manager` values).
fn dn_link(v: &str) -> Option<String> {
    if v.len() > 1024 || !v.contains('=') || !v.contains(',') {
        return None;
    }
    match dn::split_rdns(v) {
        Ok(r) if r.len() >= 2 => Some(format!("/explorer?dn={}", q(v))),
        _ => None,
    }
}

pub struct AttrValue {
    pub text: String,
    pub link: Option<String>,
}

pub struct AttrView {
    pub name: String,
    pub values: Vec<AttrValue>,
    pub masked: bool,
    pub count: usize,
}

impl AttrView {
    fn new(name: &str, values: &[String]) -> Self {
        let masked = is_password_attr(name);
        let shown = if masked {
            vec![]
        } else {
            values.iter().map(|v| AttrValue { text: v.clone(), link: dn_link(v) }).collect()
        };
        AttrView { name: name.to_string(), values: shown, masked, count: values.len() }
    }
}

pub struct BinaryView {
    pub index: usize,
    pub size: usize,
    pub hex_preview: String,
    pub more: bool,
    pub href: String,
}

pub struct BinaryAttrView {
    pub name: String,
    pub values: Vec<BinaryView>,
}

pub const HEX_PREVIEW_BYTES: usize = 32;

pub struct EntryView {
    pub dn: String,
    pub dn_q: String,
    pub label: String,
    pub kind_class: &'static str,
    pub kind_label: &'static str,
    pub kind_icon: &'static str,
    pub object_classes: Vec<String>,
    pub attrs: Vec<AttrView>,
    pub operational: Vec<AttrView>,
    pub binary: Vec<BinaryAttrView>,
    pub is_root: bool,
    /// Shows the Members (group) or Groups (user) action.
    pub is_group: bool,
    pub is_user: bool,
    pub parent_q: Option<String>,
    /// Ancestors from the naming context (or top) down to the parent.
    pub breadcrumbs: Vec<Crumb>,
}

pub struct Crumb {
    pub label: String,
    pub href: String,
    pub dn: String,
}

fn breadcrumbs(entry_dn: &str, naming_contexts: &[String]) -> Vec<Crumb> {
    let mut out = vec![];
    if naming_contexts.iter().any(|nc| dn::eq_ignore_case(nc, entry_dn)) {
        return out;
    }
    let mut cur = dn::parent(entry_dn);
    while let Some(p) = cur {
        let at_root = naming_contexts.iter().any(|nc| dn::eq_ignore_case(nc, &p));
        cur = if at_root { None } else { dn::parent(&p) };
        out.push(Crumb { label: dn::label(&p), href: format!("/explorer?dn={}", q(&p)), dn: p });
    }
    out.reverse();
    out
}

impl EntryView {
    pub fn from_data(d: &EntryData, naming_contexts: &[String]) -> Self {
        let ocs = d.object_classes();
        let kind = node_kind(&ocs);
        let mut attrs: Vec<AttrView> =
            d.user.iter().filter(|(k, _)| !k.eq_ignore_ascii_case("objectClass")).map(|(k, v)| AttrView::new(k, v)).collect();
        let mut binary = vec![];
        for (name, vals) in &d.binary {
            if is_password_attr(name) {
                attrs.push(AttrView { name: name.clone(), values: vec![], masked: true, count: vals.len() });
                continue;
            }
            let values = vals
                .iter()
                .enumerate()
                .map(|(i, b)| BinaryView {
                    index: i,
                    size: b.len(),
                    hex_preview: b.iter().take(HEX_PREVIEW_BYTES).map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(" "),
                    more: b.len() > HEX_PREVIEW_BYTES,
                    href: format!("/entry/binary?dn={}&attr={}&i={i}", q(&d.dn), q(name)),
                })
                .collect();
            binary.push(BinaryAttrView { name: name.clone(), values });
        }
        attrs.sort_by_key(|a| a.name.to_lowercase());
        EntryView {
            dn: d.dn.clone(),
            dn_q: q(&d.dn),
            label: dn::label(&d.dn),
            kind_class: kind.css(),
            kind_label: kind.label(),
            kind_icon: kind.icon(),
            object_classes: ocs,
            attrs,
            operational: d.operational.iter().map(|(k, v)| AttrView::new(k, v)).collect(),
            binary,
            is_root: naming_contexts.iter().any(|nc| dn::eq_ignore_case(nc, &d.dn)),
            is_group: kind == NodeKind::Group,
            is_user: kind == NodeKind::User,
            parent_q: dn::parent(&d.dn).map(|p| q(&p)),
            breadcrumbs: breadcrumbs(&d.dn, naming_contexts),
        }
    }
}

/// Entry details panel (also served alone as an HTML fragment).
#[derive(Template)]
#[template(path = "partials/entry_details.html")]
pub struct EntryFragment {
    pub entry: Option<EntryView>,
    pub alerts: Vec<Alert>,
}

pub struct TreeNodeView {
    pub dn: String,
    pub label: String,
    pub kind_class: &'static str,
    pub kind_icon: &'static str,
    pub expandable: bool,
    pub href: String,
    pub children_href: String,
    /// Pre-rendered child list (output of `TreeList`, already escaped).
    pub children_html: Option<String>,
    pub selected: bool,
}

impl TreeNodeView {
    pub fn new(dn: &str, object_classes: &[String], has_children: Option<bool>) -> Self {
        TreeNodeView {
            dn: dn.to_string(),
            label: dn::label(dn),
            kind_class: node_kind(object_classes).css(),
            kind_icon: node_kind(object_classes).icon(),
            expandable: has_children != Some(false),
            href: format!("/explorer?dn={}", q(dn)),
            children_href: format!("/tree/children?dn={}", q(dn)),
            children_html: None,
            selected: false,
        }
    }
}

/// One level of the tree (also served alone as an HTML fragment).
#[derive(Template)]
#[template(path = "partials/tree_node.html")]
pub struct TreeList {
    pub nodes: Vec<TreeNodeView>,
    pub truncated: bool,
    pub limit: i32,
}

#[derive(Template)]
#[template(path = "partials/alerts.html")]
pub struct AlertsFragment {
    pub alerts: Vec<Alert>,
}

/// Values shown in the explorer header on every authenticated page.
pub struct HeaderView {
    /// Normalised LDAP URL; exposed to the page so a successful login can be remembered.
    pub url: String,
    pub host: String,
    pub bind_dn: String,
    pub base: Option<String>,
    pub csrf: String,
    /// Which toolbar section is current: "browse", "search" or "".
    pub section: &'static str,
}

impl HeaderView {
    pub fn from(s: &Session) -> Self {
        HeaderView { url: s.url.clone(), host: s.host.clone(), bind_dn: s.bind_dn.clone(), base: s.base_dn(), csrf: s.csrf.clone(), section: "browse" }
    }

    pub fn section(mut self, section: &'static str) -> Self {
        self.section = section;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ldap::entry::EntryData;
    use askama::Template;

    fn data() -> EntryData {
        EntryData {
            dn: "uid=jdoe,ou=people,dc=x".into(),
            user: vec![
                ("objectClass".into(), vec!["top".into(), "inetOrgPerson".into()]),
                ("description".into(), vec!["<script>x</script>".into()]),
                ("mail".into(), vec!["a@x".into(), "b@x".into()]),
                ("userPassword".into(), vec!["{SSHA}secret".into()]),
                ("manager".into(), vec!["uid=boss,ou=people,dc=x".into()]),
            ],
            operational: vec![("createTimestamp".into(), vec!["20260101000000Z".into()])],
            binary: vec![("jpegPhoto".into(), vec![(0u8..40).collect()])],
        }
    }

    #[test]
    fn password_values_masked() {
        let v = EntryView::from_data(&data(), &[]);
        let pw = v.attrs.iter().find(|a| a.name == "userPassword").unwrap();
        assert!(pw.masked);
        assert!(pw.values.is_empty(), "no password text reaches the view");
        assert_eq!(pw.count, 1);
        let html = EntryFragment { entry: Some(v), alerts: vec![] }.render().unwrap();
        assert!(!html.contains("secret"));
    }

    #[test]
    fn binary_preview_hex_and_size() {
        let v = EntryView::from_data(&data(), &[]);
        let b = &v.binary[0];
        assert_eq!(b.name, "jpegPhoto");
        assert_eq!(b.values[0].size, 40);
        assert!(b.values[0].hex_preview.starts_with("00 01 02"));
        assert_eq!(b.values[0].hex_preview.split(' ').count(), 32);
        assert!(b.values[0].href.starts_with("/entry/binary?dn=uid%3Djdoe"));
    }

    #[test]
    fn object_classes_and_operational_split() {
        let v = EntryView::from_data(&data(), &[]);
        assert_eq!(v.object_classes, vec!["top", "inetOrgPerson"]);
        assert!(v.attrs.iter().all(|a| a.name != "objectClass"));
        assert_eq!(v.operational[0].name, "createTimestamp");
        assert_eq!(v.kind_label, "User");
        let mail = v.attrs.iter().find(|a| a.name == "mail").unwrap();
        assert_eq!(mail.values.len(), 2, "multi-valued shown as separate values");
        let mgr = v.attrs.iter().find(|a| a.name == "manager").unwrap();
        assert_eq!(mgr.values[0].link.as_deref(), Some("/explorer?dn=uid%3Dboss%2Cou%3Dpeople%2Cdc%3Dx"));
    }

    #[test]
    fn entry_view_escapes_html() {
        let html = EntryFragment { entry: Some(EntryView::from_data(&data(), &[])), alerts: vec![] }.render().unwrap();
        assert!(html.contains("&#60;script&#62;x&#60;/script&#62;") || html.contains("&lt;script&gt;"), "{html}");
        assert!(!html.contains("<script>x"));
    }

    #[test]
    fn naming_context_root_flagged() {
        let mut d = data();
        d.dn = "DC=X".into();
        assert!(EntryView::from_data(&d, &["dc=x".to_string()]).is_root);
    }

    #[test]
    fn breadcrumbs_walk_up_to_base() {
        let mut d = data();
        d.dn = "uid=jdoe,ou=people,dc=x".into();
        let v = EntryView::from_data(&d, &["dc=x".to_string()]);
        let labels: Vec<_> = v.breadcrumbs.iter().map(|c| c.label.as_str()).collect();
        assert_eq!(labels, vec!["x", "people"], "ancestors only, root first, stops at naming context");
        assert_eq!(v.breadcrumbs[1].href, "/explorer?dn=ou%3Dpeople%2Cdc%3Dx");
    }

    #[test]
    fn breadcrumbs_empty_at_naming_context() {
        let mut d = data();
        d.dn = "dc=confluxsys,dc=com".into();
        assert!(EntryView::from_data(&d, &["dc=confluxsys,dc=com".to_string()]).breadcrumbs.is_empty());
    }

    #[test]
    fn q_percent_encodes() {
        assert_eq!(q("cn=a b,dc=x&y"), "cn%3Da%20b%2Cdc%3Dx%26y");
        assert_eq!(q("é"), "%C3%A9");
    }

    #[test]
    fn tree_list_renders_toggle_only_when_expandable() {
        let nodes = vec![
            TreeNodeView::new("ou=a,dc=x", &["organizationalUnit".into()], None),
            TreeNodeView::new("uid=b,dc=x", &["inetOrgPerson".into()], Some(false)),
        ];
        let html = TreeList { nodes, truncated: false, limit: 500 }.render().unwrap();
        assert_eq!(html.matches("tree-toggle").count(), 1);
        assert!(html.contains("kind-orgunit") && html.contains("kind-user"));
    }
}
