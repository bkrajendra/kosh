//! Reading a single entry and classifying entries for display.

use std::collections::HashMap;

use ldap3::{Ldap, Scope};

use super::connection::LdapLimits;
use super::search;
use crate::error::AppError;

/// Everything the server returned for one entry, grouped for display.
#[derive(Debug, Clone, Default)]
pub struct EntryData {
    pub dn: String,
    /// User attributes (`*`), `objectClass` first, then case-insensitive name order.
    pub user: Vec<(String, Vec<String>)>,
    /// Operational attributes (`+`) not already returned by `*`.
    pub operational: Vec<(String, Vec<String>)>,
    /// Values that are not valid UTF-8.
    pub binary: Vec<(String, Vec<Vec<u8>>)>,
}

impl EntryData {
    pub fn object_classes(&self) -> Vec<String> {
        self.user.iter().find(|(k, _)| k.eq_ignore_ascii_case("objectClass")).map(|(_, v)| v.clone()).unwrap_or_default()
    }
}

fn sorted<V>(m: HashMap<String, V>) -> Vec<(String, V)> {
    let mut v: Vec<_> = m.into_iter().collect();
    v.sort_by_key(|(k, _)| (!k.eq_ignore_ascii_case("objectClass"), k.to_lowercase()));
    v
}

/// Read one entry with two base searches: user attributes, then operational.
/// Operational attributes are best-effort; some servers do not support `+`.
pub async fn read_entry(ldap: &mut Ldap, limits: &LdapLimits, dn: &str) -> Result<EntryData, AppError> {
    let user = search::run(ldap, limits, dn, Scope::Base, "(objectClass=*)", &["*"], false, 1).await?;
    let Some(e) = user.entries.into_iter().next() else {
        return Err(AppError::from_result(&ldap3::LdapResult {
            rc: 32,
            matched: String::new(),
            text: String::new(),
            refs: vec![],
            ctrls: vec![],
        }));
    };
    let mut binary = e.bin_attrs;
    let known: Vec<String> = e.attrs.keys().chain(binary.keys()).map(|k| k.to_lowercase()).collect();
    let mut operational = HashMap::new();
    match search::run(ldap, limits, dn, Scope::Base, "(objectClass=*)", &["+"], false, 1).await {
        Ok(op) => {
            if let Some(o) = op.entries.into_iter().next() {
                for (k, v) in o.attrs {
                    if !known.contains(&k.to_lowercase()) {
                        operational.insert(k, v);
                    }
                }
                for (k, v) in o.bin_attrs {
                    if !known.contains(&k.to_lowercase()) {
                        binary.insert(k, v);
                    }
                }
            }
        }
        Err(e) if e.needs_relogin() => return Err(e),
        Err(e) => tracing::debug!(error = %e, "operational attributes not available"),
    }
    Ok(EntryData { dn: e.dn, user: sorted(e.attrs), operational: sorted(operational), binary: sorted(binary) })
}

/// Display hint derived from objectClass values. Hints only: unknown classes are `Other`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeKind {
    OrgUnit,
    Container,
    User,
    Group,
    Other,
}

impl NodeKind {
    pub fn css(self) -> &'static str {
        match self {
            NodeKind::OrgUnit => "orgunit",
            NodeKind::Container => "container",
            NodeKind::User => "user",
            NodeKind::Group => "group",
            NodeKind::Other => "other",
        }
    }
    /// Font Awesome icon name used for this kind.
    pub fn icon(self) -> &'static str {
        match self {
            NodeKind::OrgUnit => "folder",
            NodeKind::Container => "building",
            NodeKind::User => "user",
            NodeKind::Group => "users",
            NodeKind::Other => "file",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            NodeKind::OrgUnit => "Organizational unit",
            NodeKind::Container => "Container",
            NodeKind::User => "User",
            NodeKind::Group => "Group",
            NodeKind::Other => "Entry",
        }
    }
}

pub fn node_kind(object_classes: &[String]) -> NodeKind {
    let has = |names: &[&str]| object_classes.iter().any(|oc| names.iter().any(|n| oc.eq_ignore_ascii_case(n)));
    if has(&["groupOfNames", "groupOfUniqueNames", "group", "posixGroup", "groupOfURLs", "groupOfEntries"]) {
        NodeKind::Group
    } else if has(&["person", "organizationalPerson", "inetOrgPerson", "user", "posixAccount", "account"]) {
        NodeKind::User
    } else if has(&["organizationalUnit"]) {
        NodeKind::OrgUnit
    } else if has(&["organization", "domain", "dcObject", "container", "builtinDomain", "domainDNS", "nsContainer"]) {
        NodeKind::Container
    } else {
        NodeKind::Other
    }
}

/// Whether an entry has children, from `hasSubordinates`/`numSubordinates` if returned.
pub fn has_subordinates_hint(attrs: &HashMap<String, Vec<String>>) -> Option<bool> {
    let get = |name: &str| attrs.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).and_then(|(_, v)| v.first());
    if let Some(v) = get("hasSubordinates") {
        return Some(v.eq_ignore_ascii_case("TRUE"));
    }
    get("numSubordinates").and_then(|n| n.trim().parse::<u64>().ok()).map(|n| n > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn oc(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn node_kind_hints() {
        assert_eq!(node_kind(&oc(&["top", "inetOrgPerson"])), NodeKind::User);
        assert_eq!(node_kind(&oc(&["top", "GROUPOFUNIQUENAMES"])), NodeKind::Group);
        assert_eq!(node_kind(&oc(&["top", "dcObject", "organization"])), NodeKind::Container);
        assert_eq!(node_kind(&oc(&["organizationalUnit"])), NodeKind::OrgUnit);
        assert_eq!(node_kind(&oc(&["top", "user", "person"])), NodeKind::User);
        assert_eq!(node_kind(&oc(&["top", "group"])), NodeKind::Group);
        assert_eq!(node_kind(&oc(&["top", "container"])), NodeKind::Container);
        assert_eq!(node_kind(&oc(&["top", "device"])), NodeKind::Other);
        assert_eq!(node_kind(&[]), NodeKind::Other);
    }

    #[test]
    fn subordinates_hint() {
        let mut attrs = std::collections::HashMap::new();
        assert_eq!(has_subordinates_hint(&attrs), None);
        attrs.insert("hasSubordinates".to_string(), vec!["FALSE".to_string()]);
        assert_eq!(has_subordinates_hint(&attrs), Some(false));
        attrs.clear();
        attrs.insert("numSubordinates".to_string(), vec!["3".to_string()]);
        assert_eq!(has_subordinates_hint(&attrs), Some(true));
    }
}
