//! Group membership: which attribute a group stores members in, the filters
//! used to find users and groups, and the per-group changes to apply.
//!
//! Membership always lives on the group entry. `isMemberOf` / `memberOf` on a
//! user is computed by the server and read-only, so adding a user to a group
//! means modifying the group.

use crate::ldap::dn;
use crate::mutate::{ModKind, ModSpec};

/// Object classes treated as people when searching for users to add.
pub const USER_CLASSES: &[&str] = &["person", "organizationalPerson", "inetOrgPerson", "user", "posixAccount", "account"];
/// Object classes treated as groups.
pub const GROUP_CLASSES: &[&str] = &["groupOfUniqueNames", "groupOfNames", "group", "groupOfEntries", "posixGroup"];
/// Attributes matched when searching for users.
const USER_SEARCH_ATTRS: &[&str] = &["uid", "cn", "sn", "givenName", "displayName", "mail"];
/// Attributes matched when searching for groups.
const GROUP_SEARCH_ATTRS: &[&str] = &["cn", "description"];

/// Where a group keeps its members.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemberAttr {
    pub name: &'static str,
    /// True when values are DNs; false for `memberUid`, which holds uids.
    pub dn_valued: bool,
}

/// The member attribute for a group with these object classes, if it is a group.
/// `groupOfUniqueNames` wins over `groupOfNames`, and both over `posixGroup`.
pub fn member_attr(object_classes: &[String]) -> Option<MemberAttr> {
    let has = |n: &str| object_classes.iter().any(|oc| oc.eq_ignore_ascii_case(n));
    if has("groupOfUniqueNames") {
        Some(MemberAttr { name: "uniqueMember", dn_valued: true })
    } else if has("groupOfNames") || has("group") || has("groupOfEntries") {
        Some(MemberAttr { name: "member", dn_valued: true })
    } else if has("posixGroup") {
        Some(MemberAttr { name: "memberUid", dn_valued: false })
    } else {
        None
    }
}

fn any_class(classes: &[&str]) -> String {
    format!("(|{})", classes.iter().map(|c| format!("(objectClass={c})")).collect::<String>())
}

fn contains_any(attrs: &[&str], text: &str) -> String {
    let v = ldap3::ldap_escape(text.trim());
    format!("(|{})", attrs.iter().map(|a| format!("({a}=*{v}*)")).collect::<String>())
}

/// Users matching `text` (any of uid, cn, sn, … contains it); all users when empty.
pub fn user_search_filter(text: &str) -> String {
    if text.trim().is_empty() {
        return any_class(USER_CLASSES);
    }
    format!("(&{}{})", any_class(USER_CLASSES), contains_any(USER_SEARCH_ATTRS, text))
}

/// Groups matching `text` (cn or description contains it); all groups when empty.
pub fn group_search_filter(text: &str) -> String {
    if text.trim().is_empty() {
        return any_class(GROUP_CLASSES);
    }
    format!("(&{}{})", any_class(GROUP_CLASSES), contains_any(GROUP_SEARCH_ATTRS, text))
}

/// Groups that list `user_dn` (or, for posix groups, one of `uids`) as a member.
pub fn groups_of_filter(user_dn: &str, uids: &[String]) -> String {
    let d = ldap3::ldap_escape(user_dn);
    let mut any = format!("(member={d})(uniqueMember={d})");
    for uid in uids {
        any.push_str(&format!("(memberUid={})", ldap3::ldap_escape(uid.as_str())));
    }
    format!("(&{}(|{any}))", any_class(GROUP_CLASSES))
}

/// Whether `a` and `b` name the same member: DNs compared case-insensitively
/// with whitespace normalised, uids case-insensitively.
pub fn same_member(attr: MemberAttr, a: &str, b: &str) -> bool {
    if attr.dn_valued { dn::eq_ignore_case(a, b) } else { a.eq_ignore_ascii_case(b) }
}

/// One change to one group: add or remove one member value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberChange {
    pub group: String,
    pub attr: &'static str,
    pub add: bool,
    pub value: String,
}

/// Changes grouped into one Modify per group, in first-seen order.
pub fn mods_by_group(changes: &[MemberChange]) -> Vec<(String, Vec<ModSpec>)> {
    let mut out: Vec<(String, Vec<ModSpec>)> = vec![];
    for c in changes {
        let idx = match out.iter().position(|(g, _)| dn::eq_ignore_case(g, &c.group)) {
            Some(i) => i,
            None => {
                out.push((c.group.clone(), vec![]));
                out.len() - 1
            }
        };
        let op = if c.add { ModKind::Add } else { ModKind::Delete };
        let mods = &mut out[idx].1;
        match mods.iter_mut().find(|m| m.op == op && m.attr == c.attr) {
            Some(m) => m.values.push(c.value.clone()),
            None => mods.push(ModSpec { op, attr: c.attr.to_string(), values: vec![c.value.clone()] }),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn member_attr_by_object_class() {
        assert_eq!(member_attr(&s(&["top", "GroupOfUniqueNames"])).unwrap().name, "uniqueMember");
        assert_eq!(member_attr(&s(&["groupOfNames"])).unwrap().name, "member");
        assert_eq!(member_attr(&s(&["top", "group"])).unwrap().name, "member");
        let posix = member_attr(&s(&["posixGroup"])).unwrap();
        assert_eq!((posix.name, posix.dn_valued), ("memberUid", false));
        assert_eq!(member_attr(&s(&["posixGroup", "groupOfNames"])).unwrap().name, "member");
        assert!(member_attr(&s(&["inetOrgPerson"])).is_none());
    }

    #[test]
    fn search_filters_escape_input() {
        let f = user_search_filter("a*(b)");
        assert!(f.starts_with("(&(|(objectClass=person)"), "{f}");
        assert!(f.contains(r"(uid=*a\2a\28b\29*)"), "{f}");
        assert!(!f.contains("a*("));
        assert_eq!(group_search_filter("  "), any_class(GROUP_CLASSES));
        assert!(group_search_filter("adm").contains("(cn=*adm*)"));
    }

    #[test]
    fn groups_of_filter_covers_all_styles() {
        let f = groups_of_filter("uid=a,ou=p,dc=x", &s(&["a"]));
        assert!(f.contains("(member=uid=a,ou=p,dc=x)(uniqueMember=uid=a,ou=p,dc=x)(memberUid=a)"), "{f}");
        assert!(groups_of_filter("cn=x\\,y,dc=x", &[]).contains(r"(member=cn=x\5c,y,dc=x)"));
    }

    #[test]
    fn same_member_compares_dns_loosely() {
        let dn_attr = MemberAttr { name: "member", dn_valued: true };
        assert!(same_member(dn_attr, "UID=A, ou=P,dc=x", "uid=a,ou=p,dc=x"));
        let uid_attr = MemberAttr { name: "memberUid", dn_valued: false };
        assert!(same_member(uid_attr, "JDoe", "jdoe"));
        assert!(!same_member(uid_attr, "jdoe", "jdo"));
    }

    #[test]
    fn changes_grouped_per_group() {
        let c = |g: &str, add: bool, v: &str| MemberChange { group: g.into(), attr: "uniqueMember", add, value: v.into() };
        let out = mods_by_group(&[c("cn=a,dc=x", true, "u1"), c("cn=b,dc=x", false, "u1"), c("CN=A,dc=x", true, "u2"), c("cn=a,dc=x", false, "u3")]);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].0, "cn=a,dc=x");
        assert_eq!(
            out[0].1,
            vec![
                ModSpec { op: ModKind::Add, attr: "uniqueMember".into(), values: s(&["u1", "u2"]) },
                ModSpec { op: ModKind::Delete, attr: "uniqueMember".into(), values: s(&["u3"]) },
            ]
        );
        assert_eq!(out[1].1, vec![ModSpec { op: ModKind::Delete, attr: "uniqueMember".into(), values: s(&["u1"]) }]);
    }
}
