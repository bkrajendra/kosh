//! Pure logic behind write operations (no I/O). The directory server stays
//! the authority on schema and access control; nothing here invents values.

use crate::error::AppError;
use crate::ldap::dn;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModKind {
    Add,
    Delete,
    Replace,
}

/// One LDAP modification: an operation on one attribute with its values
/// (`Delete` with no values removes the whole attribute).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSpec {
    pub op: ModKind,
    pub attr: String,
    pub values: Vec<String>,
}

/// One attribute as submitted from the edit form.
#[derive(Debug, Clone)]
pub struct EditedAttr {
    pub name: String,
    pub values: Vec<String>,
    /// Use a single Replace instead of value-level Delete/Add.
    pub replace: bool,
}

/// One value per line; trailing `\r` stripped, blank lines dropped, duplicates removed.
pub fn parse_values(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in text.split('\n') {
        let v = line.strip_suffix('\r').unwrap_or(line);
        if v.trim().is_empty() || out.iter().any(|x| x == v) {
            continue;
        }
        out.push(v.to_string());
    }
    out
}

/// Whether existing values survive a one-value-per-line textarea round trip.
/// Values containing line breaks, or blank values, would be silently changed.
pub fn line_editable(values: &[String]) -> bool {
    values.iter().all(|v| !v.contains('\n') && !v.contains('\r') && !v.trim().is_empty())
}

/// Modifications that turn `before` into `edited`. Only attributes present in
/// `edited` are considered; an empty value list there removes the attribute.
pub fn diff_attributes(before: &[(String, Vec<String>)], edited: &[EditedAttr]) -> Vec<ModSpec> {
    let mut mods = Vec::new();
    for e in edited {
        let old = before.iter().find(|(k, _)| k.eq_ignore_ascii_case(&e.name)).map(|(_, v)| v.as_slice());
        match old {
            None if e.values.is_empty() => {}
            None => mods.push(ModSpec { op: ModKind::Add, attr: e.name.clone(), values: e.values.clone() }),
            Some(_) if e.values.is_empty() => mods.push(ModSpec { op: ModKind::Delete, attr: e.name.clone(), values: vec![] }),
            Some(old) => {
                let removed: Vec<String> = old.iter().filter(|v| !e.values.contains(v)).cloned().collect();
                let added: Vec<String> = e.values.iter().filter(|v| !old.contains(v)).cloned().collect();
                if removed.is_empty() && added.is_empty() {
                    continue;
                }
                if e.replace {
                    mods.push(ModSpec { op: ModKind::Replace, attr: e.name.clone(), values: e.values.clone() });
                    continue;
                }
                if !removed.is_empty() {
                    mods.push(ModSpec { op: ModKind::Delete, attr: e.name.clone(), values: removed });
                }
                if !added.is_empty() {
                    mods.push(ModSpec { op: ModKind::Add, attr: e.name.clone(), values: added });
                }
            }
        }
    }
    mods
}

/// RDN values (attribute, value) that `mods` would remove. Servers refuse such
/// a Modify ("Not allowed on RDN", result 67); the name changes via ModifyDN.
/// Values are compared case-insensitively, as naming attributes usually are.
pub fn rdn_values_removed(rdn_avas: &[(String, String)], mods: &[ModSpec]) -> Vec<(String, String)> {
    let has = |vals: &[String], v: &str| vals.iter().any(|x| x.eq_ignore_ascii_case(v));
    rdn_avas
        .iter()
        .filter(|(attr, value)| {
            let mut present = true;
            for m in mods.iter().filter(|m| m.attr.eq_ignore_ascii_case(attr)) {
                present = match m.op {
                    ModKind::Delete if m.values.is_empty() => false,
                    ModKind::Delete => present && !has(&m.values, value),
                    ModKind::Add => present || has(&m.values, value),
                    ModKind::Replace => has(&m.values, value),
                };
            }
            !present
        })
        .cloned()
        .collect()
}

/// DN after a ModifyDN with `new_rdn` and optional `new_parent`.
pub fn new_dn(dn_str: &str, new_rdn: &str, new_parent: Option<&str>) -> Result<String, AppError> {
    let rdn = dn::validate_rdn_str(new_rdn)?;
    let parent = match new_parent.map(str::trim).filter(|p| !p.is_empty()) {
        Some(p) => Some(dn::validate_dn(p)?),
        None => dn::parent(dn_str),
    };
    Ok(match parent {
        Some(p) => format!("{rdn},{p}"),
        None => rdn,
    })
}

/// Naming-context roots and the current browse base cannot be deleted here.
pub fn is_protected_root(dn_str: &str, naming_contexts: &[String], base: Option<&str>) -> bool {
    naming_contexts.iter().any(|nc| dn::eq_ignore_case(nc, dn_str)) || base.is_some_and(|b| dn::eq_ignore_case(b, dn_str))
}

/// Attribute name with its values, in display order.
pub type AttrList = Vec<(String, Vec<String>)>;

/// Validate a create-entry form: DN, objectClass lines and (attribute, values-text) rows.
/// Duplicate attribute rows are merged; fully blank rows are ignored.
pub fn parse_create(
    dn_text: &str,
    object_classes: &str,
    rows: &[(String, String)],
) -> Result<(String, AttrList), AppError> {
    let dn_str = dn::validate_dn(dn_text)?;
    let mut attrs: Vec<(String, Vec<String>)> = vec![("objectClass".into(), parse_values(object_classes))];
    for (name, text) in rows {
        let name = name.trim();
        let values = parse_values(text);
        if name.is_empty() && values.is_empty() {
            continue;
        }
        if !dn::is_valid_attr_name(name) {
            return Err(AppError::InvalidInput(format!("\"{name}\" is not a valid attribute name")));
        }
        if values.is_empty() {
            return Err(AppError::InvalidInput(format!("Attribute {name} has no values")));
        }
        match attrs.iter_mut().find(|(k, _)| k.eq_ignore_ascii_case(name)) {
            Some((_, existing)) => {
                for v in values {
                    if !existing.contains(&v) {
                        existing.push(v);
                    }
                }
            }
            None => attrs.push((name.to_string(), values)),
        }
    }
    if attrs[0].1.is_empty() {
        return Err(AppError::InvalidInput("At least one objectClass value is required".into()));
    }
    Ok((dn_str, attrs))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }
    fn before() -> Vec<(String, Vec<String>)> {
        vec![("cn".into(), s(&["John"])), ("mail".into(), s(&["a@x", "b@x"])), ("description".into(), s(&["d"]))]
    }
    fn ed(name: &str, values: &[&str], replace: bool) -> EditedAttr {
        EditedAttr { name: name.into(), values: s(values), replace }
    }

    #[test]
    fn multiline_or_blank_values_are_not_line_editable() {
        assert!(line_editable(&s(&["a", "b c "])));
        assert!(!line_editable(&s(&["line one\nline two"])));
        assert!(!line_editable(&s(&["a\r"])));
        assert!(!line_editable(&s(&["   "])));
        assert!(!line_editable(&s(&[""])));
    }

    #[test]
    fn parse_values_splits_lines() {
        assert_eq!(parse_values("a\r\nb\n\n  \nb\nc "), s(&["a", "b", "c "]));
    }

    #[test]
    fn diff_ignores_blank_lines_and_cr() {
        let edited = vec![ed("mail", &[], false)];
        let edited = vec![EditedAttr { values: parse_values("a@x\r\n\r\nb@x\r\n"), ..edited.into_iter().next().unwrap() }];
        assert!(diff_attributes(&before(), &edited).is_empty());
    }

    #[test]
    fn diff_add_new_attr() {
        let m = diff_attributes(&before(), &[ed("telephoneNumber", &["123"], false)]);
        assert_eq!(m, vec![ModSpec { op: ModKind::Add, attr: "telephoneNumber".into(), values: s(&["123"]) }]);
    }

    #[test]
    fn diff_remove_values_and_add_values() {
        let m = diff_attributes(&before(), &[ed("mail", &["b@x", "c@x"], false)]);
        assert_eq!(
            m,
            vec![
                ModSpec { op: ModKind::Delete, attr: "mail".into(), values: s(&["a@x"]) },
                ModSpec { op: ModKind::Add, attr: "mail".into(), values: s(&["c@x"]) },
            ]
        );
    }

    #[test]
    fn diff_replace_when_flagged() {
        let m = diff_attributes(&before(), &[ed("mail", &["z@x"], true)]);
        assert_eq!(m, vec![ModSpec { op: ModKind::Replace, attr: "mail".into(), values: s(&["z@x"]) }]);
        assert!(diff_attributes(&before(), &[ed("mail", &["a@x", "b@x"], true)]).is_empty(), "unchanged → nothing");
    }

    #[test]
    fn diff_empty_means_delete_attr() {
        let m = diff_attributes(&before(), &[ed("description", &[], false)]);
        assert_eq!(m, vec![ModSpec { op: ModKind::Delete, attr: "description".into(), values: vec![] }]);
    }

    #[test]
    fn diff_case_insensitive_names_and_untouched_absent_attrs() {
        let m = diff_attributes(&before(), &[ed("MAIL", &["a@x", "b@x"], false)]);
        assert!(m.is_empty());
        assert!(diff_attributes(&before(), &[]).is_empty(), "attributes not in the form are never removed");
    }

    #[test]
    fn diff_new_attr_without_values_is_ignored() {
        assert!(diff_attributes(&before(), &[ed("title", &[], false)]).is_empty());
    }

    #[test]
    fn rdn_value_removal_is_detected() {
        let rdn = vec![("uid".to_string(), "U10".to_string())];
        let del = |v: &[&str]| ModSpec { op: ModKind::Delete, attr: "uid".into(), values: s(v) };
        let add = |v: &[&str]| ModSpec { op: ModKind::Add, attr: "UID".into(), values: s(v) };
        let rep = |v: &[&str]| ModSpec { op: ModKind::Replace, attr: "uid".into(), values: s(v) };
        assert_eq!(rdn_values_removed(&rdn, &[del(&["U10"]), add(&["U11"])]), rdn, "edit U10 → U11");
        assert_eq!(rdn_values_removed(&rdn, &[rep(&["U11"])]), rdn);
        assert_eq!(rdn_values_removed(&rdn, &[del(&[])]), rdn, "attribute cleared");
        assert!(rdn_values_removed(&rdn, &[add(&["alias"])]).is_empty(), "extra values are fine");
        assert!(rdn_values_removed(&rdn, &[rep(&["u10", "alias"])]).is_empty(), "case-insensitive");
        assert!(rdn_values_removed(&rdn, &[del(&["old"])]).is_empty());
        assert!(rdn_values_removed(&rdn, &[ModSpec { op: ModKind::Delete, attr: "mail".into(), values: vec![] }]).is_empty());
    }

    #[test]
    fn new_dn_rename_only() {
        assert_eq!(new_dn("uid=a,ou=p,dc=x", "uid=b", None).unwrap(), "uid=b,ou=p,dc=x");
    }

    #[test]
    fn new_dn_move() {
        assert_eq!(new_dn("uid=a,ou=p,dc=x", "uid=a", Some("ou=q,dc=x")).unwrap(), "uid=a,ou=q,dc=x");
        assert_eq!(new_dn(r"cn=Smith\, A,ou=p,dc=x", r"cn=Smith\, B", None).unwrap(), r"cn=Smith\, B,ou=p,dc=x");
    }

    #[test]
    fn new_dn_rejects_bad_rdn() {
        assert!(new_dn("uid=a,dc=x", "noequals", None).is_err());
        assert!(new_dn("uid=a,dc=x", "uid=b,ou=c", None).is_err(), "multi-RDN not allowed");
        assert!(new_dn("uid=a,dc=x", "uid=b", Some("bad parent")).is_err());
    }

    #[test]
    fn protected_root_matches_case_insensitively() {
        let ncs = s(&["dc=example,dc=org"]);
        assert!(is_protected_root("DC=Example, DC=Org", &ncs, None));
        assert!(is_protected_root("ou=people,dc=x", &[], Some("ou=People,dc=x")));
        assert!(!is_protected_root("ou=people,dc=example,dc=org", &ncs, Some("dc=example,dc=org")));
    }

    #[test]
    fn parse_create_requires_object_class() {
        let rows = vec![("cn".to_string(), "Test".to_string())];
        assert!(parse_create("cn=Test,ou=test,dc=x", "", &rows).is_err());
        let (dn, attrs) = parse_create(" cn=Test,ou=test,dc=x ", "top\ninetOrgPerson", &[
            ("cn".into(), "Test".into()),
            ("sn".into(), "T".into()),
            ("cn".into(), "Alias".into()),
            ("".into(), "".into()),
        ])
        .unwrap();
        assert_eq!(dn, "cn=Test,ou=test,dc=x");
        assert_eq!(attrs[0], ("objectClass".to_string(), s(&["top", "inetOrgPerson"])));
        assert!(attrs.contains(&("cn".to_string(), s(&["Test", "Alias"]))), "duplicate rows merged");
        assert!(!attrs.iter().any(|(k, _)| k.is_empty()), "blank rows dropped");
    }

    #[test]
    fn parse_create_validates_names_and_dn() {
        assert!(parse_create("not a dn", "top", &[]).is_err());
        assert!(parse_create("cn=a,dc=x", "top", &[("bad name".into(), "v".into())]).is_err());
        assert!(parse_create("cn=a,dc=x", "top", &[("description".into(), "".into())]).is_err(), "attribute with no values");
    }
}
