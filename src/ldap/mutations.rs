//! LDAP write operations. Each runs once on the session's connection with the
//! operation timeout; nothing is retried (spec §8.3).
use std::collections::HashSet;

use ldap3::{Ldap, LdapResult, Mod, Scope};

use super::connection::LdapLimits;
use super::search;
use crate::error::AppError;
use crate::mutate::{ModKind, ModSpec};

fn ok(r: Result<LdapResult, ldap3::LdapError>) -> Result<(), AppError> {
    let r = r.map_err(AppError::from_ldap)?;
    if r.rc == 0 { Ok(()) } else { Err(AppError::from_result(&r)) }
}

pub async fn add(ldap: &mut Ldap, limits: &LdapLimits, dn: &str, attrs: &[(String, Vec<String>)]) -> Result<(), AppError> {
    let attrs: Vec<(String, HashSet<String>)> =
        attrs.iter().map(|(k, v)| (k.clone(), v.iter().cloned().collect())).collect();
    ok(ldap.with_timeout(limits.op_timeout).add(dn, attrs).await)
}

pub async fn modify(ldap: &mut Ldap, limits: &LdapLimits, dn: &str, mods: &[ModSpec]) -> Result<(), AppError> {
    let mods: Vec<Mod<String>> = mods
        .iter()
        .map(|m| {
            let vals: HashSet<String> = m.values.iter().cloned().collect();
            match m.op {
                ModKind::Add => Mod::Add(m.attr.clone(), vals),
                ModKind::Delete => Mod::Delete(m.attr.clone(), vals),
                ModKind::Replace => Mod::Replace(m.attr.clone(), vals),
            }
        })
        .collect();
    ok(ldap.with_timeout(limits.op_timeout).modify(dn, mods).await)
}

pub async fn modify_dn(
    ldap: &mut Ldap,
    limits: &LdapLimits,
    dn: &str,
    new_rdn: &str,
    delete_old: bool,
    new_parent: Option<&str>,
) -> Result<(), AppError> {
    ok(ldap.with_timeout(limits.op_timeout).modifydn(dn, new_rdn, delete_old, new_parent).await)
}

pub async fn delete(ldap: &mut Ldap, limits: &LdapLimits, dn: &str) -> Result<(), AppError> {
    ok(ldap.with_timeout(limits.op_timeout).delete(dn).await)
}

/// Whether `dn` has at least one child (one-level search for a single entry, no attributes).
pub async fn has_children(ldap: &mut Ldap, limits: &LdapLimits, dn: &str) -> Result<bool, AppError> {
    let out = search::run(ldap, limits, dn, Scope::OneLevel, "(objectClass=*)", &["1.1"], false, 1).await?;
    Ok(!out.entries.is_empty() || out.truncated)
}
