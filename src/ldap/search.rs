//! Bounded LDAP searches with truncation reporting and optional paging.

use ldap3::adapters::{Adapter, EntriesOnly, PagedResults};
use ldap3::{Ldap, Scope, SearchEntry, SearchOptions};

use super::connection::LdapLimits;
use crate::error::AppError;

pub const PAGE_SIZE: i32 = 200;

#[derive(Debug, Default)]
pub struct SearchOutcome {
    pub entries: Vec<SearchEntry>,
    /// True when the result set may be incomplete (size/admin limit, or our cap).
    pub truncated: bool,
}

/// Search result code → Ok(truncated?) or the LDAP error.
pub fn classify_rc(rc: u32) -> Result<bool, u32> {
    match rc {
        0 => Ok(false),
        4 | 11 => Ok(true),
        other => Err(other),
    }
}

pub fn parse_scope(s: &str) -> Scope {
    match s {
        "base" => Scope::Base,
        "one" => Scope::OneLevel,
        _ => Scope::Subtree,
    }
}

/// Run a bounded search returning at most `limit` entries (clamped to the
/// configured size limit). Referrals and intermediate messages are skipped.
#[allow(clippy::too_many_arguments)]
pub async fn run(
    ldap: &mut Ldap,
    limits: &LdapLimits,
    base: &str,
    scope: Scope,
    filter: &str,
    attrs: &[&str],
    paged: bool,
    limit: i32,
) -> Result<SearchOutcome, AppError> {
    let limit = limit.clamp(1, limits.size_limit.max(1));
    let attrs: Vec<String> = attrs.iter().map(|s| s.to_string()).collect();
    let mut opts = SearchOptions::new().timelimit(limits.time_limit);
    let adapters: Vec<Box<dyn Adapter<'_, String, Vec<String>>>> = if paged {
        vec![Box::new(EntriesOnly::new()), Box::new(PagedResults::new(PAGE_SIZE.min(limit + 1)))]
    } else {
        // Server enforces the limit and reports rc=4 when more entries exist.
        opts = opts.sizelimit(limit);
        vec![Box::new(EntriesOnly::new())]
    };
    let mut stream = ldap
        .with_timeout(limits.op_timeout)
        .with_search_options(opts)
        .streaming_search_with(adapters, base, scope, filter, attrs)
        .await
        .map_err(AppError::from_ldap)?;

    let mut out = SearchOutcome::default();
    loop {
        match stream.next().await {
            Ok(Some(re)) => {
                if out.entries.len() as i32 >= limit {
                    out.truncated = true;
                    break;
                }
                out.entries.push(SearchEntry::construct(re));
            }
            Ok(None) => break,
            Err(e) => {
                let _ = stream.finish().await;
                return Err(AppError::from_ldap(e));
            }
        }
    }
    let res = stream.finish().await;
    if out.truncated {
        // We stopped early; finish() released the stream and ldap3 discards
        // any remaining responses for this message id.
        return Ok(out);
    }
    match classify_rc(res.rc) {
        Ok(t) => out.truncated |= t,
        Err(_) => return Err(AppError::from_result(&res)),
    }
    Ok(out)
}

/// One-level children of `dn`, with the hint attributes the tree needs.
pub async fn children(ldap: &mut Ldap, limits: &LdapLimits, dn: &str, paged: bool) -> Result<SearchOutcome, AppError> {
    let attrs = ["objectClass", "hasSubordinates", "numSubordinates"];
    let mut out = run(ldap, limits, dn, Scope::OneLevel, "(objectClass=*)", &attrs, paged, limits.size_limit).await?;
    out.entries.sort_by_key(|e| e.dn.to_lowercase());
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn size_limit_is_truncation_not_error() {
        assert_eq!(classify_rc(0).unwrap(), false);
        assert_eq!(classify_rc(4).unwrap(), true);
        assert_eq!(classify_rc(11).unwrap(), true);
        assert!(classify_rc(32).is_err());
    }

    #[test]
    fn scope_parse() {
        assert_eq!(parse_scope("base"), ldap3::Scope::Base);
        assert_eq!(parse_scope("one"), ldap3::Scope::OneLevel);
        assert_eq!(parse_scope("sub"), ldap3::Scope::Subtree);
        assert_eq!(parse_scope("bogus"), ldap3::Scope::Subtree);
    }
}
