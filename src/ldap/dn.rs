//! Distinguished-name handling (RFC 4514) without assuming any schema.
//!
//! These helpers only split and inspect DN strings; the directory server
//! remains the authority on whether a DN is acceptable.

use crate::error::AppError;

/// Split `s` on an unescaped, unquoted `sep`. Returns None on a dangling escape
/// or unterminated quote.
fn split_unescaped(s: &str, sep: char) -> Option<Vec<&str>> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut escaped = false;
    let mut quoted = false;
    for (i, c) in s.char_indices() {
        if escaped {
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == '"' {
            quoted = !quoted;
        } else if c == sep && !quoted {
            parts.push(&s[start..i]);
            start = i + c.len_utf8();
        }
    }
    if escaped || quoted {
        return None;
    }
    parts.push(&s[start..]);
    Some(parts)
}

fn invalid(dn: &str, why: &str) -> AppError {
    let shown: String = dn.chars().take(200).collect();
    AppError::InvalidInput(format!("Invalid DN syntax: {why} in \"{shown}\""))
}

/// Split a DN into its RDN strings (trimmed, still escaped). Empty DN = Root DSE.
pub fn split_rdns(dn: &str) -> Result<Vec<String>, AppError> {
    let dn = dn.trim();
    if dn.is_empty() {
        return Ok(vec![]);
    }
    let parts = split_unescaped(dn, ',').ok_or_else(|| invalid(dn, "unterminated escape or quote"))?;
    let mut out = Vec::with_capacity(parts.len());
    for part in parts {
        let rdn = part.trim();
        if rdn.is_empty() {
            return Err(invalid(dn, "empty RDN"));
        }
        validate_rdn(rdn).map_err(|why| invalid(dn, why))?;
        out.push(rdn.to_string());
    }
    Ok(out)
}

fn validate_rdn(rdn: &str) -> Result<(), &'static str> {
    for ava in split_unescaped(rdn, '+').ok_or("unterminated escape or quote")? {
        let (attr, value) = ava.split_once('=').ok_or("RDN without '='")?;
        if !is_valid_attr_name(attr.trim()) {
            return Err("invalid attribute name");
        }
        if value.trim().is_empty() {
            return Err("empty attribute value");
        }
    }
    Ok(())
}

/// Validate a DN and return it trimmed. The empty DN is rejected here:
/// callers that accept the Root DSE handle it explicitly.
pub fn validate_dn(dn: &str) -> Result<String, AppError> {
    let rdns = split_rdns(dn)?;
    if rdns.is_empty() {
        return Err(AppError::InvalidInput("A DN is required".into()));
    }
    Ok(dn.trim().to_string())
}

/// Validate a single RDN such as `cn=New Name`.
pub fn validate_rdn_str(rdn: &str) -> Result<String, AppError> {
    let rdn = rdn.trim();
    match split_rdns(rdn)?.len() {
        1 => Ok(rdn.to_string()),
        _ => Err(AppError::InvalidInput("The new RDN must be a single component such as cn=New Name".into())),
    }
}

/// Parent DN, or None for a single-RDN (or invalid) DN.
pub fn parent(dn: &str) -> Option<String> {
    let rdns = split_rdns(dn).ok()?;
    (rdns.len() > 1).then(|| rdns[1..].join(","))
}

/// First RDN of the DN.
pub fn rdn(dn: &str) -> Option<String> {
    split_rdns(dn).ok()?.into_iter().next()
}

/// The (attribute, unescaped value) pairs of the DN's first RDN, e.g.
/// `uid=a+cn=B,ou=p` → `[("uid","a"), ("cn","B")]`. Empty for an invalid DN.
pub fn rdn_avas(dn: &str) -> Vec<(String, String)> {
    let Some(first) = rdn(dn) else { return vec![] };
    split_unescaped(&first, '+')
        .unwrap_or_default()
        .into_iter()
        .filter_map(|ava| ava.split_once('=').map(|(a, v)| (a.trim().to_string(), unescape_value(v.trim()))))
        .collect()
}

/// Readable label for a tree node: the unescaped value of the first AVA of the
/// first RDN, falling back to the raw DN.
pub fn label(dn: &str) -> String {
    let Some(first) = rdn(dn) else { return dn.to_string() };
    let ava = split_unescaped(&first, '+').and_then(|v| v.first().map(|s| s.to_string())).unwrap_or(first.clone());
    match ava.split_once('=') {
        Some((_, v)) => unescape_value(v.trim()),
        None => first,
    }
}

/// Undo RFC 4514 escaping (`\,`, `\2c`, quoted values) for display.
pub fn unescape_value(v: &str) -> String {
    let v = v.strip_prefix('"').and_then(|x| x.strip_suffix('"')).unwrap_or(v);
    let mut bytes = Vec::with_capacity(v.len());
    let raw = v.as_bytes();
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'\\' && i + 1 < raw.len() {
            let hex = raw.get(i + 1..i + 3).and_then(|h| std::str::from_utf8(h).ok()).and_then(|h| u8::from_str_radix(h, 16).ok());
            if let Some(b) = hex {
                bytes.push(b);
                i += 3;
            } else {
                bytes.push(raw[i + 1]);
                i += 2;
            }
        } else {
            bytes.push(raw[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Attribute description: descriptor (`cn`, `msDS-X`) or numeric OID, with optional `;options`.
pub fn is_valid_attr_name(s: &str) -> bool {
    let mut parts = s.split(';');
    let base = parts.next().unwrap_or("");
    let opt_ok = parts.all(|o| !o.is_empty() && o.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'));
    let descr = base.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
        && base.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
    let oid = !base.is_empty() && base.split('.').all(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()));
    (descr || oid) && opt_ok
}

fn normalize(dn: &str) -> String {
    match split_rdns(dn) {
        Ok(rdns) => rdns
            .iter()
            .map(|r| match r.split_once('=') {
                Some((a, v)) => format!("{}={}", a.trim().to_lowercase(), unescape_value(v.trim()).to_lowercase()),
                None => r.to_lowercase(),
            })
            .collect::<Vec<_>>()
            .join(","),
        Err(_) => dn.trim().to_lowercase(),
    }
}

/// Case-insensitive DN comparison with whitespace normalization. Good enough
/// for UI guards; it does not apply schema matching rules.
pub fn eq_ignore_case(a: &str, b: &str) -> bool {
    normalize(a) == normalize(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_respects_escaped_comma() {
        let dn = r"cn=Smith\, John,ou=people,dc=x";
        assert_eq!(split_rdns(dn).unwrap(), vec![r"cn=Smith\, John", "ou=people", "dc=x"]);
        assert_eq!(label(dn), "Smith, John");
        assert_eq!(parent(dn).as_deref(), Some("ou=people,dc=x"));
        assert_eq!(rdn(dn).as_deref(), Some(r"cn=Smith\, John"));
    }

    #[test]
    fn split_handles_hex_escapes_and_quotes() {
        assert_eq!(split_rdns(r"cn=a\2cb,dc=x").unwrap().len(), 2);
        assert_eq!(label(r"cn=a\2cb,dc=x"), "a,b");
        assert_eq!(split_rdns(r#"cn="a,b",dc=x"#).unwrap().len(), 2);
    }

    #[test]
    fn multi_valued_rdn_label_uses_first_value() {
        assert_eq!(label("cn=a+uid=b,dc=x"), "a");
    }

    #[test]
    fn validate_rejects_missing_equals() {
        assert!(validate_dn("cn=a,people").is_err());
    }

    #[test]
    fn validate_rejects_trailing_comma() {
        assert!(validate_dn("cn=a,dc=x,").is_err());
        assert!(validate_dn("=a").is_err());
        assert!(validate_dn("cn=").is_err());
    }

    #[test]
    fn validate_trims_and_accepts_spaces() {
        assert_eq!(validate_dn("  cn=Directory Manager ").unwrap(), "cn=Directory Manager");
        assert!(validate_dn("cn=a, dc=example, dc=com").is_ok());
    }

    #[test]
    fn empty_dn_is_root() {
        assert_eq!(split_rdns("").unwrap(), Vec::<String>::new());
        assert_eq!(parent("dc=com"), None);
    }

    #[test]
    fn attr_name_accepts_oid_and_options() {
        assert!(is_valid_attr_name("cn"));
        assert!(is_valid_attr_name("userCertificate;binary"));
        assert!(is_valid_attr_name("2.5.4.3"));
        assert!(is_valid_attr_name("msDS-ResultantPSO"));
        assert!(!is_valid_attr_name("1cn"));
        assert!(!is_valid_attr_name("cn)(x"));
        assert!(!is_valid_attr_name(""));
        assert!(!is_valid_attr_name("2..5"));
    }

    #[test]
    fn eq_ignore_case_normalizes() {
        assert!(eq_ignore_case("OU=People, DC=Example,dc=com", "ou=people,dc=example,dc=com"));
        assert!(!eq_ignore_case("ou=a,dc=x", "ou=b,dc=x"));
        assert!(eq_ignore_case(r"cn=Smith\2C Alice,dc=x", r"cn=smith\, alice,dc=x"), "escapes compared by value");
    }
}
