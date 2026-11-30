//! Safe construction of simple LDAP search filters.
//!
//! User-supplied values are always escaped with `ldap3::ldap_escape`; the
//! attribute name must be a syntactically valid attribute description.

use crate::error::AppError;
use crate::ldap::dn::is_valid_attr_name;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SimpleMatch {
    Equals,
    StartsWith,
    Contains,
}

impl SimpleMatch {
    pub fn parse(s: &str) -> SimpleMatch {
        match s {
            "starts" => SimpleMatch::StartsWith,
            "contains" => SimpleMatch::Contains,
            _ => SimpleMatch::Equals,
        }
    }
}

pub fn build_simple(attr: &str, m: SimpleMatch, value: &str) -> Result<String, AppError> {
    let attr = attr.trim();
    if !is_valid_attr_name(attr) {
        return Err(AppError::InvalidInput("Invalid attribute name".into()));
    }
    let value = value.trim();
    if value.is_empty() {
        return Err(AppError::InvalidInput("Enter a value to search for".into()));
    }
    let v = ldap3::ldap_escape(value);
    Ok(match m {
        SimpleMatch::Equals => format!("({attr}={v})"),
        SimpleMatch::StartsWith => format!("({attr}={v}*)"),
        SimpleMatch::Contains => format!("({attr}=*{v}*)"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_simple_escapes_specials() {
        assert_eq!(build_simple("cn", SimpleMatch::Contains, "a*b(c)").unwrap(), r"(cn=*a\2ab\28c\29*)");
        assert_eq!(build_simple("uid", SimpleMatch::Equals, "jdoe").unwrap(), "(uid=jdoe)");
        assert_eq!(build_simple("mail", SimpleMatch::StartsWith, r"a\b").unwrap(), r"(mail=a\5cb*)");
    }

    #[test]
    fn build_simple_rejects_bad_attr() {
        assert!(build_simple("cn)(objectClass=*", SimpleMatch::Equals, "x").is_err());
    }

    #[test]
    fn build_simple_rejects_empty_value() {
        assert!(build_simple("cn", SimpleMatch::Equals, "  ").is_err());
    }
}
