//! Root DSE discovery and choice of the initial browse base.

use ldap3::{Ldap, Scope, SearchEntry};

use super::connection::LdapLimits;

pub const PAGED_RESULTS_OID: &str = "1.2.840.113556.1.4.319";
/// Password Modify extended operation (RFC 3062).
pub const PASSWORD_MODIFY_OID: &str = "1.3.6.1.4.1.4203.1.11.1";

#[derive(Debug, Clone, Default)]
pub struct RootDse {
    pub naming_contexts: Vec<String>,
    pub default_naming_context: Option<String>,
    pub supported_controls: Vec<String>,
    pub supported_extensions: Vec<String>,
    pub supported_ldap_versions: Vec<String>,
    pub vendor: Option<String>,
}

impl RootDse {
    pub fn supports_paging(&self) -> bool {
        self.supported_controls.iter().any(|c| c == PAGED_RESULTS_OID)
    }
    pub fn supports_password_modify(&self) -> bool {
        self.supported_extensions.iter().any(|c| c == PASSWORD_MODIFY_OID)
    }
}

fn get_ci(e: &SearchEntry, name: &str) -> Vec<String> {
    e.attrs.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.clone()).unwrap_or_default()
}

/// Read the Root DSE. Servers may deny or omit it; that yields an empty result, never an error.
pub async fn read_root_dse(ldap: &mut Ldap, limits: &LdapLimits) -> RootDse {
    let attrs = [
        "namingContexts",
        "defaultNamingContext",
        "supportedControl",
        "supportedExtension",
        "supportedLDAPVersion",
        "vendorName",
        "vendorVersion",
    ];
    let res = ldap.with_timeout(limits.op_timeout).search("", Scope::Base, "(objectClass=*)", &attrs).await;
    let entry = match res {
        Ok(r) => r.0.into_iter().next().map(SearchEntry::construct),
        Err(e) => {
            tracing::info!(error = %e, "Root DSE not readable");
            None
        }
    };
    let Some(e) = entry else { return RootDse::default() };
    let vendor = {
        let name = get_ci(&e, "vendorName").join(" ");
        let ver = get_ci(&e, "vendorVersion").join(" ");
        let v = format!("{name} {ver}").trim().to_string();
        (!v.is_empty()).then_some(v)
    };
    RootDse {
        naming_contexts: get_ci(&e, "namingContexts").into_iter().filter(|s| !s.trim().is_empty()).collect(),
        default_naming_context: get_ci(&e, "defaultNamingContext").into_iter().find(|s| !s.trim().is_empty()),
        supported_controls: get_ci(&e, "supportedControl"),
        supported_extensions: get_ci(&e, "supportedExtension"),
        supported_ldap_versions: get_ci(&e, "supportedLDAPVersion"),
        vendor,
    }
}

/// Initial base: user-supplied > defaultNamingContext > first namingContext > none.
/// Never guesses beyond what the server reported.
pub fn resolve_base(user: Option<&str>, dse: &RootDse) -> Option<String> {
    user.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .or_else(|| dse.default_naming_context.clone())
        .or_else(|| dse.naming_contexts.first().cloned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dse(default: Option<&str>, ncs: &[&str]) -> RootDse {
        RootDse {
            naming_contexts: ncs.iter().map(|s| s.to_string()).collect(),
            default_naming_context: default.map(String::from),
            ..Default::default()
        }
    }

    #[test]
    fn resolve_base_prefers_user_then_default_then_first() {
        let d = dse(Some("dc=ad,dc=x"), &["dc=a", "dc=b"]);
        assert_eq!(resolve_base(Some("ou=people,dc=a"), &d).as_deref(), Some("ou=people,dc=a"));
        assert_eq!(resolve_base(Some("   "), &d).as_deref(), Some("dc=ad,dc=x"));
        assert_eq!(resolve_base(None, &dse(None, &["dc=a", "dc=b"])).as_deref(), Some("dc=a"));
        assert_eq!(resolve_base(None, &dse(None, &[])), None);
    }

    #[test]
    fn paged_detected_from_supported_control() {
        let mut d = RootDse::default();
        assert!(!d.supports_paging());
        d.supported_controls.push(PAGED_RESULTS_OID.into());
        assert!(d.supports_paging());
    }

    #[test]
    fn password_modify_detected_from_supported_extension() {
        let mut d = RootDse::default();
        assert!(!d.supports_password_modify());
        d.supported_extensions.push(PASSWORD_MODIFY_OID.into());
        assert!(d.supports_password_modify());
    }
}
