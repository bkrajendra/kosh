//! Integration tests against a real LDAP server. Skipped unless LDAP_TEST_URL is set:
//!   eval "$(scripts/openldap-test.sh)" && cargo test
mod common;
use common::ldap_env;
use ldap_explorer::ldap::connection::{Authenticator, DirectBind, LdapLimits, LoginRequest};
use ldap_explorer::ldap::{discovery, search};

#[tokio::test]
async fn bind_with_bad_password_fails_49() {
    let Some(env) = ldap_env() else { return };
    let auth = DirectBind::new(LdapLimits::default());
    let req = LoginRequest::new(&env.url, &env.bind_dn, "definitely-wrong", None);
    let e = auth.authenticate(&req).await.unwrap_err();
    assert!(e.to_string().contains("Invalid credentials"), "{e}");
}

#[tokio::test]
async fn unreachable_host_is_friendly() {
    if ldap_env().is_none() {
        return;
    }
    let auth = DirectBind::new(LdapLimits::default());
    let req = LoginRequest::new("ldap://127.0.0.1:1", "cn=x", "pw", None);
    let e = auth.authenticate(&req).await.unwrap_err();
    assert!(e.to_string().contains("reach the LDAP host"), "{e}");
}

#[tokio::test]
async fn root_dse_lists_naming_context() {
    let Some(env) = ldap_env() else { return };
    let mut ldap = env.bind().await;
    let dse = discovery::read_root_dse(&mut ldap, &LdapLimits::default()).await;
    assert!(dse.naming_contexts.iter().any(|n| n == &env.base), "{dse:?}");
    assert!(dse.supports_paging());
    assert_eq!(discovery::resolve_base(None, &dse).as_deref(), Some(env.base.as_str()));
}

#[tokio::test]
async fn children_of_base_lists_people_ou() {
    let Some(env) = ldap_env() else { return };
    let mut ldap = env.bind().await;
    let limits = LdapLimits::default();
    for paged in [false, true] {
        let out = search::children(&mut ldap, &limits, &env.base, paged).await.unwrap();
        let dns: Vec<_> = out.entries.iter().map(|e| e.dn.to_lowercase()).collect();
        assert!(dns.contains(&format!("ou=people,{}", env.base)), "{dns:?}");
        assert!(!out.truncated);
    }
}

#[tokio::test]
async fn search_truncates_at_limit() {
    let Some(env) = ldap_env() else { return };
    let mut ldap = env.bind().await;
    let limits = LdapLimits::default();
    for paged in [false, true] {
        let out = search::run(&mut ldap, &limits, &env.base, ldap3::Scope::Subtree, "(objectClass=*)", &["1.1"], paged, 2)
            .await
            .unwrap();
        assert_eq!(out.entries.len(), 2, "paged={paged}");
        assert!(out.truncated, "paged={paged}");
    }
}
