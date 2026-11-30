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

#[tokio::test]
async fn read_entry_splits_operational() {
    let Some(env) = ldap_env() else { return };
    let mut ldap = env.bind().await;
    let dn = format!("uid=jdoe,ou=people,{}", env.base);
    let e = ldap_explorer::ldap::entry::read_entry(&mut ldap, &LdapLimits::default(), &dn).await.unwrap();
    assert!(e.user.iter().any(|(k, v)| k == "mail" && v.len() == 2));
    assert!(e.operational.iter().any(|(k, _)| k.eq_ignore_ascii_case("createTimestamp")));
    assert!(e.user.iter().all(|(k, _)| !k.eq_ignore_ascii_case("createTimestamp")));
    assert!(e.binary.iter().any(|(k, _)| k == "jpegPhoto"));
    let missing = ldap_explorer::ldap::entry::read_entry(&mut ldap, &LdapLimits::default(), &format!("uid=nobody,{}", env.base)).await;
    assert!(missing.unwrap_err().to_string().contains("No such object"));
}

mod web {
    use super::common::*;
    use axum::http::StatusCode;
    use ldap_explorer::{build_app, state::AppState};
    use tower::ServiceExt;

    pub async fn real_login(env: &LdapEnv) -> (axum::Router, String) {
        let app = build_app(AppState::new(config(&[])));
        let res = app
            .clone()
            .oneshot(post_form(
                "/connect",
                None,
                &[("url", &env.url), ("bind_dn", &env.bind_dn), ("password", &env.password), ("base_dn", "")],
            ))
            .await
            .unwrap();
        assert_eq!(location(&res), "/explorer");
        (app, session_cookie(&res).unwrap())
    }

    pub fn frag(uri: &str, cookie: &str) -> axum::http::Request<axum::body::Body> {
        let mut r = get_with_cookie(uri, cookie);
        r.headers_mut().insert("x-fragment", "1".parse().unwrap());
        r
    }

    #[tokio::test]
    async fn search_subtree_finds_user() {
        let Some(env) = ldap_env() else { return };
        let (app, cookie) = real_login(&env).await;
        let html = body_string(app.clone().oneshot(get_with_cookie("/search?scope=sub&attr=mail&match=starts&value=asmith", &cookie)).await.unwrap()).await;
        assert!(html.contains("Smith, Alice"), "{html}");
        assert!(html.contains("1 result"));
        let html = body_string(app.oneshot(get_with_cookie("/search?scope=sub&filter=%28objectClass%3DgroupOfNames%29", &cookie)).await.unwrap()).await;
        assert!(html.contains("cn=admins,ou=groups,dc=example,dc=org"));
    }

    #[tokio::test]
    async fn search_base_scope_returns_one() {
        let Some(env) = ldap_env() else { return };
        let (app, cookie) = real_login(&env).await;
        let html = body_string(app.clone().oneshot(get_with_cookie("/search?scope=base&base=ou%3Dpeople%2Cdc%3Dexample%2Cdc%3Dorg&filter=%28objectClass%3D*%29", &cookie)).await.unwrap()).await;
        assert!(html.contains("1 result"), "{html}");
        let html = body_string(app.clone().oneshot(get_with_cookie("/search?scope=one&base=ou%3Dpeople%2Cdc%3Dexample%2Cdc%3Dorg&filter=%28objectClass%3D*%29", &cookie)).await.unwrap()).await;
        assert!(html.contains("2 results"), "{html}");
        let html = body_string(app.oneshot(get_with_cookie("/search?scope=sub&filter=%28objectClass%3D*%29&limit=2", &cookie)).await.unwrap()).await;
        assert!(html.contains("may be incomplete"), "{html}");
    }

    #[tokio::test]
    async fn invalid_filter_shows_error() {
        let Some(env) = ldap_env() else { return };
        let (app, cookie) = real_login(&env).await;
        let res = app.clone().oneshot(get_with_cookie("/search?scope=sub&filter=%28%28broken", &cookie)).await.unwrap();
        let html = body_string(res).await;
        assert!(html.contains("Invalid search filter"), "{html}");
        // the session survives a bad filter
        let res = app.oneshot(get_with_cookie("/search", &cookie)).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn explorer_flow_lists_children() {
        let Some(env) = ldap_env() else { return };
        let (app, cookie) = real_login(&env).await;
        let html = body_string(app.clone().oneshot(get_with_cookie("/explorer", &cookie)).await.unwrap()).await;
        assert!(html.contains(">people<"), "base children rendered: {html}");
        assert!(!html.contains(">jdoe<"), "grandchildren not loaded at login");

        let res = app.clone().oneshot(frag("/tree/children?dn=ou%3Dpeople%2Cdc%3Dexample%2Cdc%3Dorg", &cookie)).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let html = body_string(res).await;
        assert!(html.contains(">jdoe<") && html.contains(">Smith, Alice<"), "{html}");
        assert!(!html.contains("<html"), "fragment only");

        let res = app.clone().oneshot(frag("/entry?dn=uid%3Djdoe%2Cou%3Dpeople%2Cdc%3Dexample%2Cdc%3Dorg", &cookie)).await.unwrap();
        let html = body_string(res).await;
        assert!(html.contains("jdoe@example.org") && html.contains("john.doe@example.org"));
        assert!(html.contains("inetOrgPerson"));
        assert!(html.contains("jpegPhoto"));
        assert!(!html.contains("notARealHash"), "password hidden");
        assert!(!html.contains("<script>alert"), "escaped");

        // deep link renders the path to the entry
        let html = body_string(app.clone().oneshot(get_with_cookie("/explorer?dn=uid%3Djdoe%2Cou%3Dpeople%2Cdc%3Dexample%2Cdc%3Dorg", &cookie)).await.unwrap()).await;
        assert!(html.contains(">jdoe<") && html.contains("john.doe@example.org"));

        let res = app.clone().oneshot(get_with_cookie("/entry/binary?dn=uid%3Djdoe%2Cou%3Dpeople%2Cdc%3Dexample%2Cdc%3Dorg&attr=jpegPhoto&i=0", &cookie)).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(res.headers()["content-type"], "application/octet-stream");
        assert!(res.headers()["content-disposition"].to_str().unwrap().starts_with("attachment"));

        let res = app.clone().oneshot(frag("/entry?dn=uid%3Dnobody%2Cdc%3Dexample%2Cdc%3Dorg", &cookie)).await.unwrap();
        assert!(body_string(res).await.contains("No such object"));
    }
}
