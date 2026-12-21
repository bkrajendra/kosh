//! Integration tests against a real LDAP server. Skipped unless LDAP_TEST_URL is set:
//!   eval "$(scripts/openldap-test.sh)" && cargo test
mod common;
use common::ldap_env;
use kosh::ldap::connection::{Authenticator, DirectBind, LdapLimits, LoginRequest};
use kosh::ldap::{discovery, search};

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
    let e = kosh::ldap::entry::read_entry(&mut ldap, &LdapLimits::default(), &dn).await.unwrap();
    assert!(e.user.iter().any(|(k, v)| k == "mail" && v.len() == 2));
    assert!(e.operational.iter().any(|(k, _)| k.eq_ignore_ascii_case("createTimestamp")));
    assert!(e.user.iter().all(|(k, _)| !k.eq_ignore_ascii_case("createTimestamp")));
    assert!(e.binary.iter().any(|(k, _)| k == "jpegPhoto"));
    let missing = kosh::ldap::entry::read_entry(&mut ldap, &LdapLimits::default(), &format!("uid=nobody,{}", env.base)).await;
    assert!(missing.unwrap_err().to_string().contains("No such object"));
}

mod web {
    use super::common::*;
    use axum::http::StatusCode;
    use kosh::{build_app, state::AppState};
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

    pub async fn csrf(app: &axum::Router, cookie: &str) -> String {
        csrf_from(&body_string(app.clone().oneshot(get_with_cookie("/choose-base", cookie)).await.unwrap()).await)
    }

    fn token_from(html: &str) -> String {
        let marker = "name=\"token\" value=\"";
        let i = html.find(marker).unwrap_or_else(|| panic!("no token in {html}")) + marker.len();
        html[i..].split('"').next().unwrap().to_string()
    }

    async fn remove_if_present(env: &LdapEnv, dns: &[&str]) {
        let mut ldap = env.bind().await;
        for dn in dns {
            let _ = ldap.delete(dn).await;
        }
    }

    async fn read(env: &LdapEnv, dn: &str) -> Result<kosh::ldap::entry::EntryData, kosh::error::AppError> {
        let mut ldap = env.bind().await;
        kosh::ldap::entry::read_entry(&mut ldap, &kosh::ldap::connection::LdapLimits::default(), dn).await
    }

    fn values(e: &kosh::ldap::entry::EntryData, attr: &str) -> Vec<String> {
        let mut v = e.user.iter().find(|(k, _)| k.eq_ignore_ascii_case(attr)).map(|(_, v)| v.clone()).unwrap_or_default();
        v.sort();
        v
    }

    /// Appendix B: create → modify → rename/move → delete, all through the web routes.
    #[tokio::test]
    async fn create_modify_rename_delete_roundtrip() {
        let Some(env) = ldap_env() else { return };
        let test_ou = format!("ou=test,{}", env.base);
        let people = format!("ou=people,{}", env.base);
        let created = format!("cn=Roundtrip,{test_ou}");
        let moved = format!("cn=Roundtrip Renamed,{people}");
        remove_if_present(&env, &[&created, &moved]).await;
        let (app, cookie) = real_login(&env).await;
        let csrf = csrf(&app, &cookie).await;

        // create
        let res = app.clone().oneshot(get_with_cookie(&format!("/entries/new?parent={}", kosh::web::view::q(&test_ou)), &cookie)).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let res = app
            .clone()
            .oneshot(post_form("/entries", Some(&cookie), &[
                ("csrf", &csrf), ("dn", &created), ("object_classes", "top\ninetOrgPerson"),
                ("attr", "cn"), ("values", "Roundtrip"),
                ("attr", "sn"), ("values", "Test"),
                ("attr", "mail"), ("values", "r1@x\r\nr2@x"),
                ("attr", ""), ("values", ""),
            ]))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::SEE_OTHER, "{}", body_string(res).await);
        assert!(location(&res).ends_with("&msg=created"));
        assert_eq!(values(&read(&env, &created).await.unwrap(), "mail"), vec!["r1@x", "r2@x"]);

        // modify: remove+add mail values, replace sn, add description
        let html = body_string(app.clone().oneshot(get_with_cookie(&format!("/entry/edit?dn={}", kosh::web::view::q(&created)), &cookie)).await.unwrap()).await;
        assert!(html.contains("r1@x"), "{html}");
        let res = app
            .clone()
            .oneshot(post_form("/entry/modify", Some(&cookie), &[
                ("csrf", &csrf), ("dn", &created), ("step", "preview"),
                ("e.attr", "mail"), ("e.values", "r2@x\nr3@x"),
                ("e.attr", "sn"), ("e.values", "Tested"), ("replace", "sn"),
                ("attr", "description"), ("values", "hello"),
            ]))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let html = body_string(res).await;
        assert!(html.contains("r1@x") && html.contains("r3@x") && html.contains("Tested"), "before/after summary: {html}");
        assert_eq!(values(&read(&env, &created).await.unwrap(), "sn"), vec!["Test"], "nothing written before confirm");
        let token = token_from(&html);
        let res = app
            .clone()
            .oneshot(post_form("/entry/modify", Some(&cookie), &[("csrf", &csrf), ("dn", &created), ("step", "confirm"), ("token", &token)]))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::SEE_OTHER, "{}", body_string(res).await);
        let e = read(&env, &created).await.unwrap();
        assert_eq!(values(&e, "mail"), vec!["r2@x", "r3@x"]);
        assert_eq!(values(&e, "sn"), vec!["Tested"]);
        assert_eq!(values(&e, "description"), vec!["hello"]);
        // the token is single-use
        let res = app
            .clone()
            .oneshot(post_form("/entry/modify", Some(&cookie), &[("csrf", &csrf), ("dn", &created), ("step", "confirm"), ("token", &token)]))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        // rename + move
        let res = app
            .clone()
            .oneshot(post_form("/entry/rename", Some(&cookie), &[
                ("csrf", &csrf), ("dn", &created), ("step", "preview"),
                ("new_rdn", "cn=Roundtrip Renamed"), ("new_parent", &people), ("delete_old", "on"),
            ]))
            .await
            .unwrap();
        let html = body_string(res).await;
        assert!(html.contains(&moved) && html.contains("references"), "{html}");
        let res = app
            .clone()
            .oneshot(post_form("/entry/rename", Some(&cookie), &[("csrf", &csrf), ("dn", &created), ("step", "confirm"), ("token", &token_from(&html))]))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::SEE_OTHER, "{}", body_string(res).await);
        assert!(location(&res).contains("msg=renamed"));
        assert!(read(&env, &created).await.is_err());
        let e = read(&env, &moved).await.unwrap();
        assert_eq!(values(&e, "cn"), vec!["Roundtrip Renamed"], "old RDN value deleted");

        // delete with confirmation
        let html = body_string(app.clone().oneshot(get_with_cookie(&format!("/entry/delete?dn={}", kosh::web::view::q(&moved)), &cookie)).await.unwrap()).await;
        assert!(html.contains(&moved));
        let res = app.clone().oneshot(post_form("/entry/delete", Some(&cookie), &[("csrf", &csrf), ("dn", &moved)])).await.unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST, "explicit confirmation required");
        assert!(read(&env, &moved).await.is_ok());
        let res = app.clone().oneshot(post_form("/entry/delete", Some(&cookie), &[("csrf", &csrf), ("dn", &moved), ("confirm", "yes")])).await.unwrap();
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        assert!(location(&res).contains("msg=deleted"));
        assert!(read(&env, &moved).await.unwrap_err().to_string().contains("No such object"));
    }

    /// Membership from both sides: add a user to a group from the user's
    /// Groups page, then remove them from the group's Members page.
    #[tokio::test]
    async fn membership_add_from_user_remove_from_group() {
        let Some(env) = ldap_env() else { return };
        let user = format!(r"cn=Smith\, Alice,ou=people,{}", env.base);
        let group = format!("cn=admins,ou=groups,{}", env.base);
        {
            let mut ldap = env.bind().await;
            let vals: std::collections::HashSet<String> = [user.clone()].into();
            let _ = ldap.modify(&group, vec![ldap3::Mod::Delete("member".to_string(), vals)]).await;
        }
        let (app, cookie) = real_login(&env).await;
        let csrf = csrf(&app, &cookie).await;
        let uq = kosh::web::view::q(&user);
        let gq = kosh::web::view::q(&group);

        // The user's Groups page: no groups yet, admins offered by search.
        let html = body_string(app.clone().oneshot(get_with_cookie(&format!("/entry/groups?dn={uq}"), &cookie)).await.unwrap()).await;
        assert!(html.contains("Not a member of any group."), "{html}");
        let html = body_string(app.clone().oneshot(frag(&format!("/entry/groups/lookup?dn={uq}&q=adm"), &cookie)).await.unwrap()).await;
        assert!(html.contains(&group) && !html.contains("<html"), "{html}");

        // Add → review → apply.
        let res = app
            .clone()
            .oneshot(post_form("/entry/groups", Some(&cookie), &[("csrf", &csrf), ("dn", &user), ("step", "preview"), ("add", &group)]))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let html = body_string(res).await;
        assert!(html.contains("op-add") && html.contains("admins"), "{html}");
        assert!(!values(&read(&env, &group).await.unwrap(), "member").iter().any(|m| kosh::ldap::dn::eq_ignore_case(m, &user)), "nothing written before confirm");
        let res = app
            .clone()
            .oneshot(post_form("/entry/groups", Some(&cookie), &[("csrf", &csrf), ("dn", &user), ("step", "confirm"), ("token", &token_from(&html))]))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::SEE_OTHER, "{}", body_string(res).await);
        assert!(location(&res).contains("msg=membership"));
        assert!(values(&read(&env, &group).await.unwrap(), "member").iter().any(|m| kosh::ldap::dn::eq_ignore_case(m, &user)));

        // The group's Members page lists the user, and search no longer offers them.
        let html = body_string(app.clone().oneshot(get_with_cookie(&format!("/entry/members?dn={gq}"), &cookie)).await.unwrap()).await;
        assert!(html.contains("Smith, Alice") && html.contains("name=\"remove\""), "{html}");
        let html = body_string(app.clone().oneshot(frag(&format!("/entry/members/lookup?dn={gq}&q=asmith"), &cookie)).await.unwrap()).await;
        assert!(!html.contains("Smith, Alice") && !html.contains("Smith\\2C"), "existing members are not offered: {html}");

        // Remove → review → apply.
        let res = app
            .clone()
            .oneshot(post_form("/entry/members", Some(&cookie), &[("csrf", &csrf), ("dn", &group), ("step", "preview"), ("remove", &user)]))
            .await
            .unwrap();
        let html = body_string(res).await;
        assert!(html.contains("op-delete"), "{html}");
        let res = app
            .clone()
            .oneshot(post_form("/entry/members", Some(&cookie), &[("csrf", &csrf), ("dn", &group), ("step", "confirm"), ("token", &token_from(&html))]))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::SEE_OTHER, "{}", body_string(res).await);
        let members = values(&read(&env, &group).await.unwrap(), "member");
        assert!(!members.iter().any(|m| kosh::ldap::dn::eq_ignore_case(m, &user)) && !members.is_empty(), "{members:?}");
    }

    /// An administrator sets a user's password; the user can then bind with it.
    #[tokio::test]
    async fn admin_sets_user_password() {
        let Some(env) = ldap_env() else { return };
        let user = format!("uid=jdoe,ou=people,{}", env.base);
        let (app, cookie) = real_login(&env).await;
        let csrf = csrf(&app, &cookie).await;
        let html = body_string(app.clone().oneshot(get_with_cookie(&format!("/entry/password?dn={}", kosh::web::view::q(&user)), &cookie)).await.unwrap()).await;
        assert!(html.contains("Password Modify") && !html.contains("name=\"current\""), "{html}");

        // Mismatched confirmation: nothing is sent, nothing is echoed back.
        let res = app
            .clone()
            .oneshot(post_form("/entry/password", Some(&cookie), &[("csrf", &csrf), ("dn", &user), ("new", "Typo-One-1"), ("confirm", "Typo-Two-2")]))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        let html = body_string(res).await;
        assert!(html.contains("do not match") && !html.contains("Typo-One-1"), "{html}");

        let new = "N3w-pass-for-jdoe";
        let res = app
            .clone()
            .oneshot(post_form("/entry/password", Some(&cookie), &[("csrf", &csrf), ("dn", &user), ("new", new), ("confirm", new)]))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::SEE_OTHER, "{}", body_string(res).await);
        assert!(location(&res).contains("msg=password"));
        let stored = values(&read(&env, &user).await.unwrap(), "userPassword");
        assert!(stored.len() == 1 && stored[0].starts_with("{SSHA}"), "hashed by the server: {stored:?}");
        let auth = kosh::ldap::connection::DirectBind::new(kosh::ldap::connection::LdapLimits::default());
        use kosh::ldap::connection::Authenticator;
        let req = kosh::ldap::connection::LoginRequest::new(&env.url, &user, new, None);
        assert!(auth.authenticate(&req).await.is_ok(), "user can bind with the new password");
    }

    /// A user changes their own password: the current one is required and checked.
    #[tokio::test]
    async fn user_changes_own_password() {
        let Some(env) = ldap_env() else { return };
        let user = format!("uid=selfpw,ou=people,{}", env.base);
        remove_if_present(&env, &[&user]).await;
        {
            let mut ldap = env.bind().await;
            let attrs: Vec<(String, std::collections::HashSet<String>)> = vec![
                ("objectClass".into(), ["inetOrgPerson".to_string()].into()),
                ("uid".into(), ["selfpw".to_string()].into()),
                ("cn".into(), ["Self Pw".to_string()].into()),
                ("sn".into(), ["Pw".to_string()].into()),
                ("userPassword".into(), ["Old-pass-1".to_string()].into()),
            ];
            ldap.add(&user, attrs).await.unwrap().success().unwrap();
        }
        let env_user = LdapEnv { url: env.url.clone(), bind_dn: user.clone(), password: "Old-pass-1".into(), base: env.base.clone() };
        let (app, cookie) = real_login(&env_user).await;
        let csrf = csrf(&app, &cookie).await;
        let html = body_string(app.clone().oneshot(get_with_cookie(&format!("/entry/password?dn={}", kosh::web::view::q(&user)), &cookie)).await.unwrap()).await;
        assert!(html.contains("name=\"current\""), "own password asks for the current one: {html}");

        let post = |current: &'static str| {
            post_form("/entry/password", Some(&cookie), &[("csrf", &csrf), ("dn", &user), ("current", current), ("new", "New-pass-2"), ("confirm", "New-pass-2")])
        };
        let res = app.clone().oneshot(post("wrong-current")).await.unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST, "wrong current password is refused by the server");
        let res = app.clone().oneshot(post("Old-pass-1")).await.unwrap();
        assert_eq!(res.status(), StatusCode::SEE_OTHER, "{}", body_string(res).await);

        use kosh::ldap::connection::Authenticator;
        let auth = kosh::ldap::connection::DirectBind::new(kosh::ldap::connection::LdapLimits::default());
        assert!(auth.authenticate(&kosh::ldap::connection::LoginRequest::new(&env.url, &user, "New-pass-2", None)).await.is_ok());
        assert!(auth.authenticate(&kosh::ldap::connection::LoginRequest::new(&env.url, &user, "Old-pass-1", None)).await.is_err());
        remove_if_present(&env, &[&user]).await;
    }

    #[tokio::test]
    async fn delete_non_leaf_blocked() {
        let Some(env) = ldap_env() else { return };
        let (app, cookie) = real_login(&env).await;
        let csrf = csrf(&app, &cookie).await;
        let people = format!("ou=people,{}", env.base);
        let html = body_string(app.clone().oneshot(get_with_cookie(&format!("/entry/delete?dn={}", kosh::web::view::q(&people)), &cookie)).await.unwrap()).await;
        assert!(html.contains("child entries"), "{html}");
        let res = app.clone().oneshot(post_form("/entry/delete", Some(&cookie), &[("csrf", &csrf), ("dn", &people), ("confirm", "yes")])).await.unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        assert!(body_string(res).await.contains("child entries"));
        assert!(read(&env, &people).await.is_ok());
    }

    #[tokio::test]
    async fn delete_naming_context_root_blocked() {
        let Some(env) = ldap_env() else { return };
        let (app, cookie) = real_login(&env).await;
        let csrf = csrf(&app, &cookie).await;
        let res = app.clone().oneshot(post_form("/entry/delete", Some(&cookie), &[("csrf", &csrf), ("dn", &env.base), ("confirm", "yes")])).await.unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        assert!(body_string(res).await.contains("naming-context root"));
    }

    #[tokio::test]
    async fn add_missing_required_attr_surfaces_65() {
        let Some(env) = ldap_env() else { return };
        let (app, cookie) = real_login(&env).await;
        let csrf = csrf(&app, &cookie).await;
        let dn = format!("cn=NoSurname,ou=test,{}", env.base);
        let res = app
            .clone()
            .oneshot(post_form("/entries", Some(&cookie), &[
                ("csrf", &csrf), ("dn", &dn), ("object_classes", "inetOrgPerson"), ("attr", "cn"), ("values", "NoSurname"),
            ]))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let html = body_string(res).await;
        assert!(html.contains("Object class violation") && html.contains("LDAP result code 65"), "{html}");
        assert!(html.contains("NoSurname"), "form values kept");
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
