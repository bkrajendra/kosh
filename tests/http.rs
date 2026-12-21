//! Router-level tests that do not need an LDAP server.
mod common;
use axum::http::StatusCode;
use common::*;
use tower::ServiceExt;

#[tokio::test]
async fn healthz_ok() {
    let res = app().oneshot(get("/healthz")).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(body_string(res).await, "ok");
}

#[tokio::test]
async fn css_is_embedded() {
    let res = app().oneshot(get("/static/app.css")).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert!(res.headers()["content-type"].to_str().unwrap().starts_with("text/css"));
    assert!(body_string(res).await.contains("--"));
}

#[tokio::test]
async fn security_headers_present() {
    let res = app().oneshot(get("/healthz")).await.unwrap();
    let h = res.headers();
    assert!(h["content-security-policy"].to_str().unwrap().contains("default-src 'self'"));
    assert_eq!(h["x-content-type-options"], "nosniff");
    // same-origin, not no-referrer: with no-referrer Chrome sends `Origin: null`
    // on same-origin form posts, which the origin guard must reject.
    assert_eq!(h["referrer-policy"], "same-origin");
    assert_eq!(h["cache-control"], "no-store");
}

#[tokio::test]
async fn login_page_prefills_defaults_not_password() {
    let app = fake_app(&["--default-ldap-url", "ldap://10.1.27.18:1389", "--default-base-dn", "ou=people,dc=confluxsys,dc=com"]).await;
    let res = app.oneshot(get("/")).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let html = body_string(res).await;
    assert!(html.contains(r#"value="ldap://10.1.27.18:1389""#), "{html}");
    assert!(html.contains(r#"value="ou=people,dc=confluxsys,dc=com""#));
    let pw = html.split("type=\"password\"").nth(1).unwrap().split('>').next().unwrap();
    assert!(!pw.contains("value="), "password field must not be prefilled: {pw}");
}

#[tokio::test]
async fn protected_routes_redirect_without_session() {
    let app = fake_app(&[]).await;
    for uri in ["/explorer", "/choose-base"] {
        let res = app.clone().oneshot(get(uri)).await.unwrap();
        assert_eq!(res.status(), StatusCode::SEE_OTHER, "{uri}");
        assert_eq!(location(&res), "/");
    }
    let res = app.clone().oneshot(get_with_cookie("/explorer", "ldapx_sid=forged")).await.unwrap();
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn failed_bind_sets_no_cookie() {
    let app = fake_app(&[]).await;
    let res = app
        .oneshot(post_form("/connect", None, &[("url", "ldap://h:389"), ("bind_dn", "cn=admin"), ("password", "bad")]))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    assert!(session_cookie(&res).is_none());
    let html = body_string(res).await;
    assert!(html.contains("Invalid credentials"));
    assert!(html.contains(r#"value="cn=admin""#), "bind DN kept");
    assert!(!html.contains("bad"), "password never echoed");
}

#[tokio::test]
async fn invalid_url_shows_error() {
    let app = fake_app(&[]).await;
    let res = app
        .oneshot(post_form("/connect", None, &[("url", "ldaps://h:636"), ("bind_dn", "cn=admin"), ("password", "pw")]))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert!(body_string(res).await.contains("not supported"));
}

#[tokio::test]
async fn successful_connect_sets_strict_httponly_cookie() {
    let app = fake_app(&[]).await;
    let res = app
        .clone()
        .oneshot(post_form("/connect", None, &[("url", "ldap://h:389"), ("bind_dn", "cn=admin"), ("password", "pw")]))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&res), "/explorer");
    let raw = res.headers()["set-cookie"].to_str().unwrap().to_string();
    assert!(raw.contains("HttpOnly") && raw.contains("SameSite=Strict") && raw.contains("Path=/"), "{raw}");
    assert!(!raw.contains("pw"));
    let cookie = session_cookie(&res).unwrap();
    let res = app.oneshot(get_with_cookie("/explorer", &cookie)).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let html = body_string(res).await;
    assert!(html.contains("cn=admin") && html.contains("h:389"));
}

#[tokio::test]
async fn no_base_redirects_to_choose_base() {
    let app = fake_app(&[]).await;
    let res = app
        .clone()
        .oneshot(post_form("/connect", None, &[("url", "ldap://h:389"), ("bind_dn", "cn=nodse"), ("password", "pw")]))
        .await
        .unwrap();
    assert_eq!(location(&res), "/choose-base");
    let cookie = session_cookie(&res).unwrap();
    let res = app.clone().oneshot(get_with_cookie("/explorer", &cookie)).await.unwrap();
    assert_eq!(location(&res), "/choose-base");
    let html = body_string(app.clone().oneshot(get_with_cookie("/choose-base", &cookie)).await.unwrap()).await;
    let csrf = csrf_from(&html);
    let res = app
        .clone()
        .oneshot(post_form("/base", Some(&cookie), &[("csrf", &csrf), ("base_dn", "not a dn")]))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let res = app
        .clone()
        .oneshot(post_form("/base", Some(&cookie), &[("csrf", &csrf), ("base_dn", "dc=manual,dc=org")]))
        .await
        .unwrap();
    assert_eq!(location(&res), "/explorer");
    let html = body_string(app.oneshot(get_with_cookie("/choose-base", &cookie)).await.unwrap()).await;
    assert!(html.contains("dc=manual,dc=org"));
}

#[tokio::test]
async fn logout_without_csrf_is_rejected() {
    let app = fake_app(&[]).await;
    let cookie = login(&app).await;
    let res = app.clone().oneshot(post_form("/logout", Some(&cookie), &[("csrf", "wrong")])).await.unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let res = app.oneshot(get_with_cookie("/choose-base", &cookie)).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK, "session still valid");
}

#[tokio::test]
async fn logout_invalidates_session() {
    let app = fake_app(&[]).await;
    let cookie = login(&app).await;
    let html = body_string(app.clone().oneshot(get_with_cookie("/choose-base", &cookie)).await.unwrap()).await;
    let res = app.clone().oneshot(post_form("/logout", Some(&cookie), &[("csrf", &csrf_from(&html))])).await.unwrap();
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert!(res.headers()["set-cookie"].to_str().unwrap().contains("Max-Age=0"));
    let res = app.oneshot(get_with_cookie("/explorer", &cookie)).await.unwrap();
    assert_eq!(location(&res), "/");
}

#[tokio::test]
async fn cross_origin_post_rejected() {
    let app = fake_app(&[]).await;
    let mut req = post_form("/connect", None, &[("url", "ldap://h:389"), ("bind_dn", "cn=admin"), ("password", "pw")]);
    req.headers_mut().insert("origin", "http://evil.example".parse().unwrap());
    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let mut req = post_form("/connect", None, &[("url", "ldap://h:389"), ("bind_dn", "cn=admin"), ("password", "pw")]);
    req.headers_mut().insert("origin", "http://localhost:8080".parse().unwrap());
    assert_eq!(app.oneshot(req).await.unwrap().status(), StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn logged_in_root_redirects_to_explorer() {
    let app = fake_app(&[]).await;
    let cookie = login(&app).await;
    let res = app.oneshot(get_with_cookie("/", &cookie)).await.unwrap();
    assert_eq!(location(&res), "/explorer");
}

#[tokio::test]
async fn read_routes_redirect_without_session() {
    let app = fake_app(&[]).await;
    for uri in ["/entry?dn=dc%3Dx", "/tree/children?dn=dc%3Dx", "/entry/binary?dn=dc%3Dx&attr=a&i=0"] {
        let res = app.clone().oneshot(get(uri)).await.unwrap();
        assert_eq!(res.status(), StatusCode::SEE_OTHER, "{uri}");
    }
    let mut req = get("/tree/children?dn=dc%3Dx");
    req.headers_mut().insert("x-fragment", "1".parse().unwrap());
    let res = app.oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED, "fragment requests get 401, not a redirect");
}

#[tokio::test]
async fn connect_with_missing_fields_shows_login_error() {
    let app = fake_app(&[]).await;
    let res = app.oneshot(post_form("/connect", None, &[("url", "ldap://h:389")])).await.unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let html = body_string(res).await;
    assert!(html.contains("Bind DN is required"), "{html}");
    assert!(html.contains("<form"), "login form re-rendered");
}

#[tokio::test]
async fn search_redirects_without_session() {
    let res = fake_app(&[]).await.oneshot(get("/search?filter=x")).await.unwrap();
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn icons_are_embedded() {
    let res = app().oneshot(get("/static/icons.svg")).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()["content-type"], "image/svg+xml");
    let body = body_string(res).await;
    assert!(body.contains(r#"id="fa-user""#) && body.contains("CC BY 4.0"));
}

#[tokio::test]
async fn login_page_uses_icon_sprite() {
    let html = body_string(app().oneshot(get("/")).await.unwrap()).await;
    assert!(html.contains("/static/icons.svg#fa-"), "{html}");
}

#[tokio::test]
async fn mutations_require_csrf() {
    let app = fake_app(&[]).await;
    let cookie = login(&app).await;
    for uri in ["/entries", "/entry/modify", "/entry/rename", "/entry/delete", "/entry/members", "/entry/groups", "/entry/password"] {
        let res = app.clone().oneshot(post_form(uri, Some(&cookie), &[("csrf", "nope"), ("dn", "cn=a,dc=x")])).await.unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN, "{uri}");
    }
}

#[tokio::test]
async fn modify_confirm_without_preview_token_rejected() {
    let app = fake_app(&[]).await;
    let cookie = login(&app).await;
    let csrf = csrf_from(&body_string(app.clone().oneshot(get_with_cookie("/choose-base", &cookie)).await.unwrap()).await);
    for uri in ["/entry/modify", "/entry/rename", "/entry/members", "/entry/groups"] {
        let res = app
            .clone()
            .oneshot(post_form(uri, Some(&cookie), &[("csrf", &csrf), ("dn", "cn=a,dc=x"), ("step", "confirm"), ("token", "forged")]))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST, "{uri}");
        assert!(body_string(res).await.contains("expired"));
    }
}

#[tokio::test]
async fn write_routes_redirect_without_session() {
    let app = fake_app(&[]).await;
    for uri in ["/entries/new?parent=dc%3Dx", "/entry/edit?dn=dc%3Dx", "/entry/rename?dn=dc%3Dx", "/entry/delete?dn=dc%3Dx", "/entry/members?dn=dc%3Dx", "/entry/groups?dn=dc%3Dx", "/entry/password?dn=dc%3Dx"] {
        assert_eq!(app.clone().oneshot(get(uri)).await.unwrap().status(), StatusCode::SEE_OTHER, "{uri}");
    }
}

/// Authenticated pages expose the connection (never the password) so the
/// login page's script can remember it in localStorage after a successful bind.
#[tokio::test]
async fn header_exposes_connection_for_saved_logins() {
    let app = fake_app(&[]).await;
    let res = app
        .clone()
        .oneshot(post_form(
            "/connect",
            None,
            &[("url", "ldap://h:389"), ("bind_dn", "cn=nodse"), ("password", "pw-secret"), ("base_dn", "")],
        ))
        .await
        .unwrap();
    let cookie = session_cookie(&res).unwrap();
    let html = body_string(app.clone().oneshot(get_with_cookie("/choose-base", &cookie)).await.unwrap()).await;
    assert!(html.contains(r#"data-conn-url="ldap://h:389""#), "{html}");
    assert!(html.contains(r#"data-conn-bind="cn=nodse""#));
    assert!(html.contains(r#"data-conn-base="""#));
    assert!(!html.contains("pw-secret"));
}

#[tokio::test]
async fn login_page_has_saved_connection_picker_hidden_until_script_fills_it() {
    let html = body_string(app().oneshot(get("/")).await.unwrap()).await;
    assert!(html.contains(r#"id="saved-connections""#), "{html}");
    assert!(html.contains(r#"<div class="group saved" id="saved-group" hidden>"#));
    assert!(html.contains(r#"<form method="post" action="/connect" autocomplete="off" data-remember-login>"#));
}

#[tokio::test]
async fn login_button_announces_connecting_while_submitting() {
    let html = body_string(app().oneshot(get("/")).await.unwrap()).await;
    assert!(html.contains(r#"<button type="submit" class="btn btn-primary btn-block" data-busy-label="Connecting…">Connect</button>"#), "{html}");
}
