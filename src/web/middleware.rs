//! Session extraction, CSRF and origin checks, request logging.
use std::sync::Arc;
use std::time::Instant;

use axum::extract::{FromRequestParts, Request};
use axum::http::request::Parts;
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Redirect, Response};
use tokio::sync::MappedMutexGuard;

use crate::error::{AppError, AppResult};
use crate::session::{Session, ct_eq};
use crate::state::AppState;

pub const COOKIE_NAME: &str = "ldapx_sid";

pub fn session_cookie(id: &str) -> String {
    format!("{COOKIE_NAME}={id}; HttpOnly; SameSite=Strict; Path=/")
}

pub fn clear_cookie() -> String {
    format!("{COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0")
}

/// Session ID from the Cookie header, if any.
pub fn cookie_session_id(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == COOKIE_NAME)
        .map(|(_, v)| v.to_string())
        .filter(|v| !v.is_empty())
}

/// True for requests made by app.js to fetch an HTML fragment.
pub fn is_fragment(headers: &HeaderMap) -> bool {
    headers.get("x-fragment").is_some_and(|v| v == "1")
}

/// An authenticated request: the live session plus app state.
pub struct SessionCtx {
    pub session: Arc<Session>,
    pub state: AppState,
}

impl FromRequestParts<AppState> for SessionCtx {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let found = cookie_session_id(&parts.headers).and_then(|id| state.sessions.get(&id, Instant::now()));
        match found {
            Some(session) => Ok(SessionCtx { session, state: state.clone() }),
            None if is_fragment(&parts.headers) => Err(AppError::SessionExpired.into_response()),
            None => Err(Redirect::to("/").into_response()),
        }
    }
}

impl SessionCtx {
    /// Exclusive access to this session's LDAP connection (operations are serialized).
    pub async fn ldap(&self) -> AppResult<MappedMutexGuard<'_, ldap3::Ldap>> {
        let guard = self.session.ldap.lock().await;
        tokio::sync::MutexGuard::try_map(guard, |o| o.as_mut()).map_err(|_| self.invalidate_now())
    }

    fn invalidate_now(&self) -> AppError {
        self.state.sessions.remove(self.session.id.as_str());
        AppError::ConnectionLost
    }

    /// Pass a result through; a lost connection also ends the web session.
    pub fn check<T>(&self, r: AppResult<T>) -> AppResult<T> {
        if let Err(e) = &r
            && e.needs_relogin()
        {
            tracing::warn!(bind_dn = %self.session.bind_dn, "LDAP connection lost; ending session");
            if let Some(s) = self.state.sessions.remove(self.session.id.as_str()) {
                tokio::spawn(async move { s.close().await });
            }
        }
        r
    }

    pub fn check_csrf(&self, token: &str) -> AppResult<()> {
        if ct_eq(&self.session.csrf, token) { Ok(()) } else { Err(AppError::Csrf) }
    }
}

/// Reject cross-site state-changing requests (defence in depth next to
/// SameSite=Strict cookies and CSRF tokens).
pub async fn origin_guard(req: Request, next: Next) -> Response {
    if req.method() != Method::GET && req.method() != Method::HEAD {
        let h = req.headers();
        if h.get("sec-fetch-site").is_some_and(|v| v == "cross-site") {
            return (StatusCode::FORBIDDEN, "Cross-site request refused").into_response();
        }
        if let Some(origin) = h.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
            let origin_host = origin.split_once("://").map(|(_, r)| r).unwrap_or("");
            let host = h.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("");
            if origin == "null" || !origin_host.eq_ignore_ascii_case(host) {
                return (StatusCode::FORBIDDEN, "Cross-origin request refused").into_response();
            }
        }
    }
    next.run(req).await
}

/// Log method, path (no query string, no body, no cookies), status and latency.
pub async fn log_requests(req: Request, next: Next) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let start = Instant::now();
    let res = next.run(req).await;
    tracing::info!(%method, %path, status = res.status().as_u16(), ms = start.elapsed().as_millis() as u64, "request");
    res
}
