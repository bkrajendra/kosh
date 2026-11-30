//! Application errors and LDAP result-code mapping.
//!
//! Every error shown to the browser goes through here. LDAP diagnostic text is
//! treated as untrusted: it is sanitized and later HTML-escaped by the template.

use askama::Template;
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Response};
use ldap3::{LdapError, LdapResult};

#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("{0}")]
    InvalidInput(String),
    #[error("{message} (LDAP result code {code})")]
    Ldap { code: u32, message: &'static str, diagnostic: String },
    #[error("LDAP connection lost — please log in again")]
    ConnectionLost,
    #[error("Your session has expired — please log in again")]
    SessionExpired,
    #[error("The form has expired or was not submitted from this application. Reload the page and try again.")]
    Csrf,
    #[error("Not found")]
    NotFound,
    #[error("Internal error")]
    Internal,
}

/// Human-readable meaning of an LDAP result code (RFC 4511 Appendix A).
pub fn ldap_code_message(code: u32) -> &'static str {
    match code {
        1 => "Operations error",
        2 => "Protocol error",
        3 => "Time limit exceeded",
        4 => "Size limit exceeded",
        7 => "Authentication method not supported",
        8 => "Stronger authentication required",
        10 => "Referral returned by the server",
        11 => "Administrative limit exceeded",
        12 => "Unavailable critical extension",
        13 => "Confidentiality required",
        16 => "No such attribute",
        17 => "Undefined attribute type",
        18 => "Inappropriate matching",
        19 => "Constraint violation",
        20 => "Attribute or value already exists",
        21 => "Invalid attribute syntax",
        32 => "No such object (entry or base DN not found)",
        33 => "Alias problem",
        34 => "Invalid DN syntax",
        36 => "Alias dereferencing problem",
        48 => "Inappropriate authentication",
        49 => "Invalid credentials",
        50 => "Insufficient access rights",
        51 => "Server busy",
        52 => "Server unavailable",
        53 => "Server is unwilling to perform the operation",
        54 => "Loop detected",
        64 => "Naming violation",
        65 => "Object class violation (missing required attribute or disallowed attribute)",
        66 => "Not allowed on non-leaf entry",
        67 => "Not allowed on RDN attribute",
        68 => "Entry already exists",
        69 => "Object class modifications prohibited",
        71 => "Affects multiple DSAs",
        80 => "Other server error",
        85 => "Operation timed out",
        _ => "LDAP error",
    }
}

/// Make server diagnostic text safe to show: no control characters, bounded length.
pub fn sanitize(diag: &str) -> String {
    let mut out = String::new();
    let mut n = 0;
    for c in diag.chars() {
        if c.is_control() {
            continue;
        }
        if n == 500 {
            break;
        }
        out.push(c);
        n += 1;
    }
    out.trim().to_string()
}

impl AppError {
    pub fn from_result(r: &LdapResult) -> AppError {
        AppError::Ldap { code: r.rc, message: ldap_code_message(r.rc), diagnostic: sanitize(&r.text) }
    }

    pub fn from_ldap(e: LdapError) -> AppError {
        match e {
            LdapError::LdapResult { result } => AppError::from_result(&result),
            LdapError::Io { .. }
            | LdapError::EndOfStream
            | LdapError::OpSend { .. }
            | LdapError::ResultRecv { .. }
            | LdapError::IdScrubSend { .. }
            | LdapError::MiscSend { .. } => AppError::ConnectionLost,
            LdapError::FilterParsing => AppError::InvalidInput("Invalid search filter".into()),
            LdapError::Timeout { .. } => {
                AppError::Ldap { code: 85, message: ldap_code_message(85), diagnostic: String::new() }
            }
            LdapError::UrlParsing { .. } | LdapError::UnknownScheme(_) => {
                AppError::InvalidInput("Invalid LDAP URL".into())
            }
            LdapError::AddNoValues => {
                AppError::InvalidInput("Every attribute in a new entry needs at least one value".into())
            }
            LdapError::DecodingUTF8 => AppError::InvalidInput("The server returned data that is not valid UTF-8".into()),
            other => {
                tracing::warn!(error = %other, "unexpected LDAP client error");
                AppError::Internal
            }
        }
    }

    /// Errors while opening a connection (before any bind) mean the host is unreachable.
    pub fn from_connect(e: LdapError) -> AppError {
        match e {
            LdapError::Io { source } => {
                AppError::InvalidInput(format!("Could not resolve or reach the LDAP host ({})", source.kind()))
            }
            LdapError::Timeout { .. } => AppError::InvalidInput("Timed out connecting to the LDAP host".into()),
            other => AppError::from_ldap(other),
        }
    }

    pub fn status(&self) -> StatusCode {
        match self {
            AppError::InvalidInput(_) => StatusCode::BAD_REQUEST,
            AppError::Ldap { code: 49 | 48 | 8 | 7 | 13, .. } => StatusCode::UNAUTHORIZED,
            AppError::Ldap { code: 50, .. } => StatusCode::FORBIDDEN,
            AppError::Ldap { code: 32, .. } => StatusCode::NOT_FOUND,
            AppError::Ldap { code: 51 | 52 | 80 | 85 | 3, .. } => StatusCode::BAD_GATEWAY,
            AppError::Ldap { .. } => StatusCode::UNPROCESSABLE_ENTITY,
            AppError::ConnectionLost | AppError::SessionExpired => StatusCode::UNAUTHORIZED,
            AppError::Csrf => StatusCode::FORBIDDEN,
            AppError::NotFound => StatusCode::NOT_FOUND,
            AppError::Internal => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    pub fn needs_relogin(&self) -> bool {
        matches!(self, AppError::ConnectionLost | AppError::SessionExpired)
    }

    pub fn alert(&self) -> Alert {
        let detail = match self {
            AppError::Ldap { diagnostic, .. } if !diagnostic.is_empty() => Some(diagnostic.clone()),
            _ => None,
        };
        Alert { kind: "error", text: self.to_string(), detail }
    }
}

/// A message box rendered by `partials/alerts.html`.
#[derive(Debug, Clone)]
pub struct Alert {
    pub kind: &'static str,
    pub text: String,
    pub detail: Option<String>,
}

impl Alert {
    pub fn success(text: impl Into<String>) -> Self {
        Alert { kind: "success", text: text.into(), detail: None }
    }
    pub fn info(text: impl Into<String>) -> Self {
        Alert { kind: "info", text: text.into(), detail: None }
    }
}

#[derive(Template)]
#[template(path = "message.html")]
pub struct MessagePage {
    pub title: String,
    pub alerts: Vec<Alert>,
    pub relogin: bool,
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let page = MessagePage { title: "Error".into(), alerts: vec![self.alert()], relogin: self.needs_relogin() };
        (self.status(), render(&page)).into_response()
    }
}

/// Render a template; template failures become a plain 500 without details.
pub fn render<T: Template>(t: &T) -> Response {
    match t.render() {
        Ok(html) => Html(html).into_response(),
        Err(e) => {
            tracing::error!(error = %e, "template render failed");
            (StatusCode::INTERNAL_SERVER_ERROR, "Internal error").into_response()
        }
    }
}

pub type AppResult<T> = Result<T, AppError>;

#[cfg(test)]
mod tests {
    use super::*;
    use ldap3::{LdapError, LdapResult};

    fn res(rc: u32, text: &str) -> LdapResult {
        LdapResult { rc, matched: String::new(), text: text.into(), refs: vec![], ctrls: vec![] }
    }

    #[test]
    fn maps_49_to_invalid_credentials() {
        match AppError::from_result(&res(49, "bad")) {
            AppError::Ldap { code, message, diagnostic } => {
                assert_eq!(code, 49);
                assert_eq!(message, "Invalid credentials");
                assert_eq!(diagnostic, "bad");
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn maps_66_to_non_leaf() {
        let e = AppError::from_ldap(LdapError::LdapResult { result: res(66, "") });
        assert!(e.to_string().contains("Not allowed on non-leaf entry"));
    }

    #[test]
    fn io_errors_map_to_connection_lost() {
        let io = std::io::Error::new(std::io::ErrorKind::ConnectionReset, "reset");
        assert!(matches!(AppError::from_ldap(LdapError::Io { source: io }), AppError::ConnectionLost));
        assert!(matches!(AppError::from_ldap(LdapError::EndOfStream), AppError::ConnectionLost));
    }

    #[test]
    fn filter_parse_error_is_invalid_filter() {
        match AppError::from_ldap(LdapError::FilterParsing) {
            AppError::InvalidInput(m) => assert_eq!(m, "Invalid search filter"),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn sanitize_strips_control_chars_and_truncates() {
        assert_eq!(sanitize("a\u{0}b\u{1b}[31mc\n"), "ab[31mc");
        assert_eq!(sanitize(&"x".repeat(900)).chars().count(), 500);
    }

    #[test]
    fn unknown_code_has_generic_message() {
        assert_eq!(ldap_code_message(9999), "LDAP error");
    }
}
