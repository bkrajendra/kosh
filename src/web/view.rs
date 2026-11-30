//! View models shared by templates.
use crate::session::Session;

/// Values shown in the explorer header on every authenticated page.
pub struct HeaderView {
    pub host: String,
    pub bind_dn: String,
    pub base: Option<String>,
    pub csrf: String,
}

impl HeaderView {
    pub fn from(s: &Session) -> Self {
        HeaderView { host: s.host.clone(), bind_dn: s.bind_dn.clone(), base: s.base_dn(), csrf: s.csrf.clone() }
    }
}
