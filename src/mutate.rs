//! Pure logic behind write operations (no I/O).

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModKind {
    Add,
    Delete,
    Replace,
}

/// One LDAP modification: an operation on one attribute with its values
/// (`Delete` with no values removes the whole attribute).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSpec {
    pub op: ModKind,
    pub attr: String,
    pub values: Vec<String>,
}
