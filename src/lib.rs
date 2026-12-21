//! LDAP Directory Explorer library crate; `main.rs` is a thin launcher.
pub mod assets;
pub mod config;
pub mod state;
pub mod web;

pub use web::router as build_app;
pub mod error;
pub mod ldap;
pub mod session;
pub mod membership;
pub mod mutate;
pub mod updates;
