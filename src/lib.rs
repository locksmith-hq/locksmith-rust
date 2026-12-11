//! Client library for [Locksmith](https://github.com/locksmith-hq/locksmith).
//!
//! - [`management`]: the management API (`spec/control-plane.json`), generated with
//!   progenitor, signed in with a person's access token.
//! - [`agent`]: the agent client. It exchanges an enrollment secret or a workload OIDC token for
//!   a short-lived agent token, keeps it fresh, lists grants, relays HTTP calls through the
//!   gateway and gets AWS credentials. It never holds a stored secret value.
//!
//! Tokens and secrets are held in [`secrecy::SecretString`] or [`Sensitive`], and every SDK type
//! that holds one prints `[REDACTED]` in its `Debug` form. Errors never carry them.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod agent;
mod error;
pub mod management;
mod sensitive;

pub use error::Error;
pub use secrecy::{ExposeSecret, SecretString};
pub use sensitive::Sensitive;
pub use uuid::Uuid;

/// The `Result` type of this crate.
pub type Result<T, E = Error> = std::result::Result<T, E>;

pub(crate) const REDACTED: &str = "[REDACTED]";

/// Joins a base URL and an absolute API path without doubling the slash.
pub(crate) fn join_url(base: &str, path: &str) -> String {
    format!("{}{}", base.trim_end_matches('/'), path)
}

/// Compiles the README's examples.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
