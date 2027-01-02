//! Client library for [Locksmith](https://github.com/locksmith-hq/locksmith).
//!
//! - [`management`]: the management API (`spec/control-plane.json`), generated with
//!   progenitor, signed in with a person's access token.
//! - [`agent`]: the agent client. It exchanges an enrollment secret or a workload OIDC token for
//!   a short-lived agent token, keeps it fresh, lists grants, relays HTTP calls through the
//!   gateway, gets AWS credentials and uses KMS keys. It never holds a stored secret value.
//!
//! Tokens and secrets are held in [`secrecy::SecretString`] or [`Sensitive`], and every SDK type
//! that holds one prints `[REDACTED]` in its `Debug` form. Errors never carry them.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod agent;
mod error;
mod http;
pub mod management;
mod sensitive;
mod token_source;

pub use error::{Error, RequiredApproval};
pub use http::DEFAULT_TIMEOUT;
pub use secrecy::{ExposeSecret, SecretSlice, SecretString};
pub use sensitive::Sensitive;
pub use token_source::TokenSource;
pub use uuid::Uuid;

/// The `Result` type of this crate.
pub type Result<T, E = Error> = std::result::Result<T, E>;

pub(crate) const REDACTED: &str = "[REDACTED]";

/// Compiles the README's examples.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
