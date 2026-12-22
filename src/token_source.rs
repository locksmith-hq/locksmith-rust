use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use secrecy::{ExposeSecret, SecretString};

use crate::{Error, REDACTED};

type TokenFuture = Pin<Box<dyn Future<Output = Result<SecretString, Error>> + Send>>;

/// Where a token comes from: a person's access token, an OIDC token or an agent token.
#[derive(Clone)]
pub enum TokenSource {
    /// A fixed token.
    Static(SecretString),
    /// Called whenever the SDK needs the token, so it can hand out a fresh one.
    Callback(Arc<dyn Fn() -> TokenFuture + Send + Sync>),
}

impl TokenSource {
    /// A callback called whenever the SDK needs the token.
    pub fn from_fn<F, Fut>(f: F) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<SecretString, Error>> + Send + 'static,
    {
        TokenSource::Callback(Arc::new(move || Box::pin(f())))
    }

    /// The token, never empty.
    pub(crate) async fn token(&self) -> Result<SecretString, Error> {
        let token = match self {
            TokenSource::Static(t) => t.clone(),
            TokenSource::Callback(f) => f().await?,
        };
        if token.expose_secret().is_empty() {
            return Err(Error::TokenSource("the token is empty".into()));
        }
        Ok(token)
    }

    /// Refuses a fixed token that is empty, before anything is sent.
    pub(crate) fn check(&self) -> Result<(), Error> {
        match self {
            TokenSource::Static(t) if t.expose_secret().is_empty() => {
                Err(Error::InvalidRequest("the token is empty".into()))
            }
            _ => Ok(()),
        }
    }
}

impl fmt::Debug for TokenSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TokenSource::Static(_) => write!(f, "TokenSource::Static({REDACTED})"),
            TokenSource::Callback(_) => f.write_str("TokenSource::Callback(..)"),
        }
    }
}

impl From<String> for TokenSource {
    fn from(value: String) -> Self {
        TokenSource::Static(SecretString::from(value))
    }
}

impl From<&str> for TokenSource {
    fn from(value: &str) -> Self {
        TokenSource::Static(SecretString::from(value))
    }
}

impl From<SecretString> for TokenSource {
    fn from(value: SecretString) -> Self {
        TokenSource::Static(value)
    }
}
