//! The management API: what a person or an admin tool calls to manage agents, secrets, grants,
//! projects and so on.
//!
//! [`ManagementClient`] wraps the client generated from `spec/control-plane.json` (see
//! [`generated`]) and dereferences to it, so every operation is a method:
//!
//! ```no_run
//! # async fn demo() -> locksmith_sdk::Result<()> {
//! use locksmith_sdk::management::{ManagementClient, Pager};
//!
//! let client = ManagementClient::builder("https://locksmith.example.com")
//!     .token(std::env::var("LOCKSMITH_TOKEN").unwrap_or_default())
//!     .org("org_team")
//!     .build()?;
//! let agent = client.get_agent("agt_a").await?.into_inner();
//! let c = &client;
//! let all = Pager::new(|cursor| async move { c.list_agents(cursor.as_deref(), Some(50)).await })
//!     .collect_all()
//!     .await?;
//! # let _ = (agent, all);
//! # Ok(())
//! # }
//! ```
//!
//! Errors come back as [`progenitor_client::Error`] with a [`types::Problem`] body; `?` turns
//! them into [`crate::Error`] (`Error::Problem` with status, title and detail).

use std::fmt;
use std::future::Future;
use std::ops::Deref;
use std::pin::Pin;
use std::sync::Arc;

use progenitor_client::{ClientHooks, ClientInfo, OperationInfo};
use reqwest::header::{AUTHORIZATION, HeaderName, HeaderValue};
use secrecy::{ExposeSecret, SecretString};

use crate::{Error, REDACTED};

#[allow(
    missing_docs,
    clippy::all,
    clippy::pedantic,
    unused_imports,
    unreachable_pub,
    dead_code,
    mismatched_lifetime_syntaxes
)]
#[rustfmt::skip]
pub mod generated;

pub use generated::{Client as GeneratedClient, ResponseValue, types};

/// The header that picks the org (team workspace) a person acts in.
pub const ORG_HEADER: &str = "x-locksmith-org";

type TokenFuture = Pin<Box<dyn Future<Output = Result<SecretString, Error>> + Send>>;

/// Where the person's access token comes from.
#[derive(Clone)]
pub enum TokenSource {
    /// A fixed token.
    Static(SecretString),
    /// Called before every request, so it can refresh the token from the OIDC issuer.
    Callback(Arc<dyn Fn() -> TokenFuture + Send + Sync>),
}

impl TokenSource {
    /// A callback called before every request.
    pub fn from_fn<F, Fut>(f: F) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<SecretString, Error>> + Send + 'static,
    {
        TokenSource::Callback(Arc::new(move || Box::pin(f())))
    }

    async fn token(&self) -> Result<SecretString, Error> {
        match self {
            TokenSource::Static(t) => Ok(t.clone()),
            TokenSource::Callback(f) => f().await,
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

/// How the generated client signs its requests: the person's token and the optional org.
///
/// The generated client calls [`ClientHooks::pre`] before every request, which adds
/// `Authorization: Bearer <token>` and `X-Locksmith-Org`. With no token (the agent token
/// exchanges), neither header is sent.
#[derive(Clone, Default)]
pub struct Auth {
    token: Option<TokenSource>,
    org: Option<String>,
}

impl Auth {
    /// Signed in with a person's token, optionally acting in `org`.
    pub fn new(token: impl Into<TokenSource>, org: Option<String>) -> Self {
        Self {
            token: Some(token.into()),
            org,
        }
    }

    /// No credentials: for the calls that send none (token exchanges, discovery).
    pub fn anonymous() -> Self {
        Self::default()
    }

    /// The org this client acts in, if set.
    pub fn org(&self) -> Option<&str> {
        self.org.as_deref()
    }
}

impl fmt::Debug for Auth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Auth")
            .field("token", &self.token.as_ref().map(|_| REDACTED))
            .field("org", &self.org)
            .finish()
    }
}

impl ClientHooks<Auth> for generated::Client {
    async fn pre<E>(
        &self,
        request: &mut reqwest::Request,
        _info: &OperationInfo,
    ) -> Result<(), progenitor_client::Error<E>> {
        let auth = self.inner();
        if let Some(source) = &auth.token {
            let token = source
                .token()
                .await
                .map_err(|e| progenitor_client::Error::Custom(e.to_string()))?;
            let mut value = HeaderValue::from_str(&format!("Bearer {}", token.expose_secret()))
                .map_err(|_| {
                    progenitor_client::Error::InvalidRequest(
                        "the person token is not a valid header value".into(),
                    )
                })?;
            value.set_sensitive(true);
            request.headers_mut().insert(AUTHORIZATION, value);
        }
        if let Some(org) = &auth.org {
            let value = HeaderValue::from_str(org).map_err(|_| {
                progenitor_client::Error::InvalidRequest("the org id is not a valid header".into())
            })?;
            request
                .headers_mut()
                .insert(HeaderName::from_static(ORG_HEADER), value);
        }
        Ok(())
    }
}

/// The management API client. Dereferences to the [generated client](GeneratedClient), so
/// every operation of `spec/control-plane.json` is a method on it.
#[derive(Clone, Debug)]
pub struct ManagementClient {
    inner: generated::Client,
}

impl ManagementClient {
    /// Starts a client for the control plane at `base_url` (scheme, host and port).
    pub fn builder(base_url: impl Into<String>) -> ManagementClientBuilder {
        ManagementClientBuilder {
            base_url: base_url.into(),
            token: None,
            org: None,
            http: None,
        }
    }

    /// The generated client.
    pub fn api(&self) -> &generated::Client {
        &self.inner
    }
}

impl Deref for ManagementClient {
    type Target = generated::Client;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

/// Builds a [`ManagementClient`].
#[derive(Debug)]
pub struct ManagementClientBuilder {
    base_url: String,
    token: Option<TokenSource>,
    org: Option<String>,
    http: Option<reqwest::Client>,
}

impl ManagementClientBuilder {
    /// The person's access token, or a [`TokenSource::from_fn`] callback. Required.
    pub fn token(mut self, token: impl Into<TokenSource>) -> Self {
        self.token = Some(token.into());
        self
    }

    /// Act in this org (`org_...`): sends `X-Locksmith-Org`.
    pub fn org(mut self, org: impl Into<String>) -> Self {
        self.org = Some(org.into());
        self
    }

    /// Use this `reqwest::Client` (for timeouts, proxies, extra root certificates).
    pub fn http_client(mut self, http: reqwest::Client) -> Self {
        self.http = Some(http);
        self
    }

    /// Builds the client.
    pub fn build(self) -> Result<ManagementClient, Error> {
        let token = self
            .token
            .ok_or_else(|| Error::InvalidRequest("a person token is required".into()))?;
        let http = match self.http {
            Some(h) => h,
            None => crate::agent::default_http()?,
        };
        Ok(ManagementClient {
            inner: generated::Client::new_with_client(
                self.base_url.trim_end_matches('/'),
                http,
                Auth::new(token, self.org),
            ),
        })
    }
}

impl From<progenitor_client::Error<types::Problem>> for Error {
    fn from(e: progenitor_client::Error<types::Problem>) -> Self {
        use progenitor_client::Error as P;
        match e {
            P::ErrorResponse(rv) => {
                let status = rv.status().as_u16();
                let p = rv.into_inner();
                Error::Problem {
                    status,
                    title: p.title,
                    detail: p.detail,
                    kind: p.type_,
                }
            }
            P::UnexpectedResponse(r) => Error::UnexpectedStatus {
                status: r.status().as_u16(),
            },
            P::CommunicationError(e) | P::InvalidUpgrade(e) | P::ResponseBodyError(e) => {
                Error::transport(e)
            }
            P::InvalidResponsePayload(_, e) => Error::decode(&e),
            P::InvalidRequest(m) => Error::InvalidRequest(m),
            P::Custom(m) => Error::TokenSource(m),
        }
    }
}

/// Turns a generated call's result into the SDK's: the body on success, [`Error`] otherwise.
pub trait ResultExt<T> {
    /// The response body, or the SDK error.
    fn into_sdk(self) -> Result<T, Error>;
}

impl<T> ResultExt<T> for Result<ResponseValue<T>, progenitor_client::Error<types::Problem>> {
    fn into_sdk(self) -> Result<T, Error> {
        self.map(ResponseValue::into_inner).map_err(Error::from)
    }
}

/// A page of a list operation: `{items, next}`. Implemented for every generated `Paged*` type.
pub trait Page {
    /// The listed item.
    type Item;
    /// The items and the cursor of the next page (`None` on the last page).
    fn into_parts(self) -> (Vec<Self::Item>, Option<String>);
}

/// Walks a list operation page by page, passing each page's `next` as the next `cursor`.
///
/// `fetch` gets the cursor (`None` for the first page) and makes the call:
///
/// ```no_run
/// # async fn demo(client: &locksmith_sdk::management::ManagementClient) -> locksmith_sdk::Result<()> {
/// use locksmith_sdk::management::Pager;
/// let mut pages = Pager::new(|cursor| async move { client.list_agents(cursor.as_deref(), Some(100)).await });
/// while let Some(agents) = pages.next_page().await? {
///     for agent in agents {
///         println!("{}", agent.id);
///     }
/// }
/// # Ok(())
/// # }
/// ```
pub struct Pager<F> {
    fetch: F,
    cursor: Option<String>,
    done: bool,
}

impl<F> fmt::Debug for Pager<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pager")
            .field("cursor", &self.cursor)
            .field("done", &self.done)
            .finish_non_exhaustive()
    }
}

impl<F, Fut, P> Pager<F>
where
    F: FnMut(Option<String>) -> Fut,
    Fut: Future<Output = Result<ResponseValue<P>, progenitor_client::Error<types::Problem>>>,
    P: Page,
{
    /// A pager starting at the first page.
    pub fn new(fetch: F) -> Self {
        Self {
            fetch,
            cursor: None,
            done: false,
        }
    }

    /// The next page's items, or `None` after the last page.
    pub async fn next_page(&mut self) -> Result<Option<Vec<P::Item>>, Error> {
        if self.done {
            return Ok(None);
        }
        let page = (self.fetch)(self.cursor.take()).await?.into_inner();
        let (items, next) = page.into_parts();
        match next {
            Some(n) if !n.is_empty() => self.cursor = Some(n),
            _ => self.done = true,
        }
        Ok(Some(items))
    }

    /// Every item of every page.
    pub async fn collect_all(mut self) -> Result<Vec<P::Item>, Error> {
        let mut all = Vec::new();
        while let Some(items) = self.next_page().await? {
            all.extend(items);
        }
        Ok(all)
    }
}
