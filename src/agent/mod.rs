//! The agent client: what an agent calls. It never holds a stored secret.
//!
//! It exchanges an enrollment secret (or a CI/Kubernetes OIDC token and a workload policy) for a
//! short-lived agent token, exchanges again before the token expires, and calls the gateway:
//! grants, relay, AWS and Google Cloud credentials, approvals, KMS and MCP upstreams.
//!
//! ```no_run
//! # async fn demo() -> locksmith_sdk::Result<()> {
//! use locksmith_sdk::agent::{AgentClient, Credentials, RelayRequest};
//!
//! let agent = AgentClient::builder(Credentials::enrollment_secret(
//!     std::env::var("LOCKSMITH_ENROLLMENT_SECRET").unwrap_or_default(),
//! ))
//! .control_plane_url("https://locksmith.example.com")
//! .gateway_url("https://gateway.locksmith.example.com")
//! .build()?;
//!
//! let grants = agent.list_grants().await?;
//! let grant = &grants.grants[0];
//! let response = agent
//!     .relay(
//!         RelayRequest::new(grant.secret_id, grant.current_version.unwrap_or(0), "GET", "https://api.openai.com/v1/models"),
//!     )
//!     .await?;
//! println!("{} {}", response.status, String::from_utf8_lossy(&response.body));
//! # Ok(())
//! # }
//! ```

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use reqwest::header::AUTHORIZATION;
use secrecy::{ExposeSecret, SecretString};
use serde::de::DeserializeOwned;

use crate::http::{BAD_SEGMENT, DEFAULT_TIMEOUT, base_url, bearer, build_http, call, path_segment};
use crate::{Error, REDACTED, TokenSource};

mod kms;
mod relay;
mod token;

pub use kms::{Kms, KmsCiphertext, KmsDataKey, KmsMac, KmsPlaintext, KmsSignature};
pub use relay::{RelayRequest, RelayResponse};
use token::Tokens;

#[allow(
    missing_docs,
    clippy::all,
    clippy::pedantic,
    unused_imports,
    unreachable_pub,
    dead_code,
    mismatched_lifetime_syntaxes,
    rustdoc::all
)]
#[rustfmt::skip]
mod generated;

/// Gateway types generated from `spec/gateway.json`.
pub use generated::types;
pub use generated::types::{
    ApprovalStatusStatus as ApprovalStatus, AwsCredentials, AwsCredentialsRequest, GcpCredentials,
    GcpCredentialsRequest, Grant, GrantList,
};

/// Exchange again when the token has less than this left.
pub const REFRESH_MARGIN: Duration = Duration::from_secs(60);

/// The environment variable [`Credentials::from_env`] reads.
pub const ENROLLMENT_SECRET_ENV: &str = "LOCKSMITH_ENROLLMENT_SECRET";
/// The control plane's URL, when the builder is not given one.
pub const CONTROL_PLANE_URL_ENV: &str = "LOCKSMITH_CONTROL_PLANE_URL";
/// The gateway's URL, when the builder is not given one.
pub const GATEWAY_URL_ENV: &str = "LOCKSMITH_GATEWAY_URL";

/// The longest the gateway holds a question about an approval open.
const MAX_APPROVAL_WAIT: Duration = Duration::from_secs(50);

/// [`AgentClient::execute`] gives a request this long when it sets no timeout of its own, because
/// an MCP answer may stream.
const STREAM_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);

/// How the agent gets its token.
#[derive(Clone, Debug)]
pub enum Credentials {
    /// The enrollment secret (`lse_...`) shown when the agent was created or rotated.
    /// Exchanged at `POST /v1/agent-tokens`.
    EnrollmentSecret(SecretString),
    /// A CI or Kubernetes OIDC token and the workload policy handle (`lsw_...`).
    /// Exchanged at `POST /v1/workload-tokens`.
    Workload {
        /// The workload policy handle (`lsw_...`). Not a secret.
        policy: String,
        /// The OIDC token, read for every exchange. Use [`TokenSource::from_fn`] when it rotates.
        token: TokenSource,
    },
    /// An agent token you already have, read for every call. The client cannot renew it.
    Token(TokenSource),
}

impl Credentials {
    /// From an enrollment secret.
    pub fn enrollment_secret(secret: impl Into<String>) -> Self {
        Credentials::EnrollmentSecret(SecretString::from(secret.into()))
    }

    /// From the enrollment secret in [`ENROLLMENT_SECRET_ENV`].
    pub fn from_env() -> Result<Self, Error> {
        env(ENROLLMENT_SECRET_ENV)
            .map(Self::enrollment_secret)
            .ok_or_else(|| Error::InvalidRequest(format!("{ENROLLMENT_SECRET_ENV} is not set")))
    }

    /// From a workload policy and an OIDC token, or a [`TokenSource::from_fn`] that reads one.
    pub fn workload(policy: impl Into<String>, oidc_token: impl Into<TokenSource>) -> Self {
        Credentials::Workload {
            policy: policy.into(),
            token: oidc_token.into(),
        }
    }

    /// From an agent token, or a [`TokenSource::from_fn`] that reads one.
    pub fn token(token: impl Into<TokenSource>) -> Self {
        Credentials::Token(token.into())
    }

    fn check(&self) -> Result<(), Error> {
        match self {
            Credentials::EnrollmentSecret(s) if s.expose_secret().is_empty() => Err(
                Error::InvalidRequest("the enrollment secret is empty".into()),
            ),
            Credentials::EnrollmentSecret(_) => Ok(()),
            Credentials::Workload { policy, .. } if policy.is_empty() => {
                Err(Error::InvalidRequest("the workload policy is empty".into()))
            }
            Credentials::Workload { token, .. } | Credentials::Token(token) => token.check(),
        }
    }
}

pub(crate) fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

struct Inner {
    tokens: Arc<Tokens>,
    gateway_url: String,
    http: reqwest::Client,
}

/// The agent client. Cheap to clone; clones share the token.
///
/// No call is retried and no redirect is followed. A 401 from the gateway fails that call and
/// drops the token, so the next call exchanges again.
#[derive(Clone)]
pub struct AgentClient {
    inner: Arc<Inner>,
}

impl fmt::Debug for AgentClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentClient")
            .field("credentials", &self.inner.tokens.credentials)
            .field("control_plane_url", &self.inner.tokens.control_plane_url)
            .field("gateway_url", &self.inner.gateway_url)
            .field("token", &REDACTED)
            .finish()
    }
}

/// Builds an [`AgentClient`].
pub struct AgentClientBuilder {
    credentials: Credentials,
    control_plane_url: Option<String>,
    gateway_url: Option<String>,
    http: Option<reqwest::ClientBuilder>,
}

impl fmt::Debug for AgentClientBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentClientBuilder")
            .field("credentials", &self.credentials)
            .field("control_plane_url", &self.control_plane_url)
            .field("gateway_url", &self.gateway_url)
            .finish_non_exhaustive()
    }
}

impl AgentClientBuilder {
    /// The control plane's base URL, where tokens are exchanged. Falls back to
    /// [`CONTROL_PLANE_URL_ENV`]; not needed with [`Credentials::token`].
    pub fn control_plane_url(mut self, url: impl Into<String>) -> Self {
        self.control_plane_url = Some(url.into());
        self
    }

    /// The gateway's base URL. Falls back to [`GATEWAY_URL_ENV`].
    pub fn gateway_url(mut self, url: impl Into<String>) -> Self {
        self.gateway_url = Some(url.into());
        self
    }

    /// Build the HTTP client from this (for timeouts, proxies, extra root certificates). The SDK
    /// turns redirects off, because following one would send credentials to another address.
    pub fn http_client(mut self, http: reqwest::ClientBuilder) -> Self {
        self.http = Some(http);
        self
    }

    /// Builds the client. Nothing is sent until the first call.
    pub fn build(self) -> Result<AgentClient, Error> {
        self.credentials.check()?;
        let url = |name: &str, given: Option<String>, fallback: &str| {
            let url = given
                .or_else(|| env(fallback))
                .ok_or_else(|| Error::InvalidRequest(format!("{name} is required")))?;
            base_url(name, &url)
        };
        let gateway_url = url("gateway_url", self.gateway_url, GATEWAY_URL_ENV)?;
        let control_plane_url = match self.credentials {
            Credentials::Token(_) => self.control_plane_url.unwrap_or_default(),
            _ => url(
                "control_plane_url",
                self.control_plane_url,
                CONTROL_PLANE_URL_ENV,
            )?,
        };
        let http = build_http(self.http)?;
        Ok(AgentClient {
            inner: Arc::new(Inner {
                tokens: Tokens::new(self.credentials, control_plane_url, http.clone()),
                gateway_url,
                http,
            }),
        })
    }
}

impl AgentClient {
    /// Starts a client that signs in with `credentials`.
    pub fn builder(credentials: Credentials) -> AgentClientBuilder {
        AgentClientBuilder {
            credentials,
            control_plane_url: None,
            gateway_url: None,
            http: None,
        }
    }

    /// A client set up by the environment alone: [`ENROLLMENT_SECRET_ENV`],
    /// [`CONTROL_PLANE_URL_ENV`] and [`GATEWAY_URL_ENV`].
    pub fn from_env() -> Result<Self, Error> {
        Self::builder(Credentials::from_env()?).build()
    }

    /// A valid agent token: the cached one, or a new exchange when there is none or it has less
    /// than [`REFRESH_MARGIN`] left. Concurrent callers share one exchange, and one that is
    /// dropped does not cancel it for the others.
    ///
    /// Call it to check the credentials up front. For requests to the gateway that the SDK does not
    /// wrap, [`execute`](Self::execute) is safer.
    pub async fn token(&self) -> Result<SecretString, Error> {
        self.inner.tokens.current().await
    }

    /// Forgets the cached token, so the next call exchanges again.
    pub fn clear_token(&self) {
        self.inner.tokens.forget(None);
    }

    async fn gateway<T: DeserializeOwned>(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&impl serde::Serialize>,
    ) -> Result<T, Error> {
        let url = format!("{}{path}", self.inner.gateway_url);
        self.send(self.inner.http.request(method, url), body).await
    }

    /// Sends a request to the gateway with the agent token, and drops a token it refuses.
    async fn send<T: DeserializeOwned>(
        &self,
        request: reqwest::RequestBuilder,
        body: Option<&impl serde::Serialize>,
    ) -> Result<T, Error> {
        let token = self.token().await?;
        let result = call(request, Some(bearer(&token)?), body, &token).await;
        if let Err(e) = &result
            && e.status() == Some(401)
        {
            self.inner.tokens.forget(Some(&token));
        }
        result
    }

    /// KMS operations with the keys this agent has a grant on.
    pub fn kms(&self) -> Kms<'_> {
        Kms { agent: self }
    }

    /// The gateway's own MCP endpoint, for an MCP client that sends its requests with
    /// [`execute`](Self::execute).
    pub fn mcp_url(&self) -> String {
        format!("{}/mcp", self.inner.gateway_url)
    }

    /// Sends a request of your own to the gateway with a fresh agent token. Any origin other than
    /// the gateway's is refused. The response comes back whatever its status, and may stream.
    pub async fn execute(&self, mut request: reqwest::Request) -> Result<reqwest::Response, Error> {
        let gateway = reqwest::Url::parse(&self.inner.gateway_url)
            .map_err(|_| Error::InvalidRequest("gateway_url is not a URL".into()))?;
        if request.url().origin() != gateway.origin() {
            return Err(Error::InvalidRequest(
                "refused to send the agent token to another origin than the gateway".into(),
            ));
        }
        let token = self.token().await?;
        request.headers_mut().insert(AUTHORIZATION, bearer(&token)?);
        request.timeout_mut().get_or_insert(STREAM_TIMEOUT);
        let response = self
            .inner
            .http
            .execute(request)
            .await
            .map_err(Error::transport)?;
        if response.status() == reqwest::StatusCode::UNAUTHORIZED {
            self.inner.tokens.forget(Some(&token));
        }
        Ok(response)
    }

    /// The agent's grants (`GET /v1/grants`).
    pub async fn list_grants(&self) -> Result<GrantList, Error> {
        self.gateway(reqwest::Method::GET, "/v1/grants", None::<&()>)
            .await
    }

    /// Relays an HTTP call with the grant's secret injected (`POST /v1/relay`). The upstream's
    /// status, headers and body come back as data, whatever the status.
    pub async fn relay(&self, request: RelayRequest) -> Result<RelayResponse, Error> {
        let wire: types::RelayResponse = self
            .gateway(
                reqwest::Method::POST,
                "/v1/relay",
                Some(&request.into_wire()),
            )
            .await?;
        RelayResponse::from_wire(wire)
    }

    /// Short-lived AWS credentials for a bound role (`POST /v1/aws/credentials`), in the
    /// `credential_process` shape: `serde_json::to_string` of the result is what the AWS CLI
    /// expects on stdout. Keep them in memory otherwise.
    pub async fn aws_credentials(
        &self,
        request: &AwsCredentialsRequest,
    ) -> Result<AwsCredentials, Error> {
        self.gateway(reqwest::Method::POST, "/v1/aws/credentials", Some(request))
            .await
    }

    /// A short-lived Google Cloud access token for a bound service account
    /// (`POST /v1/gcp/credentials`). Keep it in memory.
    pub async fn gcp_credentials(
        &self,
        request: &GcpCredentialsRequest,
    ) -> Result<GcpCredentials, Error> {
        self.gateway(reqwest::Method::POST, "/v1/gcp/credentials", Some(request))
            .await
    }

    /// Whether a person approved a call the gateway held (`GET /v1/approvals/{id}`; the id is
    /// [`Error::approval_id`]). Once it is approved, make the same call again.
    ///
    /// The gateway waits up to `wait` (50 seconds at most, whole seconds) for a decision before it
    /// answers. With a wait, the call may take that long on top of [`DEFAULT_TIMEOUT`].
    pub async fn approval_status(
        &self,
        approval_id: &str,
        wait: Duration,
    ) -> Result<ApprovalStatus, Error> {
        let id =
            path_segment(approval_id).ok_or_else(|| Error::InvalidRequest(BAD_SEGMENT.into()))?;
        let mut request = self
            .inner
            .http
            .get(format!("{}/v1/approvals/{id}", self.inner.gateway_url));
        let wait = wait.min(MAX_APPROVAL_WAIT).as_secs();
        if wait > 0 {
            request = request
                .query(&[("wait", wait)])
                .timeout(DEFAULT_TIMEOUT + Duration::from_secs(wait));
        }
        let answer: types::ApprovalStatus = self.send(request, None::<&()>).await?;
        Ok(answer.status)
    }

    /// The MCP upstreams this agent may reach through the gateway (`GET /v1/mcp/upstreams`).
    pub async fn list_mcp_upstreams(&self) -> Result<Vec<String>, Error> {
        let list: types::UpstreamList = self
            .gateway(reqwest::Method::GET, "/v1/mcp/upstreams", None::<&()>)
            .await?;
        Ok(list.upstreams)
    }
}
