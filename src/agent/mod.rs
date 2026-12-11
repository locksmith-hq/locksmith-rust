//! The agent client: what an agent calls. It never holds a stored secret.
//!
//! It exchanges an enrollment secret (or a CI/Kubernetes OIDC token and a workload policy) for a
//! short-lived agent token, exchanges again before the token expires, and calls the gateway:
//! grants, relay, AWS credentials and MCP upstreams.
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

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use chrono::{DateTime, Utc};
use reqwest::header::{AUTHORIZATION, HeaderValue};
use secrecy::{ExposeSecret, SecretString};
use serde::de::DeserializeOwned;
use tokio::sync::Mutex;

use crate::management::{Auth, ResultExt, generated as cp};
use crate::{Error, REDACTED, Sensitive, Uuid, join_url};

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
mod generated;

/// Gateway types generated from `spec/gateway.json`.
pub use generated::types;
pub use generated::types::{AwsCredentials, AwsCredentialsRequest, Grant, GrantList};

/// Exchange again when the token expires within this long.
pub const REFRESH_MARGIN: Duration = Duration::from_secs(60);

pub(crate) fn default_http() -> Result<reqwest::Client, Error> {
    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(60))
        .user_agent(concat!("locksmith-sdk-rust/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(Error::transport)
}

/// What the agent exchanges for its token.
#[derive(Clone)]
pub enum Credentials {
    /// The enrollment secret (`lse_...`) shown when the agent was created or rotated.
    /// Exchanged at `POST /v1/agent-tokens`.
    EnrollmentSecret(SecretString),
    /// A CI or Kubernetes OIDC token and the workload policy handle (`lsw_...`).
    /// Exchanged at `POST /v1/workload-tokens`. The OIDC token is used for every exchange, so
    /// it must outlive the agent tokens it mints; build a new client when it rotates.
    Workload {
        /// The workload policy handle (`lsw_...`). Not a secret.
        policy: String,
        /// The OIDC token.
        token: SecretString,
    },
}

impl Credentials {
    /// From an enrollment secret.
    pub fn enrollment_secret(secret: impl Into<String>) -> Self {
        Credentials::EnrollmentSecret(SecretString::from(secret.into()))
    }

    /// From a workload policy and an OIDC token.
    pub fn workload(policy: impl Into<String>, oidc_token: impl Into<String>) -> Self {
        Credentials::Workload {
            policy: policy.into(),
            token: SecretString::from(oidc_token.into()),
        }
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Credentials::EnrollmentSecret(_) => {
                write!(f, "Credentials::EnrollmentSecret({REDACTED})")
            }
            Credentials::Workload { policy, .. } => f
                .debug_struct("Credentials::Workload")
                .field("policy", policy)
                .field("token", &REDACTED)
                .finish(),
        }
    }
}

/// A relay call: which grant's secret, and the HTTP request to make with it.
#[derive(Clone)]
pub struct RelayRequest {
    /// The grant's `secret_id`.
    pub secret_id: Uuid,
    /// The secret version to inject (the grant's `current_version`).
    pub version: u64,
    /// The HTTP method, such as `GET`.
    pub method: String,
    /// The upstream URL; its origin must match the secret's binding.
    pub url: String,
    /// Request headers, in order. Authorization, Proxy-Authorization and Cookie are refused by
    /// the gateway, which adds the credential itself.
    pub headers: Vec<(String, String)>,
    /// The body. Sent as `body` when it is UTF-8, as `body_base64` otherwise.
    pub body: Option<Vec<u8>>,
}

impl RelayRequest {
    /// A request without headers or body.
    pub fn new(
        secret_id: Uuid,
        version: u64,
        method: impl Into<String>,
        url: impl Into<String>,
    ) -> Self {
        Self {
            secret_id,
            version,
            method: method.into(),
            url: url.into(),
            headers: Vec::new(),
            body: None,
        }
    }

    /// Adds a header.
    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    /// Sets the body (text or binary).
    pub fn body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = Some(body.into());
        self
    }

    fn into_wire(self) -> types::RelayRequest {
        let (body, body_base64) = match self.body {
            None => (None, None),
            Some(bytes) => match String::from_utf8(bytes) {
                Ok(text) => (Some(text), None),
                Err(e) => (None, Some(BASE64.encode(e.into_bytes()))),
            },
        };
        types::RelayRequest {
            secret_id: self.secret_id,
            version: self.version,
            method: self.method,
            url: self.url,
            headers: if self.headers.is_empty() {
                None
            } else {
                Some(types::RelayRequestHeaders::Array(
                    self.headers
                        .into_iter()
                        .map(|(n, v)| types::Header([n, v]))
                        .collect(),
                ))
            },
            body,
            body_base64,
        }
    }
}

impl fmt::Debug for RelayRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayRequest")
            .field("secret_id", &self.secret_id)
            .field("version", &self.version)
            .field("method", &self.method)
            .field("url", &self.url)
            .field(
                "headers",
                &self.headers.iter().map(|(n, _)| n).collect::<Vec<_>>(),
            )
            .field("body_len", &self.body.as_ref().map(Vec::len))
            .finish()
    }
}

/// The upstream's answer, as relayed (and redacted) by the gateway. Its status is data: a 404
/// from the upstream is a successful relay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayResponse {
    /// The upstream status.
    pub status: u16,
    /// The upstream headers, in order.
    pub headers: Vec<(String, String)>,
    /// The body bytes, decoded from `body` or `body_base64`.
    pub body: Vec<u8>,
}

impl RelayResponse {
    /// The first header with this name (case-insensitive).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// The body as text, if it is UTF-8.
    pub fn text(&self) -> Option<&str> {
        std::str::from_utf8(&self.body).ok()
    }

    fn from_wire(wire: types::RelayResponse) -> Result<Self, Error> {
        let status = u16::try_from(wire.status)
            .map_err(|_| Error::InvalidResponse("relay status out of range".into()))?;
        let body = match (wire.body, wire.body_base64) {
            (Some(text), _) => text.into_bytes(),
            (None, Some(b64)) => BASE64
                .decode(b64)
                .map_err(|_| Error::InvalidResponse("body_base64 is not base64".into()))?,
            (None, None) => Vec::new(),
        };
        Ok(Self {
            status,
            headers: wire
                .headers
                .into_iter()
                .map(|h| (h.0[0].clone(), h.0[1].clone()))
                .collect(),
            body,
        })
    }
}

// No Debug: it holds the token.
struct CachedToken {
    token: SecretString,
    expires_at: DateTime<Utc>,
}

impl CachedToken {
    fn fresh(&self, now: DateTime<Utc>) -> bool {
        let margin = chrono::Duration::from_std(REFRESH_MARGIN).unwrap_or_default();
        now + margin < self.expires_at
    }
}

struct Inner {
    credentials: Credentials,
    control_plane: cp::Client,
    gateway_url: String,
    http: reqwest::Client,
    token: Mutex<Option<CachedToken>>,
}

/// The agent client. Cheap to clone; clones share the token.
#[derive(Clone)]
pub struct AgentClient {
    inner: Arc<Inner>,
}

impl fmt::Debug for AgentClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentClient")
            .field("credentials", &self.inner.credentials)
            .field("control_plane_url", &self.inner.control_plane.baseurl)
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
    http: Option<reqwest::Client>,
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
    /// The control plane's base URL, where tokens are exchanged. Required.
    pub fn control_plane_url(mut self, url: impl Into<String>) -> Self {
        self.control_plane_url = Some(url.into());
        self
    }

    /// The gateway's base URL. Required.
    pub fn gateway_url(mut self, url: impl Into<String>) -> Self {
        self.gateway_url = Some(url.into());
        self
    }

    /// Use this `reqwest::Client` (for timeouts, proxies, extra root certificates).
    pub fn http_client(mut self, http: reqwest::Client) -> Self {
        self.http = Some(http);
        self
    }

    /// Builds the client. Nothing is sent until the first call.
    pub fn build(self) -> Result<AgentClient, Error> {
        let cp_url = self
            .control_plane_url
            .ok_or_else(|| Error::InvalidRequest("control_plane_url is required".into()))?;
        let gateway_url = self
            .gateway_url
            .ok_or_else(|| Error::InvalidRequest("gateway_url is required".into()))?;
        let http = match self.http {
            Some(h) => h,
            None => default_http()?,
        };
        Ok(AgentClient {
            inner: Arc::new(Inner {
                credentials: self.credentials,
                control_plane: cp::Client::new_with_client(
                    cp_url.trim_end_matches('/'),
                    http.clone(),
                    Auth::anonymous(),
                ),
                gateway_url: gateway_url.trim_end_matches('/').to_string(),
                http,
                token: Mutex::new(None),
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

    /// A valid agent token: the cached one, or a new exchange when there is none or it expires
    /// within [`REFRESH_MARGIN`]. Concurrent callers wait for one exchange.
    ///
    /// A token that is already expired when it arrives (a skewed clock, a slow answer) is
    /// exchanged once more, and the second answer is used whatever it says: no retry loops.
    /// One that arrives inside the margin but unexpired is used for this call.
    pub async fn token(&self) -> Result<SecretString, Error> {
        let mut slot = self.inner.token.lock().await;
        if let Some(cached) = slot.as_ref()
            && cached.fresh(Utc::now())
        {
            return Ok(cached.token.clone());
        }
        *slot = None;
        let mut minted = self.exchange().await?;
        if Utc::now() >= minted.expires_at {
            minted = self.exchange().await?;
        }
        let token = minted.token.clone();
        *slot = Some(minted);
        Ok(token)
    }

    /// Forgets the cached token, so the next call exchanges again.
    pub async fn clear_token(&self) {
        *self.inner.token.lock().await = None;
    }

    async fn exchange(&self) -> Result<CachedToken, Error> {
        let cp = &self.inner.control_plane;
        let minted = match &self.inner.credentials {
            Credentials::EnrollmentSecret(secret) => cp
                .create_agent_token(&cp::types::AgentTokenRequest {
                    enrollment_secret: Sensitive::from(secret.clone()),
                })
                .await
                .into_sdk()?,
            Credentials::Workload { policy, token } => cp
                .create_workload_token(&cp::types::WorkloadTokenRequest {
                    policy: policy.clone(),
                    token: Sensitive::from(token.clone()),
                })
                .await
                .into_sdk()?,
        };
        Ok(CachedToken {
            token: minted.access_token.into(),
            expires_at: minted.expires_at,
        })
    }

    async fn gateway<T: DeserializeOwned>(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&impl serde::Serialize>,
    ) -> Result<T, Error> {
        let token = self.token().await?;
        let mut auth = HeaderValue::from_str(&format!("Bearer {}", token.expose_secret()))
            .map_err(|_| Error::InvalidResponse("the agent token is not a valid header".into()))?;
        auth.set_sensitive(true);
        let mut request = self
            .inner
            .http
            .request(method, join_url(&self.inner.gateway_url, path))
            .header(AUTHORIZATION, auth)
            .header(reqwest::header::ACCEPT, "application/json");
        if let Some(body) = body {
            request = request.json(body);
        }
        let response = request.send().await.map_err(Error::transport)?;
        let status = response.status();
        let bytes = response.bytes().await.map_err(Error::transport)?;
        if !status.is_success() {
            return Err(Error::from_body(status.as_u16(), &bytes));
        }
        serde_json::from_slice(&bytes).map_err(|e| Error::decode(&e))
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

    /// The MCP upstreams this agent may reach through the gateway (`GET /v1/mcp/upstreams`).
    pub async fn list_mcp_upstreams(&self) -> Result<Vec<String>, Error> {
        let list: types::UpstreamList = self
            .gateway(reqwest::Method::GET, "/v1/mcp/upstreams", None::<&()>)
            .await?;
        Ok(list.upstreams)
    }
}
