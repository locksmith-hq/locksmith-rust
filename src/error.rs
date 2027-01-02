use std::fmt;
use std::sync::Arc;

/// Every failure the SDK reports.
///
/// No variant carries a token, an enrollment secret, an OIDC token or an AWS secret: bodies the
/// SDK sends are never echoed, and transport errors are stripped of their URL.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum Error {
    /// The control plane answered with an RFC 9457 problem (`application/problem+json`).
    Problem {
        /// The HTTP status.
        status: u16,
        /// The problem's `title`.
        title: String,
        /// The problem's `detail`, when it has one.
        detail: Option<String>,
        /// The problem's `type` URI (often `about:blank`).
        kind: String,
    },
    /// The gateway refused the call with its error body (`{"error", "request_id"}`).
    Gateway {
        /// The HTTP status.
        status: u16,
        /// The fixed slug in `error`, such as `no_grant` or `unauthenticated`.
        slug: String,
        /// The gateway's `request_id`, for support.
        request_id: String,
        /// For `bad_request`: which check failed.
        reason: Option<String>,
        /// Why, in a sentence, when the gateway explains the refusal.
        detail: Option<String>,
        /// For `approval_required`: the approval a person must give first.
        approval: Option<Box<RequiredApproval>>,
    },
    /// A non-2xx answer without a body the SDK recognises.
    UnexpectedStatus {
        /// The HTTP status.
        status: u16,
    },
    /// The request could not be sent or the answer could not be read.
    Transport(Arc<reqwest::Error>),
    /// A 2xx answer whose body did not match the API description.
    InvalidResponse(String),
    /// The caller's input was rejected before anything was sent.
    InvalidRequest(String),
    /// A token callback failed, or gave an empty token.
    TokenSource(String),
}

/// The approval a call waits for, in [`Error::Gateway`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RequiredApproval {
    /// Ask about it with [`AgentClient::approval_status`](crate::agent::AgentClient::approval_status).
    pub id: String,
    /// The page where a person gives it.
    pub url: Option<String>,
}

impl Error {
    /// The HTTP status, when the error came from a response.
    pub fn status(&self) -> Option<u16> {
        match self {
            Error::Problem { status, .. }
            | Error::Gateway { status, .. }
            | Error::UnexpectedStatus { status } => Some(*status),
            Error::Transport(e) => e.status().map(|s| s.as_u16()),
            _ => None,
        }
    }

    /// The problem's title (control plane errors).
    pub fn title(&self) -> Option<&str> {
        match self {
            Error::Problem { title, .. } => Some(title),
            _ => None,
        }
    }

    /// The problem's detail (control plane errors), or the gateway's explanation of a refusal.
    pub fn detail(&self) -> Option<&str> {
        match self {
            Error::Problem { detail, .. } | Error::Gateway { detail, .. } => detail.as_deref(),
            _ => None,
        }
    }

    /// The gateway's error slug, such as `no_grant` (gateway errors).
    pub fn slug(&self) -> Option<&str> {
        match self {
            Error::Gateway { slug, .. } => Some(slug),
            _ => None,
        }
    }

    /// For a gateway `bad_request`: which check failed.
    pub fn reason(&self) -> Option<&str> {
        match self {
            Error::Gateway { reason, .. } => reason.as_deref(),
            _ => None,
        }
    }

    /// For a gateway `approval_required`: the approval a person must give first. Ask about it with
    /// [`AgentClient::approval_status`](crate::agent::AgentClient::approval_status).
    pub fn approval_id(&self) -> Option<&str> {
        match self {
            Error::Gateway { approval, .. } => approval.as_ref().map(|a| a.id.as_str()),
            _ => None,
        }
    }

    /// For a gateway `approval_required`: the page where a person gives the approval.
    pub fn approval_url(&self) -> Option<&str> {
        match self {
            Error::Gateway { approval, .. } => approval.as_ref()?.url.as_deref(),
            _ => None,
        }
    }

    /// Whether the call ran out of time.
    pub fn is_timeout(&self) -> bool {
        matches!(self, Error::Transport(e) if e.is_timeout())
    }

    /// The gateway's request id (gateway errors).
    pub fn request_id(&self) -> Option<&str> {
        match self {
            Error::Gateway { request_id, .. } => Some(request_id),
            _ => None,
        }
    }

    pub(crate) fn transport(e: reqwest::Error) -> Self {
        // The URL holds no credential today, but a caller's base URL could carry userinfo.
        Error::Transport(Arc::new(e.without_url()))
    }

    /// A body that did not decode. serde's message can quote the offending value, which could be
    /// a token, so only its category and position are kept.
    pub(crate) fn decode(e: &serde_json::Error) -> Self {
        let category = match e.classify() {
            serde_json::error::Category::Io => "I/O error",
            serde_json::error::Category::Syntax => "malformed JSON",
            serde_json::error::Category::Data => "JSON that does not match the API description",
            serde_json::error::Category::Eof => "truncated JSON",
        };
        Error::InvalidResponse(format!(
            "{category} at line {} column {}",
            e.line(),
            e.column()
        ))
    }

    /// Builds the error for a non-2xx answer from its status and body.
    pub(crate) fn from_body(status: u16, body: &[u8]) -> Self {
        #[derive(serde::Deserialize)]
        struct Problem {
            title: String,
            detail: Option<String>,
            #[serde(rename = "type", default)]
            kind: Option<String>,
        }
        #[derive(serde::Deserialize)]
        struct GatewayError {
            error: String,
            request_id: String,
            reason: Option<String>,
            message: Option<String>,
            approval_id: Option<String>,
            approval_url: Option<String>,
        }
        if let Ok(p) = serde_json::from_slice::<Problem>(body) {
            return Error::Problem {
                status,
                title: p.title,
                detail: p.detail,
                kind: p.kind.unwrap_or_else(|| "about:blank".into()),
            };
        }
        if let Ok(g) = serde_json::from_slice::<GatewayError>(body) {
            return Error::Gateway {
                status,
                slug: g.error,
                request_id: g.request_id,
                reason: g.reason,
                detail: g.message,
                approval: g.approval_id.map(|id| {
                    Box::new(RequiredApproval {
                        id,
                        url: g.approval_url,
                    })
                }),
            };
        }
        Error::UnexpectedStatus { status }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Problem {
                status,
                title,
                detail,
                ..
            } => {
                write!(f, "{status} {title}")?;
                if let Some(d) = detail {
                    write!(f, ": {d}")?;
                }
                Ok(())
            }
            Error::Gateway {
                status,
                slug,
                request_id,
                reason,
                detail,
                ..
            } => {
                write!(f, "gateway refused ({status} {slug}")?;
                if let Some(r) = reason {
                    write!(f, ", {r}")?;
                }
                write!(f, ")")?;
                if let Some(d) = detail {
                    write!(f, ": {d}")?;
                }
                write!(f, ", request id {request_id}")
            }
            Error::UnexpectedStatus { status } => write!(f, "unexpected HTTP status {status}"),
            Error::Transport(e) => write!(f, "transport error: {e}"),
            Error::InvalidResponse(m) => write!(f, "invalid response: {m}"),
            Error::InvalidRequest(m) => write!(f, "invalid request: {m}"),
            Error::TokenSource(m) => write!(f, "reading the token failed: {m}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Transport(e) => Some(e.as_ref()),
            _ => None,
        }
    }
}
