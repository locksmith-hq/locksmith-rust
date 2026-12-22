use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;

use super::types;
use crate::{Error, Uuid};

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

    pub(super) fn into_wire(self) -> types::RelayRequest {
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
#[derive(Clone, PartialEq, Eq)]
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

    pub(super) fn from_wire(wire: types::RelayResponse) -> Result<Self, Error> {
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
                .map(|types::Header([name, value])| (name, value))
                .collect(),
            body,
        })
    }
}

impl fmt::Debug for RelayResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayResponse")
            .field("status", &self.status)
            .field(
                "headers",
                &self.headers.iter().map(|(n, _)| n).collect::<Vec<_>>(),
            )
            .field("body_len", &self.body.len())
            .finish()
    }
}
