//! What both clients share: the HTTP client's defaults and one JSON call.

use std::time::Duration;

use reqwest::header::{ACCEPT, AUTHORIZATION, HeaderValue};
use secrecy::{ExposeSecret, SecretString};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::{Error, REDACTED};

/// How long a call may take, unless you pass an HTTP client builder of your own.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// The HTTP client: the caller's settings or the defaults, never following a redirect. A 307
/// would send the request, and the credential in it, to another address.
pub(crate) fn build_http(
    builder: Option<reqwest::ClientBuilder>,
) -> Result<reqwest::Client, Error> {
    builder
        .unwrap_or_else(|| {
            reqwest::Client::builder()
                .timeout(DEFAULT_TIMEOUT)
                .user_agent(concat!("locksmith-sdk-rust/", env!("CARGO_PKG_VERSION")))
        })
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(Error::transport)
}

/// Checks that `url` is an absolute http or https URL and drops its trailing slashes.
pub(crate) fn base_url(name: &str, url: &str) -> Result<String, Error> {
    match reqwest::Url::parse(url) {
        Ok(u) if matches!(u.scheme(), "http" | "https") && u.has_host() => {
            Ok(url.trim_end_matches('/').to_owned())
        }
        _ => Err(Error::InvalidRequest(format!(
            "{name} must be an absolute http or https URL"
        ))),
    }
}

/// The `Authorization` value for a token.
pub(crate) fn bearer(token: &SecretString) -> Result<HeaderValue, Error> {
    let mut value = HeaderValue::from_str(&format!("Bearer {}", token.expose_secret()))
        .map_err(|_| Error::InvalidRequest("the token is not a valid header value".into()))?;
    value.set_sensitive(true);
    Ok(value)
}

/// `body` with every occurrence of `held` replaced, for an answer that echoes a credential.
pub(crate) fn scrub(body: &[u8], held: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len());
    let mut rest = body;
    while !held.is_empty()
        && let Some(at) = rest.windows(held.len()).position(|w| w == held)
    {
        out.extend_from_slice(&rest[..at]);
        out.extend_from_slice(REDACTED.as_bytes());
        rest = &rest[at + held.len()..];
    }
    out.extend_from_slice(rest);
    out
}

/// Sends a request and decodes its JSON answer. `held` is the credential it carries, kept out of
/// any error.
pub(crate) async fn call<T: DeserializeOwned>(
    mut request: reqwest::RequestBuilder,
    authorization: Option<HeaderValue>,
    body: Option<&impl Serialize>,
    held: &SecretString,
) -> Result<T, Error> {
    request = request.header(ACCEPT, "application/json");
    if let Some(value) = authorization {
        request = request.header(AUTHORIZATION, value);
    }
    if let Some(body) = body {
        request = request.json(body);
    }
    let response = request.send().await.map_err(Error::transport)?;
    let status = response.status();
    let bytes = response.bytes().await.map_err(Error::transport)?;
    if !status.is_success() {
        let clean = scrub(&bytes, held.expose_secret().as_bytes());
        return Err(Error::from_body(status.as_u16(), &clean));
    }
    serde_json::from_slice(&bytes).map_err(|e| Error::decode(&e))
}

pub(crate) const BAD_SEGMENT: &str = "an id must not be empty, \".\" or \"..\"";

/// One escaped path segment, or `None` for an empty or dot segment: parsing the URL would drop it,
/// and the call would reach another resource.
pub(crate) fn path_segment(id: &str) -> Option<String> {
    (!matches!(id, "" | "." | "..")).then(|| progenitor_client::encode_path(id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrub_replaces_every_copy() {
        assert_eq!(scrub(b"a tok b tok", b"tok"), b"a [REDACTED] b [REDACTED]");
        assert_eq!(scrub(b"nothing", b"tok"), b"nothing");
        assert_eq!(scrub(b"empty", b""), b"empty");
    }

    #[test]
    fn base_url_must_be_absolute() {
        assert_eq!(
            base_url("x", "https://a.example/").unwrap(),
            "https://a.example"
        );
        for bad in ["", "a.example", "/v1", "ftp://a.example"] {
            assert!(base_url("x", bad).is_err(), "{bad}");
        }
    }
}
