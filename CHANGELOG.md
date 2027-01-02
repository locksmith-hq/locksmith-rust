# Changelog

## Unreleased (0.1.0-beta.1)

First version in its own repository, moved from `locksmith-sdks` with its history.

### Added

- `agent.kms()`: encrypt, decrypt, re-encrypt, data keys, sign, verify and MACs with a KMS key the agent has a grant on.
- The management client covers the whole current API (324 operations).
- `gcp_credentials`: a short-lived Google Cloud access token for a bound service account.
- `approval_status`, `Error::approval_id()` and `approval_url()`: wait for a person to approve a call the gateway held, then make it
  again.
- `Credentials::token`, for a token minted elsewhere, and async callbacks for OIDC and agent tokens.
- `mcp_url()` and `execute()` for MCP clients: the token goes to the gateway's origin only.
- `from_env()` and environment fallbacks for the URLs; `Error::reason()` and `Error::is_timeout()`.
- `Error::detail()` and the error's text say why the gateway refused a call, when it explains it.
- `ManagementClient` signs in with an API key: pass it to `token()`, or leave that out and set `LOCKSMITH_API_KEY`.

### Fixed

- A token's life is counted from `expires_in` on the local clock, so a wrong system clock no longer causes an exchange
  before every call or the use of a dead token.
- After the gateway refuses a token with 401, the next call exchanges again instead of failing until the token expires.
- Redirects are never followed: a 307 would have posted the enrollment secret to another address.
- Dropping one caller no longer cancels and restarts the exchange that the others wait for.
- A call makes at most one token exchange.
- An error status that an operation does not document keeps its title and detail; it used to lose both.
- Printing a relay response no longer prints its body, and the list of redacted fields follows the API instead of a
  copy kept by hand.
- A credential that a server echoes in an error is taken out of it.
- `Pager` raises an error when a server repeats a cursor, instead of looping forever.
- Empty credentials and relative URLs are refused when the client is built.
- An id of `..` is refused. It used to be dropped from the URL, so the call reached another resource.

### Changed

- Dates are `jiff::Timestamp`; `chrono` is unmaintained (RUSTSEC-2026-0543).
- `http_client` takes a `reqwest::ClientBuilder`, so the SDK can turn redirects off.
- The default timeout is 30 seconds for both clients.
- `TokenSource` lives at the crate root (`management::TokenSource` still works), and `Error` is `Clone`.
