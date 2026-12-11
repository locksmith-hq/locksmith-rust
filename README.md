# locksmith-sdk (Rust)

The Rust client for [Locksmith](https://github.com/locksmith-hq/locksmith): the management API (generated from
`spec/control-plane.json` with [progenitor](https://github.com/oxidecomputer/progenitor)) and the agent client
(token exchange, grants, relay, AWS credentials, MCP upstreams). Async, on `reqwest` with rustls (no OpenSSL) and
`tokio`.

Version `0.1.0-beta.1`, Apache-2.0. Not published to crates.io yet.

## Install (from source)

```toml
[dependencies]
locksmith-sdk = { git = "https://github.com/locksmith-hq/locksmith-sdks", branch = "main" }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

or with a local checkout, `locksmith-sdk = { path = "../locksmith-sdks/rust" }`. Rust 1.88 or newer.

## Management client

Signed in with a person's access token from the install's OIDC issuer (`Authorization: Bearer …`), optionally
acting in a team workspace (`X-Locksmith-Org`). `ManagementClient` dereferences to the generated client, so every
operation in the spec is a method; `?` turns its errors into `locksmith_sdk::Error`.

```rust
use locksmith_sdk::management::{ManagementClient, Pager, ResultExt};

async fn demo() -> locksmith_sdk::Result<()> {
    let client = ManagementClient::builder("https://locksmith.example.com")
        .token(std::env::var("LOCKSMITH_TOKEN").unwrap_or_default()) // or TokenSource::from_fn(...)
        .org("org_team")                                             // optional
        .build()?;

    let agent = client.get_agent("agt_a").await.into_sdk()?;

    // Every list operation pages with `cursor`/`limit`; Pager follows `next`.
    let c = &client;
    let agents = Pager::new(|cursor| async move { c.list_agents(cursor.as_deref(), Some(100)).await })
        .collect_all()
        .await?;

    match client.get_agent("agt_missing").await.into_sdk() {
        Err(e) => println!("{:?} {:?} {:?}", e.status(), e.title(), e.detail()), // 404, "Not Found", ...
        Ok(_) => {}
    }
    Ok(())
}
```

`TokenSource::from_fn` takes an async callback that is called before every request, for tokens you refresh
yourself.

## Agent client

```rust
use locksmith_sdk::agent::{AgentClient, AwsCredentialsRequest, Credentials, RelayRequest};

async fn demo() -> locksmith_sdk::Result<()> {
    let agent = AgentClient::builder(Credentials::enrollment_secret(std::env::var("LOCKSMITH_ENROLLMENT_SECRET").unwrap_or_default()))
        // or Credentials::workload("lsw_ci_deploy", oidc_token) in CI / Kubernetes
        .control_plane_url("https://locksmith.example.com")
        .gateway_url("https://gateway.locksmith.example.com")
        .build()?;

    let grants = agent.list_grants().await?;
    let grant = &grants.grants[0];

    let response = agent
        .relay(
            RelayRequest::new(grant.secret_id, grant.current_version.unwrap_or(0), "POST", "https://api.openai.com/v1/chat/completions")
                .header("content-type", "application/json")
                .body(r#"{"model":"gpt-4o-mini"}"#),
        )
        .await?;
    // The upstream's status is data, not an error.
    println!("{} {:?}", response.status, response.text());

    let aws = agent
        .aws_credentials(&AwsCredentialsRequest { role_arn: Some("arn:aws:iam::123456789012:role/deploy".into()), ..Default::default() })
        .await?;
    println!("{}", serde_json::to_string(&aws).unwrap()); // credential_process output
    Ok(())
}
```

- The token is exchanged on first use and again when it is expired or within 60 seconds of `expires_at`, before
  the call. Clones of an `AgentClient` share it, and concurrent callers wait for a single exchange.
- Relay bodies that are UTF-8 go in `body`, anything else in `body_base64`; the answer comes back as
  `status`, `headers` and decoded `body` bytes.
- Errors: a gateway refusal is `Error::Gateway` (`status()`, `slug()`, `request_id()`); a control-plane problem
  is `Error::Problem` (`status()`, `title()`, `detail()`). The SDK never retries.

## Secrets

Tokens, the enrollment secret, the OIDC token and AWS secrets are held in `secrecy::SecretString` or
`locksmith_sdk::Sensitive`. Their `Debug` form is `[REDACTED]`, they have no `Display`, and SDK errors never
contain them (transport errors are stripped of their URL; JSON decode errors keep only a category and position).
`Sensitive` does serialize to its real value, because request bodies must carry it and AWS credentials are meant
to be handed to `credential_process`; serialize such a value only to send it where it belongs.

## Regenerate

The generated code is committed: `src/management/generated.rs` (the management client) and
`src/agent/generated.rs` (the gateway types the agent client uses). After a spec sync:

```sh
./regenerate.sh          # rewrite both files from ../spec
./regenerate.sh --check  # fail if they are stale (CI)
```

`regenerate.sh` runs `codegen/`, a small crate outside the SDK's dependency tree that drives progenitor 0.17.1.
Progenitor reads OpenAPI 3.0, so codegen first down-levels the 3.1 constructs the specs use:

- `type: [T, "null"]` becomes `type: T, nullable: true`; `oneOf: [X, {type: null}]` becomes
  `allOf: [X], nullable: true`; `const` becomes a one-value `enum`;
- `$ref` siblings, `propertyNames`, `contentEncoding` and `examples` are dropped (3.0 ignores or cannot say them;
  no Rust type changes);
- `application/problem+json` error bodies are declared as `application/json` with the same `Problem` schema,
  since progenitor only decodes JSON media types; the few error responses that are not a `Problem` (two OAuth
  protocol endpoints and a body-less 409 on `run_sync`) are left out and surface as `Error::UnexpectedStatus`;
- credential fields (every `format: password`, plus agent tokens, OAuth tokens and codes, reset tokens and the AWS
  secret and session token) become `locksmith_sdk::Sensitive`.

It also adds a `Page` impl for every `Paged_*` schema, which `Pager` uses.

## Test

```sh
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

The tests need `python3`: they start `../fixtures/mock_server.py` for every scenario in `../fixtures/scenarios`,
run its flow, and require `GET /__mock/verify` to be `ok`. `canary_never_leaks` feeds the values in
`../fixtures/canary.json` through every scenario and fails if any shows up in an error, a `Debug` form or a
`Display` form. Set `PYTHON` to use another interpreter.
