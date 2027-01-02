# locksmith-sdk

The Rust client for [Locksmith](https://github.com/locksmith-hq/locksmith): the management API (generated from
`spec/control-plane.json` with [progenitor](https://github.com/oxidecomputer/progenitor)) and the agent client
(token exchange, grants, relay, AWS and Google Cloud credentials, KMS, MCP upstreams). Async, on `reqwest` with rustls (no OpenSSL) and
`tokio`.

Version `0.1.0-beta.1`, Apache-2.0. Not published to crates.io yet.

## Install

```toml
[dependencies]
locksmith-sdk = { git = "https://github.com/locksmith-hq/locksmith-rust" }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

Rust 1.88 or newer.

## Management client

Signed in with an API key, or with a person's access token from the install's OIDC issuer (`Authorization: Bearer …`).
A person can act in a team workspace (`X-Locksmith-Org`); an API key belongs to one workspace and needs no `org`. `ManagementClient` dereferences to the generated client, so every
operation in the spec is a method; `?` turns its errors into `locksmith_sdk::Error`.

```rust
use locksmith_sdk::management::{ManagementClient, Pager, ResultExt};

async fn demo() -> locksmith_sdk::Result<()> {
    let client = ManagementClient::builder("https://locksmith.example.com")
        .token("lsuk_...") // or TokenSource::from_fn(...); left out: LOCKSMITH_API_KEY
        .org("org_team")   // optional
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
use locksmith_sdk::ExposeSecret;
use locksmith_sdk::agent::{
    AgentClient, AwsCredentialsRequest, Credentials, GcpCredentialsRequest, RelayRequest,
};

async fn demo() -> locksmith_sdk::Result<()> {
    let agent = AgentClient::builder(Credentials::from_env()?)
        // or Credentials::enrollment_secret(...), Credentials::workload("lsw_ci_deploy", oidc_token) in CI
        // and Kubernetes, or Credentials::token(...) for an agent token you already have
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

    let gcp = agent
        .gcp_credentials(&GcpCredentialsRequest { secret_id: Some(grant.secret_id), ..Default::default() })
        .await?;
    let _token = gcp.access_token.expose_secret(); // printing `gcp` shows [REDACTED]

    // A KMS key the agent has a grant on, without ever holding the key. Bytes in, bytes out.
    let context = Some(b"order=42".as_slice());
    let sealed = agent.kms().encrypt("kms_orders", "4111...", context).await?;
    let opened = agent.kms().decrypt("kms_orders", &sealed.ciphertext, context).await?;
    let _value: &[u8] = opened.plaintext.expose_secret(); // printing `opened` shows [REDACTED]
    Ok(())
}
```

- The URLs fall back to `LOCKSMITH_GATEWAY_URL` and `LOCKSMITH_CONTROL_PLANE_URL`; `Credentials::from_env` reads
  `LOCKSMITH_ENROLLMENT_SECRET`, and `AgentClient::from_env` uses all three.
- The token is exchanged on first use and again before a call when it has less than 60 seconds left (its life is
  counted from `expires_in` on the local clock). Clones of an `AgentClient` share it, concurrent callers share one
  exchange, and dropping one of them does not cancel it for the others. A 401 from the gateway fails that call and
  drops the token, so the next call exchanges again.
- `TokenSource::from_fn` works for the OIDC token and the agent token too, when something else keeps them fresh.
- Relay bodies that are UTF-8 go in `body`, anything else in `body_base64`; the answer comes back as
  `status`, `headers` and decoded `body` bytes.
- Errors: a gateway refusal is `Error::Gateway` (`status()`, `slug()`, `request_id()`, `detail()` when the gateway
  explains it and, for `bad_request`, `reason()`); a control-plane problem
  is `Error::Problem` (`status()`, `title()`, `detail()`). Neither client retries a
  call or follows a redirect, and both time out after 30 seconds unless you pass your own `reqwest::ClientBuilder`.
- When a person must approve a call first, `slug()` is `approval_required`, and `approval_id()` and `approval_url()` say
  which approval and where to give it. `agent.approval_status(id, Duration::from_secs(50))` waits up to 50 seconds for
  the decision; once it is `ApprovalStatus::Approved`, make the same call again.
- `kms()` also has `re_encrypt`, `generate_data_key`, `sign`, `verify`, `generate_mac` and `verify_mac`. A signature
  or MAC that does not match is `false`, not an error.
- `mcp_url()` and `execute(request)`, which adds the token and refuses any origin but the gateway's, are there for
  MCP clients.

## Secrets

Tokens, the enrollment secret, the OIDC token and the AWS and Google Cloud credentials are held in `secrecy::SecretString` or
`locksmith_sdk::Sensitive`. Their `Debug` form is `[REDACTED]`, they have no `Display`, and SDK errors never
contain them (transport errors are stripped of their URL; JSON decode errors keep only a category and position).
`Sensitive` does serialize to its real value, because request bodies must carry it and AWS credentials are meant
to be handed to `credential_process`; serialize such a value only to send it where it belongs.

## Regenerate

The generated code is committed: `src/management/generated.rs` (the management client) and
`src/agent/generated.rs` (the gateway types the agent client uses). After a spec sync:

```sh
./regenerate.sh          # rewrite both files from spec/
./regenerate.sh --check  # fail if they are stale (CI)
```

`regenerate.sh` runs `codegen/`, a small crate outside the SDK's dependency tree that drives progenitor 0.17.1.
Progenitor reads OpenAPI 3.0, so codegen first down-levels the 3.1 constructs the specs use:

- `type: [T, "null"]` becomes `type: T, nullable: true`; `oneOf: [X, {type: null}]` becomes
  `allOf: [X], nullable: true`; `const` becomes a one-value `enum`;
- `$ref` siblings, `propertyNames`, `contentEncoding` and `examples` are dropped (3.0 ignores or cannot say them;
  no Rust type changes);
- every error answer is declared as a JSON `Problem`, the one error type progenitor allows per operation. The SDK
  turns the few that are not (an OAuth error, an empty body, a proxy's page) into one, so every failed management
  call is an `Error::Problem` with its status;
- an operation that answers with a body or with an empty 204 (`pull_kubernetes_secrets`) keeps only the body, because
  progenitor allows one success type; its 204 is an `Error` with `status()` 204;
- string fields that carry a credential (`spec/sensitive.json`, and every `format: password`) become
  `locksmith_sdk::Sensitive`.

It also adds a `Page` impl for every `Paged_*` schema, which `Pager` uses.

The API descriptions in `spec/` come from the `locksmith` repository. `python3 spec/sync.py --ref <commit>` updates them
to one of its commits, then run `./regenerate.sh`; CI fails when they differ from the commit in `spec/SOURCE`. The
scenarios in `fixtures/` are this repository's own copy of the ones every Locksmith SDK runs, so make a change to them
in the other SDKs too. CI also fails on a file over 1,000 lines that is not generated (`scripts/check-file-length.sh`).

## Test

```sh
cargo test
./coverage.sh   # the same tests; fails under 85% of the code outside the generated.rs files
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

The tests need `python3`: they start `fixtures/mock_server.py` for every scenario in `fixtures/scenarios`,
run its flow, and require `GET /__mock/verify` to be `ok`. `canary_never_leaks` feeds the values in
`fixtures/canary.json` through every scenario and fails if any shows up in an error, a `Debug` form or a
`Display` form. Set `PYTHON` to use another interpreter.
