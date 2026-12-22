//! Runs every scenario in `fixtures/scenarios` against `fixtures/mock_server.py`, and checks
//! that no value from `fixtures/canary.json` shows up in any error, `Debug` or `Display` form.

mod common;

use common::{Mock, all_scenarios, assert_no_canary, canary, scenario_path};
use locksmith_sdk::agent::{AgentClient, AwsCredentialsRequest, Credentials, RelayRequest};
use locksmith_sdk::management::{ManagementClient, Pager, ResultExt};
use locksmith_sdk::{Error, ExposeSecret, SecretString, TokenSource};

fn value(key: &str) -> String {
    canary().values[key].clone()
}

fn agent(url: &str, credentials: Credentials) -> AgentClient {
    // The mock serves the control plane and the gateway on one URL; they are still separate
    // options.
    AgentClient::builder(credentials)
        .control_plane_url(url)
        .gateway_url(url)
        .build()
        .expect("agent client")
}

fn enrolled(url: &str) -> AgentClient {
    agent(
        url,
        Credentials::enrollment_secret(value("enrollment_secret")),
    )
}

fn management(url: &str, org: Option<&str>) -> ManagementClient {
    let mut b = ManagementClient::builder(url).token(value("person_token"));
    if let Some(org) = org {
        b = b.org(org);
    }
    b.build().expect("management client")
}

/// Every text form an error exposes.
fn error_texts(e: &Error) -> Vec<String> {
    let mut out = vec![e.to_string(), format!("{e:?}"), format!("{e:#?}")];
    let mut source = std::error::Error::source(e);
    while let Some(s) = source {
        out.push(s.to_string());
        out.push(format!("{s:?}"));
        source = s.source();
    }
    out
}

fn debug_all<T: std::fmt::Debug>(v: &T) -> Vec<String> {
    vec![format!("{v:?}"), format!("{v:#?}")]
}

/// Runs one scenario's flow against `url`, asserting what it must, and returns every text the
/// SDK produced along the way (errors, `Debug` of results, inputs and clients).
async fn run(name: &str, url: &str) -> Vec<String> {
    let mut texts = Vec::new();
    match name {
        "agent-relay" => {
            let client = enrolled(url);
            let grants = client.list_grants().await.expect("grants");
            assert_eq!(grants.grants.len(), 1);
            let grant = &grants.grants[0];
            assert_eq!(grant.secret_name, "OPENAI_API_KEY");
            assert_eq!(grant.current_version, Some(3));
            let request = RelayRequest::new(
                grant.secret_id,
                grant.current_version.unwrap_or_default(),
                "POST",
                "https://api.openai.com/v1/chat/completions",
            )
            .header("content-type", "application/json")
            .body(r#"{"model":"x"}"#);
            texts.extend(debug_all(&request));
            let response = client.relay(request).await.expect("relay");
            assert_eq!(response.status, 200);
            assert_eq!(response.header("Content-Type"), Some("application/json"));
            assert_eq!(
                response.text(),
                Some(r#"{"id":"chatcmpl-1","key":"[REDACTED]"}"#)
            );
            texts.extend(debug_all(&grants));
            texts.push(serde_json::to_string(&grants).expect("json"));
            texts.extend(debug_all(&response));
            texts.extend(debug_all(&client));
        }
        "agent-token-refresh" => {
            let client = enrolled(url);
            // The first token lives 30 seconds: the first call uses it, the second exchanges again.
            for _ in 0..2 {
                let grants = client.list_grants().await.expect("grants");
                assert!(grants.grants.is_empty());
                texts.extend(debug_all(&grants));
            }
            texts.extend(debug_all(&client));
        }
        "aws-credentials" => {
            let client = enrolled(url);
            let creds = client
                .aws_credentials(&AwsCredentialsRequest {
                    role_arn: Some("arn:aws:iam::000000000000:role/deploy".into()),
                    duration_secs: Some(900),
                    secret_id: None,
                })
                .await
                .expect("aws credentials");
            assert_eq!(creds.access_key_id, "ASIAEXAMPLE");
            assert_eq!(creds.secret_access_key.expose_secret(), value("aws_secret"));
            assert_eq!(creds.session_token.expose_secret(), value("aws_session"));
            // Serialize writes the real values on purpose (credential_process output), so only
            // the Debug forms are collected here.
            texts.extend(debug_all(&creds));
            texts.extend(debug_all(&client));
        }
        "enrollment-refused" => {
            let client = enrolled(url);
            let err = client.list_grants().await.expect_err("refused");
            assert_eq!(err.status(), Some(401));
            assert_eq!(err.title(), Some("Unauthorized"));
            assert_eq!(err.detail(), Some("invalid enrollment secret"));
            texts.extend(error_texts(&err));
            texts.extend(debug_all(&client));
        }
        "gateway-unauthenticated" => {
            let client = enrolled(url);
            let err = client.list_grants().await.expect_err("unauthenticated");
            assert_eq!(err.status(), Some(401));
            assert_eq!(err.slug(), Some("unauthenticated"));
            assert_eq!(err.request_id(), Some("req-401"));
            texts.extend(error_texts(&err));
            texts.extend(debug_all(&client));
        }
        "management-org-header" => {
            let client = management(url, Some("org_team"));
            let agent = client.get_agent("agt_a").await.into_sdk().expect("agent");
            assert_eq!(agent.id, "agt_a");
            texts.extend(debug_all(&agent));
            texts.extend(debug_all(&client));
        }
        "management-paging" => {
            let client = management(url, None);
            let c = &client;
            let agents =
                Pager::new(|cursor| async move { c.list_agents(cursor.as_deref(), Some(2)).await })
                    .collect_all()
                    .await
                    .expect("all pages");
            let ids: Vec<&str> = agents.iter().map(|a| a.id.as_str()).collect();
            assert_eq!(ids, ["agt_a", "agt_b", "agt_c"]);
            texts.extend(debug_all(&agents));
            texts.extend(debug_all(&client));
        }
        "management-problem" => {
            let client = management(url, None);
            let err: Error = client
                .get_agent("agt_missing")
                .await
                .expect_err("not found")
                .into();
            assert_eq!(err.status(), Some(404));
            assert_eq!(err.title(), Some("Not Found"));
            assert_eq!(err.detail(), Some("no such agent"));
            texts.extend(error_texts(&err));
            texts.extend(debug_all(&client));
        }
        "relay-binary" => {
            let client = enrolled(url);
            let response = client
                .relay(RelayRequest::new(
                    "0190d8a4-0000-7000-8000-000000000001".parse().unwrap(),
                    3,
                    "GET",
                    "https://api.openai.com/v1/files/file-1/content",
                ))
                .await
                .expect("a 404 upstream is data");
            assert_eq!(response.status, 404);
            assert_eq!(response.body, vec![0x00, 0x01, 0x02, 0xff]);
            assert_eq!(response.text(), None);
            texts.extend(debug_all(&response));
            texts.extend(debug_all(&client));
        }
        "relay-refused" => {
            let client = enrolled(url);
            let err = client
                .relay(RelayRequest::new(
                    "0190d8a4-0000-7000-8000-000000000001".parse().unwrap(),
                    3,
                    "GET",
                    "https://api.openai.com/v1/models",
                ))
                .await
                .expect_err("refused");
            assert_eq!(err.status(), Some(403));
            assert_eq!(err.slug(), Some("no_grant"));
            assert_eq!(err.request_id(), Some("req-403"));
            texts.extend(error_texts(&err));
            texts.extend(debug_all(&client));
        }
        "token-rejected" => {
            let client = enrolled(url);
            let err = client.list_grants().await.expect_err("refused");
            assert_eq!(err.status(), Some(401));
            texts.extend(error_texts(&err));
            // The refused token was dropped, so this call exchanges again.
            client.list_grants().await.expect("a new token");
        }
        "redirect-refused" => {
            let err = enrolled(url).list_grants().await.expect_err("a redirect");
            assert_eq!(err.status(), Some(307));
            texts.extend(error_texts(&err));
        }
        "bad-request-reason" => {
            let request = AwsCredentialsRequest {
                role_arn: Some("not-an-arn".into()),
                ..Default::default()
            };
            let err = enrolled(url)
                .aws_credentials(&request)
                .await
                .expect_err("refused");
            assert_eq!(err.status(), Some(400));
            assert_eq!(err.slug(), Some("bad_request"));
            assert_eq!(err.reason(), Some("role_arn"));
            assert_eq!(err.request_id(), Some("req-400"));
            texts.extend(error_texts(&err));
        }
        "mcp-upstreams" => {
            let names = enrolled(url).list_mcp_upstreams().await.expect("names");
            assert_eq!(names, ["github", "linear"]);
            texts.extend(debug_all(&names));
        }
        "kms-encrypt" => {
            let client = enrolled(url);
            let (kms, plaintext) = (client.kms(), value("kms_plaintext"));
            let context = Some(b"order=42".as_slice());
            let sealed = kms
                .encrypt("kms_orders", &plaintext, context)
                .await
                .expect("encrypt");
            assert_eq!(sealed.key_version, Some(1));
            let opened = kms
                .decrypt("kms_orders", &sealed.ciphertext, context)
                .await
                .expect("decrypt");
            assert!(opened.plaintext.expose_secret() == plaintext.as_bytes());
            let moved = kms
                .re_encrypt("kms_orders", &sealed.ciphertext, context, Some(b"order=43"))
                .await
                .expect("re-encrypt");
            assert_eq!(moved.key_version, Some(2));
            assert_eq!(moved.source_key_version, Some(1));
            let key = kms
                .generate_data_key("kms_orders", None)
                .await
                .expect("data key");
            assert!(key.plaintext.expose_secret() == value("kms_data_key").as_bytes());
            assert!(!key.ciphertext.is_empty());
            texts.extend(debug_all(&kms));
            texts.extend(debug_all(&(sealed, opened, moved, key)));
        }
        "kms-sign" => {
            let client = enrolled(url);
            let (kms, message) = (client.kms(), b"release-1.2.3");
            let signed = kms.sign("kms_orders", message).await.expect("sign");
            assert!(
                kms.verify("kms_orders", message, &signed.signature)
                    .await
                    .expect("verify")
            );
            let mac = kms
                .generate_mac("kms_orders", message)
                .await
                .expect("generate MAC");
            // A MAC that does not check out is an answer, not an error.
            assert!(
                !kms.verify_mac("kms_orders", message, &mac.mac)
                    .await
                    .expect("verify MAC")
            );
            texts.extend(debug_all(&(signed, mac)));
        }
        "workload-token" => {
            let credentials = Credentials::workload("lsw_ci_deploy", value("oidc_token"));
            texts.extend(debug_all(&credentials));
            let client = agent(url, credentials);
            let grants = client.list_grants().await.expect("grants");
            assert_eq!(grants.grants.len(), 1);
            texts.extend(debug_all(&grants));
            texts.extend(debug_all(&client));
        }
        other => panic!("no test flow for scenario {other}; add one to tests/scenarios.rs"),
    }
    texts
}

async fn scenario(name: &str) -> Vec<String> {
    let mock = Mock::start(&scenario_path(name));
    let texts = run(name, &mock.url).await;
    mock.verify().await;
    assert_no_canary(name, &texts);
    texts
}

/// The leak test: every scenario's texts, plus the clients and inputs built from canary
/// values, are free of every canary value.
#[tokio::test]
async fn canary_never_leaks() {
    let mut all = Vec::new();
    for name in all_scenarios() {
        all.extend(scenario(&name).await);
    }
    // Inputs and clients built straight from the canary values.
    let c = canary().values;
    all.extend(debug_all(&Credentials::enrollment_secret(
        c["enrollment_secret"].clone(),
    )));
    all.extend(debug_all(&Credentials::workload(
        "lsw_x",
        c["oidc_token"].clone(),
    )));
    all.extend(debug_all(&TokenSource::from(c["person_token"].clone())));
    all.extend(debug_all(&locksmith_sdk::Sensitive::new(
        c["agent_token"].clone(),
    )));
    all.extend(debug_all(
        &ManagementClient::builder("http://127.0.0.1:9").token(c["person_token"].clone()),
    ));
    all.extend(debug_all(
        &AgentClient::builder(Credentials::enrollment_secret(
            c["enrollment_secret"].clone(),
        ))
        .control_plane_url("http://127.0.0.1:9"),
    ));
    // A transport failure (nothing listens on port 9) with a canary secret in flight.
    let unreachable = AgentClient::builder(Credentials::enrollment_secret(
        c["enrollment_secret"].clone(),
    ))
    .control_plane_url("http://127.0.0.1:9")
    .gateway_url("http://127.0.0.1:9")
    .build()
    .unwrap();
    let err = unreachable
        .list_grants()
        .await
        .expect_err("nothing listens");
    all.extend(error_texts(&err));
    assert_no_canary("canary_never_leaks", &all);
    assert!(
        all.len() > 50,
        "the leak test collected too little: {}",
        all.len()
    );
}

macro_rules! scenario_tests {
    ($($test:ident => $name:literal),* $(,)?) => {
        $(
            #[tokio::test]
            async fn $test() {
                scenario($name).await;
            }
        )*
    };
}

scenario_tests! {
    agent_relay => "agent-relay",
    agent_token_refresh => "agent-token-refresh",
    aws_credentials => "aws-credentials",
    enrollment_refused => "enrollment-refused",
    gateway_unauthenticated => "gateway-unauthenticated",
    management_org_header => "management-org-header",
    management_paging => "management-paging",
    management_problem => "management-problem",
    relay_binary => "relay-binary",
    relay_refused => "relay-refused",
    workload_token => "workload-token",
    token_rejected => "token-rejected",
    redirect_refused => "redirect-refused",
    bad_request_reason => "bad-request-reason",
    mcp_upstreams => "mcp-upstreams",
    kms_encrypt => "kms-encrypt",
    kms_sign => "kms-sign",
}

/// A person token from a callback, against the org-header scenario.
#[tokio::test]
async fn person_token_callback() {
    let mock = Mock::start(&scenario_path("management-org-header"));
    let token = value("person_token");
    let client = ManagementClient::builder(&mock.url)
        .token(TokenSource::from_fn(move || {
            let t = token.clone();
            async move { Ok(SecretString::from(t)) }
        }))
        .org("org_team")
        .build()
        .unwrap();
    client.get_agent("agt_a").await.into_sdk().unwrap();
    mock.verify().await;
    assert_no_canary("person_token_callback", &debug_all(&client));
}

/// Writes a scenario of our own (outside fixtures/) for behaviours the shared ones don't pin.
fn temp_scenario(name: &str, steps: serde_json::Value) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("locksmith-sdk-rust-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("{name}.json"));
    std::fs::write(
        &path,
        serde_json::to_vec(&serde_json::json!({"name": name, "steps": steps})).unwrap(),
    )
    .unwrap();
    path
}

fn exchange_step(token: &str, expires_in: u32) -> serde_json::Value {
    serde_json::json!({
        "request": {
            "method": "POST",
            "path": "/v1/agent-tokens",
            "json": {"enrollment_secret": value("enrollment_secret")},
            "absent_headers": ["Authorization"]
        },
        "response": {"json": {
            "access_token": token, "token_type": "Bearer",
            // Long past, and ignored: only expires_in counts.
            "expires_in": expires_in, "expires_at": "2000-01-01T00:00:00Z"
        }}
    })
}

fn grants_step(token: &str) -> serde_json::Value {
    serde_json::json!({
        "request": {"method": "GET", "path": "/v1/grants",
                    "headers": {"Authorization": format!("Bearer {token}")}},
        "response": {"json": {"agent_id": "0190d8a4-0000-7000-8000-0000000000a1", "grants": []}}
    })
}

/// Concurrent callers share one exchange.
#[tokio::test]
async fn concurrent_callers_exchange_once() {
    let token = value("agent_token");
    let path = temp_scenario(
        "concurrent",
        serde_json::json!([
            exchange_step(&token, 900),
            grants_step(&token),
            grants_step(&token),
            grants_step(&token),
            grants_step(&token),
        ]),
    );
    let mock = Mock::start(&path);
    let client = enrolled(&mock.url);
    let (a, b, c, d) = tokio::join!(
        client.list_grants(),
        client.list_grants(),
        client.list_grants(),
        client.list_grants()
    );
    for r in [a, b, c, d] {
        r.unwrap();
    }
    mock.verify().await;
}

/// A caller that gives up does not cancel the exchange the others wait for.
#[tokio::test]
async fn a_dropped_caller_does_not_cancel_the_exchange() {
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::Duration;

    let mock = Mock::start(&scenario_path("workload-token"));
    let reads = std::sync::Arc::new(AtomicU32::new(0));
    let counter = reads.clone();
    let slow = TokenSource::from_fn(move || {
        counter.fetch_add(1, Ordering::SeqCst);
        async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            Ok(SecretString::from(value("oidc_token")))
        }
    });
    let client = agent(&mock.url, Credentials::workload("lsw_ci_deploy", slow));
    let gave_up = tokio::time::timeout(Duration::from_millis(50), client.list_grants()).await;
    assert!(gave_up.is_err());
    client.list_grants().await.unwrap();
    assert_eq!(reads.load(Ordering::SeqCst), 1);
    mock.verify().await;
}

/// A given token is read for every call and never exchanged.
#[tokio::test]
async fn a_given_token_is_used_as_it_is() {
    let (first, second) = (value("agent_token"), value("agent_token_2"));
    let path = temp_scenario(
        "given-token",
        serde_json::json!([grants_step(&first), grants_step(&second)]),
    );
    let mock = Mock::start(&path);
    let tokens = std::sync::Mutex::new(vec![second, first]);
    let source = TokenSource::from_fn(move || {
        let next = tokens.lock().unwrap().pop().unwrap();
        async move { Ok(SecretString::from(next)) }
    });
    let client = AgentClient::builder(Credentials::token(source))
        .gateway_url(&mock.url)
        .build()
        .unwrap();
    client.list_grants().await.unwrap();
    client.list_grants().await.unwrap();
    mock.verify().await;
}

/// `execute` adds the token for the gateway and refuses to send it anywhere else.
#[tokio::test]
async fn execute_sends_the_token_only_to_the_gateway() {
    let token = value("agent_token");
    let path = temp_scenario(
        "execute",
        serde_json::json!([exchange_step(&token, 900), grants_step(&token)]),
    );
    let mock = Mock::start(&path);
    let client = enrolled(&mock.url);
    let get = |url: String| reqwest::Request::new(reqwest::Method::GET, url.parse().unwrap());
    let err = client
        .execute(get("http://127.0.0.1:9/v1/grants".into()))
        .await
        .expect_err("another origin");
    assert!(matches!(err, Error::InvalidRequest(_)));
    let ok = client
        .execute(get(format!("{}/v1/grants", mock.url)))
        .await
        .unwrap();
    assert_eq!(ok.status(), 200);
    assert_eq!(client.mcp_url(), format!("{}/mcp", mock.url));
    mock.verify().await;
}

/// A server that echoes a credential in its error does not get it into ours.
#[tokio::test]
async fn an_echoed_credential_is_taken_out_of_errors() {
    let echo = |method: &str, path: &str, held: &str| {
        serde_json::json!([{
            "request": {"method": method, "path": path},
            "response": {"status": 400, "json": {"type": "about:blank", "status": 400,
                "title": "Bad Request", "detail": format!("got {}", value(held))}}
        }])
    };
    let mock = Mock::start(&temp_scenario(
        "echo-agent",
        echo("POST", "/v1/agent-tokens", "enrollment_secret"),
    ));
    let err = enrolled(&mock.url).list_grants().await.expect_err("400");
    assert_eq!(err.detail(), Some("got [REDACTED]"));

    let mock = Mock::start(&temp_scenario(
        "echo-management",
        echo("GET", "/v1/agents/agt_a", "person_token"),
    ));
    let err = management(&mock.url, None)
        .get_agent("agt_a")
        .await
        .into_sdk()
        .expect_err("400");
    assert_eq!(err.detail(), Some("got [REDACTED]"));
}

/// A KMS answer without the field the operation promises is an error, never a guess.
#[tokio::test]
async fn an_unexpected_kms_answer_is_an_error() {
    let token = value("agent_token");
    let kms_step = |operation: &str| {
        serde_json::json!({
            "request": {"method": "POST", "path": format!("/v1/kms/keys/kms_a/{operation}")},
            "response": {"json": {"plaintext": "not base64!"}}
        })
    };
    let mock = Mock::start(&temp_scenario(
        "kms-unexpected",
        serde_json::json!([
            exchange_step(&token, 900),
            kms_step("verify"),
            kms_step("decrypt")
        ]),
    ));
    let client = enrolled(&mock.url);
    let err = client.kms().verify("kms_a", b"m", b"s").await.unwrap_err();
    assert!(matches!(err, Error::InvalidResponse(_)));
    let err = client.kms().decrypt("kms_a", b"c", None).await.unwrap_err();
    assert!(matches!(&err, Error::InvalidResponse(_)) && !err.to_string().contains("not base64"));
}

/// An id of `..` would reach another resource, so it is refused before anything is sent.
#[tokio::test]
async fn ids_stay_in_their_path_segment() {
    let url = "http://127.0.0.1:9";
    let agent = agent(url, Credentials::token("t"));
    let client = management(url, None);
    for id in ["", ".", ".."] {
        let err = agent.kms().sign(id, b"m").await.unwrap_err();
        assert!(matches!(err, Error::InvalidRequest(_)), "{err}");
        let err = client.delete_agent(id).await.into_sdk().unwrap_err();
        assert!(matches!(err, Error::InvalidRequest(_)), "{err}");
    }
}

/// A server that repeats a cursor does not page forever.
#[tokio::test]
async fn a_repeated_cursor_is_an_error() {
    let page = |next: &str| {
        serde_json::json!({
            "request": {"method": "GET", "path": "/v1/agents"},
            "response": {"json": {"items": [], "next": next}}
        })
    };
    let mock = Mock::start(&temp_scenario(
        "cursor-loop",
        serde_json::json!([page("a"), page("b"), page("a")]),
    ));
    let client = management(&mock.url, None);
    let c = &client;
    let err = Pager::new(|cursor| async move { c.list_agents(cursor.as_deref(), None).await })
        .collect_all()
        .await
        .expect_err("a loop");
    assert!(matches!(err, Error::InvalidResponse(_)));
}

/// Bad settings are refused when the client is made.
#[test]
fn bad_settings_are_refused() {
    let build = |credentials: Credentials, url: &str| {
        AgentClient::builder(credentials)
            .control_plane_url(url)
            .gateway_url(url)
            .build()
    };
    let url = "http://127.0.0.1:9";
    for credentials in [
        Credentials::enrollment_secret(""),
        Credentials::workload("", "oidc"),
        Credentials::workload("lsw_x", ""),
        Credentials::token(""),
    ] {
        assert!(build(credentials.clone(), url).is_err(), "{credentials:?}");
    }
    assert!(build(Credentials::token("t"), "not-a-url").is_err());
    assert!(ManagementClient::builder(url).build().is_err());
    assert!(ManagementClient::builder(url).token("").build().is_err());
}
