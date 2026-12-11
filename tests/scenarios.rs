//! Runs every scenario in `fixtures/scenarios` against `fixtures/mock_server.py`, and checks
//! that no value from `fixtures/canary.json` shows up in any error, `Debug` or `Display` form.

mod common;

use common::{Mock, all_scenarios, assert_no_canary, canary, scenario_path};
use locksmith_sdk::agent::{AgentClient, AwsCredentialsRequest, Credentials, RelayRequest};
use locksmith_sdk::management::{ManagementClient, Pager, ResultExt, TokenSource};
use locksmith_sdk::{Error, SecretString};

/// The scenarios this file knows how to run. A new scenario fails `every_scenario_is_covered`
/// until it is added here.
const KNOWN: &[&str] = &[
    "agent-relay",
    "agent-token-refresh",
    "aws-credentials",
    "enrollment-refused",
    "gateway-unauthenticated",
    "management-org-header",
    "management-paging",
    "management-problem",
    "relay-binary",
    "relay-refused",
    "workload-token",
];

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
            let grants = client
                .list_grants()
                .await
                .expect("grants with the second token");
            assert!(grants.grants.is_empty());
            texts.extend(debug_all(&grants));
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
                    "https://api.openai.com/v1/files/f/content",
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
                .relay(
                    RelayRequest::new(
                        "0190d8a4-0000-7000-8000-000000000001".parse().unwrap(),
                        3,
                        "GET",
                        "https://api.openai.com/v1/models",
                    )
                    .body(vec![0xff, 0xfe]),
                )
                .await
                .expect_err("refused");
            assert_eq!(err.status(), Some(403));
            assert_eq!(err.slug(), Some("no_grant"));
            assert_eq!(err.request_id(), Some("req-403"));
            texts.extend(error_texts(&err));
            texts.extend(debug_all(&client));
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

#[test]
fn every_scenario_is_covered() {
    for name in all_scenarios() {
        assert!(
            KNOWN.contains(&name.as_str()),
            "scenario {name} has no test"
        );
    }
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

fn exchange_step(token: &str, expires_at: &str) -> serde_json::Value {
    serde_json::json!({
        "request": {
            "method": "POST",
            "path": "/v1/agent-tokens",
            "json": {"enrollment_secret": value("enrollment_secret")},
            "absent_headers": ["Authorization"]
        },
        "response": {"json": {
            "access_token": token, "token_type": "Bearer",
            "expires_in": 900, "expires_at": expires_at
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
            exchange_step(&token, "2099-01-01T00:00:00Z"),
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

/// A token within 60 seconds of `expires_at` is exchanged again before the call.
#[tokio::test]
async fn refreshes_within_sixty_seconds_of_expiry() {
    let first = value("agent_token");
    let second = value("agent_token_2");
    let soon = (chrono::Utc::now() + chrono::Duration::seconds(30)).to_rfc3339();
    let path = temp_scenario(
        "near-expiry",
        serde_json::json!([
            exchange_step(&first, &soon),
            grants_step(&first),
            exchange_step(&second, "2099-01-01T00:00:00Z"),
            grants_step(&second),
            grants_step(&second),
        ]),
    );
    let mock = Mock::start(&path);
    let client = enrolled(&mock.url);
    // The first token is used as handed out; it is within the margin, so the client exchanges
    // again before the second call and keeps the new token for the third.
    for _ in 0..3 {
        client.list_grants().await.unwrap();
    }
    mock.verify().await;
}
