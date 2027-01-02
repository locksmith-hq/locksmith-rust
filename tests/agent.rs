//! What the shared scenarios cannot script for the agent client: concurrency, the clock, refusals and failures.

mod common;

use common::*;
use locksmith_sdk::agent::*;
use locksmith_sdk::management::*;
use locksmith_sdk::*;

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
        let err = agent
            .approval_status(id, Default::default())
            .await
            .unwrap_err();
        assert!(matches!(err, Error::InvalidRequest(_)), "{err}");
        let err = client.delete_agent(id).await.into_sdk().unwrap_err();
        assert!(matches!(err, Error::InvalidRequest(_)), "{err}");
    }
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
    for (case, credentials) in [
        ("no enrollment secret", Credentials::enrollment_secret("")),
        ("no policy", Credentials::workload("", "oidc")),
        ("no OIDC token", Credentials::workload("lsw_x", "")),
        ("no agent token", Credentials::token("")),
    ] {
        assert!(build(credentials, url).is_err(), "{case}");
    }
    assert!(build(Credentials::token("t"), "not-a-url").is_err());
    assert!(ManagementClient::builder(url).build().is_err());
    assert!(ManagementClient::builder(url).token("").build().is_err());
}

/// The gateway's refusals keep their slug, and one without a known body keeps its status.
#[tokio::test]
async fn gateway_refusals_keep_what_the_gateway_said() {
    let refused = |response: serde_json::Value| async move {
        let mock = Mock::start(&temp_scenario(
            &unique("gateway"),
            serde_json::json!([{
                "request": {"method": "GET", "path": "/v1/grants"}, "response": response
            }]),
        ));
        AgentClient::builder(Credentials::token(value("agent_token")))
            .gateway_url(&mock.url)
            .build()
            .unwrap()
            .list_grants()
            .await
            .expect_err("refused")
    };
    let known = refused(serde_json::json!({"status": 400, "json": {
        "error": "bad_request", "request_id": "req_1", "reason": "version"
    }}))
    .await;
    assert_eq!(known.slug(), Some("bad_request"));
    assert_eq!(known.reason(), Some("version"));
    assert_eq!(known.request_id(), Some("req_1"));
    assert_eq!((known.title(), known.detail()), (None, None));
    assert_eq!(
        known.to_string(),
        "gateway refused (400 bad_request, version), request id req_1"
    );

    let why = "this secret can only be used on https://api.example.com";
    let explained = refused(serde_json::json!({"status": 403, "json": {
        "error": "no_grant", "request_id": "req_2", "message": why
    }}))
    .await;
    assert_eq!(
        (explained.slug(), explained.detail()),
        (Some("no_grant"), Some(why))
    );
    assert_eq!(
        explained.to_string(),
        format!("gateway refused (403 no_grant): {why}, request id req_2")
    );

    let unknown = refused(serde_json::json!({"status": 503, "body": "busy"})).await;
    assert!(matches!(unknown, Error::UnexpectedStatus { status: 503 }));
    assert_eq!(unknown.status(), Some(503));
    assert_eq!(unknown.to_string(), "unexpected HTTP status 503");
}

/// A gateway that is slow or gone is a transport error that hides the URL, which may hold a password.
#[tokio::test]
async fn transport_errors_hide_the_url() {
    // Accepts connections and never answers.
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = silent.local_addr().unwrap().port();
    let client = AgentClient::builder(Credentials::token("t"))
        .gateway_url(format!("http://user:hunter2-fake@127.0.0.1:{port}"))
        .http_client(reqwest::Client::builder().timeout(std::time::Duration::from_millis(50)))
        .build()
        .unwrap();
    let slow = client.list_grants().await.expect_err("no answer");
    assert!(slow.is_timeout(), "{slow}");

    let gone = ManagementClient::builder("http://user:hunter2-fake@127.0.0.1:9")
        .token("t")
        .http_client(reqwest::Client::builder())
        .build()
        .unwrap()
        .get_agent("agt_a")
        .await
        .into_sdk()
        .expect_err("nothing listens");
    assert!(!gone.is_timeout());
    for err in [slow, gone] {
        assert_eq!(err.status(), None);
        assert!(std::error::Error::source(&err).is_some());
        assert!(!error_texts(&err).concat().contains("hunter2-fake"));
    }
}

/// The time the gateway waits for an approval does not count against the client's own limit.
#[tokio::test]
async fn the_wait_for_an_approval_outlives_the_clients_timeout() {
    use std::io::{Read, Write};
    use std::time::Duration;

    // Takes longer to answer than the client's limit, and says what it was asked.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let (asked, questions) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut request = [0; 4096];
            let n = stream.read(&mut request).unwrap();
            let request = String::from_utf8_lossy(&request[..n]);
            let _ = asked.send(request.lines().next().unwrap_or_default().to_owned());
            std::thread::sleep(Duration::from_secs(1));
            // The client that gave up is gone, so a failed write is fine.
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 20\r\nconnection: close\r\n\r\n{\"status\":\"waiting\"}",
            );
        }
    });
    let client = AgentClient::builder(Credentials::token("t"))
        .gateway_url(&url)
        .http_client(reqwest::Client::builder().timeout(Duration::from_millis(200)))
        .build()
        .unwrap();

    let status = client.approval_status("apv_a", Duration::from_secs(2));
    assert_eq!(status.await.unwrap(), ApprovalStatus::Waiting);
    assert_eq!(
        questions.recv().unwrap(),
        "GET /v1/approvals/apv_a?wait=2 HTTP/1.1"
    );
    // Without a wait the limit is the client's again.
    let err = client.approval_status("apv_a", Duration::ZERO).await;
    assert!(err.unwrap_err().is_timeout());
}

/// After `clear_token` the next call signs in again.
#[tokio::test]
async fn a_cleared_token_is_not_used_again() {
    let (first, second) = (value("agent_token"), value("agent_token_2"));
    let mock = Mock::start(&temp_scenario(
        "clear-token",
        serde_json::json!([
            exchange_step(&first, 900),
            grants_step(&first),
            exchange_step(&second, 900),
            grants_step(&second),
        ]),
    ));
    let client = enrolled(&mock.url);
    client.list_grants().await.unwrap();
    client.clear_token();
    client.list_grants().await.unwrap();
    mock.verify().await;
}

/// The builders can be logged: what they hold is not in their `Debug`.
#[test]
fn builders_hide_their_credentials() {
    let agent = AgentClient::builder(Credentials::enrollment_secret(value("enrollment_secret")));
    let manage = ManagementClient::builder("http://x").token(value("person_token"));
    let texts = [debug_all(&agent), debug_all(&manage)].concat();
    assert!(texts.concat().contains("REDACTED"));
    assert_no_canary("builders", &texts);
}

/// `from_env` needs the three variables. The check runs in a process of its own, so the variables
/// do not reach the other tests.
#[test]
fn from_env_reads_the_three_variables() {
    let run = |secret: &str| {
        std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "from_env_in_its_own_process", "--ignored"])
            .env("LOCKSMITH_ENROLLMENT_SECRET", secret)
            .env("LOCKSMITH_GATEWAY_URL", "http://gateway.test")
            .env("LOCKSMITH_CONTROL_PLANE_URL", "http://control.test")
            .output()
            .unwrap()
            .status
            .success()
    };
    assert!(run("lse_fake"));
    assert!(!run(""), "an empty secret is not a credential");
}

#[test]
#[ignore = "run by from_env_reads_the_three_variables with the variables set"]
fn from_env_in_its_own_process() {
    let client = AgentClient::from_env().unwrap();
    assert_eq!(client.mcp_url(), "http://gateway.test/mcp");
    assert!(format!("{client:?}").contains("http://control.test"));
}
