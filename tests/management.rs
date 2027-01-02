//! What the shared scenarios cannot script for the management client: errors, paging and where the token comes from.

mod common;

use common::*;
use locksmith_sdk::management::*;
use locksmith_sdk::*;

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

/// One answer to `GET /v1/agents/agt_a`, whatever its body and type.
async fn agent_answer(response: serde_json::Value) -> Error {
    let mock = Mock::start(&temp_scenario(
        &unique("answer"),
        serde_json::json!([{
            "request": {"method": "GET", "path": "/v1/agents/agt_a"},
            "response": response
        }]),
    ));
    let err = management(&mock.url, None)
        .get_agent("agt_a")
        .await
        .into_sdk()
        .expect_err("a refused or unreadable answer");
    mock.verify().await;
    err
}

/// A proxy's HTML page, an OAuth error and a real problem all come back as the same error type.
#[tokio::test]
async fn every_management_refusal_is_a_problem() {
    let proxy = agent_answer(serde_json::json!({
        "status": 502, "body": "<html>upstream down</html>", "content_type": "text/html"
    }))
    .await;
    assert_eq!(proxy.status(), Some(502));
    assert_eq!(proxy.title(), Some("Bad Gateway"));
    assert_eq!(proxy.detail(), None);
    assert_eq!(proxy.to_string(), "502 Bad Gateway");

    let oauth = agent_answer(serde_json::json!({
        "status": 400,
        "json": {"error": "invalid_grant", "error_description": "the code is used"}
    }))
    .await;
    assert_eq!(oauth.detail(), Some("the code is used"));
    assert_eq!(oauth.to_string(), "400 Bad Request: the code is used");

    let slug_only = agent_answer(serde_json::json!({
        "status": 400, "json": {"error": "invalid_grant"}
    }))
    .await;
    assert_eq!(slug_only.detail(), Some("invalid_grant"));
    // It is a control plane error, so the gateway's fields stay empty.
    assert_eq!(slug_only.slug(), None);
    assert_eq!(slug_only.reason(), None);
    assert_eq!(slug_only.request_id(), None);
}

/// A 200 that is not what the API describes says where it broke and never quotes the body.
#[tokio::test]
async fn an_unreadable_answer_does_not_quote_the_body() {
    let leaked = value("agent_token");
    for (body, why) in [
        (format!("{{\"id\": {leaked}"), "malformed JSON"),
        (format!("{{\"id\": \"{leaked}"), "truncated JSON"),
        (
            format!("\"{leaked}\""),
            "JSON that does not match the API description",
        ),
    ] {
        let err = agent_answer(serde_json::json!({"body": body})).await;
        assert!(matches!(err, Error::InvalidResponse(_)), "{why}: {err:?}");
        assert!(err.to_string().contains(why), "{why}: {err}");
        assert_eq!(err.status(), None);
        assert_no_canary("unreadable answer", &error_texts(&err));
    }
}

/// A token or an org that cannot be sent stops the call before anything leaves the machine.
#[tokio::test]
async fn a_token_that_cannot_be_read_or_sent_stops_the_call() {
    let mock = Mock::start(&temp_scenario("nothing-sent", serde_json::json!([])));
    let with = |token: TokenSource, org: &str| {
        ManagementClient::builder(&mock.url)
            .token(token)
            .org(org)
            .build()
            .unwrap()
    };
    let fails =
        TokenSource::from_fn(|| async { Err(Error::TokenSource("vault is locked".into())) });
    let other = TokenSource::from_fn(|| async { Err(Error::InvalidRequest("no file".into())) });
    let empty = TokenSource::from_fn(|| async { Ok(SecretString::from("")) });
    for (source, message) in [
        (fails, "reading the token failed: vault is locked"),
        (other, "reading the token failed: invalid request: no file"),
        (empty, "reading the token failed: the token is empty"),
    ] {
        let client = with(source, "org_team");
        let err = client.get_agent("agt_a").await.into_sdk().unwrap_err();
        assert_eq!(err.to_string(), message);
    }
    for (token, org) in [("a\nb", "org_team"), ("fine", "org\nteam")] {
        let client = with(SecretString::from(token).into(), org);
        let err = client.get_agent("agt_a").await.into_sdk().unwrap_err();
        assert!(matches!(err, Error::InvalidRequest(_)), "{err}");
    }
    mock.verify().await;
}

/// A management client with no token signs in with the API key in the environment; a token given in
/// code wins, also when it is empty. In a process of its own, as above.
#[test]
fn the_management_client_reads_the_api_key() {
    let run = |key: &str| {
        std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "api_key_in_its_own_process", "--ignored"])
            .env("LOCKSMITH_API_KEY", key)
            .output()
            .unwrap()
            .status
            .success()
    };
    assert!(run("lsuk_from-env"));
    assert!(!run(""), "an empty key is not a credential");
}

#[tokio::test]
#[ignore = "run by the_management_client_reads_the_api_key with the variable set"]
async fn api_key_in_its_own_process() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let mut sent = Vec::new();
        for _ in 0..2 {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(socket.read_u8().await.unwrap());
            }
            socket
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 12\r\nconnection: close\r\n\r\n{\"items\":[]}")
                .await
                .unwrap();
            sent.push(String::from_utf8(head).unwrap());
        }
        sent
    });
    let from_env = ManagementClient::builder(&url).build().unwrap();
    assert!(!format!("{from_env:?}").contains("lsuk_"));
    from_env.list_agents(None, None).await.unwrap();
    let given = ManagementClient::builder(&url)
        .token("person")
        .build()
        .unwrap();
    given.list_agents(None, None).await.unwrap();
    let sent = server.await.unwrap();
    assert!(sent[0].contains("authorization: Bearer lsuk_from-env\r\n"));
    assert!(sent[1].contains("authorization: Bearer person\r\n"));
    assert!(ManagementClient::builder(&url).token("").build().is_err());
}
