//! Runs every scenario in `fixtures/scenarios` against `fixtures/mock_server.py`, and checks
//! that no value from `fixtures/canary.json` shows up in any error, `Debug` or `Display` form.

mod common;

use common::*;
use common::{Mock, all_scenarios, assert_no_canary, canary, scenario_path};
use locksmith_sdk::agent::{
    AgentClient, ApprovalStatus, AwsCredentialsRequest, Credentials, GcpCredentialsRequest,
    RelayRequest,
};
use locksmith_sdk::management::{ManagementClient, Pager, ResultExt};
use locksmith_sdk::{Error, ExposeSecret, TokenSource};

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
        "gcp-credentials" => {
            let client = enrolled(url);
            let request = GcpCredentialsRequest {
                secret_id: Some("0190d8a4-0000-7000-8000-000000000001".parse().unwrap()),
                duration_secs: Some(900),
            };
            let creds = client.gcp_credentials(&request).await.expect("token");
            assert_eq!(creds.access_token.expose_secret(), value("gcp_token"));
            assert_eq!(
                creds.service_account,
                "deploy@example-project.iam.gserviceaccount.com"
            );
            assert_eq!(creds.expires_at.to_string(), "2099-01-01T00:15:00Z");
            texts.extend(debug_all(&creds));
        }
        "approval-required" => {
            let client = enrolled(url);
            let request = RelayRequest::new(
                "0190d8a4-0000-7000-8000-000000000001".parse().unwrap(),
                3,
                "GET",
                "https://api.openai.com/v1/models",
            );
            let err = client.relay(request.clone()).await.expect_err("held");
            assert_eq!(err.slug(), Some("approval_required"));
            assert_eq!(err.detail(), Some("A person must approve this call first."));
            assert_eq!(
                err.approval_url(),
                Some("https://locksmith.example.com/approvals/apv_orders")
            );
            texts.extend(error_texts(&err));
            // Asks for the most the gateway allows, 50 seconds.
            let wait = std::time::Duration::from_secs(60);
            let id = err.approval_id().expect("an approval id");
            let status = client.approval_status(id, wait).await.expect("status");
            assert_eq!(status, ApprovalStatus::Approved);
            let response = client.relay(request).await.expect("relay");
            assert_eq!(response.text(), Some(r#"{"data":[]}"#));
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
    approval_required => "approval-required",
    aws_credentials => "aws-credentials",
    gcp_credentials => "gcp-credentials",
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
