//! What the tests share: the mock server, the canary values, clients that use them and scenarios written in a test.

// Each test file is a crate of its own and uses only some of these.
#![allow(dead_code)]

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use locksmith_sdk::Error;
use locksmith_sdk::agent::{AgentClient, Credentials};
use locksmith_sdk::management::ManagementClient;

pub fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures")
}

pub fn scenario_path(name: &str) -> PathBuf {
    fixtures().join("scenarios").join(format!("{name}.json"))
}

/// Every scenario file name (without `.json`), sorted.
pub fn all_scenarios() -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(fixtures().join("scenarios"))
        .expect("fixtures/scenarios")
        .filter_map(|e| {
            let p = e.ok()?.path();
            if p.extension()? != "json" {
                return None;
            }
            Some(p.file_stem()?.to_string_lossy().into_owned())
        })
        .collect();
    names.sort();
    names
}

pub struct Mock {
    child: Child,
    pub url: String,
}

impl Mock {
    pub fn start(scenario: &Path) -> Self {
        let python = std::env::var("PYTHON").unwrap_or_else(|_| "python3".into());
        let mut child = Command::new(python)
            .arg(fixtures().join("mock_server.py"))
            .arg(scenario)
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("start python3 fixtures/mock_server.py");
        let stdout = child.stdout.take().expect("stdout");
        let mut line = String::new();
        BufReader::new(stdout)
            .read_line(&mut line)
            .expect("read PORT line");
        let port: u16 = line
            .trim()
            .strip_prefix("PORT ")
            .and_then(|p| p.parse().ok())
            .unwrap_or_else(|| panic!("expected `PORT <n>`, got {line:?}"));
        Mock {
            child,
            url: format!("http://127.0.0.1:{port}"),
        }
    }

    /// `GET /__mock/verify`: panics unless every step was used, in order, and nothing else.
    pub async fn verify(&self) {
        let body: serde_json::Value = reqwest::get(format!("{}/__mock/verify", self.url))
            .await
            .expect("verify")
            .json()
            .await
            .expect("verify json");
        assert_eq!(body["ok"], true, "mock server: {body}");
    }
}

impl Drop for Mock {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[derive(serde::Deserialize)]
pub struct Canary {
    pub values: std::collections::BTreeMap<String, String>,
}

pub fn canary() -> Canary {
    let text = std::fs::read_to_string(fixtures().join("canary.json")).expect("canary.json");
    serde_json::from_str(&text).expect("canary json")
}

/// Panics if any canary value appears in any collected text. The message names the canary key
/// and the index of the text, never the text itself.
pub fn assert_no_canary(scenario: &str, texts: &[String]) {
    let canary = canary();
    for (i, text) in texts.iter().enumerate() {
        for (key, value) in &canary.values {
            assert!(
                !text.contains(value.as_str()),
                "{scenario}: canary `{key}` leaked into collected text #{i}"
            );
        }
    }
}

pub fn value(key: &str) -> String {
    canary().values[key].clone()
}

pub fn agent(url: &str, credentials: Credentials) -> AgentClient {
    // The mock serves the control plane and the gateway on one URL; they are still separate
    // options.
    AgentClient::builder(credentials)
        .control_plane_url(url)
        .gateway_url(url)
        .build()
        .expect("agent client")
}

pub fn enrolled(url: &str) -> AgentClient {
    agent(
        url,
        Credentials::enrollment_secret(value("enrollment_secret")),
    )
}

pub fn management(url: &str, org: Option<&str>) -> ManagementClient {
    let mut b = ManagementClient::builder(url).token(value("person_token"));
    if let Some(org) = org {
        b = b.org(org);
    }
    b.build().expect("management client")
}

/// Every text form an error exposes.
pub fn error_texts(e: &Error) -> Vec<String> {
    let mut out = vec![e.to_string(), format!("{e:?}"), format!("{e:#?}")];
    let mut source = std::error::Error::source(e);
    while let Some(s) = source {
        out.push(s.to_string());
        out.push(format!("{s:?}"));
        source = s.source();
    }
    out
}

pub fn debug_all<T: std::fmt::Debug>(v: &T) -> Vec<String> {
    vec![format!("{v:?}"), format!("{v:#?}")]
}

/// Writes a scenario of our own (outside fixtures/) for behaviours the shared ones don't pin.
pub fn temp_scenario(name: &str, steps: serde_json::Value) -> std::path::PathBuf {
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

pub fn exchange_step(token: &str, expires_in: u32) -> serde_json::Value {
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

pub fn grants_step(token: &str) -> serde_json::Value {
    serde_json::json!({
        "request": {"method": "GET", "path": "/v1/grants",
                    "headers": {"Authorization": format!("Bearer {token}")}},
        "response": {"json": {"agent_id": "0190d8a4-0000-7000-8000-0000000000a1", "grants": []}}
    })
}

/// A scenario name no other test uses.
pub fn unique(name: &str) -> String {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    format!("{name}-{n}")
}
