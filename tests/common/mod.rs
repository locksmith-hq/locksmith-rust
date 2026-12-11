//! Starts `fixtures/mock_server.py` for one scenario and checks it afterwards.

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

pub fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures")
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
