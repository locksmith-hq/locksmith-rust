//! The agent token: exchanged, cached and shared between concurrent callers.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use secrecy::{ExposeSecret, SecretString};
use tokio::sync::watch;

use super::{Credentials, REFRESH_MARGIN};
use crate::http::{DEFAULT_TIMEOUT, call};
use crate::management::types::{AgentToken, AgentTokenRequest, WorkloadTokenRequest};
use crate::{Error, Sensitive};

type Exchanged = Option<Result<SecretString, Error>>;

// No Debug: it holds the token.
#[derive(Default)]
struct State {
    cached: Option<Cached>,
    /// The exchange now running, which later callers wait for.
    inflight: Option<watch::Receiver<Exchanged>>,
}

struct Cached {
    token: SecretString,
    refresh_at: SystemTime,
}

pub(super) struct Tokens {
    pub(super) credentials: Credentials,
    pub(super) control_plane_url: String,
    http: reqwest::Client,
    state: Mutex<State>,
}

impl Tokens {
    pub(super) fn new(
        credentials: Credentials,
        control_plane_url: String,
        http: reqwest::Client,
    ) -> Arc<Self> {
        Arc::new(Self {
            credentials,
            control_plane_url,
            http,
            state: Mutex::default(),
        })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The cached token, or the result of one exchange. The exchange runs in its own task, so a
    /// caller that gives up does not cancel it for the others.
    pub(super) async fn current(self: &Arc<Self>) -> Result<SecretString, Error> {
        if let Credentials::Token(source) = &self.credentials {
            return source.token().await;
        }
        let mut running = {
            let mut state = self.state();
            if let Some(cached) = &state.cached
                && SystemTime::now() < cached.refresh_at
            {
                return Ok(cached.token.clone());
            }
            match &state.inflight {
                // A closed channel is an exchange whose runtime went away.
                Some(running) if running.has_changed().is_ok() => running.clone(),
                _ => {
                    let (done, running) = watch::channel(None);
                    state.inflight = Some(running.clone());
                    let this = Arc::clone(self);
                    tokio::spawn(async move {
                        let result = this.run().await;
                        let _ = done.send(Some(result));
                    });
                    running
                }
            }
        };
        let interrupted = || Error::TokenSource("the token exchange was interrupted".into());
        let done = running
            .wait_for(Option::is_some)
            .await
            .map_err(|_| interrupted())?;
        done.clone().unwrap_or_else(|| Err(interrupted()))
    }

    /// Forgets `token` if it is still the current one, or whatever is current for `None`.
    pub(super) fn forget(&self, token: Option<&SecretString>) {
        let mut state = self.state();
        if let (Some(cached), Some(token)) = (&state.cached, token)
            && cached.token.expose_secret() != token.expose_secret()
        {
            return;
        }
        state.cached = None;
    }

    async fn run(&self) -> Result<SecretString, Error> {
        // The token's life counts from before the exchange, on this machine's clock: `expires_at`
        // is the server's, which may disagree.
        let start = SystemTime::now();
        let result = tokio::time::timeout(DEFAULT_TIMEOUT, self.exchange())
            .await
            .unwrap_or_else(|_| Err(Error::TokenSource("the token exchange timed out".into())));
        let mut state = self.state();
        state.inflight = None;
        let minted = result?;
        let life = u64::try_from(minted.expires_in)
            .ok()
            .filter(|s| *s > 0)
            .map(Duration::from_secs)
            .ok_or_else(|| Error::InvalidResponse("the token has no usable expires_in".into()))?;
        let token = SecretString::from(minted.access_token);
        state.cached = Some(Cached {
            token: token.clone(),
            refresh_at: refresh_at(start, life),
        });
        Ok(token)
    }

    async fn exchange(&self) -> Result<AgentToken, Error> {
        let post = |path: &str| self.http.post(format!("{}{path}", self.control_plane_url));
        match &self.credentials {
            Credentials::EnrollmentSecret(secret) => {
                let body = AgentTokenRequest {
                    enrollment_secret: Sensitive::from(secret.clone()),
                };
                call(post("/v1/agent-tokens"), None, Some(&body), secret).await
            }
            Credentials::Workload { policy, token } => {
                let token = token.token().await?;
                let body = WorkloadTokenRequest {
                    policy: policy.clone(),
                    token: Sensitive::from(token.clone()),
                };
                call(post("/v1/workload-tokens"), None, Some(&body), &token).await
            }
            Credentials::Token(_) => unreachable!("a given token is never exchanged"),
        }
    }
}

fn refresh_at(start: SystemTime, life: Duration) -> SystemTime {
    let usable = life.saturating_sub(REFRESH_MARGIN);
    start.checked_add(usable).unwrap_or(start)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refreshes_sixty_seconds_before_the_end() {
        let start = SystemTime::UNIX_EPOCH;
        let after = |life| refresh_at(start, Duration::from_secs(life));
        assert_eq!(after(900), start + Duration::from_secs(840));
        assert_eq!(after(30), start);
        assert_eq!(after(u64::MAX), start);
    }
}
