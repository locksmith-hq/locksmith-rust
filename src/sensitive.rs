use std::fmt;

use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::REDACTED;

/// A credential in an API body: an enrollment secret, an agent token, a password, an AWS
/// secret key and so on. The generated types use it for every such field.
///
/// `Debug` prints `[REDACTED]` and there is no `Display`; read the value with
/// [`Sensitive::expose_secret`]. The value is zeroed when dropped.
///
/// `Serialize` writes the real value, because request bodies have to carry it (a new secret
/// version, a token exchange) and some responses exist to be handed on (AWS credentials for
/// `credential_process`). Serialize a value that holds one only to send it where it belongs.
#[derive(Clone)]
pub struct Sensitive(SecretString);

impl Sensitive {
    /// Wraps a value.
    pub fn new(value: impl Into<String>) -> Self {
        Self(SecretString::from(value.into()))
    }

    /// The value itself. Do not log it.
    pub fn expose_secret(&self) -> &str {
        self.0.expose_secret()
    }
}

impl fmt::Debug for Sensitive {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

impl From<String> for Sensitive {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl From<&str> for Sensitive {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl From<SecretString> for Sensitive {
    fn from(value: SecretString) -> Self {
        Self(value)
    }
}

impl From<Sensitive> for SecretString {
    fn from(value: Sensitive) -> Self {
        value.0
    }
}

impl Serialize for Sensitive {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.0.expose_secret())
    }
}

impl<'de> Deserialize<'de> for Sensitive {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(Self::new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_is_redacted() {
        let s = Sensitive::new("hunter2-fake");
        assert_eq!(format!("{s:?}"), "[REDACTED]");
        assert_eq!(s.expose_secret(), "hunter2-fake");
    }

    #[test]
    fn round_trips_through_json() {
        let s: Sensitive = serde_json::from_str("\"fake-value\"").unwrap();
        assert_eq!(serde_json::to_string(&s).unwrap(), "\"fake-value\"");
    }
}
