use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use secrecy::SecretSlice;

use super::{AgentClient, types};
use crate::{Error, Sensitive};

/// KMS keys the agent has a grant on, used without ever holding one. Get it from
/// [`AgentClient::kms`].
///
/// A key is named by its id, such as `kms_orders`. Inputs and results are plain bytes; the SDK
/// does the base64 the API needs. An encryption context is optional, is not secret and must be
/// given again to decrypt.
#[derive(Clone, Copy, Debug)]
pub struct Kms<'a> {
    pub(super) agent: &'a AgentClient,
}

/// The result of [`Kms::encrypt`] and [`Kms::re_encrypt`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct KmsCiphertext {
    /// The ciphertext, to store.
    pub ciphertext: Vec<u8>,
    /// The key version that made it.
    pub key_version: Option<u32>,
    /// After a re-encryption: the version that made the old ciphertext.
    pub source_key_version: Option<u32>,
}

/// The result of [`Kms::decrypt`]. `Debug` does not show the plaintext.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct KmsPlaintext {
    /// The plaintext; read it with `expose_secret()`.
    pub plaintext: SecretSlice<u8>,
    /// The key version used.
    pub key_version: Option<u32>,
}

/// A new data key: encrypt locally with `plaintext` and drop it, store `ciphertext` and decrypt
/// it later. `Debug` does not show the plaintext key.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct KmsDataKey {
    /// The key; read it with `expose_secret()`.
    pub plaintext: SecretSlice<u8>,
    /// The key, encrypted with the KMS key.
    pub ciphertext: Vec<u8>,
    /// The key version used.
    pub key_version: Option<u32>,
}

/// The result of [`Kms::sign`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct KmsSignature {
    /// The signature.
    pub signature: Vec<u8>,
    /// The key version that made it.
    pub key_version: Option<u32>,
}

/// The result of [`Kms::generate_mac`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct KmsMac {
    /// The MAC.
    pub mac: Vec<u8>,
    /// The key version that made it.
    pub key_version: Option<u32>,
}

impl Kms<'_> {
    /// Encrypts `plaintext`.
    pub async fn encrypt(
        &self,
        key: &str,
        plaintext: impl AsRef<[u8]>,
        context: Option<&[u8]>,
    ) -> Result<KmsCiphertext, Error> {
        let request = types::KmsRequest {
            plaintext: Some(secret(plaintext)),
            context: context.map(encode),
            ..Default::default()
        };
        ciphertext(self.call(key, "encrypt", request).await?)
    }

    /// Decrypts a ciphertext the key made.
    pub async fn decrypt(
        &self,
        key: &str,
        ciphertext: impl AsRef<[u8]>,
        context: Option<&[u8]>,
    ) -> Result<KmsPlaintext, Error> {
        let request = types::KmsRequest {
            ciphertext: Some(secret(ciphertext)),
            context: context.map(encode),
            ..Default::default()
        };
        let answer = self.call(key, "decrypt", request).await?;
        Ok(KmsPlaintext {
            plaintext: secret_bytes(answer.plaintext)?,
            key_version: answer.key_version.map(Into::into),
        })
    }

    /// Encrypts a ciphertext again with the key's newest version, without showing the plaintext to
    /// the agent. `new_context` replaces the encryption context; `None` keeps it.
    pub async fn re_encrypt(
        &self,
        key: &str,
        old: impl AsRef<[u8]>,
        context: Option<&[u8]>,
        new_context: Option<&[u8]>,
    ) -> Result<KmsCiphertext, Error> {
        let request = types::KmsRequest {
            ciphertext: Some(secret(old)),
            context: context.map(encode),
            new_context: new_context.map(encode),
            ..Default::default()
        };
        ciphertext(self.call(key, "re_encrypt", request).await?)
    }

    /// Makes a new data key.
    pub async fn generate_data_key(
        &self,
        key: &str,
        context: Option<&[u8]>,
    ) -> Result<KmsDataKey, Error> {
        let request = types::KmsRequest {
            context: context.map(encode),
            ..Default::default()
        };
        let answer = self.call(key, "generate_data_key", request).await?;
        Ok(KmsDataKey {
            plaintext: secret_bytes(answer.plaintext)?,
            ciphertext: bytes(answer.ciphertext.as_ref().map(Sensitive::expose_secret))?,
            key_version: answer.key_version.map(Into::into),
        })
    }

    /// Signs a message.
    pub async fn sign(&self, key: &str, message: impl AsRef<[u8]>) -> Result<KmsSignature, Error> {
        let request = types::KmsRequest {
            message: Some(encode(message)),
            ..Default::default()
        };
        let answer = self.call(key, "sign", request).await?;
        Ok(KmsSignature {
            signature: bytes(answer.signature.as_deref())?,
            key_version: answer.key_version.map(Into::into),
        })
    }

    /// Whether `signature` is the key's signature of `message`. One that is not is `Ok(false)`.
    pub async fn verify(
        &self,
        key: &str,
        message: impl AsRef<[u8]>,
        signature: impl AsRef<[u8]>,
    ) -> Result<bool, Error> {
        let request = types::KmsRequest {
            message: Some(encode(message)),
            signature: Some(encode(signature)),
            ..Default::default()
        };
        self.call(key, "verify", request)
            .await?
            .valid
            .ok_or_else(unexpected)
    }

    /// Makes a MAC of a message.
    pub async fn generate_mac(
        &self,
        key: &str,
        message: impl AsRef<[u8]>,
    ) -> Result<KmsMac, Error> {
        let request = types::KmsRequest {
            message: Some(encode(message)),
            ..Default::default()
        };
        let answer = self.call(key, "generate_mac", request).await?;
        Ok(KmsMac {
            mac: bytes(answer.mac.as_deref())?,
            key_version: answer.key_version.map(Into::into),
        })
    }

    /// Whether `mac` is the key's MAC of `message`. One that is not is `Ok(false)`.
    pub async fn verify_mac(
        &self,
        key: &str,
        message: impl AsRef<[u8]>,
        mac: impl AsRef<[u8]>,
    ) -> Result<bool, Error> {
        let request = types::KmsRequest {
            message: Some(encode(message)),
            mac: Some(encode(mac)),
            ..Default::default()
        };
        self.call(key, "verify_mac", request)
            .await?
            .valid
            .ok_or_else(unexpected)
    }

    async fn call(
        &self,
        key: &str,
        operation: &str,
        request: types::KmsRequest,
    ) -> Result<types::KmsResult, Error> {
        if key.is_empty() {
            return Err(Error::InvalidRequest("the KMS key id is empty".into()));
        }
        let key = progenitor_client::encode_path(key);
        let path = format!("/v1/kms/keys/{key}/{operation}");
        self.agent
            .gateway(reqwest::Method::POST, &path, Some(&request))
            .await
    }
}

fn encode(data: impl AsRef<[u8]>) -> String {
    BASE64.encode(data)
}

fn secret(data: impl AsRef<[u8]>) -> Sensitive {
    Sensitive::new(encode(data))
}

/// Never quotes the answer, which may hold a plaintext.
fn unexpected() -> Error {
    Error::InvalidResponse("unexpected KMS answer".into())
}

fn bytes(field: Option<&str>) -> Result<Vec<u8>, Error> {
    let text = field.ok_or_else(unexpected)?;
    BASE64.decode(text).map_err(|_| unexpected())
}

fn secret_bytes(field: Option<Sensitive>) -> Result<SecretSlice<u8>, Error> {
    bytes(field.as_ref().map(Sensitive::expose_secret)).map(SecretSlice::from)
}

fn ciphertext(answer: types::KmsResult) -> Result<KmsCiphertext, Error> {
    Ok(KmsCiphertext {
        ciphertext: bytes(answer.ciphertext.as_ref().map(Sensitive::expose_secret))?,
        key_version: answer.key_version.map(Into::into),
        source_key_version: answer.source_key_version.map(Into::into),
    })
}
