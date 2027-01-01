//! Password policy and hashing.

use std::{sync::Arc, time::Duration};

use argon2::{
    Algorithm, Argon2, Params, Version,
    password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash},
};
use data_encoding::HEXUPPER;
use secrecy::{ExposeSecret, SecretString};
use sha1::{Digest, Sha1};
use tokio::sync::Semaphore;

use crate::AuthError;

const MIN_CHARS: usize = 12;
/// Bounds the work an attacker can request with one password.
const MAX_BYTES: usize = 1024;
/// Each hash needs 64 MiB, so concurrency is what bounds memory use.
const MAX_CONCURRENT: usize = 4;
/// Whoever would have to wait longer than this is told to come back.
const MAX_WAIT: Duration = Duration::from_secs(5);

/// Argon2id with m = 64 MiB, t = 3, p = 4.
#[derive(Clone)]
pub struct Hasher {
    argon2: Argon2<'static>,
    slots: Arc<Semaphore>,
    /// Verified against when an account has no password, so that an unknown
    /// email takes as long to reject as a wrong password.
    decoy: Arc<str>,
}

impl Hasher {
    pub(crate) fn new() -> Result<Self, AuthError> {
        let params = Params::new(64 * 1024, 3, 4, None).map_err(internal)?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let decoy = argon2
            .hash_password(feed_crypto::Token::generate().as_str().as_bytes())
            .map_err(internal)?
            .to_string();
        Ok(Self {
            argon2,
            slots: Arc::new(Semaphore::new(MAX_CONCURRENT)),
            decoy: decoy.into(),
        })
    }

    pub(crate) async fn hash(&self, password: &SecretString) -> Result<String, AuthError> {
        let password = password.clone();
        self.run(move |argon2| {
            argon2
                .hash_password(password.expose_secret().as_bytes())
                .map(|hash| hash.to_string())
                .map_err(internal)
        })
        .await?
    }

    /// With no `hash`, does the same work and returns `false`.
    pub(crate) async fn verify(
        &self,
        password: &SecretString,
        hash: Option<&str>,
    ) -> Result<bool, AuthError> {
        if password.expose_secret().len() > MAX_BYTES {
            return Ok(false);
        }
        let known = hash.is_some();
        let hash = hash.unwrap_or(&self.decoy).to_owned();
        let password = password.clone();
        let matches = self
            .run(move |argon2| {
                let hash = PasswordHash::new(&hash).map_err(internal)?;
                // Compares in constant time, with the parameters in `hash`.
                Ok::<_, AuthError>(
                    argon2
                        .verify_password(password.expose_secret().as_bytes(), &hash)
                        .is_ok(),
                )
            })
            .await??;
        Ok(known && matches)
    }

    async fn run<T: Send + 'static>(
        &self,
        work: impl FnOnce(&Argon2<'static>) -> T + Send + 'static,
    ) -> Result<T, AuthError> {
        let slot = tokio::time::timeout(MAX_WAIT, Arc::clone(&self.slots).acquire_owned())
            .await
            .map_err(|_| AuthError::Busy)?
            .map_err(|error| AuthError::Internal(error.into()))?;
        let argon2 = self.argon2.clone();
        Ok(tokio::task::spawn_blocking(move || {
            // Held until the work is done, even if the request is cancelled.
            let _slot = slot;
            work(&argon2)
        })
        .await?)
    }
}

fn internal(error: impl std::fmt::Display) -> AuthError {
    AuthError::Internal(error.to_string().into())
}

/// Known-breached passwords, looked up through the Pwned Passwords range API.
/// Only the first 5 hex digits of the password's SHA-1 leave this process.
pub struct BreachList {
    base: String,
}

impl BreachList {
    pub const PUBLIC: &str = "https://api.pwnedpasswords.com";

    #[must_use]
    pub fn new(base: &str) -> Self {
        Self {
            base: base.trim_end_matches('/').to_owned(),
        }
    }

    /// If the service is unavailable the password is accepted: an outage there
    /// must not stop signups and password resets here.
    async fn contains(&self, http: &reqwest::Client, password: &SecretString) -> bool {
        let digest = HEXUPPER.encode(&Sha1::digest(password.expose_secret().as_bytes()));
        let (prefix, suffix) = digest.split_at(5);
        let response = http
            .get(format!("{}/range/{prefix}", self.base))
            .header("Add-Padding", "true")
            .timeout(Duration::from_secs(3))
            .send()
            .await
            .and_then(reqwest::Response::error_for_status);
        let body = match response {
            Ok(response) => response.text().await,
            Err(error) => Err(error),
        };
        match body {
            Ok(body) => listed(&body, suffix),
            Err(error) => {
                let error = error.without_url();
                tracing::warn!(%error, "breach list unavailable; password not checked");
                false
            }
        }
    }
}

/// Lines are `SUFFIX:COUNT`. A count of zero marks a padding entry.
fn listed(body: &str, suffix: &str) -> bool {
    body.lines()
        .filter_map(|line| line.trim().split_once(':'))
        .any(|(candidate, count)| candidate == suffix && count != "0")
}

pub(crate) async fn check_policy(
    http: &reqwest::Client,
    breaches: &BreachList,
    password: &SecretString,
) -> Result<(), AuthError> {
    let text = password.expose_secret();
    if text.chars().count() < MIN_CHARS {
        return Err(AuthError::Invalid("password_too_short"));
    }
    if text.len() > MAX_BYTES {
        return Err(AuthError::Invalid("password_too_long"));
    }
    if breaches.contains(http, password).await {
        return Err(AuthError::Invalid("password_breached"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn hashes_use_the_required_parameters_and_verify() {
        let hasher = Hasher::new().unwrap();
        let password = SecretString::from("correct horse battery");
        let hash = hasher.hash(&password).await.unwrap();
        assert!(
            hash.starts_with("$argon2id$v=19$m=65536,t=3,p=4$"),
            "{hash}"
        );
        let wrong = SecretString::from("correct horse batterz");
        let (right, wrong, unknown) = tokio::join!(
            hasher.verify(&password, Some(&hash)),
            hasher.verify(&wrong, Some(&hash)),
            hasher.verify(&password, None),
        );
        assert!(right.unwrap());
        assert!(!wrong.unwrap());
        assert!(!unknown.unwrap());
    }

    #[test]
    fn padding_entries_are_not_breaches() {
        let body = "AAAA:3\r\nBBBB:0\r\n";
        assert!(listed(body, "AAAA"));
        assert!(!listed(body, "BBBB"));
        assert!(!listed(body, "CCCC"));
    }
}
