//! Accounts, sessions and second factors, independent of HTTP.

mod account;
mod mfa;
pub mod oauth;
pub mod password;
mod session;
mod team;
mod throttle;
pub mod totp;

use std::{net::IpAddr, sync::Arc};

use feed_crypto::KeyRing;
use feed_db::{audit::Actor, keystore::KeyError};
use feed_mail::MailError;
use password::{BreachList, Hasher};
use sqlx::PgPool;
use url::Url;
use uuid::Uuid;

pub use mfa::TotpSetup;
pub use session::{Role, Session, SessionInfo, SignedIn};
pub use team::{Invitation, Member, Team};
pub use throttle::ip_subject;

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("invalid input: {0}")]
    Invalid(&'static str),
    /// Wrong email or password. Never says which.
    #[error("invalid credentials")]
    Credentials,
    /// An emailed link or a session is unknown, used or expired.
    #[error("invalid or expired token")]
    Token,
    #[error("invalid code")]
    Code,
    #[error("not possible in the current state")]
    Conflict,
    #[error("the plan has no seat left")]
    Seats,
    #[error("not allowed")]
    Forbidden,
    #[error("too many attempts; retry in {0} seconds")]
    Throttled(u64),
    #[error("sign-in with the provider failed: {0}")]
    Provider(String),
    #[error("internal error: {0}")]
    Internal(Box<dyn std::error::Error + Send + Sync>),
}

macro_rules! internal {
    ($($source:ty),+) => {$(
        impl From<$source> for AuthError {
            fn from(error: $source) -> Self {
                Self::Internal(error.into())
            }
        }
    )+};
}
internal!(sqlx::Error, KeyError, MailError, tokio::task::JoinError);

/// Who is making a request.
#[derive(Clone, Debug)]
pub struct Client {
    pub ip: IpAddr,
    pub user_agent: String,
}

impl Client {
    /// For the audit log.
    #[must_use]
    pub fn acting_as(&self, user: Uuid) -> Actor {
        Actor {
            user: Some(user),
            ip: Some(self.ip),
        }
    }
}

/// The authentication service.
pub struct Auth {
    pool: PgPool,
    ring: Arc<KeyRing>,
    hasher: Hasher,
    breaches: BreachList,
    http: reqwest::Client,
    public_url: Url,
}

impl Auth {
    /// `public_url` is the origin that emailed links and OAuth callbacks use.
    ///
    /// # Errors
    /// If the password hasher cannot be initialised.
    pub fn new(
        pool: PgPool,
        ring: Arc<KeyRing>,
        http: reqwest::Client,
        breaches: BreachList,
        public_url: Url,
    ) -> Result<Self, AuthError> {
        Ok(Self {
            pool,
            ring,
            hasher: Hasher::new()?,
            breaches,
            http,
            public_url,
        })
    }

    /// The token goes in the fragment, which browsers send neither to the server
    /// nor in `Referer`, so it stays out of logs.
    fn link(&self, path: &str, token: &str) -> String {
        let mut url = self.public_url.clone();
        url.set_path(path);
        url.set_fragment(Some(&format!("token={token}")));
        url.into()
    }
}

/// Canonical form of an address: trimmed and lower case. Rejects what is clearly
/// not deliverable; the verification email settles the rest.
fn normalise_email(input: &str) -> Result<String, AuthError> {
    let email = input.trim().to_ascii_lowercase();
    let valid = email.len() <= 254
        && email
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b"<>()[],;:\\\"".contains(&b))
        && email.split_once('@').is_some_and(|(local, domain)| {
            (1..=64).contains(&local.len())
                && domain.contains('.')
                && domain.split('.').all(|label| {
                    !label.is_empty()
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
        });
    if valid {
        Ok(email)
    } else {
        Err(AuthError::Invalid("email"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emails_are_normalised_and_checked() {
        assert_eq!(
            normalise_email(" A.b+c@Example.COM ").unwrap(),
            "a.b+c@example.com"
        );
        for bad in [
            "",
            "a",
            "a@",
            "@b.c",
            "a@b",
            "a@b..c",
            "a@b@c.d",
            "a b@c.d",
            "a@b.c\r\nBcc: x@y.z",
            "a,b@c.d",
            "<a@b.c>",
        ] {
            assert!(normalise_email(bad).is_err(), "{bad:?}");
        }
    }
}
