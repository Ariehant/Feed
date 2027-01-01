//! Attempt limits with exponentially growing delays.

use std::net::{IpAddr, Ipv6Addr};

use data_encoding::HEXLOWER;
use feed_crypto::hash_credential;
use sqlx::PgPool;

use crate::AuthError;

/// `free` attempts pass, then each further one is followed by a delay that
/// doubles from 5 seconds to 15 minutes. The delay is capped so that nobody can
/// lock an account's owner out for long. A quiet day resets the count.
#[derive(Clone, Copy)]
pub(crate) struct Limit {
    scope: &'static str,
    free: i32,
}

pub(crate) const LOGIN_EMAIL: Limit = Limit::new("login-email", 5);
pub(crate) const LOGIN_IP: Limit = Limit::new("login-ip", 20);
pub(crate) const SECOND_FACTOR: Limit = Limit::new("second-factor", 5);
/// Signup and password reset both send mail to an address the caller picks.
pub(crate) const MAIL_EMAIL: Limit = Limit::new("mail-email", 3);
pub(crate) const MAIL_IP: Limit = Limit::new("mail-ip", 10);

/// Invitations of one tenant, which could otherwise be withdrawn and repeated.
pub(crate) const INVITE_TENANT: Limit = Limit::new("invite-tenant", 20);
/// Each one is several calls to the payment provider.
pub(crate) const ORDER_TENANT: Limit = Limit::new("order-tenant", 20);
/// Each one reads everything that a tenant has.
pub(crate) const EXPORT_TENANT: Limit = Limit::new("export-tenant", 10);

impl Limit {
    const fn new(scope: &'static str, free: i32) -> Self {
        Self { scope, free }
    }

    fn key(self, subject: &str) -> String {
        let hash = hash_credential(&format!("{}:{subject}", self.scope));
        HEXLOWER.encode(&hash)
    }

    /// Counts an attempt, or refuses it if a delay is running. Counting before
    /// the outcome is known means parallel guesses cannot slip through.
    ///
    /// Not being blocked is written as 1970, not as `now()`: that is when the
    /// statement began, which an attempt that began before it, but had to wait
    /// for it, would find in the future.
    pub(crate) async fn attempt(self, pool: &PgPool, subject: &str) -> Result<(), AuthError> {
        let key = self.key(subject);
        let counted = sqlx::query(
            "INSERT INTO app.throttle AS t (key, attempts, last_attempt, blocked_until)
             VALUES ($1, 1, now(), 'epoch')
             ON CONFLICT (key) DO UPDATE SET
                 attempts = CASE WHEN t.last_attempt < now() - interval '1 day'
                                 THEN 1 ELSE t.attempts + 1 END,
                 last_attempt = now(),
                 blocked_until = CASE
                     WHEN t.last_attempt < now() - interval '1 day' OR t.attempts + 1 < $2
                     THEN 'epoch'
                     ELSE now() + interval '1 second'
                                  * least(900, 5 * 2 ^ least(t.attempts + 1 - $2, 10))
                 END
             WHERE t.blocked_until <= now()",
        )
        .bind(&key)
        .bind(self.free)
        .execute(pool)
        .await?
        .rows_affected();
        if counted == 1 {
            return Ok(());
        }
        let wait: Option<i64> = sqlx::query_scalar(
            "SELECT ceil(extract(epoch FROM blocked_until - now()))::bigint
             FROM app.throttle WHERE key = $1",
        )
        .bind(&key)
        .fetch_optional(pool)
        .await?;
        let wait = wait.and_then(|seconds| u64::try_from(seconds).ok());
        Err(AuthError::Throttled(wait.unwrap_or(1).max(1)))
    }

    /// Forgets earlier attempts, after a success that proves who is asking.
    pub(crate) async fn clear(self, pool: &PgPool, subject: &str) -> Result<(), AuthError> {
        sqlx::query("UPDATE app.throttle SET attempts = 0, blocked_until = 'epoch' WHERE key = $1")
            .bind(self.key(subject))
            .execute(pool)
            .await?;
        Ok(())
    }

    /// Takes back one attempt. For limits shared by many people, where one
    /// success says nothing about the others.
    pub(crate) async fn refund(self, pool: &PgPool, subject: &str) -> Result<(), AuthError> {
        sqlx::query("UPDATE app.throttle SET attempts = greatest(attempts - 1, 0) WHERE key = $1")
            .bind(self.key(subject))
            .execute(pool)
            .await?;
        Ok(())
    }
}

/// One subscriber usually controls a whole IPv6 /64, so that counts as one.
#[must_use]
pub fn ip_subject(ip: IpAddr) -> String {
    match ip.to_canonical() {
        IpAddr::V4(ip) => ip.to_string(),
        IpAddr::V6(ip) => Ipv6Addr::from_bits(ip.to_bits() & !u128::from(u64::MAX)).to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_neighbours_share_a_limit() {
        let subject = |ip: &str| ip_subject(ip.parse().unwrap());
        assert_eq!(subject("2001:db8:1:2::1"), subject("2001:db8:1:2:ffff::9"));
        assert_ne!(subject("2001:db8:1:2::1"), subject("2001:db8:1:3::1"));
        assert_eq!(subject("::ffff:192.0.2.1"), subject("192.0.2.1"));
        assert_ne!(subject("192.0.2.1"), subject("192.0.2.2"));
    }
}
