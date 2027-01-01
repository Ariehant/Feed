//! How many requests one address, or one tenant, may make.
//!
//! Kept in memory, so it costs the database nothing, which is what it protects.
//! What must hold across restarts, such as guesses at a password, is counted in
//! the database instead, see `feed_auth`.

use std::{
    net::IpAddr,
    num::NonZeroU32,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use axum::{
    extract::{Request, State},
    middleware::Next,
    response::{IntoResponse, Response},
};
use feed_auth::{AuthError, ip_subject};
use governor::{
    Quota, RateLimiter,
    clock::{Clock, DefaultClock},
    state::keyed::HashMapStateStore,
};
use uuid::Uuid;

use crate::{AppState, error::ApiError, extract::ClientInfo};

/// Someone who opens one page after the other stays far below this.
const PER_SECOND: NonZeroU32 = NonZeroU32::new(50).unwrap();
const BURST: NonZeroU32 = NonZeroU32::new(500).unwrap();
/// Passwords to hash, right or wrong. Each takes 64 MiB for a while.
const PASSWORDS_PER_MINUTE: NonZeroU32 = NonZeroU32::new(30).unwrap();
/// Changes to sources, policies and the like. Each leaves a record for good.
const CHANGES_PER_MINUTE: NonZeroU32 = NonZeroU32::new(30).unwrap();
const CHANGES_BURST: NonZeroU32 = NonZeroU32::new(200).unwrap();

/// Counts requests by some key.
pub struct Limiter {
    counts: RateLimiter<String, HashMapStateStore<String>, DefaultClock>,
    started: std::time::Instant,
    /// Seconds after `started`.
    swept: AtomicU64,
}

impl Limiter {
    #[must_use]
    pub fn new(quota: Quota) -> Self {
        Self {
            counts: RateLimiter::hashmap(quota),
            started: std::time::Instant::now(),
            swept: AtomicU64::new(0),
        }
    }

    /// Counts a request.
    ///
    /// # Errors
    /// [`AuthError::Throttled`] with the seconds until the next one may be made.
    pub fn count(&self, key: &str) -> Result<(), ApiError> {
        // Once a second at most, or requests from ever new addresses would make
        // each other slow.
        let now = self.started.elapsed().as_secs();
        if self.swept.fetch_max(now, Ordering::Relaxed) < now {
            self.counts.retain_recent();
        }
        self.counts.check_key(&key.to_owned()).map_err(|early| {
            let wait = early.wait_time_from(DefaultClock::default().now());
            AuthError::Throttled(wait.as_secs() + 1).into()
        })
    }

    /// Like [`Self::count`], for an address.
    ///
    /// # Errors
    /// Like [`Self::count`].
    pub fn count_ip(&self, ip: IpAddr) -> Result<(), ApiError> {
        self.count(&ip_subject(ip))
    }
}

/// The limits of the public API.
pub struct Limits {
    addresses: Limiter,
    tenants: Limiter,
    passwords: Limiter,
    changes: Limiter,
}

impl Default for Limits {
    fn default() -> Self {
        let quota = Quota::per_second(PER_SECOND).allow_burst(BURST);
        Self {
            addresses: Limiter::new(quota),
            tenants: Limiter::new(quota),
            passwords: Limiter::new(Quota::per_minute(PASSWORDS_PER_MINUTE)),
            changes: Limiter::new(Quota::per_minute(CHANGES_PER_MINUTE).allow_burst(CHANGES_BURST)),
        }
    }
}

impl Limits {
    pub(crate) fn count_tenant(&self, tenant: Uuid) -> Result<(), ApiError> {
        self.tenants.count(&tenant.to_string())
    }

    pub(crate) fn count_change(&self, tenant: Uuid) -> Result<(), ApiError> {
        self.changes.count(&tenant.to_string())
    }
}

pub(crate) async fn passwords(
    State(state): State<Arc<AppState>>,
    ClientInfo(client): ClientInfo,
    request: Request,
    next: Next,
) -> Response {
    match state.limits.passwords.count_ip(client.ip) {
        Ok(()) => next.run(request).await,
        Err(error) => error.into_response(),
    }
}

pub(crate) async fn by_address(
    State(state): State<Arc<AppState>>,
    ClientInfo(client): ClientInfo,
    request: Request,
    next: Next,
) -> Response {
    match state.limits.addresses.count_ip(client.ip) {
        Ok(()) => next.run(request).await,
        Err(error) => error.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_subject_has_a_burst_and_others_their_own() {
        let limiter = Limiter::new(Quota::per_minute(NonZeroU32::new(3).unwrap()));
        let count = |key: &str| limiter.count(key);
        assert!((0..3).all(|_| count("a").is_ok()));
        let Err(ApiError::Auth(AuthError::Throttled(wait))) = count("a") else {
            panic!("the fourth request was let through");
        };
        assert!((1..=21).contains(&wait), "{wait}");
        assert!(count("b").is_ok());
    }

    #[test]
    fn subjects_that_went_quiet_are_forgotten() {
        let limiter = Limiter::new(Quota::per_second(PER_SECOND));
        for key in 0..1000 {
            assert!(limiter.count(&key.to_string()).is_ok());
        }
        assert_eq!(limiter.counts.len(), 1000);
        std::thread::sleep(std::time::Duration::from_millis(1100));
        assert!(limiter.count("new").is_ok());
        assert_eq!(limiter.counts.len(), 1);
    }
}
