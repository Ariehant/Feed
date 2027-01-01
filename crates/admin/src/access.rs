//! Who gets in: from an allowed address, signed in as a superadmin with a second
//! factor, and with a code from it given within the last hour.

use std::{net::IpAddr, num::NonZeroU32, str::FromStr, sync::Arc};

use axum::{
    Json, RequestPartsExt,
    extract::{FromRequestParts, Request, State},
    http::{StatusCode, request::Parts},
    middleware::Next,
    response::{IntoResponse, Response},
};
use axum_extra::extract::CookieJar;
use feed_auth::{AuthError, Role, Session, ip_subject};
use feed_db::{TenantTx, audit};
use feed_web::{cookies, error::ApiError, extract::ClientInfo};
use governor::{
    Quota, RateLimiter,
    clock::{Clock, DefaultClock},
    state::keyed::HashMapStateStore,
};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::Console;

/// For one address. A page takes a few requests.
const PER_MINUTE: NonZeroU32 = NonZeroU32::new(120).unwrap();
/// Of addresses to remember, before those that were idle are forgotten.
const ADDRESSES: usize = 1000;

/// Networks that may see the console. Written as addresses and networks with
/// commas between them. Without any, nobody may.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Allowed(Vec<IpNet>);

impl FromStr for Allowed {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let network = |part: &str| {
            part.parse::<IpNet>()
                .or_else(|_| part.parse::<IpAddr>().map(IpNet::from))
                .map_err(|_| format!("{part:?} is neither an address nor a network"))
        };
        let parts = text.split(',').map(str::trim);
        let networks: Result<_, _> = parts.filter(|part| !part.is_empty()).map(network).collect();
        networks.map(Self)
    }
}

impl Allowed {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn contains(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.0.iter().any(|network| network.contains(&ip))
    }
}

/// Requests of each address, apart from the limits of the public API.
pub struct Limiter(RateLimiter<String, HashMapStateStore<String>, DefaultClock>);

impl Default for Limiter {
    fn default() -> Self {
        Self(RateLimiter::hashmap(Quota::per_minute(PER_MINUTE)))
    }
}

impl Limiter {
    /// Counts a request, or says for how many seconds there may be no more.
    fn count(&self, ip: IpAddr) -> Result<(), u64> {
        if self.0.len() > ADDRESSES {
            self.0.retain_recent();
        }
        self.0.check_key(&ip_subject(ip)).map_err(|early| {
            let wait = early.wait_time_from(DefaultClock::default().now());
            wait.as_secs() + 1
        })
    }
}

/// Comes before everything else. From elsewhere, there is nothing here.
pub async fn gate(
    State(console): State<Arc<Console>>,
    ClientInfo(client): ClientInfo,
    request: Request,
    next: Next,
) -> Response {
    if !console.allowed.contains(client.ip) {
        // So that whoever runs this can see which address to allow.
        tracing::info!(ip = %client.ip, "refused an address that is not in FEED_ADMIN_ALLOW");
        return feed_web::missing(request).await;
    }
    match console.limiter.count(client.ip) {
        Ok(()) => next.run(request).await,
        Err(wait) => ApiError::Auth(AuthError::Throttled(wait)).into_response(),
    }
}

/// A superadmin who signed in with a second factor.
pub struct Superadmin(pub Session);

impl FromRequestParts<Arc<Console>> for Superadmin {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        console: &Arc<Console>,
    ) -> Result<Self, ApiError> {
        let jar = CookieJar::from_headers(&parts.headers);
        let cookie = jar.get(cookies::SESSION).ok_or(ApiError::NotSignedIn)?;
        let session = console.auth.authenticate(cookie.value()).await?;
        let mut session = session.ok_or(ApiError::NotSignedIn)?;
        if session.awaiting_totp {
            return Err(ApiError::NotSignedIn);
        }
        if session.role != Role::Superadmin {
            return Err(ApiError::NotFound);
        }
        if session.must_enrol_totp() {
            return Err(ApiError::TotpRequired);
        }
        let Ok(ClientInfo(client)) = parts.extract().await;
        session.ip = Some(client.ip);
        Ok(Self(session))
    }
}

/// A [`Superadmin`] who gave a code within the last hour. What every endpoint
/// but the ones in this file has to ask for.
pub struct Operator(pub Session);

impl FromRequestParts<Arc<Console>> for Operator {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        console: &Arc<Console>,
    ) -> Result<Self, ApiError> {
        let Superadmin(session) = Superadmin::from_request_parts(parts, console).await?;
        if open_until(console, session.id).await?.is_none() {
            return Err(ApiError::Other(StatusCode::FORBIDDEN, "locked"));
        }
        Ok(Self(session))
    }
}

async fn open_until(
    console: &Console,
    session: Uuid,
) -> Result<Option<OffsetDateTime>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT expires_at FROM app.admin_access WHERE session_id = $1 AND expires_at > now()",
    )
    .bind(session)
    .fetch_optional(&console.pool)
    .await
}

#[derive(Serialize)]
pub struct Access {
    email: String,
    /// Missing while a code is needed.
    #[serde(with = "time::serde::rfc3339::option")]
    open_until: Option<OffsetDateTime>,
}

pub async fn state(
    State(console): State<Arc<Console>>,
    Superadmin(session): Superadmin,
) -> Result<Json<Access>, ApiError> {
    Ok(Json(Access {
        open_until: open_until(&console, session.id).await?,
        email: session.email,
    }))
}

#[derive(Deserialize)]
pub struct Code {
    code: String,
}

/// Opens the console for an hour, for this session.
pub async fn open(
    State(console): State<Arc<Console>>,
    Superadmin(session): Superadmin,
    Json(body): Json<Code>,
) -> Result<StatusCode, ApiError> {
    let mut tx = match console.auth.confirm_totp(&session, &body.code).await {
        Ok(tx) => tx,
        Err(AuthError::Code) => {
            record(&console, &session, "console.code_rejected").await?;
            return Err(AuthError::Code.into());
        }
        Err(error) => return Err(error.into()),
    };
    sqlx::query(
        "INSERT INTO app.admin_access (session_id, tenant_id, expires_at)
         VALUES ($1, $2, now() + interval '1 hour')
         ON CONFLICT (session_id) DO UPDATE SET expires_at = EXCLUDED.expires_at",
    )
    .bind(session.id)
    .bind(session.tenant_id)
    .execute(&mut *tx)
    .await?;
    audit::record_for_operator(&mut tx, "console.opened", session.actor(), json!({})).await?;
    tx.commit().await?;
    console.auth.second_factor_accepted(&session).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn close(
    State(console): State<Arc<Console>>,
    Superadmin(session): Superadmin,
) -> Result<StatusCode, ApiError> {
    sqlx::query("DELETE FROM app.admin_access WHERE session_id = $1")
        .bind(session.id)
        .execute(&console.pool)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn record(
    console: &Console,
    session: &Session,
    action: &'static str,
) -> Result<(), sqlx::Error> {
    let mut tx = TenantTx::begin(&console.pool, Uuid::nil()).await?;
    audit::record_for_operator(&mut tx, action, session.actor(), json!({})).await?;
    tx.commit().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_listed_networks_are_allowed() {
        let allowed: Allowed = " 192.0.2.7, 10.0.0.0/8,2001:db8::/32, ".parse().unwrap();
        for (ip, expected) in [
            ("192.0.2.7", true),
            ("192.0.2.8", false),
            ("10.200.3.4", true),
            ("::ffff:10.1.1.1", true),
            ("2001:db8:1::1", true),
            ("2001:db9::1", false),
            ("::1", false),
        ] {
            assert_eq!(allowed.contains(ip.parse().unwrap()), expected, "{ip}");
        }
        for nothing in ["", " , "] {
            assert!(nothing.parse::<Allowed>().unwrap().is_empty());
        }
        for wrong in ["example.com", "10.0.0.0/33", "192.0.2.1;192.0.2.2"] {
            assert!(wrong.parse::<Allowed>().is_err(), "{wrong}");
        }
    }

    #[test]
    fn each_address_has_its_own_limit() {
        let limiter = Limiter::default();
        let (a, b) = ("192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap());
        for _ in 0..PER_MINUTE.get() {
            limiter.count(a).unwrap();
        }
        assert!(limiter.count(a).is_err());
        limiter.count(b).unwrap();
    }
}
