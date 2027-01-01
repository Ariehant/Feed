//! Request extractors.

use std::{
    convert::Infallible,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
};

use axum::{
    extract::{ConnectInfo, FromRequestParts},
    http::{HeaderMap, header, request::Parts},
};
use axum_extra::extract::CookieJar;
use feed_auth::{AuthError, Client, Session};

use crate::{AppState, cookies, error::ApiError};

/// The caller's address and browser.
pub struct ClientInfo(pub Client);

impl<S: Sync> FromRequestParts<S> for ClientInfo {
    type Rejection = Infallible;

    #[expect(clippy::unused_async_trait_impl, reason = "the trait is async")]
    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Infallible> {
        let peer = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map_or(Ipv4Addr::UNSPECIFIED.into(), |info| info.0.ip());
        let user_agent = parts
            .headers
            .get(header::USER_AGENT)
            .map_or_default(|value| String::from_utf8_lossy(value.as_bytes()).into_owned());
        let device = CookieJar::from_headers(&parts.headers)
            .get(cookies::DEVICE)
            .map_or_default(|cookie| cookie.value().to_owned());
        Ok(Self(Client {
            ip: forwarded_ip(&parts.headers).unwrap_or(peer),
            user_agent,
            device,
        }))
    }
}

/// Caddy is the only way in, and it appends the address it saw. Anything before
/// the last entry was supplied by the client and means nothing.
fn forwarded_ip(headers: &HeaderMap) -> Option<IpAddr> {
    let last = headers.get_all("x-forwarded-for").iter().next_back()?;
    last.to_str().ok()?.rsplit(',').next()?.trim().parse().ok()
}

/// Any live session, even one that still awaits its second factor.
pub struct AnySession(pub Session);

impl FromRequestParts<Arc<AppState>> for AnySession {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, ApiError> {
        let jar = CookieJar::from_headers(&parts.headers);
        let cookie = jar.get(cookies::SESSION).ok_or(ApiError::NotSignedIn)?;
        // An open page asks for this by itself. If it counted, a session that was left
        // open somewhere would never end.
        let in_use = parts.uri.path() != "/api/overview";
        let session = state.auth.authenticate(cookie.value(), in_use).await?;
        let mut session = session.ok_or(ApiError::NotSignedIn)?;
        tracing::Span::current().record("tenant", tracing::field::display(session.tenant_id));
        state.limits.count_tenant(session.tenant_id)?;
        let Ok(ClientInfo(client)) = ClientInfo::from_request_parts(parts, state).await;
        session.ip = Some(client.ip);
        Ok(Self(session))
    }
}

/// A completed sign-in, by a user who may still have to enrol a second factor.
pub struct SignedInSession(pub Session);

impl FromRequestParts<Arc<AppState>> for SignedInSession {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, ApiError> {
        let AnySession(session) = AnySession::from_request_parts(parts, state).await?;
        if session.awaiting_totp {
            return Err(ApiError::NotSignedIn);
        }
        Ok(Self(session))
    }
}

/// A user who manages their own account, which does not depend on the plan.
pub struct Account(pub Session);

impl FromRequestParts<Arc<AppState>> for Account {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, ApiError> {
        let SignedInSession(session) = SignedInSession::from_request_parts(parts, state).await?;
        if session.must_enrol_totp() {
            return Err(ApiError::TotpRequired);
        }
        Ok(Self(session))
    }
}

/// A user who decides for the tenant, whatever the plan and its payment. For what
/// must be possible above all when a payment is overdue: to pay, or to leave.
pub struct Owner(pub Session);

impl FromRequestParts<Arc<AppState>> for Owner {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, ApiError> {
        let Account(session) = Account::from_request_parts(parts, state).await?;
        if !session.manages() {
            return Err(AuthError::Forbidden.into());
        }
        Ok(Self(session))
    }
}

/// A user with full access, as far as the plan and its payment go. The default
/// choice for new endpoints: it refuses every change while a payment is overdue.
pub struct Authenticated(pub Session);

impl FromRequestParts<Arc<AppState>> for Authenticated {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, ApiError> {
        let Account(session) = Account::from_request_parts(parts, state).await?;
        if !session.seated {
            return Err(ApiError::Unseated);
        }
        if session.read_only && !parts.method.is_safe() {
            return Err(ApiError::ReadOnly);
        }
        Ok(Self(session))
    }
}

/// An [`Owner`] with full access: for changes to sources, policies and people.
pub struct Manager(pub Session);

impl FromRequestParts<Arc<AppState>> for Manager {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, ApiError> {
        let Authenticated(session) = Authenticated::from_request_parts(parts, state).await?;
        if !session.manages() {
            return Err(AuthError::Forbidden.into());
        }
        if !parts.method.is_safe() {
            state.limits.count_change(session.tenant_id)?;
        }
        Ok(Self(session))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spoofed_forwarding_entries_are_ignored() {
        let ip = |values: &[&str]| {
            let mut headers = HeaderMap::new();
            for value in values {
                headers.append("x-forwarded-for", value.parse().unwrap());
            }
            forwarded_ip(&headers).map(|ip| ip.to_string())
        };
        assert_eq!(ip(&["192.0.2.7"]).as_deref(), Some("192.0.2.7"));
        assert_eq!(ip(&["1.1.1.1, 192.0.2.7"]).as_deref(), Some("192.0.2.7"));
        assert_eq!(ip(&["1.1.1.1", "192.0.2.7"]).as_deref(), Some("192.0.2.7"));
        assert_eq!(ip(&["1.1.1.1, junk"]), None);
        assert_eq!(ip(&[]), None);
    }
}
