//! Double-submit CSRF protection for every request that can change something.
//!
//! The cookie is `HttpOnly` like all others; scripts get the same value from
//! `GET /api/auth/csrf`, which other origins cannot read.

use axum::{
    extract::Request,
    http::{HeaderValue, Method},
    middleware::Next,
    response::{IntoResponse, Response},
};
use axum_extra::extract::CookieJar;
use subtle::ConstantTimeEq;

use crate::{billing::EVENTS, cookies, error::ApiError, feeds::HOOKS};

pub const HEADER: &str = "x-csrf-token";

pub async fn protect(jar: CookieJar, request: Request, next: Next) -> Response {
    let safe = matches!(
        *request.method(),
        Method::GET | Method::HEAD | Method::OPTIONS
    ) || request.uri().path().starts_with(HOOKS)
        || request.uri().path() == EVENTS;
    let header = request.headers().get(HEADER).map(HeaderValue::as_bytes);
    if safe || matches(jar.get(cookies::CSRF).map(|c| c.value().as_bytes()), header) {
        next.run(request).await
    } else {
        ApiError::Csrf.into_response()
    }
}

fn matches(cookie: Option<&[u8]>, header: Option<&[u8]>) -> bool {
    match (cookie, header) {
        (Some(cookie), Some(header)) if !cookie.is_empty() => cookie.ct_eq(header).into(),
        _ => false,
    }
}
