//! Every cookie is `HttpOnly`, `Secure`, `SameSite=Lax` and `__Host-` prefixed, which
//! makes browsers reject it if it was set over HTTP or by a sibling domain.

use axum_extra::extract::cookie::{Cookie, SameSite};

pub const SESSION: &str = "__Host-session";
pub const CSRF: &str = "__Host-csrf";
pub const OAUTH: &str = "__Host-oauth";

/// A cookie that lasts until the browser closes. Expiry is enforced server-side.
#[must_use]
pub fn build(name: &'static str, value: String) -> Cookie<'static> {
    Cookie::build((name, value))
        .path("/")
        .http_only(true)
        .secure(true)
        .same_site(SameSite::Lax)
        .build()
}

/// Deletes a cookie. Browsers require the attributes to match the prefix rules
/// here too.
#[must_use]
pub fn expired(name: &'static str) -> Cookie<'static> {
    let mut cookie = build(name, String::new());
    cookie.make_removal();
    cookie
}
