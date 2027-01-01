//! Every cookie but the one of the console is `HttpOnly`, `Secure`, `SameSite=Lax` and `__Host-` prefixed, which
//! makes browsers reject it if it was set over HTTP or by a sibling domain.

use axum_extra::extract::cookie::{Cookie, SameSite};

pub const SESSION: &str = "__Host-session";
pub const CSRF: &str = "__Host-csrf";
pub const OAUTH: &str = "__Host-oauth";
/// Says that the console was opened here. Its path keeps it from all other pages,
/// which the prefix of the others does not allow.
pub const CONSOLE: &str = "__Secure-console";
/// Says that this browser was signed in before.
pub const DEVICE: &str = "__Host-device";

#[must_use]
pub fn for_console(value: String) -> Cookie<'static> {
    Cookie::build((CONSOLE, value))
        .path("/admin")
        .http_only(true)
        .secure(true)
        .same_site(SameSite::Strict)
        .build()
}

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

/// A cookie that outlasts the session.
#[must_use]
pub fn lasting(name: &'static str, value: String, age: time::Duration) -> Cookie<'static> {
    let mut cookie = build(name, value);
    cookie.set_max_age(age);
    cookie
}

/// Deletes a cookie. Browsers require the attributes to match the prefix rules
/// here too.
#[must_use]
pub fn expired(name: &'static str) -> Cookie<'static> {
    let mut cookie = build(name, String::new());
    cookie.make_removal();
    cookie
}
