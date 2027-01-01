//! The operator's console and commands. Connects as `feed_superadmin`, which
//! bypasses row level security: **every query here has to say which tenant it
//! means.** So it is a process of its own, apart from the one that everybody
//! talks to.

mod access;
pub mod commands;
mod feeds;
mod jobs;
mod keys;
mod log;
mod overview;
mod page;
mod parked;
mod tenants;

use std::sync::Arc;

use axum::{
    Router,
    http::{HeaderValue, header},
    middleware,
    routing::{get, post},
};
use feed_auth::Auth;
use feed_billing::Shop;
use feed_crypto::KeyRing;
use sqlx::PgPool;
use tower_http::set_header::SetResponseHeaderLayer;

pub use access::{Allowed, limiter};
use feed_web::limit::Limiter;
pub use jobs::Jobs;

/// What request handlers share.
pub struct Console {
    /// Of `feed_superadmin`, as is the one of `auth`.
    pub pool: PgPool,
    pub auth: Auth,
    pub ring: Arc<KeyRing>,
    /// Missing if no payment provider is set up.
    pub shop: Option<Shop>,
    pub allowed: Allowed,
    pub limiter: Limiter,
    pub jobs: Jobs,
}

/// Everything under `/admin`.
pub fn router(console: Arc<Console>) -> Router {
    let api = Router::new()
        .route("/state", get(access::state))
        .route("/open", post(access::open))
        .route("/close", post(access::close))
        .route("/overview", get(overview::overview))
        .route("/tenants", get(tenants::list))
        .route("/tenants/{id}", get(tenants::detail))
        .route("/tenants/{id}/plan", post(tenants::set_plan))
        .route("/tenants/{id}/rotate-key", post(tenants::rotate_key))
        .route("/tenants/{id}/delete", post(tenants::delete))
        .route("/feeds", get(feeds::list))
        .route("/feeds/{id}/take-down", post(feeds::take_down))
        .route("/feeds/{id}/restore", post(feeds::restore))
        .route("/parked", get(parked::list))
        .route("/parked/retry", post(parked::retry))
        .route("/audit", get(log::list))
        .route("/audit/check", get(log::checked).post(log::check))
        .route("/keys", get(keys::keys))
        .route("/keys/rewrap", post(keys::rewrap))
        .layer(SetResponseHeaderLayer::overriding(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        ));
    Router::new()
        .route("/admin", get(page::page))
        .route("/admin/{page}", get(page::page))
        .route("/admin/admin.js", get(page::script))
        .route("/admin/assets/{name}", get(feed_web::shared))
        .nest("/admin/api", api)
        .fallback(feed_web::missing)
        .layer(middleware::from_fn_with_state(
            console.clone(),
            access::gate,
        ))
        .with_state(console)
}
