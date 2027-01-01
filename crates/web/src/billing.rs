//! `/api/plan`: what the plan includes and how much of it is used.
//! `/api/prices` and `/api/billing`: ordering, and managing the subscription.
//! `/api/stripe/events`: where Stripe says that something changed.

use std::sync::Arc;

use axum::{
    Json, Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    routing::{get, post},
};
use feed_billing::{Offer, Shop};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use time::OffsetDateTime;
use tower_http::set_header::SetResponseHeaderLayer;

use crate::{
    AppState,
    error::ApiError,
    extract::{Account, Owner},
    feeds::begin,
};

/// Stripe has no cookies; its signature takes the place of the CSRF token.
pub const EVENTS: &str = "/api/stripe/events";

type AppStateRef = State<Arc<AppState>>;

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/api/plan", get(plan))
        .route("/api/prices", get(prices))
        .route("/api/billing/checkout", post(checkout))
        .route("/api/billing/portal", post(portal))
        .route(EVENTS, post(event))
        .layer(SetResponseHeaderLayer::overriding(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        ))
        .with_state(state)
}

/// What a plan includes. `assets/site/pricing.html` says the same in words.
#[derive(FromRow, Serialize)]
struct Limits {
    sources: i32,
    items_per_day: i32,
    retention_days: i32,
    seats: i32,
    own_model: bool,
    push: Vec<String>,
}

/// Of today, which starts at midnight UTC.
#[derive(FromRow, Serialize)]
struct Usage {
    sources: i64,
    /// Sources that do not run, because the plan has no room for them.
    sources_suspended: i64,
    items_today: i64,
    /// Items that did not arrive because the limit was reached.
    items_left_out_today: i64,
    model_calls_today: i32,
    seats: i64,
}

#[derive(FromRow, Serialize)]
struct Payment {
    /// There is, or was, a subscription, and with it invoices.
    known: bool,
    /// There is a subscription, to be managed in the portal.
    subscribed: bool,
    #[serde(with = "time::serde::rfc3339::option")]
    renews_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    ends_at: Option<OffsetDateTime>,
    /// When the next step follows if nothing is paid: read-only, then paused.
    #[serde(with = "time::serde::rfc3339::option")]
    read_only_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    paused_at: Option<OffsetDateTime>,
}

#[derive(FromRow, Serialize)]
struct Tenant {
    name: String,
    /// Given by the operator, whatever is paid.
    fixed: bool,
    /// `active`, `grace`, `read_only` or `paused`.
    status: String,
    /// Nothing is deleted for its age until then, because the plan changed.
    #[serde(with = "time::serde::rfc3339::option")]
    items_kept_until: Option<OffsetDateTime>,
}

#[derive(Serialize)]
struct Plan {
    #[serde(flatten)]
    tenant: Tenant,
    limits: Limits,
    usage: Usage,
    payment: Payment,
}

#[derive(Deserialize)]
struct Order {
    price: String,
}

#[derive(Serialize)]
struct Elsewhere {
    /// A page of Stripe's to continue on.
    url: String,
}

fn shop(state: &AppState) -> Result<&Shop, ApiError> {
    state.shop.as_ref().ok_or(ApiError::NotForSale)
}

async fn plan(
    State(state): AppStateRef,
    Account(session): Account,
) -> Result<Json<Plan>, ApiError> {
    let mut tx = begin(&state, session.tenant_id).await?;
    let tenant = sqlx::query_as(
        "SELECT plan AS name, plan_fixed AS fixed, status,
                CASE WHEN items_kept_until > now() THEN items_kept_until END AS items_kept_until
         FROM app.tenants",
    )
    .fetch_one(&mut *tx)
    .await?;
    let limits = sqlx::query_as(
        "SELECT p.sources, p.items_per_day, p.retention_days, p.seats, p.own_model, p.push
         FROM app.tenants t JOIN app.plans p ON p.name = t.plan",
    )
    .fetch_one(&mut *tx)
    .await?;
    let usage = sqlx::query_as(
        "SELECT (SELECT count(*) FROM app.subscriptions) AS sources,
                (SELECT count(*) FROM app.subscriptions WHERE suspended) AS sources_suspended,
                (SELECT coalesce(sum(items), 0) FROM app.item_usage WHERE day = app.today()) AS items_today,
                (SELECT coalesce(sum(left_out), 0) FROM app.item_usage WHERE day = app.today())
                  AS items_left_out_today,
                coalesce((SELECT calls FROM app.model_usage WHERE day = app.today()), 0) AS model_calls_today,
                (SELECT count(*) FROM app.users)
                  + (SELECT count(*) FROM app.invitations WHERE expires_at > now()) AS seats",
    )
    .fetch_one(&mut *tx)
    .await?;
    // One row, whether there is anything to say about billing or not.
    let payment = sqlx::query_as(
        "SELECT t.stripe_customer_id IS NOT NULL AS known, b.subscription_id IS NOT NULL AS subscribed, b.renews_at, b.ends_at,
                b.unpaid_since + interval '7 days' AS read_only_at,
                b.unpaid_since + interval '14 days' AS paused_at
         FROM app.tenants t LEFT JOIN app.billing b ON b.tenant_id = t.id",
    )
    .fetch_one(&mut *tx)
    .await?;
    Ok(Json(Plan {
        tenant,
        limits,
        usage,
        payment,
    }))
}

/// Public. Empty if nothing can be ordered.
async fn prices(State(state): AppStateRef) -> Result<Json<Vec<Offer>>, ApiError> {
    match &state.shop {
        Some(shop) => Ok(Json(shop.offers().await?)),
        None => Ok(Json(Vec::new())),
    }
}

async fn checkout(
    State(state): AppStateRef,
    Owner(session): Owner,
    Json(order): Json<Order>,
) -> Result<Json<Elsewhere>, ApiError> {
    let shop = shop(&state)?;
    state.auth.count_order(&session).await?;
    let mut tx = begin(&state, session.tenant_id).await?;
    let fixed: bool = sqlx::query_scalar("SELECT plan_fixed FROM app.tenants")
        .fetch_one(&mut *tx)
        .await?;
    drop(tx);
    if fixed {
        // They would pay for nothing.
        return Err(ApiError::Other(StatusCode::CONFLICT, "plan_fixed"));
    }
    let url = shop
        .checkout(&state.pool, session.tenant_id, &session.email, &order.price)
        .await?;
    Ok(Json(Elsewhere { url }))
}

async fn portal(
    State(state): AppStateRef,
    Owner(session): Owner,
) -> Result<Json<Elsewhere>, ApiError> {
    let shop = shop(&state)?;
    state.auth.count_order(&session).await?;
    let url = shop.portal(&state.pool, session.tenant_id).await?;
    Ok(Json(Elsewhere { url }))
}

async fn event(
    State(state): AppStateRef,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    let signature = headers
        .get("stripe-signature")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    if shop(&state)?.accept(&state.pool, signature, &body).await? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::Signature)
    }
}
