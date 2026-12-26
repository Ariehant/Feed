//! `/api/plan`: what the plan includes and how much of it is used. Limits on
//! sources, items and retention are enforced from the billing milestone on.

use std::sync::Arc;

use axum::{
    Json, Router,
    extract::State,
    http::{HeaderValue, header},
    routing::get,
};
use serde::Serialize;
use sqlx::FromRow;
use tower_http::set_header::SetResponseHeaderLayer;

use crate::{AppState, error::ApiError, extract::Authenticated, feeds::begin};

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/api/plan", get(plan))
        .layer(SetResponseHeaderLayer::overriding(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        ))
        .with_state(state)
}

/// What a plan includes. `assets/site/pricing.html` says the same in words.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Limits {
    pub sources: i64,
    pub items_per_day: i64,
    pub retention_days: i64,
    pub seats: i64,
    pub own_model: bool,
    pub push: &'static [&'static str],
}

impl Limits {
    pub fn of(plan: &str) -> Self {
        let (sources, items_per_day, retention_days, seats) = match plan {
            "team" => (500, 25_000, 365, 10),
            "pro" => (100, 5_000, 365, 1),
            _ => (3, 50, 30, 1),
        };
        Self {
            sources,
            items_per_day,
            retention_days,
            seats,
            own_model: matches!(plan, "pro" | "team"),
            push: match plan {
                "team" => &["ntfy", "webhook", "email"],
                "pro" => &["ntfy", "webhook"],
                _ => &["ntfy"],
            },
        }
    }
}

/// Of today, which starts at midnight UTC.
#[derive(FromRow, Serialize)]
struct Usage {
    sources: i64,
    items_today: i64,
    model_calls_today: i32,
    seats: i64,
}

#[derive(Serialize)]
struct Plan {
    name: String,
    /// `active`, `grace`, `read_only` or `paused`.
    status: String,
    limits: Limits,
    usage: Usage,
}

async fn plan(
    State(state): State<Arc<AppState>>,
    Authenticated(session): Authenticated,
) -> Result<Json<Plan>, ApiError> {
    let mut tx = begin(&state, session.tenant_id).await?;
    let (name, status): (String, String) = sqlx::query_as("SELECT plan, status FROM app.tenants")
        .fetch_one(&mut *tx)
        .await?;
    let usage = sqlx::query_as(
        "SELECT (SELECT count(*) FROM app.subscriptions) AS sources,
                (SELECT count(*) FROM app.tenant_items
                 WHERE filed IN (true, false)
                   AND delivered_at >= app.today()::timestamp AT TIME ZONE 'UTC') AS items_today,
                coalesce((SELECT calls FROM app.model_usage WHERE day = app.today()), 0) AS model_calls_today,
                (SELECT count(*) FROM app.users)
                  + (SELECT count(*) FROM app.invitations WHERE expires_at > now()) AS seats",
    )
    .fetch_one(&mut *tx)
    .await?;
    Ok(Json(Plan {
        limits: Limits::of(&name),
        name,
        status,
        usage,
    }))
}
