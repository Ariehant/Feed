//! The master key, and which tenant keys it wraps.

use std::sync::Arc;

use axum::{Json, extract::State, http::StatusCode};
use feed_db::keystore::KeyError;
use feed_web::error::ApiError;
use serde::Serialize;
use serde_json::json;
use sqlx::FromRow;
use time::OffsetDateTime;

use crate::{Console, access::Operator, commands, jobs::Progress};

#[derive(FromRow, Serialize)]
struct Wrapping {
    kek: String,
    /// Tenant keys under it.
    keys: i64,
    #[serde(with = "time::serde::rfc3339")]
    oldest: OffsetDateTime,
}

#[derive(Serialize)]
pub struct Keys {
    /// The first in `secrets/kek`. New keys get wrapped with it.
    active: String,
    wrappings: Vec<Wrapping>,
    rewrap: Progress,
}

pub async fn keys(
    State(console): State<Arc<Console>>,
    _: Operator,
) -> Result<Json<Keys>, ApiError> {
    let wrappings = sqlx::query_as(
        "SELECT kek_id AS kek, count(*) AS keys, min(created_at) AS oldest
         FROM keystore.tenant_keys GROUP BY kek_id ORDER BY kek_id",
    )
    .fetch_all(&console.pool)
    .await?;
    Ok(Json(Keys {
        active: console.ring.active_id().to_owned(),
        wrappings,
        rewrap: console.jobs.rewrap.progress(),
    }))
}

/// Starts to re-wrap all keys with the active one.
pub async fn rewrap(
    State(console): State<Arc<Console>>,
    Operator(session): Operator,
) -> Result<StatusCode, ApiError> {
    let (pool, ring, by) = (console.pool.clone(), console.ring.clone(), session.actor());
    console
        .jobs
        .rewrap
        .start("re-wrapping tenant keys", async move {
            let count = commands::rewrap(&pool, &ring, by).await?;
            Ok::<_, KeyError>(json!({ "count": count }))
        })
}
