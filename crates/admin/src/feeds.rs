//! All feeds of the pool, how they do, and taking one down.

use std::{collections::BTreeMap, sync::Arc};

use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
};
use feed_db::{TenantTx, audit};
use feed_web::error::ApiError;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{AssertSqlSafe, FromRow, PgPool};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{Console, access::Operator};

const PAGE: i64 = 50;
const MAX_REASON: usize = 500;

#[derive(Deserialize)]
pub struct Wanted {
    /// Part of the address or title, or the id.
    #[serde(default)]
    q: String,
    #[serde(default)]
    state: String,
    /// Continue after the feed with this address.
    after: Option<String>,
}

#[derive(FromRow, Serialize)]
pub struct Feed {
    id: Uuid,
    url: String,
    title: Option<String>,
    adapter: String,
    /// As for its subscribers, or `unused` if nobody has it running.
    state: String,
    subscribers: i64,
    #[serde(with = "time::serde::rfc3339::option")]
    last_success_at: Option<OffsetDateTime>,
    last_error: Option<String>,
    fail_count: i32,
    #[serde(with = "time::serde::rfc3339::option")]
    taken_down_at: Option<OffsetDateTime>,
    takedown_reason: Option<String>,
}

/// With the interval of `app.poll_interval`, but for all feeds at once.
const FEEDS: &str = "
SELECT f.id, f.url, f.title, f.adapter, f.last_success_at, f.last_error, f.fail_count,
       f.taken_down_at, f.takedown_reason, coalesce(s.subscribers, 0) AS subscribers,
       CASE WHEN f.taken_down_at IS NULL AND s.every IS NULL THEN 'unused'
            ELSE app.health_at(f, s.every) END AS state
FROM app.feeds f LEFT JOIN (
    SELECT feed_id, count(*) AS subscribers,
           min(coalesce(poll_override, interval '30 minutes')) FILTER (WHERE enabled AND NOT suspended) AS every
    FROM app.subscriptions GROUP BY feed_id) s ON s.feed_id = f.id
WHERE f.url <> 'sample:'";

/// How many feeds are in which state.
pub async fn count(pool: &PgPool) -> Result<BTreeMap<String, i64>, sqlx::Error> {
    let sql = format!("SELECT state, count(*) FROM ({FEEDS}) f GROUP BY state");
    let found: Vec<(String, i64)> = sqlx::query_as(AssertSqlSafe(sql)).fetch_all(pool).await?;
    Ok(found.into_iter().collect())
}

/// By address.
pub async fn list(
    State(console): State<Arc<Console>>,
    _: Operator,
    Query(wanted): Query<Wanted>,
) -> Result<Json<Vec<Feed>>, ApiError> {
    let sql = format!(
        "SELECT * FROM ({FEEDS}
             AND ($1 = '' OR f.id::text = $1 OR strpos(lower(f.url), $1) > 0
                  OR strpos(lower(f.title), $1) > 0)
             AND ($2::text IS NULL OR f.url > $2)) f
         WHERE $3 IN ('', state) ORDER BY url LIMIT $4"
    );
    let found = sqlx::query_as(AssertSqlSafe(sql))
        .bind(wanted.q.trim().to_lowercase())
        .bind(wanted.after)
        .bind(wanted.state)
        .bind(PAGE)
        .fetch_all(&console.pool)
        .await?;
    Ok(Json(found))
}

#[derive(Deserialize)]
pub struct Reason {
    reason: String,
}

/// Ends a feed for everybody, with all that it brought.
pub async fn take_down(
    State(console): State<Arc<Console>>,
    Operator(session): Operator,
    Path(id): Path<Uuid>,
    Json(Reason { reason }): Json<Reason>,
) -> Result<StatusCode, ApiError> {
    let reason = reason.trim();
    if reason.is_empty() || reason.chars().count() > MAX_REASON {
        return Err(ApiError::Other(StatusCode::UNPROCESSABLE_ENTITY, "reason"));
    }
    let mut tx = TenantTx::begin(&console.pool, Uuid::nil()).await?;
    let done: bool = sqlx::query_scalar("SELECT app.take_down($1, $2)")
        .bind(id)
        .bind(reason)
        .fetch_one(&mut *tx)
        .await?;
    if !done {
        return Err(ApiError::NotFound);
    }
    let details = json!({ "feed": id, "reason": reason });
    audit::record_for_operator(&mut tx, "feed.taken_down", session.actor(), details).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn restore(
    State(console): State<Arc<Console>>,
    Operator(session): Operator,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let mut tx = TenantTx::begin(&console.pool, Uuid::nil()).await?;
    let done: bool = sqlx::query_scalar("SELECT app.restore_feed($1)")
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
    if !done {
        return Err(ApiError::NotFound);
    }
    let details = json!({ "feed": id });
    audit::record_for_operator(&mut tx, "feed.restored", session.actor(), details).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
