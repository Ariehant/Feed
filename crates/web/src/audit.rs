//! `/api/audit`: what happened in a workspace, for whoever owns it.

use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{Query, State},
    http::{HeaderValue, header},
    routing::get,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::FromRow;
use time::OffsetDateTime;
use tower_http::set_header::SetResponseHeaderLayer;

use crate::{AppState, error::ApiError, extract::Owner, feeds::begin};

const PAGE: i64 = 100;

type AppStateRef = State<Arc<AppState>>;

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/api/audit", get(list))
        .layer(SetResponseHeaderLayer::overriding(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        ))
        .with_state(state)
}

#[derive(Deserialize)]
pub struct Before {
    /// Continue with the entry before this one.
    pub before: Option<i64>,
}

#[derive(FromRow, Serialize)]
struct Entry {
    seq: i64,
    #[serde(with = "time::serde::rfc3339")]
    at: OffsetDateTime,
    /// `user`, `operator` or `system`.
    by: String,
    email: Option<String>,
    ip: Option<String>,
    action: String,
    details: Value,
    /// Covers this entry and the hash before it.
    hash: String,
}

/// Newest first.
async fn list(
    State(state): AppStateRef,
    Owner(session): Owner,
    Query(Before { before }): Query<Before>,
) -> Result<Json<Vec<Entry>>, ApiError> {
    let mut tx = begin(&state, session.tenant_id).await?;
    let entries = sqlx::query_as(
        "SELECT seq, at, actor_kind AS by, actor_email AS email, host(ip) AS ip, action, details,
                encode(hash, 'hex') AS hash
         FROM app.audit_log WHERE $1::bigint IS NULL OR seq < $1 ORDER BY seq DESC LIMIT $2",
    )
    .bind(before)
    .bind(PAGE)
    .fetch_all(&mut *tx)
    .await?;
    Ok(Json(entries))
}
