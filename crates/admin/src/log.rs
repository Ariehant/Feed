//! The audit log of everybody.

use std::sync::Arc;

use axum::{
    Json,
    extract::{Query, State},
    http::StatusCode,
};
use feed_web::error::ApiError;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::FromRow;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{
    Console,
    access::{Operator, record},
    commands,
    jobs::Progress,
};

const PAGE: i64 = 100;

#[derive(Deserialize)]
pub struct Wanted {
    /// The nil UUID for the operator's own. Everybody's if missing.
    tenant: Option<Uuid>,
    /// An action, or how it begins.
    #[serde(default)]
    action: String,
    /// Continue with what is older than this entry.
    before_tenant: Option<Uuid>,
    before_seq: Option<i64>,
}

#[derive(FromRow, Serialize)]
pub struct Entry {
    tenant_id: Uuid,
    seq: i64,
    #[serde(with = "time::serde::rfc3339")]
    at: OffsetDateTime,
    /// `user`, `operator` or `system`.
    by: String,
    email: Option<String>,
    ip: Option<String>,
    action: String,
    details: Value,
    hash: String,
}

/// Newest first.
pub async fn list(
    State(console): State<Arc<Console>>,
    Operator(session): Operator,
    Query(wanted): Query<Wanted>,
) -> Result<Json<Vec<Entry>>, ApiError> {
    // Once for each log, not for each page of it. And not for the operator's own,
    // or looking at it would change it.
    if wanted.tenant != Some(Uuid::nil()) && wanted.before_seq.is_none() {
        let details = json!({ "tenant": wanted.tenant });
        record(&console, &session, "log.viewed", details).await?;
    }
    let found = sqlx::query_as(
        "SELECT tenant_id, seq, at, actor_kind AS by, actor_email AS email, host(ip) AS ip,
                action, details, encode(hash, 'hex') AS hash
         FROM app.audit_log
         WHERE ($1::uuid IS NULL OR tenant_id = $1) AND starts_with(action, $2)
           AND ($4::bigint IS NULL OR (at, tenant_id, seq) < (
               SELECT l.at, l.tenant_id, l.seq FROM app.audit_log l WHERE l.tenant_id = $3 AND l.seq = $4))
         ORDER BY at DESC, tenant_id DESC, seq DESC LIMIT $5",
    )
    .bind(wanted.tenant)
    .bind(wanted.action.trim())
    .bind(wanted.before_tenant)
    .bind(wanted.before_seq)
    .bind(PAGE)
    .fetch_all(&console.pool)
    .await?;
    Ok(Json(found))
}

/// Starts to check every chain.
pub async fn check(
    State(console): State<Arc<Console>>,
    _: Operator,
) -> Result<StatusCode, ApiError> {
    let pool = console.pool.clone();
    console
        .jobs
        .check
        .start("checking the audit log", async move {
            let (entries, breaks) = commands::check_audit(&pool).await?;
            Ok::<_, sqlx::Error>(json!({ "entries": entries, "breaks": breaks }))
        })
}

pub async fn checked(State(console): State<Arc<Console>>, _: Operator) -> Json<Progress> {
    Json(console.jobs.check.progress())
}
