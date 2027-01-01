//! Items that the model failed to classify three times.

use std::sync::Arc;

use axum::{Json, extract::State};
use feed_db::{TenantTx, audit};
use feed_web::error::ApiError;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::FromRow;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{Console, access::Operator};

const PAGE: i64 = 100;
/// In one request.
const RETRIES: i64 = 1000;

#[derive(FromRow, Serialize)]
pub struct Parked {
    item_id: Uuid,
    /// Whose own model failed. The nil UUID stands for the shared one.
    tenant_id: Uuid,
    title: String,
    url: Option<String>,
    attempts: i32,
    error: String,
    #[serde(with = "time::serde::rfc3339")]
    failed_at: OffsetDateTime,
}

/// The newest.
pub async fn list(
    State(console): State<Arc<Console>>,
    _: Operator,
) -> Result<Json<Vec<Parked>>, ApiError> {
    let found = sqlx::query_as(
        "SELECT p.item_id, p.tenant_id, i.title, i.url, p.attempts, p.error, p.failed_at
         FROM app.failed_classification p JOIN app.items i ON i.id = p.item_id
         ORDER BY p.failed_at DESC, p.item_id LIMIT $1",
    )
    .bind(PAGE)
    .fetch_all(&console.pool)
    .await?;
    Ok(Json(found))
}

#[derive(Deserialize)]
pub struct Which {
    item_id: Uuid,
    tenant_id: Uuid,
}

#[derive(Serialize)]
pub struct Retried {
    count: usize,
}

/// Has the model try again: one item, or without a body all of them.
pub async fn retry(
    State(console): State<Arc<Console>>,
    Operator(session): Operator,
    Json(which): Json<Option<Which>>,
) -> Result<Json<Retried>, ApiError> {
    let mut tx = TenantTx::begin(&console.pool, Uuid::nil()).await?;
    let wanted: Vec<(Uuid, Uuid)> = match &which {
        Some(one) => vec![(one.item_id, one.tenant_id)],
        None => {
            sqlx::query_as(
                "SELECT item_id, tenant_id FROM app.failed_classification
                 ORDER BY failed_at DESC, item_id LIMIT $1",
            )
            .bind(RETRIES)
            .fetch_all(&mut *tx)
            .await?
        }
    };
    let (items, tenants): (Vec<_>, Vec<_>) = wanted.into_iter().unzip();
    let done: Vec<bool> = sqlx::query_scalar(
        "SELECT app.retry_parked(w.item, w.tenant)
         FROM (SELECT * FROM unnest($1::uuid[], $2::uuid[]) AS w (item, tenant) ORDER BY item, tenant) w",
    )
    .bind(&items)
    .bind(tenants)
    .fetch_all(&mut *tx)
    .await?;
    let count = done.into_iter().filter(|done| *done).count();
    if count == 0 {
        return match which {
            Some(_) => Err(ApiError::NotFound),
            None => Ok(Json(Retried { count })),
        };
    }
    let item = which.map(|one| one.item_id);
    let details = json!({ "count": count, "item": item });
    let action = "classification.retried";
    audit::record_for_operator(&mut tx, action, session.actor(), details).await?;
    tx.commit().await?;
    Ok(Json(Retried { count }))
}
