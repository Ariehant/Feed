//! How the service is doing as a whole.

use std::{collections::BTreeMap, sync::Arc};

use axum::{Json, extract::State};
use feed_web::error::ApiError;
use serde::Serialize;
use sqlx::FromRow;

use crate::{Console, access::Operator, feeds};

/// Of today, which starts at midnight UTC.
#[derive(FromRow, Serialize)]
struct Numbers {
    tenants: i64,
    tenants_new: i64,
    /// A payment is overdue.
    tenants_unpaid: i64,
    people: i64,
    /// Deliveries: an item that two tenants get counts twice.
    items_today: i64,
    items_left_out_today: i64,
    model_calls_today: i64,
    /// Waiting for the model.
    waiting: i64,
    parked: i64,
}

#[derive(Serialize)]
pub struct Overview {
    #[serde(flatten)]
    numbers: Numbers,
    plans: BTreeMap<String, i64>,
    feeds: BTreeMap<String, i64>,
}

pub async fn overview(
    State(console): State<Arc<Console>>,
    _: Operator,
) -> Result<Json<Overview>, ApiError> {
    let numbers = sqlx::query_as(
        "SELECT t.*, u.*, m.*,
                (SELECT count(*) FROM app.users) AS people,
                (SELECT count(*) FROM app.classification_jobs) AS waiting,
                (SELECT count(*) FROM app.failed_classification) AS parked
         FROM (SELECT count(*) AS tenants,
                      count(*) FILTER (WHERE created_at > now() - interval '7 days') AS tenants_new,
                      count(*) FILTER (WHERE status <> 'active') AS tenants_unpaid
               FROM app.tenants WHERE deleted_at IS NULL) t,
              (SELECT coalesce(sum(items), 0) AS items_today,
                      coalesce(sum(left_out), 0) AS items_left_out_today
               FROM app.item_usage WHERE day = app.today()) u,
              (SELECT coalesce(sum(calls), 0) AS model_calls_today
               FROM app.model_usage WHERE day = app.today()) m",
    )
    .fetch_one(&console.pool)
    .await?;
    let plans: Vec<(String, i64)> = sqlx::query_as(
        "SELECT plan, count(*) FROM app.tenants WHERE deleted_at IS NULL GROUP BY plan",
    )
    .fetch_all(&console.pool)
    .await?;
    Ok(Json(Overview {
        numbers,
        plans: plans.into_iter().collect(),
        feeds: feeds::count(&console.pool).await?,
    }))
}
