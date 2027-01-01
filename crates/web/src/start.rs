//! `/api/packs`, `/api/opml`, `/api/onboarding` and `/api/samples`: what a new
//! tenant starts with.

use std::sync::Arc;

use axum::{
    Json, Router,
    body::Bytes,
    extract::State,
    http::{HeaderValue, StatusCode, header},
    routing::{delete, get, post},
};
use feed_ingest::{
    opml,
    packs::{self, PACKS, Pack},
    subscriptions::{self, Added},
};
use serde::{Deserialize, Serialize};
use tower_http::set_header::SetResponseHeaderLayer;

use crate::{
    AppState,
    error::ApiError,
    extract::Manager,
    feeds::{begin, commit},
};

type AppStateRef = State<Arc<AppState>>;

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/api/packs", get(list).post(add))
        .route("/api/opml", post(import))
        .route("/api/onboarding", post(finish))
        .route("/api/samples", delete(remove_samples))
        .layer(SetResponseHeaderLayer::overriding(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        ))
        .with_state(state)
}

#[derive(Serialize)]
struct Packs {
    packs: &'static [Pack],
    /// How many more sources the plan has room for.
    room: i64,
}

#[derive(Deserialize)]
struct Chosen {
    packs: Vec<String>,
}

#[derive(Serialize)]
struct Imported {
    #[serde(flatten)]
    added: Added,
    /// Entries with an address that may not be fetched.
    refused: usize,
}

async fn list(
    State(state): AppStateRef,
    Manager(session): Manager,
) -> Result<Json<Packs>, ApiError> {
    let mut tx = begin(&state, session.tenant_id).await?;
    let room = sqlx::query_scalar(
        "SELECT greatest(p.sources - (SELECT count(*) FROM app.subscriptions), 0)
         FROM app.tenants t JOIN app.plans p ON p.name = t.plan",
    )
    .fetch_one(&mut *tx)
    .await?;
    Ok(Json(Packs {
        packs: &PACKS,
        room,
    }))
}

async fn add(
    State(state): AppStateRef,
    Manager(session): Manager,
    Json(body): Json<Chosen>,
) -> Result<Json<Added>, ApiError> {
    if body.packs.len() > PACKS.len() {
        return Err(ApiError::NotFound);
    }
    let wanted = packs::choose(&body.packs).ok_or(ApiError::NotFound)?;
    let added = subscriptions::add_all(&state.pool, session.tenant_id, &wanted).await?;
    Ok(Json(added))
}

async fn import(
    State(state): AppStateRef,
    Manager(session): Manager,
    body: Bytes,
) -> Result<Json<Imported>, ApiError> {
    // Up to 1 MiB of XML: too long for a thread that answers others.
    let parsed = tokio::task::spawn_blocking(move || opml::parse(&body)).await;
    let found = parsed.map_err(|error| ApiError::Ingest(error.into()))??;
    let added = subscriptions::add_all(&state.pool, session.tenant_id, &found.feeds).await?;
    Ok(Json(Imported {
        added,
        refused: found.refused,
    }))
}

/// The introduction is over, whether it was finished or skipped.
async fn finish(
    State(state): AppStateRef,
    Manager(session): Manager,
) -> Result<StatusCode, ApiError> {
    let mut tx = begin(&state, session.tenant_id).await?;
    let first =
        sqlx::query("UPDATE app.tenants SET onboarded_at = now() WHERE onboarded_at IS NULL")
            .execute(&mut *tx)
            .await?;
    if first.rows_affected() > 0 {
        sqlx::query("SELECT app.add_samples()")
            .execute(&mut *tx)
            .await?;
    }
    commit(tx).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn remove_samples(
    State(state): AppStateRef,
    Manager(session): Manager,
) -> Result<StatusCode, ApiError> {
    let mut tx = begin(&state, session.tenant_id).await?;
    sqlx::query("SELECT app.remove_samples()")
        .execute(&mut *tx)
        .await?;
    commit(tx).await?;
    Ok(StatusCode::NO_CONTENT)
}
