//! `/api/items`, `/api/digest`, `/api/search` and `/api/overview`: what arrived,
//! and what is done with it.

use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderValue, header},
    routing::get,
};
use feed_classify::settings;
use feed_ingest::{
    inbox::{self, Detail, Digest, Filter, Item, Triage, Unread},
    subscriptions,
};
use serde::{Deserialize, Serialize};
use tower_http::set_header::SetResponseHeaderLayer;
use uuid::Uuid;

use crate::{
    AppState,
    error::ApiError,
    extract::Authenticated,
    feeds::{begin, commit},
};

type AppStateRef = State<Arc<AppState>>;

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/api/items", get(list))
        .route("/api/items/{id}", get(detail).patch(triage))
        .route("/api/digest", get(digest))
        .route("/api/search", get(search))
        .route("/api/overview", get(overview))
        .layer(SetResponseHeaderLayer::overriding(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        ))
        .with_state(state)
}

#[derive(Deserialize)]
struct Words {
    #[serde(default)]
    q: String,
}

/// What every page of the app shows around its content.
#[derive(Serialize)]
struct Overview {
    unread: Unread,
    /// The newest item in the inbox, to notice that there is a newer one.
    newest: Option<Uuid>,
    /// Sources that have not worked for a while.
    down: Vec<Down>,
    p1_last_day: i64,
    /// There are so many that the policy should be narrower.
    too_many_p1: bool,
}

#[derive(Serialize)]
struct Down {
    id: Uuid,
    name: String,
}

async fn list(
    State(state): AppStateRef,
    Authenticated(session): Authenticated,
    Query(filter): Query<Filter>,
) -> Result<Json<Vec<Item>>, ApiError> {
    let mut tx = begin(&state, session.tenant_id).await?;
    Ok(Json(inbox::list(&mut tx, filter).await?))
}

async fn detail(
    State(state): AppStateRef,
    Authenticated(session): Authenticated,
    Path(id): Path<Uuid>,
) -> Result<Json<Detail>, ApiError> {
    let mut tx = begin(&state, session.tenant_id).await?;
    Ok(Json(inbox::detail(&mut tx, id).await?))
}

async fn triage(
    State(state): AppStateRef,
    Authenticated(session): Authenticated,
    Path(id): Path<Uuid>,
    Json(change): Json<Triage>,
) -> Result<Json<Item>, ApiError> {
    let mut tx = begin(&state, session.tenant_id).await?;
    let item = inbox::triage(&mut tx, id, change).await?;
    commit(tx).await?;
    Ok(Json(item))
}

async fn digest(
    State(state): AppStateRef,
    Authenticated(session): Authenticated,
) -> Result<Json<Digest>, ApiError> {
    let mut tx = begin(&state, session.tenant_id).await?;
    Ok(Json(inbox::digest(&mut tx).await?))
}

async fn search(
    State(state): AppStateRef,
    Authenticated(session): Authenticated,
    Query(Words { q }): Query<Words>,
) -> Result<Json<Vec<Item>>, ApiError> {
    let found = state.search.find(&state.pool, session.tenant_id, &q);
    Ok(Json(found.await?))
}

async fn overview(
    State(state): AppStateRef,
    Authenticated(session): Authenticated,
) -> Result<Json<Overview>, ApiError> {
    let mut tx = begin(&state, session.tenant_id).await?;
    let policy = settings::policy(&mut tx).await?;
    let feeds = subscriptions::list(&mut tx).await?;
    Ok(Json(Overview {
        unread: inbox::unread(&mut tx).await?,
        newest: inbox::newest(&mut tx).await?,
        down: feeds
            .into_iter()
            .filter(|feed| feed.enabled && feed.health == "down")
            .map(|feed| Down {
                id: feed.id,
                name: feed.title.unwrap_or(feed.url),
            })
            .collect(),
        p1_last_day: policy.p1_last_day,
        too_many_p1: policy.too_many_p1,
    }))
}
