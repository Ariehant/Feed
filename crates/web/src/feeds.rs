//! `/api/feeds` and `/api/webhooks`: what a tenant subscribes to. And
//! `/api/hooks/{id}`, where webhook senders deliver.

use std::sync::Arc;

use axum::{
    Json, Router,
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    routing::{get, patch, post},
};
use feed_db::{TenantTx, audit};
use feed_ingest::{
    subscriptions::{self, Changes, Subscription, SubscriptionError},
    webhook,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tower_http::set_header::SetResponseHeaderLayer;
use uuid::Uuid;

use crate::{
    AppState,
    error::ApiError,
    extract::{Authenticated, Manager},
};

/// Senders are programs without cookies; their signature takes the place of the
/// CSRF token, so [`csrf::protect`](crate::csrf::protect) lets this path pass.
pub const HOOKS: &str = "/api/hooks/";

type AppStateRef = State<Arc<AppState>>;

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/api/feeds", get(list).post(add))
        .route("/api/feeds/{id}", patch(update).delete(remove))
        .route("/api/webhooks", post(add_webhook))
        .route(&format!("{HOOKS}{{id}}"), post(deliver))
        .layer(SetResponseHeaderLayer::overriding(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        ))
        .with_state(state)
}

#[derive(Deserialize)]
struct NewFeed {
    url: String,
    #[serde(default)]
    allowlisted: bool,
}

#[derive(Deserialize)]
struct NewWebhook {
    name: String,
}

#[derive(Serialize)]
struct Added {
    id: Uuid,
}

#[derive(Serialize)]
struct AddedWebhook {
    id: Uuid,
    /// Path to post to.
    path: String,
    secret: String,
}

pub(crate) async fn begin(state: &AppState, tenant: Uuid) -> Result<TenantTx, ApiError> {
    TenantTx::begin(&state.pool, tenant)
        .await
        .map_err(|error| SubscriptionError::from(error).into())
}

pub(crate) async fn commit(tx: TenantTx) -> Result<(), ApiError> {
    tx.commit()
        .await
        .map_err(|error| SubscriptionError::from(error).into())
}

async fn list(
    State(state): AppStateRef,
    Authenticated(session): Authenticated,
) -> Result<Json<Vec<Subscription>>, ApiError> {
    let mut tx = begin(&state, session.tenant_id).await?;
    Ok(Json(subscriptions::list(&mut tx).await?))
}

async fn add(
    State(state): AppStateRef,
    Manager(session): Manager,
    Json(body): Json<NewFeed>,
) -> Result<(StatusCode, Json<Added>), ApiError> {
    let mut tx = begin(&state, session.tenant_id).await?;
    let id = subscriptions::add(&mut tx, &body.url, body.allowlisted).await?;
    let mut details = subscriptions::describe(&mut tx, id).await?;
    details["allowlisted"] = body.allowlisted.into();
    audit::record(&mut tx, "source.added", session.actor(), details).await?;
    commit(tx).await?;
    Ok((StatusCode::CREATED, Json(Added { id })))
}

async fn update(
    State(state): AppStateRef,
    Manager(session): Manager,
    Path(feed): Path<Uuid>,
    Json(body): Json<Changes>,
) -> Result<StatusCode, ApiError> {
    let mut tx = begin(&state, session.tenant_id).await?;
    subscriptions::update(&mut tx, feed, body).await?;
    let mut details = subscriptions::describe(&mut tx, feed).await?;
    details["now"] = json!(body);
    audit::record(&mut tx, "source.changed", session.actor(), details).await?;
    commit(tx).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn remove(
    State(state): AppStateRef,
    Manager(session): Manager,
    Path(feed): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let mut tx = begin(&state, session.tenant_id).await?;
    let details = subscriptions::describe(&mut tx, feed).await?;
    subscriptions::remove(&mut tx, feed).await?;
    audit::record(&mut tx, "source.removed", session.actor(), details).await?;
    commit(tx).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn add_webhook(
    State(state): AppStateRef,
    Manager(session): Manager,
    Json(body): Json<NewWebhook>,
) -> Result<(StatusCode, Json<AddedWebhook>), ApiError> {
    let mut tx = begin(&state, session.tenant_id).await?;
    let (id, secret) = subscriptions::add_webhook(&mut tx, &state.ring, &body.name).await?;
    let details = subscriptions::describe(&mut tx, id).await?;
    audit::record(&mut tx, "source.webhook_created", session.actor(), details).await?;
    commit(tx).await?;
    let added = AddedWebhook {
        id,
        path: format!("{HOOKS}{id}"),
        secret: secret.as_str().to_owned(),
    };
    Ok((StatusCode::CREATED, Json(added)))
}

async fn deliver(
    State(state): AppStateRef,
    Path(feed): Path<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    let signature = headers
        .get("x-hub-signature-256")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    let accepted = webhook::accept(&state.pool, &state.ring, feed, signature, &body).await?;
    // An unknown id and a wrong signature get the same answer.
    if accepted {
        Ok(StatusCode::ACCEPTED)
    } else {
        Err(ApiError::Signature)
    }
}
