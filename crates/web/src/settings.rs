//! `/api/policy` and `/api/model`: how a tenant's items are classified and
//! scored.

use std::sync::Arc;

use axum::{
    Json, Router,
    extract::State,
    http::{HeaderValue, StatusCode, header},
    routing::get,
};
use feed_classify::settings::{self, ModelStatus, Policy};
use secrecy::SecretString;
use serde::Deserialize;
use tower_http::set_header::SetResponseHeaderLayer;

use crate::{
    AppState,
    error::ApiError,
    extract::Authenticated,
    feeds::{begin, commit},
};

type AppStateRef = State<Arc<AppState>>;

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/api/policy", get(policy).put(set_policy))
        .route("/api/model", get(model).put(set_model).delete(remove_model))
        .layer(SetResponseHeaderLayer::overriding(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        ))
        .with_state(state)
}

#[derive(Deserialize)]
struct NewPolicy {
    keywords: Vec<String>,
}

#[derive(Deserialize)]
struct NewModel {
    endpoint: String,
    model: String,
    api_key: String,
}

async fn policy(
    State(state): AppStateRef,
    Authenticated(session): Authenticated,
) -> Result<Json<Policy>, ApiError> {
    let mut tx = begin(&state, session.tenant_id).await?;
    Ok(Json(settings::policy(&mut tx).await?))
}

async fn set_policy(
    State(state): AppStateRef,
    Authenticated(session): Authenticated,
    Json(body): Json<NewPolicy>,
) -> Result<StatusCode, ApiError> {
    let mut tx = begin(&state, session.tenant_id).await?;
    settings::set_keywords(&mut tx, &body.keywords).await?;
    commit(tx).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn model(
    State(state): AppStateRef,
    Authenticated(session): Authenticated,
) -> Result<Json<ModelStatus>, ApiError> {
    let mut tx = begin(&state, session.tenant_id).await?;
    Ok(Json(settings::model(&mut tx).await?))
}

async fn set_model(
    State(state): AppStateRef,
    Authenticated(session): Authenticated,
    Json(body): Json<NewModel>,
) -> Result<StatusCode, ApiError> {
    let key = SecretString::from(body.api_key);
    let mut tx = begin(&state, session.tenant_id).await?;
    settings::set_model(&mut tx, &state.ring, &body.endpoint, &body.model, &key).await?;
    commit(tx).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn remove_model(
    State(state): AppStateRef,
    Authenticated(session): Authenticated,
) -> Result<StatusCode, ApiError> {
    let mut tx = begin(&state, session.tenant_id).await?;
    settings::remove_model(&mut tx).await?;
    commit(tx).await?;
    Ok(StatusCode::NO_CONTENT)
}
