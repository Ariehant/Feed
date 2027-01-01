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
use feed_db::audit;
use secrecy::SecretString;
use serde::Deserialize;
use serde_json::json;
use tower_http::set_header::SetResponseHeaderLayer;

use crate::{
    AppState,
    error::ApiError,
    extract::{Authenticated, Manager},
    feeds::{begin, commit},
};

/// Of each kind in one entry of the audit log.
const LOGGED_WORDS: usize = 10;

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
    Manager(session): Manager,
    Json(body): Json<NewPolicy>,
) -> Result<StatusCode, ApiError> {
    let mut tx = begin(&state, session.tenant_id).await?;
    if let Some(changed) = settings::set_keywords(&mut tx, &body.keywords).await? {
        // Entries are kept, so they must not grow with what somebody types.
        let some = |words: &[String]| json!(words.iter().take(LOGGED_WORDS).collect::<Vec<_>>());
        let mut details = json!({
            "added": some(&changed.added),
            "removed": some(&changed.removed),
        });
        let beyond = |words: &[String]| words.len().saturating_sub(LOGGED_WORDS);
        let more = beyond(&changed.added) + beyond(&changed.removed);
        if more > 0 {
            details["more"] = json!(more);
        }
        audit::record(&mut tx, "policy.changed", session.actor(), details).await?;
    }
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
    Manager(session): Manager,
    Json(body): Json<NewModel>,
) -> Result<StatusCode, ApiError> {
    let key = SecretString::from(body.api_key);
    let mut tx = begin(&state, session.tenant_id).await?;
    settings::set_model(&mut tx, &state.ring, &body.endpoint, &body.model, &key).await?;
    let url = url::Url::parse(body.endpoint.trim()).ok();
    let details = json!({
        "host": url.as_ref().and_then(|url| url.host_str()),
        "model": body.model.trim(),
    });
    audit::record(&mut tx, "model.key_set", session.actor(), details).await?;
    commit(tx).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn remove_model(
    State(state): AppStateRef,
    Manager(session): Manager,
) -> Result<StatusCode, ApiError> {
    let mut tx = begin(&state, session.tenant_id).await?;
    if settings::remove_model(&mut tx).await? {
        audit::record(&mut tx, "model.key_removed", session.actor(), json!({})).await?;
    }
    commit(tx).await?;
    Ok(StatusCode::NO_CONTENT)
}
