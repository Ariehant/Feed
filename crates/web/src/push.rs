//! `/api/push`: how a tenant is notified. Addresses can be set but not read.

use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderValue, StatusCode, header},
    routing::{get, post, put},
};
use feed_db::audit;
use feed_push::{
    Channel,
    settings::{self, Push},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tower_http::set_header::SetResponseHeaderLayer;

use crate::{
    AppState,
    api::draw_qr,
    error::ApiError,
    extract::{Authenticated, Manager},
    feeds::{begin, commit},
};

type AppStateRef = State<Arc<AppState>>;

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/api/push", get(push))
        .route("/api/push/schedule", put(set_schedule))
        .route("/api/push/ntfy", post(create_topic).delete(remove_topic))
        .route("/api/push/webhook", put(set_webhook).delete(remove_webhook))
        .route("/api/push/email", put(set_email))
        .route("/api/push/{channel}/test", post(test))
        .layer(SetResponseHeaderLayer::overriding(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        ))
        .with_state(state)
}

#[derive(Serialize)]
struct Topic {
    /// As one enters them in the app.
    server: String,
    name: String,
    /// Where a browser shows the topic.
    url: String,
    /// Opens the Android app.
    app_link: String,
    /// Of `url`. The side of the square, and an SVG path.
    qr_size: usize,
    qr_path: String,
}

#[derive(Deserialize)]
struct NewWebhook {
    url: String,
}

#[derive(Serialize)]
struct AddedWebhook {
    secret: String,
}

#[derive(Deserialize)]
struct Email {
    on: bool,
}

#[derive(Deserialize)]
struct NewSchedule {
    time_zone: String,
    hour: i16,
}

async fn push(
    State(state): AppStateRef,
    Authenticated(session): Authenticated,
) -> Result<Json<Push>, ApiError> {
    let mut tx = begin(&state, session.tenant_id).await?;
    Ok(Json(settings::push(&mut tx, session.user_id).await?))
}

async fn create_topic(
    State(state): AppStateRef,
    Manager(session): Manager,
) -> Result<(StatusCode, Json<Topic>), ApiError> {
    let mut tx = begin(&state, session.tenant_id).await?;
    let topic = settings::create_topic(&mut tx, &state.ring).await?;
    let url = state.ntfy.page(&topic);
    let (qr_size, qr_path) = draw_qr(&url)?;
    let details = json!({ "channel": Channel::Ntfy.to_string() });
    audit::record(&mut tx, "push.channel_set", session.actor(), details).await?;
    commit(tx).await?;
    let created = Topic {
        server: state.ntfy.host(),
        app_link: state.ntfy.app_link(&topic),
        name: topic,
        url,
        qr_size,
        qr_path,
    };
    Ok((StatusCode::CREATED, Json(created)))
}

async fn set_webhook(
    State(state): AppStateRef,
    Manager(session): Manager,
    Json(body): Json<NewWebhook>,
) -> Result<Json<AddedWebhook>, ApiError> {
    let mut tx = begin(&state, session.tenant_id).await?;
    let secret = settings::set_webhook(&mut tx, &state.ring, &body.url).await?;
    let url = url::Url::parse(body.url.trim()).ok();
    let details = json!({
        "channel": Channel::Webhook.to_string(),
        "host": url.as_ref().and_then(|url| url.host_str()),
    });
    audit::record(&mut tx, "push.channel_set", session.actor(), details).await?;
    commit(tx).await?;
    Ok(Json(AddedWebhook { secret }))
}

/// Everybody decides about their own mailbox.
async fn set_email(
    State(state): AppStateRef,
    Authenticated(session): Authenticated,
    Json(body): Json<Email>,
) -> Result<StatusCode, ApiError> {
    let mut tx = begin(&state, session.tenant_id).await?;
    if settings::set_email(&mut tx, session.user_id, body.on).await? {
        let action = if body.on {
            "push.email_on"
        } else {
            "push.email_off"
        };
        audit::record(&mut tx, action, session.actor(), json!({})).await?;
    }
    commit(tx).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn set_schedule(
    State(state): AppStateRef,
    Manager(session): Manager,
    Json(body): Json<NewSchedule>,
) -> Result<StatusCode, ApiError> {
    let mut tx = begin(&state, session.tenant_id).await?;
    if settings::set_schedule(&mut tx, &body.time_zone, body.hour).await? {
        let details = json!({ "time_zone": body.time_zone, "hour": body.hour });
        audit::record(&mut tx, "push.schedule_changed", session.actor(), details).await?;
    }
    commit(tx).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn remove_topic(state: AppStateRef, manager: Manager) -> Result<StatusCode, ApiError> {
    remove(state, manager, Channel::Ntfy).await
}

async fn remove_webhook(state: AppStateRef, manager: Manager) -> Result<StatusCode, ApiError> {
    remove(state, manager, Channel::Webhook).await
}

async fn remove(
    State(state): AppStateRef,
    Manager(session): Manager,
    channel: Channel,
) -> Result<StatusCode, ApiError> {
    let mut tx = begin(&state, session.tenant_id).await?;
    if settings::remove(&mut tx, channel).await? {
        let details = json!({ "channel": channel.to_string() });
        audit::record(&mut tx, "push.channel_removed", session.actor(), details).await?;
    }
    commit(tx).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn test(
    State(state): AppStateRef,
    Manager(session): Manager,
    Path(channel): Path<Channel>,
) -> Result<StatusCode, ApiError> {
    let mut tx = begin(&state, session.tenant_id).await?;
    settings::test(&mut tx, channel).await?;
    commit(tx).await?;
    Ok(StatusCode::ACCEPTED)
}
