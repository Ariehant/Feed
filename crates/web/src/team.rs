//! `/api/team`: members and invitations.

use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderValue, StatusCode, header},
    routing::{delete, get, post},
};
use feed_auth::Team;
use serde::Deserialize;
use tower_http::set_header::SetResponseHeaderLayer;
use uuid::Uuid;

use crate::{
    AppState,
    error::ApiError,
    extract::{Authenticated, Manager},
};

type AppStateRef = State<Arc<AppState>>;

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/api/team", get(team))
        .route("/api/team/{id}", delete(remove))
        .route("/api/team/invitations", post(invite))
        .route("/api/team/invitations/{id}", delete(withdraw))
        .layer(SetResponseHeaderLayer::overriding(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        ))
        .with_state(state)
}

#[derive(Deserialize)]
struct NewInvitation {
    email: String,
}

async fn team(
    State(state): AppStateRef,
    Authenticated(session): Authenticated,
) -> Result<Json<Team>, ApiError> {
    Ok(Json(state.auth.team(&session).await?))
}

async fn invite(
    State(state): AppStateRef,
    Manager(session): Manager,
    Json(body): Json<NewInvitation>,
) -> Result<StatusCode, ApiError> {
    state.auth.invite(&session, &body.email).await?;
    Ok(StatusCode::CREATED)
}

async fn withdraw(
    State(state): AppStateRef,
    Manager(session): Manager,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    found(state.auth.withdraw_invitation(&session, id).await?)
}

async fn remove(
    State(state): AppStateRef,
    Manager(session): Manager,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    found(state.auth.remove_member(&session, id).await?)
}

fn found(found: bool) -> Result<StatusCode, ApiError> {
    if found {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::NotFound)
    }
}
