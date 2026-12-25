//! `/api/auth`: accounts, sessions, second factor and OAuth.

use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
    routing::{delete, get, post},
};
use axum_extra::extract::CookieJar;
use feed_auth::{
    AuthError, Role, SessionInfo, SignedIn, TotpSetup,
    oauth::{Flow, Provider},
};
use feed_crypto::Token;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use tower_http::set_header::SetResponseHeaderLayer;
use uuid::Uuid;

use crate::{
    AppState, cookies,
    error::ApiError,
    extract::{AnySession, Authenticated, ClientInfo, SignedInSession},
};

type AppStateRef = State<Arc<AppState>>;

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/csrf", get(csrf))
        .route("/signup", post(sign_up))
        .route("/verify-email", post(verify_email))
        .route("/login", post(login))
        .route("/login/totp", post(login_totp))
        .route("/logout", post(logout))
        .route("/password/forgot", post(forgot_password))
        .route("/password/reset", post(reset_password))
        .route("/me", get(me))
        .route("/sessions", get(sessions).delete(revoke_all))
        .route("/sessions/{id}", delete(revoke))
        .route("/totp/setup", post(totp_setup))
        .route("/totp/enable", post(totp_enable))
        .route("/totp/disable", post(totp_disable))
        .route("/oauth/{provider}/start", get(oauth_start))
        .route("/oauth/{provider}/callback", get(oauth_callback))
        .layer(SetResponseHeaderLayer::overriding(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        ))
        .with_state(state)
}

#[derive(Deserialize)]
struct Credentials {
    email: String,
    password: SecretString,
}

#[derive(Deserialize)]
struct EmailBody {
    email: String,
}

#[derive(Deserialize)]
struct TokenBody {
    token: String,
}

#[derive(Deserialize)]
struct ResetBody {
    token: String,
    password: SecretString,
}

#[derive(Deserialize)]
struct CodeBody {
    code: String,
}

#[derive(Serialize)]
struct LoginStatus {
    totp_required: bool,
}

#[derive(Serialize)]
struct Me {
    email: String,
    role: Role,
    totp_enabled: bool,
    totp_enrolment_required: bool,
}

#[derive(Serialize)]
struct RecoveryCodes {
    recovery_codes: Vec<String>,
}

fn with_session(jar: CookieJar, token: &Token) -> CookieJar {
    jar.add(cookies::build(cookies::SESSION, token.as_str().to_owned()))
}

fn without_session(jar: CookieJar) -> CookieJar {
    jar.add(cookies::expired(cookies::SESSION))
}

async fn csrf(jar: CookieJar) -> impl IntoResponse {
    // Reused if present: replacing it would break other open tabs.
    let existing = jar.get(cookies::CSRF).map(|c| c.value().to_owned());
    let token = existing
        .filter(|value| value.len() == 43)
        .unwrap_or_else(|| Token::generate().as_str().to_owned());
    let body = Json(serde_json::json!({ "token": token }));
    (jar.add(cookies::build(cookies::CSRF, token)), body)
}

async fn sign_up(
    State(state): AppStateRef,
    ClientInfo(client): ClientInfo,
    Json(body): Json<Credentials>,
) -> Result<StatusCode, ApiError> {
    state
        .auth
        .sign_up(&body.email, &body.password, &client)
        .await?;
    Ok(StatusCode::ACCEPTED)
}

async fn verify_email(
    State(state): AppStateRef,
    Json(body): Json<TokenBody>,
) -> Result<StatusCode, ApiError> {
    state.auth.verify_email(&body.token).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn login(
    State(state): AppStateRef,
    ClientInfo(client): ClientInfo,
    jar: CookieJar,
    Json(body): Json<Credentials>,
) -> Result<(CookieJar, Json<LoginStatus>), ApiError> {
    let SignedIn {
        token,
        awaiting_totp,
    } = state
        .auth
        .login(&body.email, &body.password, &client)
        .await?;
    let status = LoginStatus {
        totp_required: awaiting_totp,
    };
    Ok((with_session(jar, &token), Json(status)))
}

async fn login_totp(
    State(state): AppStateRef,
    AnySession(session): AnySession,
    jar: CookieJar,
    Json(body): Json<CodeBody>,
) -> Result<(CookieJar, StatusCode), ApiError> {
    let token = state.auth.complete_login(&session, &body.code).await?;
    Ok((with_session(jar, &token), StatusCode::NO_CONTENT))
}

async fn logout(
    State(state): AppStateRef,
    AnySession(session): AnySession,
    jar: CookieJar,
) -> Result<(CookieJar, StatusCode), ApiError> {
    state.auth.revoke_session(&session, session.id).await?;
    Ok((without_session(jar), StatusCode::NO_CONTENT))
}

async fn forgot_password(
    State(state): AppStateRef,
    ClientInfo(client): ClientInfo,
    Json(body): Json<EmailBody>,
) -> Result<StatusCode, ApiError> {
    state
        .auth
        .request_password_reset(&body.email, &client)
        .await?;
    Ok(StatusCode::ACCEPTED)
}

async fn reset_password(
    State(state): AppStateRef,
    Json(body): Json<ResetBody>,
) -> Result<StatusCode, ApiError> {
    state
        .auth
        .reset_password(&body.token, &body.password)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn me(SignedInSession(session): SignedInSession) -> Json<Me> {
    Json(Me {
        totp_enrolment_required: session.must_enrol_totp(),
        email: session.email,
        role: session.role,
        totp_enabled: session.totp_enabled,
    })
}

async fn sessions(
    State(state): AppStateRef,
    Authenticated(session): Authenticated,
) -> Result<Json<Vec<SessionInfo>>, ApiError> {
    Ok(Json(state.auth.sessions(&session).await?))
}

async fn revoke(
    State(state): AppStateRef,
    Authenticated(session): Authenticated,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    if state.auth.revoke_session(&session, id).await? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::NotFound)
    }
}

async fn revoke_all(
    State(state): AppStateRef,
    Authenticated(session): Authenticated,
    jar: CookieJar,
) -> Result<(CookieJar, StatusCode), ApiError> {
    state.auth.revoke_all_sessions(&session).await?;
    Ok((without_session(jar), StatusCode::NO_CONTENT))
}

async fn totp_setup(
    State(state): AppStateRef,
    SignedInSession(session): SignedInSession,
) -> Result<Json<TotpSetup>, ApiError> {
    Ok(Json(state.auth.set_up_totp(&session).await?))
}

async fn totp_enable(
    State(state): AppStateRef,
    SignedInSession(session): SignedInSession,
    jar: CookieJar,
    Json(body): Json<CodeBody>,
) -> Result<(CookieJar, Json<RecoveryCodes>), ApiError> {
    let (token, recovery_codes) = state.auth.enable_totp(&session, &body.code).await?;
    Ok((
        with_session(jar, &token),
        Json(RecoveryCodes { recovery_codes }),
    ))
}

async fn totp_disable(
    State(state): AppStateRef,
    Authenticated(session): Authenticated,
    jar: CookieJar,
    Json(body): Json<CodeBody>,
) -> Result<(CookieJar, StatusCode), ApiError> {
    let token = state.auth.disable_totp(&session, &body.code).await?;
    Ok((with_session(jar, &token), StatusCode::NO_CONTENT))
}

fn find_provider<'a>(state: &'a AppState, name: &str) -> Result<&'a Provider, ApiError> {
    state
        .providers
        .iter()
        .find(|provider| provider.kind.as_str() == name)
        .ok_or(ApiError::NotFound)
}

async fn oauth_start(
    State(state): AppStateRef,
    Path(provider): Path<String>,
    jar: CookieJar,
) -> Result<(CookieJar, Redirect), ApiError> {
    let provider = find_provider(&state, &provider)?;
    let (url, flow) = state.auth.begin_oauth(provider)?;
    let jar = jar.add(cookies::build(cookies::OAUTH, flow.to_cookie()));
    Ok((jar, Redirect::to(url.as_str())))
}

#[derive(Deserialize)]
struct Callback {
    #[serde(default)]
    state: String,
    #[serde(default)]
    code: String,
}

/// Reached by navigation, so failures redirect to a page rather than show JSON.
async fn oauth_callback(
    State(state): AppStateRef,
    Path(provider): Path<String>,
    Query(query): Query<Callback>,
    ClientInfo(client): ClientInfo,
    jar: CookieJar,
) -> Result<Response, ApiError> {
    let provider = find_provider(&state, &provider)?;
    let flow = jar
        .get(cookies::OAUTH)
        .and_then(|cookie| Flow::from_cookie(cookie.value()));
    let jar = jar.add(cookies::expired(cookies::OAUTH));
    let result = match &flow {
        Some(flow) => {
            state
                .auth
                .finish_oauth(provider, flow, &query.state, &query.code, &client)
                .await
        }
        None => Err(AuthError::Token),
    };
    Ok(match result {
        Ok(signed_in) => {
            let target = if signed_in.awaiting_totp {
                "/login/totp"
            } else {
                "/"
            };
            (with_session(jar, &signed_in.token), Redirect::to(target)).into_response()
        }
        Err(error) => {
            // Logs the cause; the response itself is replaced by a redirect.
            tracing::warn!(%error, provider = provider.kind.as_str(), "oauth sign-in failed");
            (jar, Redirect::to("/login?error=oauth")).into_response()
        }
    })
}
