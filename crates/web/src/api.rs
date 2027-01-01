//! `/api/auth`: accounts, sessions, second factor and OAuth.

use std::{fmt::Write, sync::Arc};

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderValue, StatusCode, header},
    middleware,
    response::{IntoResponse, Redirect, Response},
    routing::{delete, get, post},
};
use axum_extra::extract::CookieJar;
use feed_auth::{
    AuthError, REMEMBERED, Role, SessionInfo, SignedIn, TotpSetup,
    oauth::{Flow, Provider},
};
use feed_crypto::Token;
use qrcode::{Color, QrCode};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use tower_http::set_header::SetResponseHeaderLayer;
use uuid::Uuid;

use crate::{
    AppState, cookies,
    error::ApiError,
    extract::{Account, AnySession, ClientInfo, SignedInSession},
    limit,
};

type AppStateRef = State<Arc<AppState>>;

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/signup", post(sign_up))
        .route("/verify-email", post(verify_email))
        .route("/accept-invitation", post(accept_invitation))
        .route("/login", post(login))
        .route("/password/reset", post(reset_password))
        .route("/totp/setup", post(totp_setup))
        // All those above hash a password.
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            limit::passwords,
        ))
        .route("/csrf", get(csrf))
        .route("/login/totp", post(login_totp))
        .route("/logout", post(logout))
        .route("/password/forgot", post(forgot_password))
        .route("/me", get(me))
        .route("/sessions", get(sessions).delete(revoke_all))
        .route("/sessions/{id}", delete(revoke))
        .route("/totp/enable", post(totp_enable))
        .route("/totp/disable", post(totp_disable))
        .route("/providers", get(providers))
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
struct LinkBody {
    token: String,
    password: SecretString,
}

/// Empty from those who have none.
#[derive(Deserialize)]
struct PasswordBody {
    #[serde(default)]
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
#[expect(clippy::struct_excessive_bools, reason = "independent facts")]
struct Me {
    email: String,
    role: Role,
    totp_enabled: bool,
    has_password: bool,
    totp_enrolment_required: bool,
    /// Without a seat, only the account itself can be managed.
    seated: bool,
}

/// The secret again as a QR code, for the phone's camera.
#[derive(Serialize)]
struct TotpEnrolment {
    #[serde(flatten)]
    setup: TotpSetup,
    /// Modules per side, including the quiet zone.
    qr_size: usize,
    /// The dark modules, as an SVG path in units of one module.
    qr_path: String,
}

#[derive(Serialize)]
struct RecoveryCodes {
    recovery_codes: Vec<String>,
}

fn with_session(jar: CookieJar, token: &Token) -> CookieJar {
    jar.add(cookies::build(cookies::SESSION, token.as_str().to_owned()))
}

fn with_sign_in(jar: CookieJar, signed_in: SignedIn) -> CookieJar {
    let jar = with_session(jar, &signed_in.token);
    match signed_in.device {
        Some(mark) => jar.add(cookies::lasting(cookies::DEVICE, mark, REMEMBERED)),
        None => jar,
    }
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
    ClientInfo(client): ClientInfo,
    jar: CookieJar,
    Json(body): Json<LinkBody>,
) -> Result<(CookieJar, StatusCode), ApiError> {
    let signed_in = state
        .auth
        .verify_email(&body.token, &body.password, &client)
        .await?;
    Ok((with_sign_in(jar, signed_in), StatusCode::NO_CONTENT))
}

async fn accept_invitation(
    State(state): AppStateRef,
    ClientInfo(client): ClientInfo,
    Json(body): Json<LinkBody>,
) -> Result<StatusCode, ApiError> {
    state
        .auth
        .accept_invitation(&body.token, &body.password, &client)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn login(
    State(state): AppStateRef,
    ClientInfo(client): ClientInfo,
    jar: CookieJar,
    Json(body): Json<Credentials>,
) -> Result<(CookieJar, Json<LoginStatus>), ApiError> {
    let signed_in = state
        .auth
        .login(&body.email, &body.password, &client)
        .await?;
    let status = LoginStatus {
        totp_required: signed_in.awaiting_totp,
    };
    Ok((with_sign_in(jar, signed_in), Json(status)))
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
    ClientInfo(client): ClientInfo,
    Json(body): Json<LinkBody>,
) -> Result<StatusCode, ApiError> {
    state
        .auth
        .reset_password(&body.token, &body.password, &client)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn me(SignedInSession(session): SignedInSession) -> Json<Me> {
    Json(Me {
        totp_enrolment_required: session.must_enrol_totp(),
        email: session.email,
        role: session.role,
        seated: session.seated,
        totp_enabled: session.totp_enabled,
        has_password: session.has_password,
    })
}

async fn sessions(
    State(state): AppStateRef,
    Account(session): Account,
) -> Result<Json<Vec<SessionInfo>>, ApiError> {
    Ok(Json(state.auth.sessions(&session).await?))
}

async fn revoke(
    State(state): AppStateRef,
    Account(session): Account,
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
    Account(session): Account,
    jar: CookieJar,
) -> Result<(CookieJar, StatusCode), ApiError> {
    state.auth.revoke_all_sessions(&session).await?;
    Ok((without_session(jar), StatusCode::NO_CONTENT))
}

async fn totp_setup(
    State(state): AppStateRef,
    SignedInSession(session): SignedInSession,
    Json(body): Json<PasswordBody>,
) -> Result<Json<TotpEnrolment>, ApiError> {
    let setup = state.auth.set_up_totp(&session, &body.password).await?;
    let (qr_size, qr_path) = draw_qr(&setup.uri)?;
    Ok(Json(TotpEnrolment {
        setup,
        qr_size,
        qr_path,
    }))
}

pub(crate) fn draw_qr(text: &str) -> Result<(usize, String), ApiError> {
    const QUIET: usize = 4;
    let code = QrCode::new(text).map_err(|error| AuthError::Internal(error.to_string().into()))?;
    let width = code.width();
    let mut path = String::new();
    for (index, color) in code.to_colors().into_iter().enumerate() {
        if color == Color::Dark {
            let (x, y) = (QUIET + index % width, QUIET + index / width);
            let _ = write!(path, "M{x} {y}h1v1h-1z");
        }
    }
    Ok((width + 2 * QUIET, path))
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
    Account(session): Account,
    jar: CookieJar,
    Json(body): Json<CodeBody>,
) -> Result<(CookieJar, StatusCode), ApiError> {
    let token = state.auth.disable_totp(&session, &body.code).await?;
    Ok((with_session(jar, &token), StatusCode::NO_CONTENT))
}

/// Which providers the sign-in page can offer.
async fn providers(State(state): AppStateRef) -> Json<Vec<&'static str>> {
    let kinds = state.providers.iter();
    Json(kinds.map(|provider| provider.kind.as_str()).collect())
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
                "/app"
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
