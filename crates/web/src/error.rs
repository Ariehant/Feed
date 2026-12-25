use axum::{
    Json,
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use feed_auth::AuthError;
use feed_classify::settings::SettingsError;
use feed_ingest::{IngestError, subscriptions::SubscriptionError};

/// Serialised as `{"error": "<code>"}`. Codes are part of the API.
pub enum ApiError {
    Auth(AuthError),
    Csrf,
    NotSignedIn,
    /// A superadmin must set up a second factor before anything else.
    TotpRequired,
    NotFound,
    /// A webhook delivery that is not from the expected sender.
    Signature,
    Subscription(SubscriptionError),
    Ingest(IngestError),
    Settings(SettingsError),
}

impl From<AuthError> for ApiError {
    fn from(error: AuthError) -> Self {
        Self::Auth(error)
    }
}

impl From<SubscriptionError> for ApiError {
    fn from(error: SubscriptionError) -> Self {
        Self::Subscription(error)
    }
}

impl From<IngestError> for ApiError {
    fn from(error: IngestError) -> Self {
        Self::Ingest(error)
    }
}

impl From<SettingsError> for ApiError {
    fn from(error: SettingsError) -> Self {
        Self::Settings(error)
    }
}

fn internal(cause: &dyn std::fmt::Display) -> (StatusCode, &'static str) {
    tracing::error!(%cause, "request failed");
    (StatusCode::INTERNAL_SERVER_ERROR, "internal")
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code) = match &self {
            Self::Csrf => (StatusCode::FORBIDDEN, "csrf"),
            Self::NotSignedIn => (StatusCode::UNAUTHORIZED, "not_signed_in"),
            Self::TotpRequired => (StatusCode::FORBIDDEN, "totp_enrolment_required"),
            Self::NotFound => (StatusCode::NOT_FOUND, "not_found"),
            Self::Auth(error) => match error {
                AuthError::Invalid(reason) => (StatusCode::UNPROCESSABLE_ENTITY, *reason),
                AuthError::Credentials => (StatusCode::UNAUTHORIZED, "invalid_credentials"),
                AuthError::Token => (StatusCode::BAD_REQUEST, "invalid_token"),
                AuthError::Code => (StatusCode::BAD_REQUEST, "invalid_code"),
                AuthError::Conflict => (StatusCode::CONFLICT, "conflict"),
                AuthError::Forbidden => (StatusCode::FORBIDDEN, "forbidden"),
                AuthError::Throttled(_) => (StatusCode::TOO_MANY_REQUESTS, "throttled"),
                AuthError::Provider(reason) => {
                    tracing::warn!(reason, "oauth provider error");
                    (StatusCode::BAD_GATEWAY, "provider")
                }
                AuthError::Internal(cause) => internal(cause),
            },
            Self::Signature => (StatusCode::UNAUTHORIZED, "invalid_signature"),
            Self::Subscription(error) => match error {
                SubscriptionError::Url(_) => (StatusCode::UNPROCESSABLE_ENTITY, "url_not_allowed"),
                SubscriptionError::Interval => (StatusCode::UNPROCESSABLE_ENTITY, "poll_interval"),
                SubscriptionError::Name => (StatusCode::UNPROCESSABLE_ENTITY, "name"),
                SubscriptionError::Exists => (StatusCode::CONFLICT, "already_subscribed"),
                SubscriptionError::TooMany => (StatusCode::CONFLICT, "too_many_feeds"),
                SubscriptionError::NotFound => (StatusCode::NOT_FOUND, "not_found"),
                SubscriptionError::Key(cause) => internal(cause),
                SubscriptionError::Database(cause) => internal(cause),
            },
            Self::Ingest(cause) => internal(cause),
            Self::Settings(error) => match error {
                SettingsError::Keywords => (StatusCode::UNPROCESSABLE_ENTITY, "keywords"),
                SettingsError::Endpoint => (StatusCode::UNPROCESSABLE_ENTITY, "url_not_allowed"),
                SettingsError::Model => (StatusCode::UNPROCESSABLE_ENTITY, "model"),
                SettingsError::ApiKey => (StatusCode::UNPROCESSABLE_ENTITY, "api_key"),
                SettingsError::Plan => (StatusCode::FORBIDDEN, "plan"),
                SettingsError::Key(cause) => internal(cause),
                SettingsError::Database(cause) => internal(cause),
            },
        };
        let mut response = (status, Json(serde_json::json!({ "error": code }))).into_response();
        if let Self::Auth(AuthError::Throttled(seconds)) = self {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(seconds));
        }
        response
    }
}
