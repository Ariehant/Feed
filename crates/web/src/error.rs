use axum::{
    Json,
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use feed_auth::AuthError;

/// Serialised as `{"error": "<code>"}`. Codes are part of the API.
pub enum ApiError {
    Auth(AuthError),
    Csrf,
    NotSignedIn,
    /// A superadmin must set up a second factor before anything else.
    TotpRequired,
    NotFound,
}

impl From<AuthError> for ApiError {
    fn from(error: AuthError) -> Self {
        Self::Auth(error)
    }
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
                AuthError::Internal(cause) => {
                    tracing::error!(%cause, "request failed");
                    (StatusCode::INTERNAL_SERVER_ERROR, "internal")
                }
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
