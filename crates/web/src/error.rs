use axum::{
    Json,
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use feed_auth::AuthError;
use feed_billing::BillingError;
use feed_classify::settings::SettingsError;
use feed_ingest::{
    IngestError, inbox::InboxError, opml::OpmlError, subscriptions::SubscriptionError,
};
use feed_push::settings::PushError;
use feed_search::SearchError;

/// Serialised as `{"error": "<code>"}`. Codes are part of the API.
pub enum ApiError {
    Auth(AuthError),
    Csrf,
    NotSignedIn,
    /// A superadmin must set up a second factor before anything else.
    TotpRequired,
    NotFound,
    /// The plan has no seat for this member any more.
    Unseated,
    /// A payment is overdue, so nothing can be changed.
    ReadOnly,
    /// There is no connection to a payment provider.
    NotForSale,
    /// A webhook delivery that is not from the expected sender.
    Signature,
    Subscription(SubscriptionError),
    Ingest(IngestError),
    Settings(SettingsError),
    Inbox(InboxError),
    Search(SearchError),
    Billing(BillingError),
    Push(PushError),
    Opml(OpmlError),
    /// Anything else, from elsewhere.
    Other(StatusCode, &'static str),
}

impl From<PushError> for ApiError {
    fn from(error: PushError) -> Self {
        Self::Push(error)
    }
}

impl From<OpmlError> for ApiError {
    fn from(error: OpmlError) -> Self {
        Self::Opml(error)
    }
}

impl From<BillingError> for ApiError {
    fn from(error: BillingError) -> Self {
        Self::Billing(error)
    }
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

impl From<InboxError> for ApiError {
    fn from(error: InboxError) -> Self {
        Self::Inbox(error)
    }
}

impl From<SearchError> for ApiError {
    fn from(error: SearchError) -> Self {
        Self::Search(error)
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(error: sqlx::Error) -> Self {
        Self::Auth(error.into())
    }
}

fn internal(cause: &dyn std::fmt::Display) -> (StatusCode, &'static str) {
    tracing::error!(%cause, "request failed");
    (StatusCode::INTERNAL_SERVER_ERROR, "internal")
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code) = match &self {
            Self::Other(status, code) => (*status, *code),
            Self::Csrf => (StatusCode::FORBIDDEN, "csrf"),
            Self::NotSignedIn => (StatusCode::UNAUTHORIZED, "not_signed_in"),
            Self::TotpRequired => (StatusCode::FORBIDDEN, "totp_enrolment_required"),
            Self::NotFound => (StatusCode::NOT_FOUND, "not_found"),
            Self::Unseated => (StatusCode::FORBIDDEN, "unseated"),
            Self::ReadOnly => (StatusCode::PAYMENT_REQUIRED, "read_only"),
            Self::NotForSale => (StatusCode::NOT_FOUND, "not_for_sale"),
            Self::Billing(error) => match error {
                BillingError::Price => (StatusCode::UNPROCESSABLE_ENTITY, "price"),
                BillingError::Subscribed => (StatusCode::CONFLICT, "already_paying"),
                BillingError::NoCustomer => (StatusCode::CONFLICT, "never_ordered"),
                BillingError::NoPrices => (StatusCode::BAD_GATEWAY, "billing_unavailable"),
                BillingError::Stripe(cause) => {
                    tracing::error!(%cause, "the payment provider failed");
                    (StatusCode::BAD_GATEWAY, "billing_unavailable")
                }
                BillingError::Database(cause) => internal(cause),
            },
            Self::Auth(error) => match error {
                AuthError::Invalid(reason) => (StatusCode::UNPROCESSABLE_ENTITY, *reason),
                AuthError::Credentials => (StatusCode::UNAUTHORIZED, "invalid_credentials"),
                AuthError::Token => (StatusCode::BAD_REQUEST, "invalid_token"),
                AuthError::Code => (StatusCode::BAD_REQUEST, "invalid_code"),
                AuthError::Conflict => (StatusCode::CONFLICT, "conflict"),
                AuthError::Seats => (StatusCode::FORBIDDEN, "no_seat_left"),
                AuthError::Forbidden => (StatusCode::FORBIDDEN, "forbidden"),
                AuthError::Stale => (StatusCode::FORBIDDEN, "sign_in_again"),
                AuthError::Busy => (StatusCode::SERVICE_UNAVAILABLE, "busy"),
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
                SubscriptionError::TakenDown => (StatusCode::FORBIDDEN, "taken_down"),
                SubscriptionError::Key(cause) => internal(cause),
                SubscriptionError::Database(cause) => internal(cause),
            },
            Self::Ingest(IngestError::Suspended) => (StatusCode::PAYMENT_REQUIRED, "suspended"),
            Self::Ingest(IngestError::Backlog) => (StatusCode::TOO_MANY_REQUESTS, "backlog"),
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
            Self::Push(error) => match error {
                PushError::Address => (StatusCode::UNPROCESSABLE_ENTITY, "https_only"),
                PushError::Schedule => (StatusCode::UNPROCESSABLE_ENTITY, "schedule"),
                PushError::Plan => (StatusCode::FORBIDDEN, "plan"),
                PushError::NotFound => (StatusCode::NOT_FOUND, "not_found"),
                PushError::TooSoon => (StatusCode::TOO_MANY_REQUESTS, "too_soon"),
                PushError::Random(cause) => internal(cause),
                PushError::Encoding(cause) => internal(cause),
                PushError::Key(cause) => internal(cause),
                PushError::Database(cause) => internal(cause),
            },
            Self::Opml(OpmlError::Format) => (StatusCode::UNPROCESSABLE_ENTITY, "opml"),
            Self::Opml(OpmlError::TooLarge) => (StatusCode::PAYLOAD_TOO_LARGE, "opml_too_large"),
            Self::Search(SearchError::Server(cause)) => {
                tracing::error!(%cause, "search is unavailable");
                (StatusCode::SERVICE_UNAVAILABLE, "search_unavailable")
            }
            Self::Inbox(error) | Self::Search(SearchError::Database(error)) => match error {
                InboxError::Priority => (StatusCode::UNPROCESSABLE_ENTITY, "priority"),
                InboxError::NotFound => (StatusCode::NOT_FOUND, "not_found"),
                InboxError::Database(cause) => internal(cause),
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
