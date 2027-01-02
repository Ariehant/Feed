//! The HTTP application.

mod api;
mod audit;
mod billing;
pub mod cookies;
mod csrf;
mod drain;
pub mod error;
mod export;
pub mod extract;
mod feeds;
mod items;
mod legal;
pub mod limit;
mod push;
mod settings;
mod site;
mod start;
mod team;

use std::{sync::Arc, time::Duration};

use axum::{
    Router,
    extract::Request,
    http::{HeaderName, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::Response,
};
use feed_auth::{Auth, oauth::Provider};
use feed_billing::Shop;
use feed_crypto::KeyRing;
use feed_push::NtfyServer;
use feed_search::Search;
pub use legal::Legal;
pub use site::{missing, shared};
use sqlx::PgPool;
use tower_http::{limit::RequestBodyLimitLayer, timeout::TimeoutLayer, trace::TraceLayer};

const MAX_REQUEST_BODY: usize = 1024 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// Set on every response, errors included. HSTS is not here: the edge proxy
/// terminates TLS, so it owns that header (`deploy/caddy/Caddyfile`).
const SECURITY_HEADERS: [(HeaderName, &str); 5] = [
    (
        header::CONTENT_SECURITY_POLICY,
        // Trusted Types: the browser refuses to turn any string into markup.
        "default-src 'self'; base-uri 'none'; form-action 'self'; \
         frame-ancestors 'none'; object-src 'none'; \
         require-trusted-types-for 'script'; trusted-types 'none'",
    ),
    (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
    (header::REFERRER_POLICY, "no-referrer"),
    (
        HeaderName::from_static("permissions-policy"),
        "camera=(), geolocation=(), microphone=(), payment=(), usb=()",
    ),
    (
        HeaderName::from_static("cross-origin-opener-policy"),
        "same-origin",
    ),
];

/// What request handlers share.
pub struct AppState {
    pub auth: Auth,
    pub providers: Vec<Provider>,
    pub pool: PgPool,
    pub ring: Arc<KeyRing>,
    pub search: Search,
    pub ntfy: NtfyServer,
    /// Missing if no payment provider is set up.
    pub shop: Option<Shop>,
    pub limits: limit::Limits,
}

/// The JSON API.
pub fn api(state: Arc<AppState>) -> Router {
    Router::new()
        .nest("/api/auth", api::router(state.clone()))
        .merge(audit::router(state.clone()))
        .merge(export::router(state.clone()))
        .merge(feeds::router(state.clone()))
        .merge(items::router(state.clone()))
        .merge(billing::router(state.clone()))
        .merge(team::router(state.clone()))
        .merge(push::router(state.clone()))
        .merge(start::router(state.clone()))
        .merge(settings::router(state.clone()))
        .layer(middleware::from_fn_with_state(state, limit::by_address))
}

/// The pages: public ones, and the app that uses the API.
pub fn site(legal: Legal) -> Router {
    site::router().merge(legal.router())
}

/// Wraps `routes` in the middleware every endpoint must have.
pub fn app(routes: Router) -> Router {
    routes
        .layer(middleware::from_fn(csrf::protect))
        .layer(RequestBodyLimitLayer::new(MAX_REQUEST_BODY))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::SERVICE_UNAVAILABLE,
            REQUEST_TIMEOUT,
        ))
        .layer(middleware::from_fn(drain::drain))
        // The path only: query strings can carry OAuth codes.
        .layer(
            TraceLayer::new_for_http().make_span_with(|request: &Request| {
                tracing::info_span!(
                    "request",
                    method = %request.method(),
                    path = request.uri().path(),
                    // Filled in once it is known, see `extract::AnySession`.
                    tenant = tracing::field::Empty,
                )
            }),
        )
        // Outermost, so responses produced by the layers above are covered too.
        .layer(middleware::from_fn(security_headers))
}

async fn security_headers(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    for (name, value) in SECURITY_HEADERS {
        response
            .headers_mut()
            .insert(name, HeaderValue::from_static(value));
    }
    response
}

#[cfg(test)]
mod tests {
    use axum::{body::Body, routing::post};
    use tower::ServiceExt;

    use super::*;

    const CSRF: &str = "0123456789abcdef";

    fn echo() -> axum::http::request::Builder {
        Request::post("/echo")
            .header(header::COOKIE, format!("{}={CSRF}", cookies::CSRF))
            .header(csrf::HEADER, CSRF)
    }

    async fn send(request: Request) -> Response {
        let routes = Router::new().route("/echo", post(|body: String| async { body }));
        app(routes).oneshot(request).await.unwrap()
    }

    fn assert_hardened(response: &Response) {
        for (name, value) in SECURITY_HEADERS {
            assert_eq!(response.headers()[&name], value, "{name}");
        }
    }

    #[test]
    fn csp_allows_neither_inline_script_nor_eval() {
        let (_, csp) = &SECURITY_HEADERS[0];
        assert!(csp.contains("default-src 'self'"));
        assert!(csp.contains("frame-ancestors 'none'"));
        assert!(csp.contains("trusted-types 'none'"));
        assert!(!csp.contains("unsafe-"));
    }

    #[tokio::test]
    async fn success_and_not_found_carry_security_headers() {
        let ok = send(echo().body(Body::from("hi")).unwrap()).await;
        assert_eq!(ok.status(), StatusCode::OK);
        assert_hardened(&ok);

        let missing = send(Request::get("/nope").body(Body::empty()).unwrap()).await;
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
        assert_hardened(&missing);
    }

    #[tokio::test]
    async fn oversized_body_is_refused_with_security_headers() {
        let body = vec![b'x'; MAX_REQUEST_BODY + 1];
        let request = echo()
            .header(header::CONTENT_LENGTH, body.len())
            .body(Body::from(body))
            .unwrap();
        let response = send(request).await;
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_hardened(&response);
    }

    /// The connection must stay usable, whatever became of the request.
    #[tokio::test]
    async fn a_refused_body_is_read_to_its_end() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let taken = Arc::new(AtomicUsize::new(0));
        let counted = taken.clone();
        let body = futures_util::stream::iter((0..1500).map(move |_| {
            counted.fetch_add(1000, Ordering::Relaxed);
            Ok::<_, std::io::Error>(vec![b'x'; 1000])
        }));
        // It has no CSRF token.
        let request = Request::post("/echo").body(Body::from_stream(body));
        let response = send(request.unwrap()).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(taken.load(Ordering::Relaxed), 1_500_000);
    }

    #[tokio::test]
    async fn mutations_need_a_matching_csrf_token() {
        let cookie = format!("{}={CSRF}", cookies::CSRF);
        for (cookie, header) in [
            (None, None),
            (Some(cookie.as_str()), None),
            (None, Some(CSRF)),
            (Some(cookie.as_str()), Some("0123456789abcdeX")),
            (Some("__Host-csrf="), Some("")),
        ] {
            let mut request = Request::post("/echo");
            if let Some(cookie) = cookie {
                request = request.header(axum::http::header::COOKIE, cookie);
            }
            if let Some(value) = header {
                request = request.header(csrf::HEADER, value);
            }
            let response = send(request.body(Body::empty()).unwrap()).await;
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
            assert_hardened(&response);
        }
    }
}
