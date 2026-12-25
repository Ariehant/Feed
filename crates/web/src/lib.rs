//! The HTTP application.

use std::time::Duration;

use axum::{
    Router,
    extract::Request,
    http::{HeaderName, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::Response,
};
use tower_http::{limit::RequestBodyLimitLayer, timeout::TimeoutLayer, trace::TraceLayer};

const MAX_REQUEST_BODY: usize = 1024 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// Set on every response, errors included. HSTS is not here: the edge proxy
/// terminates TLS, so it owns that header (`deploy/caddy/Caddyfile`).
const SECURITY_HEADERS: [(HeaderName, &str); 5] = [
    (
        header::CONTENT_SECURITY_POLICY,
        "default-src 'self'; base-uri 'none'; form-action 'self'; \
         frame-ancestors 'none'; object-src 'none'",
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

/// Wraps `routes` in the middleware every endpoint must have.
pub fn app(routes: Router) -> Router {
    routes
        .layer(RequestBodyLimitLayer::new(MAX_REQUEST_BODY))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::SERVICE_UNAVAILABLE,
            REQUEST_TIMEOUT,
        ))
        .layer(TraceLayer::new_for_http())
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
        assert!(!csp.contains("unsafe-"));
    }

    #[tokio::test]
    async fn success_and_not_found_carry_security_headers() {
        let ok = send(Request::post("/echo").body(Body::from("hi")).unwrap()).await;
        assert_eq!(ok.status(), StatusCode::OK);
        assert_hardened(&ok);

        let missing = send(Request::get("/nope").body(Body::empty()).unwrap()).await;
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
        assert_hardened(&missing);
    }

    #[tokio::test]
    async fn oversized_body_is_refused_with_security_headers() {
        let body = vec![b'x'; MAX_REQUEST_BODY + 1];
        let response = send(
            Request::post("/echo")
                .header(header::CONTENT_LENGTH, body.len())
                .body(Body::from(body))
                .unwrap(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_hardened(&response);
    }
}
