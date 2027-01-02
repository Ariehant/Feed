//! The pages, compiled into the binary: public ones that need no script, and
//! the app, which is a single document plus modules.

use std::sync::LazyLock;

use axum::{
    Router,
    extract::{Path, Request},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};

pub(crate) const HTML: &str = "text/html; charset=utf-8";
const CSS: &str = "text/css; charset=utf-8";
const JS: &str = "text/javascript; charset=utf-8";
const SVG: &str = "image/svg+xml";
pub(crate) const TEXT: &str = "text/plain; charset=utf-8";

struct Asset {
    path: &'static str,
    kind: &'static str,
    content: &'static [u8],
}

macro_rules! assets {
    ($($path:literal, $kind:ident, $file:literal;)+) => {
        &[$(Asset { path: $path, kind: $kind, content: include_bytes!(concat!("../assets/", $file)) }),+]
    };
}

static ASSETS: &[Asset] = assets![
    "/", HTML, "site/index.html";
    "/pricing", HTML, "site/pricing.html";
    "/docs", HTML, "site/docs.html";
    "/robots.txt", TEXT, "site/robots.txt";
    "/favicon.svg", SVG, "site/favicon.svg";
    "/assets/site.css", CSS, "site/site.css";
    "/assets/pricing.js", JS, "site/pricing.js";
    "/assets/prices.js", JS, "site/prices.js";
    "/assets/app.css", CSS, "app/app.css";
    "/assets/main.js", JS, "app/main.js";
    "/assets/api.js", JS, "app/api.js";
    "/assets/dom.js", JS, "app/dom.js";
    "/assets/account.js", JS, "app/account.js";
    "/assets/triage.js", JS, "app/triage.js";
    "/assets/start.js", JS, "app/start.js";
    "/assets/notify.js", JS, "app/notify.js";
    "/assets/sources.js", JS, "app/sources.js";
    "/assets/workspace.js", JS, "app/workspace.js";
    "/assets/audit.js", JS, "app/audit.js";
];

static APP: Asset = Asset {
    path: "/app",
    kind: HTML,
    content: include_bytes!("../assets/app/app.html"),
};
static NOT_FOUND: Asset = Asset {
    path: "",
    kind: HTML,
    content: include_bytes!("../assets/site/404.html"),
};

/// Where the app shows something. It decides itself what.
const APP_PATHS: [&str; 9] = [
    "/app",
    "/app/{page}",
    "/login",
    "/login/totp",
    "/signup",
    "/verify-email",
    "/forgot-password",
    "/reset-password",
    "/accept-invitation",
];

/// Changes whenever any page does, which is once per release.
static VERSION: LazyLock<String> = LazyLock::new(|| {
    let mut hash = blake3::Hasher::new();
    for asset in ASSETS.iter().chain([&APP, &NOT_FOUND]) {
        hash.update(asset.content);
    }
    shortened(&hash.finalize())
});

fn shortened(hash: &blake3::Hash) -> String {
    data_encoding::HEXLOWER.encode(&hash.as_bytes()[..12])
}

/// Changes whenever the content does.
pub(crate) fn tag_of(content: &[u8]) -> String {
    shortened(&blake3::hash(content))
}

pub fn router() -> Router {
    let mut router = Router::new();
    for asset in ASSETS {
        router = router.route(
            asset.path,
            get(async |headers: HeaderMap| serve_asset(asset, &headers)),
        );
    }
    for path in APP_PATHS {
        router = router.route(
            path,
            get(async |headers: HeaderMap| serve_asset(&APP, &headers)),
        );
    }
    router.fallback(missing)
}

/// Browsers keep a copy, but ask every time whether it is still current. So all
/// parts of the app are always of the same release.
fn serve_asset(asset: &Asset, request: &HeaderMap) -> Response {
    serve(&VERSION, asset.kind, asset.content, request)
}

pub(crate) fn serve(
    version: &str,
    kind: &'static str,
    content: impl IntoResponse,
    request: &HeaderMap,
) -> Response {
    let tag = format!("\"{version}\"");
    // The proxy adds a suffix to the tag when it compresses.
    let known = request
        .get(header::IF_NONE_MATCH)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.contains(version));
    let mut response = if known {
        StatusCode::NOT_MODIFIED.into_response()
    } else {
        ([(header::CONTENT_TYPE, kind)], content).into_response()
    };
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    if let Ok(tag) = HeaderValue::from_str(&tag) {
        headers.insert(header::ETAG, tag);
    }
    response
}

/// Part of the app, for the console to serve as its own. Nothing it runs may come
/// from the web process, which has more to do with strangers.
pub async fn shared(Path(name): Path<String>, request: Request) -> Response {
    let asset = ASSETS.iter().find(|asset| {
        ["api.js", "audit.js", "dom.js", "app.css"].contains(&name.as_str())
            && asset.path.strip_prefix("/assets/") == Some(&name)
    });
    match asset {
        Some(asset) => serve_asset(asset, request.headers()),
        None => missing(request).await,
    }
}

/// The answer to whatever is not there.
pub async fn missing(request: Request) -> Response {
    let page = request.method() == Method::GET && !request.uri().path().starts_with("/api/");
    if page {
        let kind = [(header::CONTENT_TYPE, NOT_FOUND.kind)];
        (StatusCode::NOT_FOUND, kind, NOT_FOUND.content).into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}
