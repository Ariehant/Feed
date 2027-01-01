//! The page. Everybody from an allowed address may load it: it is as public as
//! this code. It uses modules and styles of the app, which the web process serves.

use axum::{
    http::header,
    response::{IntoResponse, Response},
};

fn asset(kind: &'static str, content: &'static str) -> Response {
    let headers = [
        (header::CONTENT_TYPE, kind),
        (header::CACHE_CONTROL, "no-cache"),
    ];
    (headers, content).into_response()
}

pub async fn page() -> Response {
    asset(
        "text/html; charset=utf-8",
        include_str!("../assets/admin.html"),
    )
}

pub async fn script() -> Response {
    asset(
        "text/javascript; charset=utf-8",
        include_str!("../assets/admin.js"),
    )
}
