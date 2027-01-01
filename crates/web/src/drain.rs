//! Reads to the end what a handler did not want to read.
//!
//! A request can be refused before its body has arrived. The server would then
//! close the connection while the proxy is still sending, and now and then the
//! proxy would report that as an error of ours instead of passing on the answer.

use std::{
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use axum::{
    body::{Body, HttpBody},
    extract::Request,
    middleware::Next,
    response::Response,
};
use futures_util::{StreamExt, stream};

/// As much as the proxy lets through.
const MOST: usize = 2_000_000;
const PATIENCE: Duration = Duration::from_secs(5);

pub async fn drain(request: Request, next: Next) -> Response {
    let (parts, body) = request.into_parts();
    if body.is_end_stream() {
        return next.run(Request::from_parts(parts, body)).await;
    }
    let body = Arc::new(Mutex::new(body.into_data_stream()));
    let shared = body.clone();
    let mut rest = stream::poll_fn(move |context| {
        let mut body = shared.lock().unwrap_or_else(PoisonError::into_inner);
        body.poll_next_unpin(context)
    });
    let handlers = stream::poll_fn(move |context| {
        let mut body = body.lock().unwrap_or_else(PoisonError::into_inner);
        body.poll_next_unpin(context)
    });
    let request = Request::from_parts(parts, Body::from_stream(handlers));
    let response = next.run(request).await;
    let read = async {
        let mut size = 0;
        while let Some(Ok(chunk)) = rest.next().await {
            size += chunk.len();
            if size > MOST {
                break;
            }
        }
    };
    // If it takes too long, the connection closes after all.
    let _ = tokio::time::timeout(PATIENCE, read).await;
    response
}
