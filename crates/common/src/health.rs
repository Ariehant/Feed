//! The `/healthz` endpoint, and the client that container healthchecks use
//! (the runtime image has no shell or curl).

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::get};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::Mutex,
    time::{Instant, timeout},
};

const CHECK_TIMEOUT: Duration = Duration::from_secs(2);
const FRESH: Duration = Duration::from_secs(1);
const PROBE_TIMEOUT: Duration = Duration::from_secs(4);

/// Serves `/healthz`: 200 when `check` succeeds, 503 when it fails or stalls.
/// The body never says why; the reason belongs in the logs. Anybody may ask, so
/// one check does for all who do within a second.
pub fn router<F, Fut>(check: F) -> Router
where
    F: Fn() -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = bool> + Send + 'static,
{
    let last = Arc::new(Mutex::new(None::<(Instant, bool)>));
    Router::new().route(
        "/healthz",
        get(move || {
            let (check, last) = (check.clone(), last.clone());
            async move {
                let mut last = last.lock().await;
                let healthy = match *last {
                    Some((at, healthy)) if at.elapsed() < FRESH => healthy,
                    _ => {
                        let healthy = timeout(CHECK_TIMEOUT, check()).await.unwrap_or(false);
                        *last = Some((Instant::now(), healthy));
                        healthy
                    }
                };
                let (code, status) = if healthy {
                    (StatusCode::OK, "ok")
                } else {
                    (StatusCode::SERVICE_UNAVAILABLE, "unavailable")
                };
                (code, Json(serde_json::json!({ "status": status }))).into_response()
            }
        }),
    )
}

/// Asks the service listening on `bind` for its health.
///
/// # Errors
/// If the service is unreachable, too slow, or answers anything but 200.
pub async fn probe(bind: SocketAddr) -> io::Result<()> {
    timeout(PROBE_TIMEOUT, probe_inner(loopback_for(bind)))
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
}

async fn probe_inner(target: SocketAddr) -> io::Result<()> {
    const EXPECTED: &[u8] = b"HTTP/1.1 200 ";
    let mut stream = TcpStream::connect(target).await?;
    stream
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await?;
    let mut head = [0; EXPECTED.len()];
    stream.read_exact(&mut head).await?;
    if head == EXPECTED {
        Ok(())
    } else {
        Err(io::Error::other("service reports unhealthy"))
    }
}

/// A wildcard bind address is not a connectable one.
fn loopback_for(bind: SocketAddr) -> SocketAddr {
    let ip = match bind.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => Ipv4Addr::LOCALHOST.into(),
        IpAddr::V6(ip) if ip.is_unspecified() => Ipv6Addr::LOCALHOST.into(),
        ip => ip,
    };
    SocketAddr::new(ip, bind.port())
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;

    use super::*;

    async fn serve(router: Router) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await });
        addr
    }

    #[tokio::test]
    async fn probe_accepts_a_healthy_service() {
        let addr = serve(router(|| async { true })).await;
        probe(addr).await.unwrap();
        probe(SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), addr.port()))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn many_requests_cost_one_check() {
        let checks = Arc::new(Mutex::new(0));
        let counted = checks.clone();
        let addr = serve(router(move || {
            let counted = counted.clone();
            async move {
                *counted.lock().await += 1;
                true
            }
        }))
        .await;
        for _ in 0..20 {
            probe(addr).await.unwrap();
        }
        assert!(*checks.lock().await <= 2);
    }

    #[tokio::test]
    async fn probe_rejects_failing_and_stalled_checks() {
        let failing = serve(router(|| async { false })).await;
        let stalled = serve(router(std::future::pending)).await;
        let (failing, stalled) = tokio::join!(probe(failing), probe(stalled));
        assert_eq!(failing.unwrap_err().kind(), io::ErrorKind::Other);
        assert_eq!(stalled.unwrap_err().kind(), io::ErrorKind::Other);
    }

    #[tokio::test]
    async fn probe_rejects_an_absent_service() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        assert!(probe(addr).await.is_err());
    }
}
