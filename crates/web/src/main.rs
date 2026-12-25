use std::net::SocketAddr;

use anyhow::Context;
use feed_common::{config::Env, health, shutdown, telemetry};
use feed_db::DbConfig;
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let env = Env::process();
    let bind: SocketAddr = env.required("FEED_BIND")?;
    if std::env::args().nth(1).as_deref() == Some("healthcheck") {
        return health::probe(bind).await.context("health check");
    }

    telemetry::init();
    let pool = DbConfig::from_env(&env)?.lazy_pool();
    let checked = pool.clone();
    let app = feed_web::app(health::router(move || {
        feed_db::is_reachable(checked.clone())
    }));

    let stop = shutdown::signalled()?;
    let listener = TcpListener::bind(bind)
        .await
        .with_context(|| format!("binding {bind}"))?;
    tracing::info!(%bind, "web listening");
    axum::serve(listener, app)
        .with_graceful_shutdown(stop)
        .await?;
    pool.close().await;
    Ok(())
}
