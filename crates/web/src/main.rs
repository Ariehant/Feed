use std::{net::SocketAddr, sync::Arc, time::Duration};

use anyhow::Context;
use feed_auth::{
    Auth,
    oauth::{Provider, ProviderKind},
    password::BreachList,
};
use feed_billing::Shop;
use feed_common::{
    config::{ConfigError, Env},
    health, shutdown, telemetry,
};
use feed_crypto::KeyRing;
use feed_db::DbConfig;
use feed_push::NtfyServer;
use feed_search::Search;
use feed_web::{AppState, Legal};
use tokio::net::TcpListener;
use url::Url;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let env = Env::process();
    let bind: SocketAddr = env.required("FEED_BIND")?;
    if std::env::args().nth(1).as_deref() == Some("healthcheck") {
        return health::probe(bind).await.context("health check");
    }

    telemetry::init();
    let public_url: Url = env.required("FEED_PUBLIC_URL")?;
    // The cookies are `Secure`, so nothing would work over plain HTTP.
    anyhow::ensure!(
        public_url.scheme() == "https",
        "FEED_PUBLIC_URL must be https"
    );
    let ring = Arc::new(KeyRing::parse(&env.secret("FEED_KEK")?).context("FEED_KEK_FILE")?);
    let billing = Shop::from_env(&env, &public_url)?;
    if billing.is_none() {
        tracing::warn!("FEED_STRIPE_KEY_FILE is empty, so paid plans cannot be ordered");
    }
    let legal = Legal::from_env(&env, &public_url)?;
    let pool = DbConfig::from_env(&env)?.lazy_pool();
    let http = reqwest::Client::builder()
        .user_agent("feed")
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(8))
        .build()?;
    let state = AppState {
        auth: Auth::new(
            pool.clone(),
            ring.clone(),
            http,
            BreachList::new(BreachList::PUBLIC),
            public_url,
        )?,
        providers: providers(&env)?,
        pool: pool.clone(),
        ring,
        search: Search::from_env(&env)?,
        ntfy: NtfyServer::from_env(&env)?,
        shop: billing,
        limits: feed_web::limit::Limits::default(),
    };

    let checked = pool.clone();
    let routes = health::router(move || feed_db::is_reachable(checked.clone()))
        .merge(feed_web::api(Arc::new(state)))
        .merge(feed_web::site(legal));
    let app = feed_web::app(routes);

    let stop = shutdown::signalled()?;
    let listener = TcpListener::bind(bind)
        .await
        .with_context(|| format!("binding {bind}"))?;
    tracing::info!(%bind, "web listening");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(stop)
    .await?;
    pool.close().await;
    Ok(())
}

/// A provider is offered only if its client id is set.
fn providers(env: &Env) -> Result<Vec<Provider>, ConfigError> {
    let mut providers = Vec::new();
    for (kind, prefix) in [
        (ProviderKind::GitHub, "FEED_OAUTH_GITHUB"),
        (ProviderKind::Google, "FEED_OAUTH_GOOGLE"),
    ] {
        if let Some(client_id) = env.optional(&format!("{prefix}_CLIENT_ID"))? {
            let secret = env.secret(&format!("{prefix}_CLIENT_SECRET"))?;
            providers.push(Provider::new(kind, client_id, secret));
        }
    }
    Ok(providers)
}
