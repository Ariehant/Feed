//! Operator commands, and the process behind `/admin`.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use anyhow::{Context, bail, ensure};
use feed_admin::{Allowed, Console, Jobs, commands, limiter};
use feed_auth::{Auth, password::BreachList};
use feed_billing::Shop;
use feed_common::{config::Env, health, shutdown, telemetry};
use feed_crypto::KeyRing;
use feed_db::{DbConfig, audit::Actor};
use sqlx::PgPool;
use tokio::net::TcpListener;
use url::Url;

const USAGE: &str = "usage:
  feed-admin serve                      serve the console at /admin
  feed-admin healthcheck                ask the running console for its health
  feed-admin grant-superadmin <email>   promote a verified user; they must have a second factor
  feed-admin revoke-superadmin <email>  make them an ordinary user again
  feed-admin reset-second-factor <email>
                                        turn it off for somebody who lost it; be sure who asks
  feed-admin rewrap-keys                re-wrap all tenant keys with the first KEK in the key ring
  feed-admin check-audit                check that nobody changed the audit log; fails if somebody did";

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let env = Env::process();
    if args[..] == ["healthcheck"] {
        let bind = env.required("FEED_BIND")?;
        return health::probe(bind).await.context("health check");
    }
    if !matches!(
        args[..],
        ["serve" | "rewrap-keys" | "check-audit"]
            | [
                "grant-superadmin" | "revoke-superadmin" | "reset-second-factor",
                _
            ]
    ) {
        bail!(USAGE);
    }

    telemetry::init();
    let pool = DbConfig::from_env(&env)?.lazy_pool();
    match args[..] {
        ["serve"] => serve(&env, &pool).await?,
        ["grant-superadmin", email] => commands::set_superadmin(&pool, email, true).await?,
        ["revoke-superadmin", email] => commands::set_superadmin(&pool, email, false).await?,
        ["reset-second-factor", email] => commands::reset_second_factor(&pool, email).await?,
        ["rewrap-keys"] => {
            commands::rewrap(&pool, &key_ring(&env)?, Actor::default()).await?;
        }
        _ => {
            let (entries, breaks) = commands::check_audit(&pool).await?;
            ensure!(breaks.is_empty(), "{} chains are broken", breaks.len());
            tracing::info!(entries, "the audit log is as it was written");
        }
    }
    pool.close().await;
    Ok(())
}

fn key_ring(env: &Env) -> anyhow::Result<KeyRing> {
    KeyRing::parse(&env.secret("FEED_KEK")?).context("FEED_KEK_FILE")
}

async fn serve(env: &Env, pool: &PgPool) -> anyhow::Result<()> {
    let bind: SocketAddr = env.required("FEED_BIND")?;
    let public_url: Url = env.required("FEED_PUBLIC_URL")?;
    let allowed: Allowed = env.optional("FEED_ADMIN_ALLOW")?.unwrap_or_default();
    if allowed.is_empty() {
        tracing::warn!("FEED_ADMIN_ALLOW is empty, so nobody can use the console");
    }
    let ring = Arc::new(key_ring(env)?);
    // For the breach list, which only matters where passwords are set.
    let http = reqwest::Client::builder()
        .https_only(true)
        .timeout(Duration::from_secs(8))
        .build()?;
    let console = Console {
        pool: pool.clone(),
        auth: Auth::new(
            pool.clone(),
            ring.clone(),
            http,
            BreachList::new(BreachList::PUBLIC),
            public_url.clone(),
        )?,
        ring,
        shop: Shop::without_messages(env, &public_url)?,
        allowed,
        limiter: limiter(),
        jobs: Jobs::default(),
    };

    let checked = pool.clone();
    let routes = health::router(move || feed_db::is_reachable(checked.clone()))
        .merge(feed_admin::router(Arc::new(console)));
    let stop = shutdown::signalled()?;
    let listener = TcpListener::bind(bind)
        .await
        .with_context(|| format!("binding {bind}"))?;
    tracing::info!(%bind, "console listening");
    axum::serve(
        listener,
        feed_web::app(routes).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(stop)
    .await?;
    Ok(())
}
