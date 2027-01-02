//! Background worker: polls feeds, delivers items, processes webhooks, classifies
//! and scores items, keeps the search index up to date, follows subscriptions to
//! paid plans, sends notifications and queued email, and deletes what expired and
//! what belonged to deleted tenants. It serves `/healthz` on its loopback interface only.

use std::{
    net::SocketAddr,
    num::{NonZeroU32, NonZeroUsize},
    sync::Arc,
    time::Duration,
};

use anyhow::Context;
use feed_billing::Sync;
use feed_classify::{Classifier, Model, Work};
use feed_common::{config::Env, health, shutdown, telemetry};
use feed_crypto::KeyRing;
use feed_db::DbConfig;
use feed_fetch::Fetcher;
use feed_ingest::{Ingest, Queue, Store};
use feed_mail::{Sender, SmtpConfig, SmtpSecurity};
use feed_push::Pusher;
use feed_search::Indexer;
use secrecy::ExposeSecret;
use sqlx::PgPool;
use tokio::{net::TcpListener, sync::watch, task::JoinSet, time::sleep};
use url::Url;

const QUEUE_IDLE: Duration = Duration::from_secs(1);
const QUEUE_ERROR: Duration = Duration::from_secs(10);
/// 10 MiB per second, for all fetches together.
const DEFAULT_EGRESS: NonZeroU32 = NonZeroU32::new(10 * 1024 * 1024).unwrap();
const SCORINGS: usize = 4;
const CLASSIFIER_CONNECTIONS: u32 = 4;
/// Calls to the shared model at the same time.
const DEFAULT_CONCURRENCY: NonZeroUsize = NonZeroUsize::new(4).unwrap();
/// Calls to tenants' own models at the same time.
const OWN_CONCURRENCY: usize = 8;
const PURGE_EVERY: Duration = Duration::from_mins(15);
/// Items deleted in one go, so that no transaction takes long.
const EXPIRE_BATCH: i32 = 2000;
/// Often, because what somebody had deleted should go soon. If there is nothing,
/// it costs little to find out.
const COLLECT_EVERY: Duration = Duration::from_secs(10);

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let env = Env::process();
    let bind: SocketAddr = env.required("FEED_BIND")?;
    if std::env::args().nth(1).as_deref() == Some("healthcheck") {
        return health::probe(bind).await.context("health check");
    }

    telemetry::init();
    let ring = Arc::new(KeyRing::parse(&env.secret("FEED_KEK")?).context("FEED_KEK_FILE")?);
    let mut database = DbConfig::from_env(&env)?;
    let pool = database.lazy_pool();
    // Of its own, or a burst of deliveries would hold up classification.
    database.max_connections = CLASSIFIER_CONNECTIONS;
    let classifier_pool = database.lazy_pool();
    let sender = Sender::new(pool.clone(), ring.clone(), smtp_config(&env)?)?;
    let ingest = Arc::new(ingest(&env, pool.clone(), ring.clone())?);
    let indexer = Arc::new(Indexer::from_env(&env, pool.clone())?);
    let billing = Sync::from_env(&env, pool.clone())?;
    let pusher = Arc::new(Pusher::from_env(&env, pool.clone(), ring.clone())?);
    let model = Model::from_env(&env)?;
    if model.is_none() {
        tracing::warn!(
            "FEED_MODEL_ENDPOINT is not set, so items are scored without a classification"
        );
    }
    let concurrency = env
        .optional("FEED_MODEL_CONCURRENCY")?
        .unwrap_or(DEFAULT_CONCURRENCY);
    let classifier = Arc::new(Classifier::new(classifier_pool.clone(), ring, model)?);
    let may_crawl = env.optional::<Url>("FEED_CRAWLER_CONTACT_URL")?.is_some();
    let checked = pool.clone();
    let router = health::router(move || feed_db::is_reachable(checked.clone()));

    let signalled = shutdown::signalled()?;
    let (stop, stopping) = watch::channel(false);
    let listener = TcpListener::bind(bind)
        .await
        .with_context(|| format!("binding {bind}"))?;
    let mut jobs = JoinSet::new();
    jobs.spawn(send_mail(sender, stopping.clone()));
    for queue in [Queue::Fanout, Queue::Webhook] {
        jobs.spawn(ingest.clone().run_queue(queue, stopping.clone()));
    }
    for (work, slots) in [
        (Work::Scoring, SCORINGS),
        (Work::Shared, concurrency.get()),
        (Work::Own, OWN_CONCURRENCY),
    ] {
        jobs.spawn(classifier.clone().run(work, slots, stopping.clone()));
    }
    jobs.spawn(indexer.run(stopping.clone()));
    jobs.spawn(pusher.run(stopping.clone()));
    jobs.spawn(purge_expired(pool.clone(), stopping.clone()));
    jobs.spawn(collect_garbage(
        ingest.clone(),
        pool.clone(),
        stopping.clone(),
    ));
    if let Some(billing) = billing {
        jobs.spawn(billing.run(stopping.clone()));
    }
    if may_crawl {
        jobs.spawn(ingest.run_polls(stopping));
    } else {
        tracing::warn!("FEED_CRAWLER_CONTACT_URL is not set, so no feeds are fetched");
    }
    tracing::info!(%bind, "worker started");
    axum::serve(listener, router)
        .with_graceful_shutdown(signalled)
        .await?;

    // Lets the jobs finish what they are doing, so no email is sent twice.
    stop.send_replace(true);
    while let Some(job) = jobs.join_next().await {
        job?;
    }
    if let Err(error) = classifier.release().await {
        tracing::warn!(%error, "classifications in progress will be repeated later");
    }
    classifier_pool.close().await;
    pool.close().await;
    Ok(())
}

fn ingest(env: &Env, pool: PgPool, ring: Arc<KeyRing>) -> anyhow::Result<Ingest> {
    // Tells site owners who is asking and where to complain.
    let version = env!("CARGO_PKG_VERSION");
    let user_agent = match env.optional::<Url>("FEED_CRAWLER_CONTACT_URL")? {
        Some(contact) => format!("feed/{version} (+{contact})"),
        None => format!("feed/{version}"),
    };
    let egress = env.optional("FEED_EGRESS_BYTES_PER_SECOND")?;
    let fetcher = Fetcher::new(&user_agent, egress.unwrap_or(DEFAULT_EGRESS))?;
    let store = Store::from_env(env, "FEED_S3")?;
    let rsshub = env.optional("FEED_RSSHUB_URL")?;
    Ok(Ingest::new(pool, ring, fetcher, store, rsshub))
}

fn smtp_config(env: &Env) -> anyhow::Result<SmtpConfig> {
    let security: SmtpSecurity = env.required("FEED_SMTP_SECURITY")?;
    let user: Option<String> = env.optional("FEED_SMTP_USER")?;
    let credentials = match user {
        Some(user) => {
            anyhow::ensure!(
                security != SmtpSecurity::None,
                "refusing to send SMTP credentials without TLS"
            );
            let password = env.secret("FEED_SMTP_PASSWORD")?;
            Some((user, password.expose_secret().to_owned()))
        }
        None => None,
    };
    Ok(SmtpConfig {
        host: env.required("FEED_SMTP_HOST")?,
        port: env.required("FEED_SMTP_PORT")?,
        security,
        credentials,
        from: env.required("FEED_MAIL_FROM")?,
    })
}

async fn send_mail(sender: Sender, mut stopping: watch::Receiver<bool>) {
    while !*stopping.borrow() {
        let pause = match sender.run_once().await {
            Ok(0) => QUEUE_IDLE,
            Ok(_) => continue,
            Err(error) => {
                tracing::error!(%error, "mail queue unavailable");
                QUEUE_ERROR
            }
        };
        tokio::select! {
            () = sleep(pause) => {}
            _ = stopping.changed() => {}
        }
    }
}

/// What only the passing of time brings about.
async fn purge_expired(pool: PgPool, mut stopping: watch::Receiver<bool>) {
    while !*stopping.borrow() {
        for sql in [
            "SELECT app.purge_expired()",
            "SELECT app.update_status(NULL)",
        ] {
            if let Err(error) = sqlx::query(sql).execute(&pool).await {
                tracing::error!(%error, sql, "a periodic task failed");
            }
        }
        while !*stopping.borrow() {
            let expired: Result<i32, _> = sqlx::query_scalar("SELECT app.expire_items($1)")
                .bind(EXPIRE_BATCH)
                .fetch_one(&pool)
                .await;
            match expired {
                Ok(EXPIRE_BATCH) => {}
                Ok(_) => break,
                Err(error) => {
                    tracing::error!(%error, "deleting old items failed");
                    break;
                }
            }
        }
        tokio::select! {
            () = sleep(PURGE_EVERY) => {}
            _ = stopping.changed() => {}
        }
    }
}

/// Deletes what is left of deleted tenants and of feeds that were taken down, in
/// the database first and then in the object store.
async fn collect_garbage(ingest: Arc<Ingest>, pool: PgPool, mut stopping: watch::Receiver<bool>) {
    while !*stopping.borrow() {
        let rows: Result<i32, _> = sqlx::query_scalar("SELECT app.collect_garbage($1)")
            .bind(EXPIRE_BATCH)
            .fetch_one(&pool)
            .await;
        if let Err(error) = &rows {
            tracing::error!(%error, "deleting garbage failed");
        }
        let objects = ingest.delete_objects().await;
        if let Err(error) = &objects {
            tracing::error!(%error, "deleting objects failed");
        }
        if matches!((rows, objects), (Ok(rows), Ok(more)) if rows > 0 || more) {
            continue;
        }
        tokio::select! {
            () = sleep(COLLECT_EVERY) => {}
            _ = stopping.changed() => {}
        }
    }
}
