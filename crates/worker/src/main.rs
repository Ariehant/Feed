//! Background worker: sends queued email and deletes expired rows. It serves
//! `/healthz` on its loopback interface only.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use anyhow::Context;
use feed_common::{config::Env, health, shutdown, telemetry};
use feed_crypto::KeyRing;
use feed_db::DbConfig;
use feed_mail::{Sender, SmtpConfig, SmtpSecurity};
use secrecy::ExposeSecret;
use sqlx::PgPool;
use tokio::{net::TcpListener, sync::watch, time::sleep};

const MAIL_IDLE: Duration = Duration::from_secs(1);
const MAIL_ERROR: Duration = Duration::from_secs(10);
const PURGE_EVERY: Duration = Duration::from_mins(15);

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let env = Env::process();
    let bind: SocketAddr = env.required("FEED_BIND")?;
    if std::env::args().nth(1).as_deref() == Some("healthcheck") {
        return health::probe(bind).await.context("health check");
    }

    telemetry::init();
    let ring = Arc::new(KeyRing::parse(&env.secret("FEED_KEK")?).context("FEED_KEK_FILE")?);
    let pool = DbConfig::from_env(&env)?.lazy_pool();
    let sender = Sender::new(pool.clone(), ring, smtp_config(&env)?)?;
    let checked = pool.clone();
    let router = health::router(move || feed_db::is_reachable(checked.clone()));

    let signalled = shutdown::signalled()?;
    let (stop, stopping) = watch::channel(false);
    let listener = TcpListener::bind(bind)
        .await
        .with_context(|| format!("binding {bind}"))?;
    let mail = tokio::spawn(send_mail(sender, stopping.clone()));
    let purge = tokio::spawn(purge_expired(pool.clone(), stopping));
    tracing::info!(%bind, "worker started");
    axum::serve(listener, router)
        .with_graceful_shutdown(signalled)
        .await?;

    // Lets the jobs finish what they are doing, so no email is sent twice.
    stop.send_replace(true);
    mail.await?;
    purge.await?;
    pool.close().await;
    Ok(())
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
            Ok(0) => MAIL_IDLE,
            Ok(_) => continue,
            Err(error) => {
                tracing::error!(%error, "mail queue unavailable");
                MAIL_ERROR
            }
        };
        tokio::select! {
            () = sleep(pause) => {}
            _ = stopping.changed() => {}
        }
    }
}

async fn purge_expired(pool: PgPool, mut stopping: watch::Receiver<bool>) {
    while !*stopping.borrow() {
        if let Err(error) = sqlx::query("SELECT app.purge_expired()")
            .execute(&pool)
            .await
        {
            tracing::error!(%error, "purging expired rows failed");
        }
        tokio::select! {
            () = sleep(PURGE_EVERY) => {}
            _ = stopping.changed() => {}
        }
    }
}
