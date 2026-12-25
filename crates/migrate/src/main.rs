//! Applies pending migrations and exits. Runs as `feed_migrator`, the only role
//! allowed to change the schema, and connects to Postgres directly: the
//! migration lock is session-scoped, which transaction pooling would break.

use anyhow::Context;
use feed_common::{config::Env, telemetry};
use feed_db::{DbConfig, MIGRATOR};
use sqlx::{ConnectOptions, Connection};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    telemetry::init();
    let mut connection = DbConfig::from_env(&Env::process())?
        .connect_options()
        .connect()
        .await
        .context("connecting to Postgres")?;
    MIGRATOR
        .run(&mut connection)
        .await
        .context("applying migrations")?;
    connection.close().await?;
    tracing::info!("schema is up to date");
    Ok(())
}
