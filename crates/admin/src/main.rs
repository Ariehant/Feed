//! Operator commands. Runs as `feed_superadmin`, which bypasses row level
//! security, so it is started by hand and connects to Postgres directly.

use anyhow::{Context, bail};
use feed_common::{config::Env, telemetry};
use feed_crypto::KeyRing;
use feed_db::{DbConfig, keystore};
use sqlx::{ConnectOptions, Connection, PgConnection};
use uuid::Uuid;

const USAGE: &str = "usage:
  feed-admin rewrap-keys               re-wrap all tenant keys with the first KEK in the key ring
  feed-admin grant-superadmin <email>  promote a verified user; they must then enrol a second factor";

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    if !matches!(args[..], ["rewrap-keys"] | ["grant-superadmin", _]) {
        bail!(USAGE);
    }

    telemetry::init();
    let env = Env::process();
    let mut connection = DbConfig::from_env(&env)?
        .connect_options()
        .connect()
        .await
        .context("connecting to Postgres")?;
    if let ["grant-superadmin", email] = args[..] {
        grant_superadmin(&mut connection, email).await?;
    } else {
        let ring = KeyRing::parse(&env.secret("FEED_KEK")?).context("FEED_KEK_FILE")?;
        let count = keystore::rewrap_all(&mut connection, &ring).await?;
        tracing::info!(target: "audit", count, kek = ring.active_id(), "tenant keys re-wrapped");
    }
    connection.close().await?;
    Ok(())
}

async fn grant_superadmin(connection: &mut PgConnection, email: &str) -> anyhow::Result<()> {
    let mut tx = connection.begin().await?;
    let user: Option<Uuid> = sqlx::query_scalar(
        "UPDATE app.users SET role = 'superadmin'
         WHERE email = lower($1) AND verified_at IS NOT NULL RETURNING id",
    )
    .bind(email)
    .fetch_optional(&mut *tx)
    .await?;
    let user = user.context("no verified user has this address")?;
    // Privileges changed, so existing sessions end.
    sqlx::query("DELETE FROM app.sessions WHERE user_id = $1")
        .bind(user)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    tracing::info!(target: "audit", %user, "superadmin granted");
    Ok(())
}
