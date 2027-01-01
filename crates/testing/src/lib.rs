//! Connections for integration tests. Needs the containers that
//! `scripts/test-db.sh` starts.
#![allow(
    clippy::unwrap_used,
    clippy::missing_panics_doc,
    reason = "test support"
)]

use std::{path::Path, sync::Arc};

use feed_common::config::Env;
use feed_crypto::KeyRing;
use feed_db::{DbConfig, MIGRATOR};
use secrecy::SecretString;
use sqlx::{ConnectOptions, PgConnection, PgPool, postgres::PgSslMode};
use tokio::sync::OnceCell;

fn setting(key: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| panic!("{key} is unset; run scripts/test-db.sh"))
}

fn config(role: &str, port_key: &str) -> DbConfig {
    let short = role.strip_prefix("feed_").unwrap_or(role);
    let file = Path::new(&setting("FEED_TEST_SECRETS")).join(format!("db_{short}_password"));
    DbConfig {
        host: "127.0.0.1".to_owned(),
        port: setting(port_key).parse().unwrap(),
        name: "feed".to_owned(),
        user: role.to_owned(),
        password: SecretString::from(std::fs::read_to_string(file).unwrap().trim_end()),
        ssl_mode: PgSslMode::Disable,
        ssl_root_cert: None,
        max_connections: 5,
    }
}

/// Settings for connecting to Postgres itself.
#[must_use]
pub fn direct(role: &str) -> DbConfig {
    config(role, "FEED_TEST_PG_PORT")
}

/// Settings for connecting through pgBouncer, like the services do.
#[must_use]
pub fn pooled(role: &str) -> DbConfig {
    config(role, "FEED_TEST_POOL_PORT")
}

/// Applies the migrations, once per test binary.
pub async fn migrate() {
    static MIGRATED: OnceCell<()> = OnceCell::const_new();
    MIGRATED
        .get_or_init(|| async {
            let options = direct("feed_migrator").connect_options();
            let mut migrator = options.connect().await.unwrap();
            MIGRATOR.run(&mut migrator).await.unwrap();
        })
        .await;
}

/// Connects to Postgres directly, with migrations applied.
pub async fn connect(role: &str) -> PgConnection {
    migrate().await;
    direct(role).connect_options().connect().await.unwrap()
}

/// A pool through pgBouncer, with migrations applied.
pub async fn pool(role: &str) -> PgPool {
    migrate().await;
    pooled(role).lazy_pool()
}

/// The master key of [`key_ring`].
pub const KEK: &str = "test:BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";

/// The same key ring for every test, since they share a database.
#[must_use]
pub fn key_ring() -> Arc<KeyRing> {
    Arc::new(KeyRing::parse(&SecretString::from(KEK)).unwrap())
}

/// Settings for connecting to the search server, as the web process and as the
/// worker.
#[must_use]
pub fn search_env() -> Env {
    let url = format!("http://127.0.0.1:{}", setting("FEED_TEST_SEARCH_PORT"));
    let secrets = setting("FEED_TEST_SECRETS");
    Env::from_fn(move |key| match key {
        "FEED_SEARCH_URL" => Some(url.clone()),
        "FEED_SEARCH_KEY_FILE" => Some(format!("{secrets}/search_key")),
        "FEED_SEARCH_MASTER_KEY_FILE" => Some(format!("{secrets}/search_master_key")),
        _ => None,
    })
}
