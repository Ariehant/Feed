//! Postgres access: connection settings, pools and embedded migrations,
//! tenant-scoped transactions, the audit log and the key store.

pub mod audit;
pub mod keystore;
mod tenant;

use std::time::Duration;

use feed_common::config::{ConfigError, Env};
use secrecy::{ExposeSecret, SecretString};
use sqlx::{
    PgPool,
    migrate::Migrator,
    postgres::{PgConnectOptions, PgPoolOptions, PgSslMode},
};

pub use tenant::TenantTx;

/// Embedded at compile time, so an image always carries exactly the schema it
/// was built against.
pub static MIGRATOR: Migrator = sqlx::migrate!();

/// Connection settings for one database role.
#[derive(Debug)]
pub struct DbConfig {
    pub host: String,
    pub port: u16,
    pub name: String,
    pub user: String,
    pub password: SecretString,
    pub ssl_mode: PgSslMode,
    pub ssl_root_cert: Option<String>,
    pub max_connections: u32,
}

impl DbConfig {
    /// Reads the `FEED_DB_*` settings. TLS defaults to `verify-full`; relaxing
    /// it has to be written down in the deployment.
    ///
    /// # Errors
    /// If a required setting is missing or malformed.
    pub fn from_env(env: &Env) -> Result<Self, ConfigError> {
        Ok(Self {
            host: env.required("FEED_DB_HOST")?,
            port: env.optional("FEED_DB_PORT")?.unwrap_or(5432),
            name: env.required("FEED_DB_NAME")?,
            user: env.required("FEED_DB_USER")?,
            password: env.secret("FEED_DB_PASSWORD")?,
            ssl_mode: env
                .optional("FEED_DB_SSLMODE")?
                .unwrap_or(PgSslMode::VerifyFull),
            ssl_root_cert: env.optional("FEED_DB_SSLROOTCERT")?,
            max_connections: env.optional("FEED_DB_MAX_CONNECTIONS")?.unwrap_or(10),
        })
    }

    #[must_use]
    pub fn connect_options(&self) -> PgConnectOptions {
        let options = PgConnectOptions::new_without_pgpass()
            .host(&self.host)
            .port(self.port)
            .database(&self.name)
            .username(&self.user)
            .password(self.password.expose_secret())
            .ssl_mode(self.ssl_mode);
        match &self.ssl_root_cert {
            Some(path) => options.ssl_root_cert(path),
            None => options,
        }
    }

    /// Builds a pool that connects on first use, so a service can start, and
    /// report itself unhealthy, while the database is still down.
    #[must_use]
    pub fn lazy_pool(&self) -> PgPool {
        PgPoolOptions::new()
            .max_connections(self.max_connections)
            .acquire_timeout(Duration::from_secs(5))
            .connect_lazy_with(self.connect_options())
    }
}

/// Whether the database currently answers queries.
pub async fn is_reachable(pool: PgPool) -> bool {
    match sqlx::query("SELECT 1").execute(&pool).await {
        Ok(_) => true,
        Err(error) => {
            tracing::warn!(%error, "database health check failed");
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_is_verified_unless_relaxed_explicitly() {
        let path = std::env::temp_dir().join(format!("feed-db-pw-{}", std::process::id()));
        std::fs::write(&path, "pw").unwrap();
        let file = path.to_str().unwrap().to_owned();
        let config = DbConfig::from_env(&Env::from_fn(move |key| match key {
            "FEED_DB_HOST" => Some("db".to_owned()),
            "FEED_DB_NAME" | "FEED_DB_USER" => Some("feed".to_owned()),
            "FEED_DB_PASSWORD_FILE" => Some(file.clone()),
            _ => None,
        }));
        std::fs::remove_file(&path).unwrap();
        assert!(matches!(config.unwrap().ssl_mode, PgSslMode::VerifyFull));
    }
}
