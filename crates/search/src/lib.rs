//! Full text search, by Meilisearch.
//!
//! The index holds each item of the pool once, with the feeds that brought it.
//! It only suggests ids: what a tenant gets to see is decided by row level
//! security in Postgres, so a mistake here can hide a result but not leak one.

mod find;
mod index;

use std::time::Duration;

use feed_common::config::{ConfigError, Env};
use reqwest::{Client, Method, RequestBuilder};
use secrecy::{ExposeSecret, SecretString};
use url::Url;

pub use find::{Search, SearchError};
pub use index::Indexer;

const INDEX: &str = "items";
/// Identifies the web process's key. Meilisearch derives a key from its id and
/// the master key, so `scripts/dev-secrets.sh` can compute it, and names the same id.
const WEB_KEY_ID: &str = "6c9d3f3e-6a0a-4a55-9b1a-2f6a5d6e1a01";

/// The connection to Meilisearch.
struct Server {
    client: Client,
    url: Url,
    key: SecretString,
}

impl Server {
    fn from_env(env: &Env, key: &str, timeout: Duration) -> Result<Self, ConfigError> {
        let url: Url = env.required("FEED_SEARCH_URL")?;
        // On the internal network, never through a proxy.
        let client = Client::builder()
            .no_proxy()
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|error| ConfigError::Invalid {
                key: "FEED_SEARCH_URL".to_owned(),
                reason: error.to_string(),
            })?;
        Ok(Self {
            client,
            url,
            key: env.secret(key)?,
        })
    }

    fn request(&self, method: Method, path: &str) -> RequestBuilder {
        let mut url = self.url.clone();
        url.set_path(path);
        self.client
            .request(method, url)
            .bearer_auth(self.key.expose_secret())
    }
}
