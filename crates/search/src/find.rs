//! The web process's side: looks things up, with a key that can do nothing else.

use std::time::Duration;

use feed_common::config::{ConfigError, Env};
use feed_db::TenantTx;
use feed_ingest::inbox::{self, InboxError, Item};
use reqwest::Method;
use serde::Deserialize;
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

use crate::{INDEX, Server};

const TIMEOUT: Duration = Duration::from_secs(5);
const RESULTS: usize = 50;
/// The index also suggests items of the tenant's feeds from before they
/// subscribed. Those drop out, so more may be needed to fill a page.
const SUGGESTIONS: usize = 100;
const ROUNDS: usize = 5;
const MAX_QUERY: usize = 200;

#[derive(Debug, thiserror::Error)]
pub enum SearchError {
    #[error("the search server failed: {0}")]
    Server(#[from] reqwest::Error),
    #[error(transparent)]
    Database(#[from] InboxError),
}

pub struct Search(Server);

#[derive(Deserialize)]
struct Found {
    hits: Vec<Hit>,
}

#[derive(Deserialize)]
struct Hit {
    id: Uuid,
}

async fn begin(pool: &PgPool, tenant: Uuid) -> Result<TenantTx, InboxError> {
    Ok(TenantTx::begin(pool, tenant).await?)
}

impl Search {
    /// Reads `FEED_SEARCH_URL` and `FEED_SEARCH_KEY_FILE`.
    ///
    /// # Errors
    /// If a setting is missing or malformed.
    pub fn from_env(env: &Env) -> Result<Self, ConfigError> {
        Ok(Self(Server::from_env(env, "FEED_SEARCH_KEY", TIMEOUT)?))
    }

    /// The tenant's items that contain every word of `query`, best match first.
    ///
    /// # Errors
    /// If the search server or the database is unavailable.
    pub async fn find(
        &self,
        pool: &PgPool,
        tenant: Uuid,
        query: &str,
    ) -> Result<Vec<Item>, SearchError> {
        let query: String = query.trim().chars().take(MAX_QUERY).collect();
        // No database connection is held while waiting for the search server.
        // If it hangs, only search does.
        let feeds = inbox::feeds(&mut begin(pool, tenant).await?).await?;
        let mut found = Vec::new();
        if query.is_empty() || feeds.is_empty() {
            return Ok(found);
        }
        for round in 0..ROUNDS {
            let suggested = self.suggest(&query, &feeds, round * SUGGESTIONS).await?;
            let mut tx = begin(pool, tenant).await?;
            found.extend(inbox::select(&mut tx, &suggested).await?);
            drop(tx);
            if found.len() >= RESULTS || suggested.len() < SUGGESTIONS {
                break;
            }
        }
        found.truncate(RESULTS);
        Ok(found)
    }

    async fn suggest(
        &self,
        query: &str,
        feeds: &[Uuid],
        offset: usize,
    ) -> Result<Vec<Uuid>, reqwest::Error> {
        // Built from UUIDs only, so nothing can break out of the quotes.
        let feeds: Vec<String> = feeds.iter().map(|feed| format!("\"{feed}\"")).collect();
        let found: Found = self
            .0
            .request(Method::POST, &format!("/indexes/{INDEX}/search"))
            .json(&json!({
                "q": query,
                "filter": format!("feeds IN [{}]", feeds.join(", ")),
                "matchingStrategy": "all",
                "attributesToRetrieve": ["id"],
                "limit": SUGGESTIONS,
                "offset": offset,
            }))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        Ok(found.hits.into_iter().map(|hit| hit.id).collect())
    }
}
