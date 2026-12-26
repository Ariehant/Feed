//! The worker's side: keeps the index in step with the pool.

use std::{sync::Arc, time::Duration};

use feed_common::config::{ConfigError, Env};
use reqwest::{Method, RequestBuilder, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{FromRow, PgPool};
use tokio::{sync::watch, time::sleep};
use uuid::Uuid;

use crate::{INDEX, Server, WEB_KEY_ID};

const TIMEOUT: Duration = Duration::from_secs(20);
const IDLE: Duration = Duration::from_secs(1);
const ERROR: Duration = Duration::from_secs(10);
const BATCH: i64 = 200;
/// Per item. With the batch size, this bounds the memory it takes.
const MAX_BODY: i32 = 10_000;
/// How often to ask whether a task is done, and how many times.
const TASK_POLL: Duration = Duration::from_millis(50);
const TASK_POLLS: usize = 400;

#[derive(Debug, thiserror::Error)]
pub enum IndexError {
    #[error(transparent)]
    Database(#[from] sqlx::Error),
    #[error(transparent)]
    Server(#[from] reqwest::Error),
    #[error("the search server refused: {0}")]
    Refused(String),
    #[error("the search server is busy")]
    Busy,
}

pub struct Indexer {
    pool: PgPool,
    server: Server,
}

#[derive(Debug, FromRow, Serialize)]
struct Document {
    id: Uuid,
    title: String,
    body: String,
    url: Option<String>,
    feeds: Vec<Uuid>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Enqueued {
    task_uid: u64,
}

#[derive(Deserialize)]
struct Task {
    status: String,
    error: Option<Value>,
}

impl Indexer {
    /// Reads `FEED_SEARCH_URL` and `FEED_SEARCH_MASTER_KEY_FILE`.
    ///
    /// # Errors
    /// If a setting is missing or malformed.
    pub fn from_env(env: &Env, pool: PgPool) -> Result<Self, ConfigError> {
        let server = Server::from_env(env, "FEED_SEARCH_MASTER_KEY", TIMEOUT)?;
        Ok(Self { pool, server })
    }

    /// Indexes whatever is queued, until told to stop.
    pub async fn run(self: Arc<Self>, mut stopping: watch::Receiver<bool>) {
        let mut ready = false;
        while !*stopping.borrow() {
            let done = async {
                if !ready {
                    self.prepare().await?;
                    ready = true;
                }
                self.index_batch().await
            };
            let pause = match done.await {
                Ok(0) => IDLE,
                Ok(_) => continue,
                Err(error) => {
                    tracing::warn!(%error, "indexing for search failed");
                    // It may have come back empty.
                    ready = false;
                    ERROR
                }
            };
            tokio::select! {
                () = sleep(pause) => {}
                _ = stopping.changed() => {}
            }
        }
    }

    /// Sets the server up. If it has no index, because it is new or lost its
    /// data, every item is queued.
    ///
    /// # Errors
    /// If the server or the database is unavailable.
    pub async fn prepare(&self) -> Result<(), IndexError> {
        let key = json!({
            "uid": WEB_KEY_ID,
            "description": "web",
            "actions": ["search"],
            "indexes": [INDEX],
            "expiresAt": null,
        });
        let created = self.server.request(Method::POST, "/keys").json(&key);
        let created = created.send().await?;
        if created.status() != StatusCode::CONFLICT {
            created.error_for_status()?;
        }

        let path = format!("/indexes/{INDEX}");
        let known = self.server.request(Method::GET, &path).send().await?;
        let new = known.status() == StatusCode::NOT_FOUND;
        if new {
            let index = json!({ "uid": INDEX, "primaryKey": "id" });
            self.run_task(self.server.request(Method::POST, "/indexes").json(&index))
                .await?;
        } else {
            known.error_for_status()?;
        }
        let settings = json!({
            "searchableAttributes": ["title", "body", "url"],
            "filterableAttributes": ["feeds"],
            "displayedAttributes": ["id"],
            // CVE-2026-1234 is not a misspelt CVE-2026-1235.
            "typoTolerance": { "disableOnNumbers": true },
        });
        let path = format!("{path}/settings");
        self.run_task(self.server.request(Method::PATCH, &path).json(&settings))
            .await?;
        if new {
            sqlx::query("SELECT app.queue_all_for_search()")
                .execute(&self.pool)
                .await?;
        }
        Ok(())
    }

    /// Brings the index up to date for one batch of queued items, and returns
    /// how many there were. Zero also if another worker is at it.
    ///
    /// # Errors
    /// If the server or the database is unavailable. The batch stays queued.
    pub async fn index_batch(&self) -> Result<usize, IndexError> {
        // Held to the end: two at once could overwrite new with old.
        let mut tx = self.pool.begin().await?;
        let alone: bool = sqlx::query_scalar(
            "SELECT pg_try_advisory_xact_lock(hashtextextended('app.search_queue', 0))",
        )
        .fetch_one(&mut *tx)
        .await?;
        if !alone {
            return Ok(0);
        }
        let queued: Vec<(i64, Uuid)> =
            sqlx::query_as("SELECT id, item_id FROM app.search_queue ORDER BY id LIMIT $1")
                .bind(BATCH)
                .fetch_all(&mut *tx)
                .await?;
        if queued.is_empty() {
            return Ok(0);
        }
        let (rows, mut items): (Vec<i64>, Vec<Uuid>) = queued.into_iter().unzip();
        items.sort_unstable();
        items.dedup();
        let documents: Vec<Document> = sqlx::query_as(
            "SELECT i.id, i.title, left(i.body_clean, $2) AS body, i.url,
                    array_agg(DISTINCT f.feed_id) AS feeds
             FROM app.items i JOIN app.feed_items f ON f.item_id = i.id
             WHERE i.id = ANY ($1) GROUP BY i.id",
        )
        .bind(&items)
        .bind(MAX_BODY)
        .fetch_all(&mut *tx)
        .await?;
        // No longer brought by any feed, or deleted.
        items.retain(|item| !documents.iter().any(|document| document.id == *item));

        let path = format!("/indexes/{INDEX}/documents");
        if !documents.is_empty() {
            let request = self.server.request(Method::POST, &path).json(&documents);
            self.run_task(request).await?;
        }
        if !items.is_empty() {
            let path = format!("{path}/delete-batch");
            self.run_task(self.server.request(Method::POST, &path).json(&items))
                .await?;
        }
        sqlx::query("DELETE FROM app.search_queue WHERE id = ANY ($1)")
            .bind(&rows)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(rows.len())
    }

    /// Meilisearch only queues what it is asked to do. Waits until it is done.
    async fn run_task(&self, request: RequestBuilder) -> Result<(), IndexError> {
        let enqueued: Enqueued = request.send().await?.error_for_status()?.json().await?;
        let path = format!("/tasks/{}", enqueued.task_uid);
        for _ in 0..TASK_POLLS {
            let task: Task = self
                .server
                .request(Method::GET, &path)
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            match task.status.as_str() {
                "succeeded" => return Ok(()),
                "failed" | "canceled" => {
                    let code = task
                        .error
                        .and_then(|error| error["code"].as_str().map(str::to_owned));
                    // Another worker made it in the meantime.
                    if code.as_deref() == Some("index_already_exists") {
                        return Ok(());
                    }
                    return Err(IndexError::Refused(code.unwrap_or(task.status)));
                }
                _ => sleep(TASK_POLL).await,
            }
        }
        Err(IndexError::Busy)
    }
}
