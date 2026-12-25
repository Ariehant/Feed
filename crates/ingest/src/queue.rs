//! The pool's pgmq queues.

use std::{sync::Arc, time::Duration};

use serde::Serialize;
use sqlx::{PgConnection, PgPool, types::Json};
use tokio::{sync::watch, time::sleep};

use crate::Ingest;

/// How long a message stays hidden once read. If processing fails or the worker
/// dies, it becomes visible again after this long, any number of times.
const RETRY_SECONDS: i32 = 300;

const IDLE: Duration = Duration::from_secs(1);
const AFTER_ERROR: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug)]
pub enum Queue {
    /// Deliveries to more inboxes than are filled at once.
    Fanout,
    /// Pushed documents.
    Webhook,
}

impl Queue {
    fn name(self) -> &'static str {
        match self {
            Self::Fanout => "fanout",
            Self::Webhook => "webhook",
        }
    }
}

impl Ingest {
    /// Processes a queue until told to stop.
    pub async fn run_queue(self: Arc<Self>, queue: Queue, mut stopping: watch::Receiver<bool>) {
        while !*stopping.borrow() {
            let result = match queue {
                Queue::Fanout => self.run_fanout_once().await,
                Queue::Webhook => self.run_webhook_once().await,
            };
            let pause = match result {
                Ok(true) => continue,
                Ok(false) => IDLE,
                Err(error) => {
                    tracing::error!(?queue, %error, "queue not processed");
                    AFTER_ERROR
                }
            };
            tokio::select! {
                () = sleep(pause) => {}
                _ = stopping.changed() => {}
            }
        }
    }
}

pub(crate) async fn send<T: Serialize + Sync>(
    tx: &mut PgConnection,
    queue: Queue,
    message: &Json<T>,
) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pgmq.send($1, $2)")
        .bind(queue.name())
        .bind(message)
        .execute(tx)
        .await?;
    Ok(())
}

pub(crate) async fn receive(
    pool: &PgPool,
    queue: Queue,
) -> Result<Option<(i64, serde_json::Value)>, sqlx::Error> {
    sqlx::query_as("SELECT msg_id, message FROM pgmq.read($1, $2, 1)")
        .bind(queue.name())
        .bind(RETRY_SECONDS)
        .fetch_optional(pool)
        .await
}

pub(crate) async fn delete(
    tx: &mut PgConnection,
    queue: Queue,
    id: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pgmq.delete($1, $2)")
        .bind(queue.name())
        .bind(id)
        .execute(tx)
        .await?;
    Ok(())
}
