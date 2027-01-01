//! The pool's pgmq queues.

use std::{sync::Arc, time::Duration};

use serde::Serialize;
use sqlx::{PgConnection, PgPool, types::Json};
use tokio::{sync::watch, time::sleep};

use crate::Ingest;

/// How long a message stays hidden once read. If processing fails or the worker
/// dies, it becomes visible again after this long, any number of times.
const RETRY_SECONDS: i32 = 300;

/// Something that failed this often, over a day, will fail the next time too.
const ATTEMPTS: i32 = 288;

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
        let mut failures = 0;
        while !*stopping.borrow() {
            let result = match queue {
                Queue::Fanout => self.run_fanout_once().await,
                Queue::Webhook => self.run_webhook_once().await,
            };
            let pause = match result {
                Ok(true) => {
                    failures = 0;
                    continue;
                }
                Ok(false) => IDLE,
                Err(error) => {
                    tracing::error!(?queue, %error, "queue not processed");
                    // It may be just this one, and the others should not wait for it.
                    failures += 1;
                    if failures < 3 { IDLE } else { AFTER_ERROR }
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

pub(crate) struct Received {
    pub id: i64,
    pub message: serde_json::Value,
}

/// The next message, if there is any. Gives up on those that keep failing.
pub(crate) async fn receive(pool: &PgPool, queue: Queue) -> Result<Option<Received>, sqlx::Error> {
    loop {
        let next: Option<(i64, i32, serde_json::Value)> =
            sqlx::query_as("SELECT msg_id, read_ct, message FROM pgmq.read($1, $2, 1)")
                .bind(queue.name())
                .bind(RETRY_SECONDS)
                .fetch_optional(pool)
                .await?;
        let Some((id, reads, message)) = next else {
            return Ok(None);
        };
        if reads <= ATTEMPTS {
            return Ok(Some(Received { id, message }));
        }
        tracing::error!(?queue, id, "given up on after many attempts");
        delete(&mut *pool.acquire().await?, queue, id).await?;
    }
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
