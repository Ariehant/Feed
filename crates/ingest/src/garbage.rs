//! Deletes originals that no row names any more.

use futures_util::{StreamExt, TryStreamExt, stream};
use uuid::Uuid;

use crate::{Ingest, IngestError};

/// Objects looked at in one transaction.
const BATCH: i64 = 200;
const DELETIONS: usize = 8;

impl Ingest {
    /// Announces objects that are about to be uploaded. If no row names them an
    /// hour later, [`Self::delete_objects`] deletes them. `feed` is the one whose
    /// entries will name them, if only one can.
    ///
    /// If one of them is being deleted right now, this waits until it is gone.
    pub(crate) async fn expect_objects(
        &self,
        mut keys: Vec<String>,
        feed: Option<Uuid>,
    ) -> Result<(), IngestError> {
        // In a fixed order, so that two polls cannot deadlock on each other.
        keys.sort_unstable();
        keys.dedup();
        sqlx::query(
            "INSERT INTO app.object_trash (key, feed_id) SELECT key, $2 FROM unnest($1::text[]) AS new (key)
             ON CONFLICT (key) DO UPDATE SET at = now()",
        )
        .bind(keys)
        .bind(feed)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Looks at objects that may have lost their last row, and deletes those that
    /// have. Returns whether there may be more.
    ///
    /// # Errors
    /// If the database or the object store is unavailable. Then it is as if
    /// nothing had been looked at.
    pub async fn delete_objects(&self) -> Result<bool, IngestError> {
        let mut tx = self.pool.begin().await?;
        let due: Vec<(String, Option<Uuid>)> = sqlx::query_as(
            "DELETE FROM app.object_trash WHERE key IN (
                 SELECT key FROM app.object_trash WHERE at < now() - interval '1 hour'
                 ORDER BY at LIMIT $1 FOR UPDATE SKIP LOCKED)
             RETURNING key, feed_id",
        )
        .bind(BATCH)
        .fetch_all(&mut *tx)
        .await?;
        let count = due.len();
        let (keys, feeds): (Vec<_>, Vec<_>) = due.into_iter().unzip();
        let unnamed: Vec<String> = sqlx::query_scalar(
            "SELECT t.key FROM unnest($1::text[], $2::uuid[]) AS t (key, feed_id)
             WHERE NOT EXISTS (SELECT FROM app.items i WHERE i.body_raw_key = t.key)
               AND NOT EXISTS (SELECT FROM app.feed_items e
                               WHERE e.feed_id = t.feed_id AND e.warc_key = t.key)",
        )
        .bind(keys)
        .bind(feeds)
        .fetch_all(&mut *tx)
        .await?;
        let deleted = unnamed.len();
        let deletions = unnamed.into_iter().map(|key| {
            let store = self.store.clone();
            async move { store.delete(&key).await }
        });
        stream::iter(deletions)
            .buffer_unordered(DELETIONS)
            .try_collect::<()>()
            .await?;
        // Until here, whoever wants to upload one of them again waits.
        tx.commit().await?;
        if deleted > 0 {
            tracing::info!(count = deleted, "objects deleted");
        }
        Ok(i64::try_from(count) == Ok(BATCH))
    }
}
