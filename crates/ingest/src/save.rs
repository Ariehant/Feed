//! Stores the new entries of a document and delivers them.

use std::collections::{HashMap, HashSet};

use bytes::Bytes;
use feed_fetch::Fetched;
use futures_util::{StreamExt, TryStreamExt, stream};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, types::Json};
use uuid::Uuid;

use crate::{
    Ingest, IngestError,
    adapter::{Document, Entry},
    item::Item,
    queue::{self, Queue, Received},
    warc,
};

/// How many entries of a feed's first document are kept. The rest is only
/// remembered as seen, or an old archive would flood the inbox.
const FIRST_ITEMS: usize = 50;
/// New entries handled in one go. Any others are left for the next.
const BATCH: usize = 1000;
const UPLOADS: usize = 8;
/// What the pool takes from one feed in a day, whatever its subscribers' plans
/// are. The text counts, which is about what the database stores.
const ITEMS_A_DAY: i64 = 5000;
const BYTES_A_DAY: i64 = 64 * 1024 * 1024;

/// A document's new entries, uploaded and ready to be saved.
pub(crate) struct Batch {
    entries: Vec<Saved>,
    skipped: Vec<[u8; 32]>,
    warc_key: Option<String>,
    /// There were more new entries than fit.
    pub more: bool,
}

struct Saved {
    key: [u8; 32],
    item: Item,
}

/// A delivery to be continued after a certain tenant.
#[derive(Serialize, Deserialize)]
struct Fanout {
    feed: Uuid,
    items: Vec<Uuid>,
    after: Uuid,
}

impl Ingest {
    /// Finds what is new in `document` and uploads the originals. `response` is
    /// the one it came in, if it was fetched.
    pub(crate) async fn prepare(
        &self,
        feed: Uuid,
        document: Document,
        response: Option<Fetched>,
        first: bool,
    ) -> Result<Batch, IngestError> {
        self.check_budget(feed).await?;
        let mut keys = HashSet::new();
        let mut entries: Vec<([u8; 32], Entry)> = document
            .entries
            .into_iter()
            .map(|entry| (blake3::hash(entry.key.as_bytes()).into(), entry))
            .filter(|(key, _)| keys.insert(*key))
            .collect();
        let keys: Vec<&[u8]> = entries.iter().map(|(key, _)| key.as_slice()).collect();
        let seen: Vec<Vec<u8>> = sqlx::query_scalar(
            "SELECT entry_key FROM app.feed_items WHERE feed_id = $1 AND entry_key = ANY ($2)",
        )
        .bind(feed)
        .bind(keys)
        .fetch_all(&self.pool)
        .await?;
        let seen: HashSet<Vec<u8>> = seen.into_iter().collect();
        entries.retain(|(key, _)| !seen.contains(key.as_slice()));

        // Newest first; entries without a date keep their order at the end.
        entries.sort_by_key(|(_, entry)| std::cmp::Reverse(entry.published_at));
        let skipped = if first && entries.len() > FIRST_ITEMS {
            let old = entries.split_off(FIRST_ITEMS);
            old.into_iter().map(|(key, _)| key).collect()
        } else {
            Vec::new()
        };
        let more = entries.len() > BATCH;
        entries.truncate(BATCH);

        let entries = tokio::task::spawn_blocking(|| {
            let save = |(key, entry)| Saved {
                key,
                item: Item::from(entry),
            };
            entries.into_iter().map(save).collect::<Vec<_>>()
        })
        .await?;
        let mut batch = Batch {
            entries,
            skipped,
            warc_key: None,
            more,
        };
        self.upload(feed, &mut batch, response).await?;
        Ok(batch)
    }

    /// Checked before anything is uploaded. One batch may go over it.
    async fn check_budget(&self, feed: Uuid) -> Result<(), IngestError> {
        let used: Option<(i32, i64)> = sqlx::query_as(
            "SELECT items_today, bytes_today FROM app.feeds
             WHERE id = $1 AND counted_on = app.today()",
        )
        .bind(feed)
        .fetch_optional(&self.pool)
        .await?;
        match used {
            Some((items, bytes)) if i64::from(items) >= ITEMS_A_DAY || bytes >= BYTES_A_DAY => {
                Err(IngestError::Budget)
            }
            _ => Ok(()),
        }
    }

    /// Objects are written before the rows that name them, so no row ever names
    /// a missing object.
    async fn upload(
        &self,
        feed: Uuid,
        batch: &mut Batch,
        response: Option<Fetched>,
    ) -> Result<(), IngestError> {
        if batch.entries.is_empty() {
            return Ok(());
        }
        let keys = batch
            .entries
            .iter()
            .filter_map(|saved| saved.item.raw_hash.as_ref().map(feed_store::raw_key))
            .collect();
        self.expect_objects(keys, None).await?;
        let mut uploads = Vec::new();
        for Saved { item, .. } in &mut batch.entries {
            let raw = Bytes::from(std::mem::take(&mut item.raw));
            if let Some(hash) = &item.raw_hash {
                let (store, key) = (self.store.clone(), feed_store::raw_key(hash));
                uploads.push(async move { store.put(&key, raw).await });
            }
        }
        stream::iter(uploads)
            .buffer_unordered(UPLOADS)
            .try_collect::<()>()
            .await?;
        if let Some(response) = response {
            let (key, record) = tokio::task::spawn_blocking(move || {
                let record = warc::record(&response)?;
                Ok::<_, std::io::Error>((warc::key(&response, &record)?, record))
            })
            .await??;
            self.expect_objects(vec![key.clone()], Some(feed)).await?;
            self.store.put(&key, record.into()).await?;
            batch.warc_key = Some(key);
        }
        Ok(())
    }

    /// Saves a batch and delivers it, as part of the caller's transaction. The
    /// caller must have locked the feed's row, see `app.backfill`.
    pub(crate) async fn save(
        &self,
        tx: &mut PgConnection,
        feed: Uuid,
        batch: &Batch,
    ) -> Result<usize, IngestError> {
        let items: Vec<&Item> = batch.entries.iter().map(|entry| &entry.item).collect();
        let bytes: usize = items.iter().map(|item| item.body.len()).sum();
        sqlx::query(
            "UPDATE app.feeds SET counted_on = app.today(),
                 items_today = CASE WHEN counted_on = app.today() THEN items_today ELSE 0 END + $2,
                 bytes_today = CASE WHEN counted_on = app.today() THEN bytes_today ELSE 0 END + $3
             WHERE id = $1",
        )
        .bind(feed)
        .bind(i32::try_from(items.len()).unwrap_or(i32::MAX))
        .bind(i64::try_from(bytes).unwrap_or(i64::MAX))
        .execute(&mut *tx)
        .await?;
        let ids = insert_items(tx, &items).await?;
        let mut keys: Vec<&[u8]> = Vec::new();
        let mut item_ids: Vec<Option<Uuid>> = Vec::new();
        let mut delivered: Vec<Uuid> = Vec::new();
        for Saved { key, item } in &batch.entries {
            let id = ids.get(item.content_hash.as_slice()).copied();
            keys.push(key);
            item_ids.push(id);
            delivered.extend(id);
        }
        for key in &batch.skipped {
            keys.push(key);
            item_ids.push(None);
        }
        sqlx::query(
            "INSERT INTO app.feed_items (feed_id, entry_key, item_id, warc_key)
             SELECT $1, key, item, CASE WHEN item IS NOT NULL THEN $4 END
             FROM unnest($2::bytea[], $3::uuid[]) AS new (key, item)
             ON CONFLICT DO NOTHING",
        )
        .bind(feed)
        .bind(keys)
        .bind(item_ids)
        .bind(&batch.warc_key)
        .execute(&mut *tx)
        .await?;
        let count = delivered.len();
        if count > 0 {
            let start = Fanout {
                feed,
                items: delivered,
                after: Uuid::nil(),
            };
            self.deliver(tx, start).await?;
        }
        Ok(count)
    }

    /// Fills one page of inboxes and queues the next, if there is one.
    async fn deliver(&self, tx: &mut PgConnection, page: Fanout) -> Result<(), IngestError> {
        // A takedown either waits for this or is seen here.
        let live =
            sqlx::query("SELECT FROM app.feeds WHERE id = $1 AND taken_down_at IS NULL FOR SHARE")
                .bind(page.feed)
                .fetch_optional(&mut *tx)
                .await?;
        if live.is_none() {
            return Ok(());
        }
        let last: Option<Uuid> = sqlx::query_scalar("SELECT app.deliver($1, $2, $3, $4)")
            .bind(page.feed)
            .bind(&page.items)
            .bind(page.after)
            .bind(self.fanout_page)
            .fetch_one(&mut *tx)
            .await?;
        if let Some(after) = last {
            queue::send(tx, Queue::Fanout, &Json(Fanout { after, ..page })).await?;
        }
        Ok(())
    }

    /// Continues one queued delivery. Returns whether there was any.
    ///
    /// # Errors
    /// If the database is unavailable. The delivery is then repeated later.
    pub async fn run_fanout_once(&self) -> Result<bool, IngestError> {
        let Some(Received { id, message }) = queue::receive(&self.pool, Queue::Fanout).await?
        else {
            return Ok(false);
        };
        let mut tx = self.pool.begin().await?;
        match serde_json::from_value(message) {
            Ok(page) => self.deliver(&mut tx, page).await?,
            Err(error) => tracing::error!(id, %error, "unreadable delivery dropped"),
        }
        queue::delete(&mut tx, Queue::Fanout, id).await?;
        tx.commit().await?;
        Ok(true)
    }
}

fn column<'a, T>(items: &[&'a Item], get: impl Fn(&'a Item) -> T) -> Vec<T> {
    items.iter().map(|item| get(item)).collect()
}

/// Inserts items unless the pool has them, and returns all their ids by hash.
async fn insert_items(
    tx: &mut PgConnection,
    items: &[&Item],
) -> Result<HashMap<Vec<u8>, Uuid>, sqlx::Error> {
    if items.is_empty() {
        return Ok(HashMap::new());
    }
    let hashes = column(items, |item| item.content_hash.as_slice());
    // In a fixed order, so that two transactions with common items cannot
    // deadlock on each other.
    sqlx::query(
        "INSERT INTO app.items (id, content_hash, url, canonical_url, title, body_clean,
                                body_raw_key, published_at, simhash, numbers_hash)
         SELECT * FROM unnest($1::uuid[], $2::bytea[], $3::text[], $4::text[], $5::text[],
                              $6::text[], $7::text[], $8::timestamptz[], $9::bigint[], $10::bigint[])
                AS new (id, content_hash)
         ORDER BY new.content_hash
         ON CONFLICT (content_hash) DO NOTHING",
    )
    .bind(column(items, |_| Uuid::new_v4()))
    .bind(&hashes)
    .bind(column(items, |item| item.url.as_deref()))
    .bind(column(items, |item| item.canonical_url.as_deref()))
    .bind(column(items, |item| item.title.as_str()))
    .bind(column(items, |item| item.body.as_str()))
    .bind(column(items, |item| item.raw_hash.as_ref().map(feed_store::raw_key)))
    .bind(column(items, |item| item.published_at))
    .bind(column(items, |item| {
        item.fingerprint.map(|print| print.simhash.cast_signed())
    }))
    .bind(column(items, |item| {
        item.fingerprint.map(|print| print.numbers.cast_signed())
    }))
    .execute(&mut *tx)
    .await?;
    let ids: Vec<(Vec<u8>, Uuid)> =
        sqlx::query_as("SELECT content_hash, id FROM app.items WHERE content_hash = ANY ($1)")
            .bind(&hashes)
            .fetch_all(tx)
            .await?;
    Ok(ids.into_iter().collect())
}
