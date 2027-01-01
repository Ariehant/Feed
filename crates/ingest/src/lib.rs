//! The shared fetch pool: polls each feed once for all its subscribers, stores
//! what is new, and delivers it to their inboxes.

pub mod adapter;
mod garbage;
pub mod inbox;
mod item;
mod limits;
pub mod opml;
pub mod packs;
mod poll;
mod queue;
mod save;
mod store;
pub mod subscriptions;
mod text;
mod warc;
pub mod webhook;

use std::sync::Arc;

use feed_crypto::KeyRing;
use feed_db::keystore::KeyError;
use feed_fetch::Fetcher;
use sqlx::PgPool;
use tokio::sync::Semaphore;
use url::Url;
use uuid::Uuid;

pub use queue::Queue;
pub use store::{Store, StoreError};
pub use text::tidy;

/// Something of ours failed, as opposed to a feed. Worth trying again.
#[derive(Debug, thiserror::Error)]
pub enum IngestError {
    #[error("the plan has no room for this source")]
    Suspended,
    #[error(transparent)]
    Database(#[from] sqlx::Error),
    #[error("object storage: {0}")]
    Store(#[from] StoreError),
    #[error(transparent)]
    Key(#[from] KeyError),
    #[error("cannot encode a record: {0}")]
    Encoding(#[from] std::io::Error),
    #[error("a parser task failed: {0}")]
    Task(#[from] tokio::task::JoinError),
    #[error("took too long")]
    Timeout,
    /// Another worker took over because this one was too slow.
    #[error("the lease on the feed was lost")]
    LeaseLost,
}

/// The worker's side of the pool.
pub struct Ingest {
    pool: PgPool,
    ring: Arc<KeyRing>,
    fetcher: Fetcher,
    store: Store,
    /// The `RSSHub` instance that `rsshub://` feeds are fetched from.
    rsshub: Option<Url>,
    /// Marks the feeds this process is polling.
    lease: Uuid,
    fanout_page: i32,
    /// Parsed documents are far larger than their text.
    parsing: Arc<Semaphore>,
}

impl Ingest {
    /// Up to this many inboxes are filled at once. The rest is queued.
    const FANOUT_PAGE: i32 = 5000;

    #[must_use]
    pub fn new(
        pool: PgPool,
        ring: Arc<KeyRing>,
        fetcher: Fetcher,
        store: Store,
        rsshub: Option<Url>,
    ) -> Self {
        Self {
            pool,
            ring,
            fetcher,
            store,
            rsshub,
            lease: Uuid::new_v4(),
            fanout_page: Self::FANOUT_PAGE,
            parsing: Arc::new(Semaphore::new(2)),
        }
    }

    #[must_use]
    pub fn with_fanout_page(self, fanout_page: i32) -> Self {
        Self {
            fanout_page,
            ..self
        }
    }
}
