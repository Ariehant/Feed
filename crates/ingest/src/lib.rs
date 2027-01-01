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
    /// The tenant's pushed documents arrive faster than they can be processed.
    #[error("too many pushed documents are waiting")]
    Backlog,
    /// The feed brought as much today as a feed may.
    #[error("the feed's limit for today is reached")]
    Budget,
    /// Another worker took over because this one was too slow.
    #[error("the lease on the feed was lost")]
    LeaseLost,
}

impl IngestError {
    /// Whether it will happen again, because it is about what was to be saved and
    /// not about what it is saved to.
    fn is_permanent(&self) -> bool {
        match self {
            Self::Task(error) => error.is_panic(),
            Self::Encoding(_) => true,
            // Data that does not fit its type, a constraint or an index.
            Self::Database(sqlx::Error::Database(error)) => error
                .code()
                .is_some_and(|code| ["22", "23", "54"].contains(&&code[..2])),
            _ => false,
        }
    }
}

/// What a parser made of a document, run on a thread of its own.
fn parsed<T>(
    result: Result<Result<T, adapter::ParseError>, tokio::task::JoinError>,
) -> Result<Result<T, adapter::ParseError>, IngestError> {
    match result {
        Ok(result) => Ok(result),
        Err(error) if error.is_panic() => Ok(Err(adapter::ParseError::Crashed(error))),
        Err(error) => Err(error.into()),
    }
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
