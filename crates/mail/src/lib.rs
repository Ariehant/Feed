//! Outgoing email: queued by the web process, sent by the worker.
//!
//! A queued message is sealed with the tenant's DEK, because it contains an
//! address and usually a live link.

mod sender;

use data_encoding::BASE64;
use feed_crypto::{KeyRing, Purpose};
use feed_db::{
    TenantTx,
    keystore::{self, KeyError},
};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, types::Json};
use uuid::Uuid;

pub use sender::{Sender, SmtpConfig, SmtpSecurity};

const QUEUE: &str = "email";
/// How long a message stays hidden after being read. If the worker dies while
/// sending, the message becomes visible again after this long.
const RETRY_SECONDS: i32 = 120;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Email {
    pub to: String,
    pub subject: String,
    pub body: String,
}

#[derive(Serialize, Deserialize)]
struct Envelope {
    tenant: Uuid,
    sealed: String,
}

#[derive(Debug, thiserror::Error)]
pub enum MailError {
    #[error(transparent)]
    Key(#[from] KeyError),
    #[error(transparent)]
    Database(#[from] sqlx::Error),
    #[error("message does not encode: {0}")]
    Encoding(#[from] serde_json::Error),
}

/// Queues `email` as part of `tx`: it is sent only if the transaction commits.
///
/// # Errors
/// If the message cannot be sealed or stored.
pub async fn enqueue(tx: &mut TenantTx, ring: &KeyRing, email: &Email) -> Result<(), MailError> {
    let plaintext = zeroize::Zeroizing::new(serde_json::to_vec(email)?);
    let sealed = keystore::seal(tx, ring, Purpose::Email, &plaintext).await?;
    let envelope = Envelope {
        tenant: tx.tenant(),
        sealed: BASE64.encode(&sealed),
    };
    sqlx::query("SELECT pgmq.send($1, $2)")
        .bind(QUEUE)
        .bind(Json(envelope))
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// A message taken from the queue. It reappears after a while unless it is
/// [`deleted`](delete).
pub struct Queued {
    pub id: i64,
    /// Counts this read, so it is 1 the first time.
    pub attempt: i32,
    /// `None` if it can never be read: its tenant is gone, or it is corrupt.
    pub email: Option<Email>,
}

/// Takes up to `limit` messages from the queue.
///
/// # Errors
/// If the database is unavailable.
pub async fn receive(pool: &PgPool, ring: &KeyRing, limit: i32) -> Result<Vec<Queued>, MailError> {
    let rows: Vec<(i64, i32, serde_json::Value)> =
        sqlx::query_as("SELECT msg_id, read_ct, message FROM pgmq.read($1, $2, $3)")
            .bind(QUEUE)
            .bind(RETRY_SECONDS)
            .bind(limit)
            .fetch_all(pool)
            .await?;
    let mut queued = Vec::with_capacity(rows.len());
    for (id, attempt, message) in rows {
        let email = match open(pool, ring, message).await {
            Ok(email) => Some(email),
            // Transient. The message is left alone and comes back by itself.
            Err(MailError::Database(error) | MailError::Key(KeyError::Database(error))) => {
                return Err(error.into());
            }
            Err(error) => {
                tracing::warn!(id, %error, "queued email is unreadable");
                None
            }
        };
        queued.push(Queued { id, attempt, email });
    }
    Ok(queued)
}

async fn open(
    pool: &PgPool,
    ring: &KeyRing,
    message: serde_json::Value,
) -> Result<Email, MailError> {
    let envelope: Envelope = serde_json::from_value(message)?;
    let sealed = BASE64
        .decode(envelope.sealed.as_bytes())
        .map_err(|_| KeyError::Crypto(feed_crypto::CryptoError::Format))?;
    let mut tx = TenantTx::begin(pool, envelope.tenant).await?;
    let plaintext = keystore::open(&mut tx, ring, Purpose::Email, &sealed).await?;
    Ok(serde_json::from_slice(&plaintext)?)
}

/// Removes a message for good.
///
/// # Errors
/// If the database is unavailable.
pub async fn delete(pool: &PgPool, id: i64) -> Result<(), MailError> {
    sqlx::query("SELECT pgmq.delete($1, $2)")
        .bind(QUEUE)
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}
