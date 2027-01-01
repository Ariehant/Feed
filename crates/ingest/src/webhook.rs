//! Sources that push. A sender signs each document, any RSS, Atom or JSON Feed,
//! with a key only it and the tenant know.

use data_encoding::{BASE64, HEXLOWER_PERMISSIVE};
use feed_crypto::{CryptoError, KeyRing, Purpose, Token};
use feed_db::{
    TenantTx,
    keystore::{self, KeyError},
};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use sqlx::{PgPool, types::Json};
use uuid::Uuid;

use crate::{
    Ingest, IngestError,
    adapter::Kind,
    queue::{self, Queue, Received},
};

/// Documents from one tenant look alike to a thousand others only by accident,
/// but the pool is shared, so the queue holds them sealed.
#[derive(Serialize, Deserialize)]
struct Pushed {
    tenant: Uuid,
    feed: Uuid,
    sealed: String,
}

/// Creates the signing key for a webhook feed of the current tenant.
pub(crate) async fn create_secret(
    tx: &mut TenantTx,
    ring: &KeyRing,
    feed: Uuid,
) -> Result<Token, KeyError> {
    let secret = Token::generate();
    let purpose = Purpose::WebhookSecret(feed);
    let sealed = keystore::seal(tx, ring, purpose, secret.as_str().as_bytes()).await?;
    sqlx::query("INSERT INTO app.webhooks (feed_id, tenant_id, secret) VALUES ($1, $2, $3)")
        .bind(feed)
        .bind(tx.tenant())
        .bind(sealed)
        .execute(&mut **tx)
        .await?;
    Ok(secret)
}

/// Documents of one tenant that wait to be processed. One is at most a megabyte
/// and takes far less than a second, so nobody waits long for the others.
const MAX_WAITING: i32 = 50;

/// Checks a pushed document's signature and queues it. `signature` has the form
/// `sha256=<hex>`, an HMAC of the body. Returns whether it was accepted.
///
/// # Errors
/// [`IngestError::Suspended`] if the plan has no room for the source,
/// [`IngestError::Backlog`] if too much is waiting, or if the database is
/// unavailable.
pub async fn accept(
    pool: &PgPool,
    ring: &KeyRing,
    feed: Uuid,
    signature: &str,
    body: &[u8],
) -> Result<bool, IngestError> {
    let tenant: Option<Uuid> = sqlx::query_scalar("SELECT app.tenant_for_webhook($1)")
        .bind(feed)
        .fetch_one(pool)
        .await?;
    let Some(tenant) = tenant else {
        return Ok(false);
    };
    let mut tx = TenantTx::begin(pool, tenant).await?;
    let sealed: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT secret FROM app.webhooks WHERE feed_id = $1")
            .bind(feed)
            .fetch_optional(&mut *tx)
            .await?;
    let Some(sealed) = sealed else {
        return Ok(false);
    };
    let secret = keystore::open(&mut tx, ring, Purpose::WebhookSecret(feed), &sealed).await?;
    if !is_signed(&secret, signature, body) {
        return Ok(false);
    }
    // Said only to the right sender, who might otherwise wonder.
    let suspended: Option<bool> =
        sqlx::query_scalar("SELECT suspended FROM app.subscriptions WHERE feed_id = $1")
            .bind(feed)
            .fetch_optional(&mut *tx)
            .await?;
    if suspended == Some(true) {
        return Err(IngestError::Suspended);
    }
    let room: bool = sqlx::query_scalar("SELECT app.has_webhook_room($1)")
        .bind(MAX_WAITING)
        .fetch_one(&mut *tx)
        .await?;
    if !room {
        return Err(IngestError::Backlog);
    }
    let sealed = keystore::seal(&mut tx, ring, Purpose::WebhookBody, body).await?;
    let pushed = Pushed {
        tenant,
        feed,
        sealed: BASE64.encode(&sealed),
    };
    queue::send(&mut tx, Queue::Webhook, &Json(pushed)).await?;
    tx.commit().await?;
    Ok(true)
}

fn is_signed(secret: &[u8], signature: &str, body: &[u8]) -> bool {
    let claimed = signature
        .strip_prefix("sha256=")
        .and_then(|hex| HEXLOWER_PERMISSIVE.decode(hex.as_bytes()).ok());
    let (Some(claimed), Ok(mut mac)) = (claimed, Hmac::<Sha256>::new_from_slice(secret)) else {
        return false;
    };
    mac.update(body);
    // Compares in constant time.
    mac.verify_slice(&claimed).is_ok()
}

impl Ingest {
    /// Processes one pushed document. Returns whether there was any.
    ///
    /// # Errors
    /// If something of ours failed. The document is then tried again later.
    pub async fn run_webhook_once(&self) -> Result<bool, IngestError> {
        let Some(Received { id, message }) = queue::receive(&self.pool, Queue::Webhook).await?
        else {
            return Ok(false);
        };
        let (feed, body) = match self.open_pushed(message).await {
            Ok(opened) => opened,
            Err(IngestError::Database(error) | IngestError::Key(KeyError::Database(error))) => {
                return Err(error.into());
            }
            Err(error) => {
                // Its tenant is gone, or it is corrupt. No retry can help.
                tracing::warn!(id, %error, "pushed document is unreadable");
                queue::delete(&mut *self.pool.acquire().await?, Queue::Webhook, id).await?;
                return Ok(true);
            }
        };
        let turn = self.parsing.clone().acquire_owned().await;
        let parsed = tokio::task::spawn_blocking(move || {
            let _turn = turn;
            Kind::Webhook.parse(&body, None)
        });
        let (batch, failure) = match crate::parsed(parsed.await)? {
            Ok(document) => match self.prepare(feed, document, None, false).await {
                Err(error) if error.is_permanent() => {
                    tracing::error!(%feed, %error, "pushed document cannot be saved");
                    (None, Some("unusable"))
                }
                Err(IngestError::Budget) => (None, Some("too_many_items")),
                batch => (Some(batch?), None),
            },
            Err(error) => {
                tracing::info!(%feed, %error, "pushed document failed");
                (None, Some(error.code()))
            }
        };
        let mut tx = self.pool.begin().await?;
        let updated = sqlx::query(
            "UPDATE app.feeds SET last_error = $2,
                 fail_count = CASE WHEN $2 IS NULL THEN 0 ELSE fail_count + 1 END,
                 last_success_at = CASE WHEN $2 IS NULL THEN now() ELSE last_success_at END
             WHERE id = $1 AND taken_down_at IS NULL",
        )
        .bind(feed)
        .bind(failure)
        .execute(&mut *tx)
        .await?;
        let mut more = false;
        // Otherwise the source is gone, and with it what came from there.
        if updated.rows_affected() == 1
            && let Some(batch) = &batch
        {
            self.save(&mut tx, feed, batch).await?;
            more = batch.more;
        }
        // Otherwise it comes back, and continues with the entries still unseen.
        if !more {
            queue::delete(&mut tx, Queue::Webhook, id).await?;
        }
        tx.commit().await?;
        Ok(true)
    }

    async fn open_pushed(
        &self,
        message: serde_json::Value,
    ) -> Result<(Uuid, Vec<u8>), IngestError> {
        let corrupt = || IngestError::Key(KeyError::Crypto(CryptoError::Format));
        let pushed: Pushed = serde_json::from_value(message).map_err(|_| corrupt())?;
        let sealed = BASE64
            .decode(pushed.sealed.as_bytes())
            .map_err(|_| corrupt())?;
        let mut tx = TenantTx::begin(&self.pool, pushed.tenant).await?;
        let body = keystore::open(&mut tx, &self.ring, Purpose::WebhookBody, &sealed).await?;
        Ok((pushed.feed, body.to_vec()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signatures_follow_the_common_format() {
        // The example from GitHub's documentation on validating deliveries.
        let secret = b"It's a Secret to Everybody";
        let body = b"Hello, World!";
        let good = "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17";
        assert!(is_signed(secret, good, body));
        assert!(!is_signed(b"other", good, body));
        assert!(!is_signed(secret, good, b"Hello, World?"));
        for bad in [
            "",
            "sha256=",
            &good[7..],
            &good[..60],
            "sha1=00",
            "sha256=zz",
        ] {
            assert!(!is_signed(secret, bad, body), "{bad}");
        }
    }
}
