//! Browsers that were signed in to an account before. That is no right to
//! anything, but whoever has one is not a stranger who guesses, see `throttle`.

use data_encoding::BASE64URL_NOPAD;
use feed_crypto::Purpose;
use feed_db::{TenantTx, keystore};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::{Auth, AuthError, Client};

/// How long a browser is remembered.
pub const REMEMBERED: Duration = Duration::days(180);

impl Auth {
    /// A mark for the browser that `user` is using. Only this tenant's key makes
    /// them, so there is no need to keep a list.
    pub(crate) async fn mark_device(
        &self,
        tx: &mut TenantTx,
        user: Uuid,
    ) -> Result<String, AuthError> {
        let now = OffsetDateTime::now_utc().unix_timestamp().to_be_bytes();
        let sealed = keystore::seal(tx, &self.ring, Purpose::Device(user), &now).await?;
        Ok(BASE64URL_NOPAD.encode(&sealed))
    }

    /// The mark of `client`, if it is one for the account with this address.
    pub(crate) async fn known_device<'a>(
        &self,
        email: &str,
        client: &'a Client,
    ) -> Result<Option<&'a str>, AuthError> {
        let Ok(sealed) = BASE64URL_NOPAD.decode(client.device.as_bytes()) else {
            return Ok(None);
        };
        if sealed.is_empty() {
            return Ok(None);
        }
        let Some(tenant) = self.tenant_for_email(email).await? else {
            return Ok(None);
        };
        let mut tx = TenantTx::begin(&self.pool, tenant).await?;
        let user = sqlx::query_scalar("SELECT id FROM app.users WHERE email = $1")
            .bind(email)
            .fetch_optional(&mut *tx)
            .await?;
        let Some(user) = user else {
            return Ok(None);
        };
        // Whatever is wrong with it, it is then no mark.
        let Ok(at) = keystore::open(&mut tx, &self.ring, Purpose::Device(user), &sealed).await
        else {
            return Ok(None);
        };
        let at = at.as_slice().try_into().map_or(0, i64::from_be_bytes);
        let age = OffsetDateTime::now_utc().unix_timestamp() - at;
        Ok((age < REMEMBERED.whole_seconds()).then_some(&client.device))
    }
}
