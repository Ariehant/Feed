//! Second factor: enrolment, use, recovery codes.

use data_encoding::{BASE32_NOPAD, BASE32_NOPAD_NOCASE};
use feed_crypto::{Purpose, Token, hash_credential};
use feed_db::{TenantTx, audit, keystore};
use serde::Serialize;
use serde_json::json;
use url::Url;
use uuid::Uuid;

use crate::{Auth, AuthError, Role, Session, session, throttle, totp};

const SECRET_BYTES: usize = 20;
const RECOVERY_CODES: usize = 10;
const RECOVERY_CODE_BYTES: usize = 10;
const ISSUER: &str = "Feed";

/// What an authenticator app needs. Shown once.
#[derive(Serialize)]
pub struct TotpSetup {
    pub secret: String,
    pub uri: String,
}

impl Auth {
    /// Completes a sign-in with a TOTP or recovery code, and returns the token
    /// that replaces the pending one.
    ///
    /// # Errors
    /// [`AuthError::Code`], or [`AuthError::Throttled`].
    pub async fn complete_login(&self, session: &Session, code: &str) -> Result<Token, AuthError> {
        if !session.awaiting_totp {
            return Err(AuthError::Conflict);
        }
        // Before `tx`, so that it sticks if `tx` rolls back and no request ever
        // holds two connections.
        throttle::SECOND_FACTOR
            .attempt(&self.pool, &session.user_id.to_string())
            .await?;
        let (mut tx, method) = self.check_second_factor(session, code).await?;
        let token = session::rotate(&mut tx, session.id).await?;
        let details = json!({ "method": method });
        audit::record(&mut tx, "sign_in.completed", session.actor(), details).await?;
        tx.commit().await?;
        self.second_factor_accepted(session).await?;
        Ok(token)
    }

    /// Creates a secret, which takes effect once a code from it is confirmed.
    ///
    /// # Errors
    /// [`AuthError::Conflict`] if a second factor is already on.
    pub async fn set_up_totp(&self, session: &Session) -> Result<TotpSetup, AuthError> {
        if session.totp_enabled {
            return Err(AuthError::Conflict);
        }
        let secret = random::<SECRET_BYTES>()?;
        let mut tx = TenantTx::begin(&self.pool, session.tenant_id).await?;
        let purpose = Purpose::Totp(session.user_id);
        let sealed = keystore::seal(&mut tx, &self.ring, purpose, &secret).await?;
        sqlx::query("UPDATE app.users SET totp_pending = $1 WHERE id = $2 AND totp_secret IS NULL")
            .bind(sealed)
            .bind(session.user_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;

        let secret = BASE32_NOPAD.encode(&secret);
        let mut uri = Url::parse("otpauth://totp/").map_err(|e| AuthError::Internal(e.into()))?;
        uri.set_path(&format!("{ISSUER}:{}", session.email));
        uri.query_pairs_mut()
            .append_pair("secret", &secret)
            .append_pair("issuer", ISSUER);
        Ok(TotpSetup {
            secret,
            uri: uri.into(),
        })
    }

    /// Turns the second factor on. Ends the user's other sessions, and returns a
    /// new token for this one and the recovery codes, which are shown only now.
    ///
    /// # Errors
    /// [`AuthError::Conflict`] without a pending setup, or [`AuthError::Code`].
    pub async fn enable_totp(
        &self,
        session: &Session,
        code: &str,
    ) -> Result<(Token, Vec<String>), AuthError> {
        let subject = session.user_id.to_string();
        throttle::SECOND_FACTOR
            .attempt(&self.pool, &subject)
            .await?;
        let mut tx = TenantTx::begin(&self.pool, session.tenant_id).await?;
        let pending: Option<Vec<u8>> = sqlx::query_scalar(
            "SELECT totp_pending FROM app.users
             WHERE id = $1 AND totp_secret IS NULL FOR NO KEY UPDATE",
        )
        .bind(session.user_id)
        .fetch_optional(&mut *tx)
        .await?
        .flatten();
        let pending = pending.ok_or(AuthError::Conflict)?;
        let purpose = Purpose::Totp(session.user_id);
        let secret = keystore::open(&mut tx, &self.ring, purpose, &pending).await?;
        let Some(step) = totp::matching_step(&secret, code.trim(), 0) else {
            return Err(reject(tx, session).await?);
        };
        sqlx::query(
            "UPDATE app.users
             SET totp_secret = totp_pending, totp_pending = NULL, totp_last_step = $1
             WHERE id = $2",
        )
        .bind(step)
        .bind(session.user_id)
        .execute(&mut *tx)
        .await?;

        let mut codes = Vec::with_capacity(RECOVERY_CODES);
        for _ in 0..RECOVERY_CODES {
            let code = BASE32_NOPAD.encode(&random::<RECOVERY_CODE_BYTES>()?);
            sqlx::query(
                "INSERT INTO app.recovery_codes (tenant_id, user_id, code_hash)
                 VALUES ($1, $2, $3)",
            )
            .bind(session.tenant_id)
            .bind(session.user_id)
            .bind(hash_credential(&code))
            .execute(&mut *tx)
            .await?;
            codes.push(format!("{}-{}", &code[..8], &code[8..]));
        }
        session::delete_sessions(&mut tx, session.user_id, Some(session.id)).await?;
        let token = session::rotate(&mut tx, session.id).await?;
        let by = session.actor();
        audit::record(&mut tx, "second_factor.enabled", by, json!({})).await?;
        tx.commit().await?;
        throttle::SECOND_FACTOR.clear(&self.pool, &subject).await?;
        Ok((token, codes))
    }

    /// Turns the second factor off, given a current code.
    ///
    /// # Errors
    /// [`AuthError::Forbidden`] for superadmins, or [`AuthError::Code`].
    pub async fn disable_totp(&self, session: &Session, code: &str) -> Result<Token, AuthError> {
        if session.role == Role::Superadmin {
            return Err(AuthError::Forbidden);
        }
        if !session.totp_enabled {
            return Err(AuthError::Conflict);
        }
        // Before `tx`, so that it sticks if `tx` rolls back and no request ever
        // holds two connections.
        throttle::SECOND_FACTOR
            .attempt(&self.pool, &session.user_id.to_string())
            .await?;
        let (mut tx, method) = self.check_second_factor(session, code).await?;
        sqlx::query("UPDATE app.users SET totp_secret = NULL, totp_pending = NULL WHERE id = $1")
            .bind(session.user_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM app.recovery_codes WHERE user_id = $1")
            .bind(session.user_id)
            .execute(&mut *tx)
            .await?;
        let token = session::rotate(&mut tx, session.id).await?;
        let details = json!({ "method": method });
        audit::record(&mut tx, "second_factor.disabled", session.actor(), details).await?;
        tx.commit().await?;
        self.second_factor_accepted(session).await?;
        Ok(token)
    }

    /// Checks a code from the app once more, of somebody who is signed in. The
    /// returned transaction is for what this permits, and must be committed, or
    /// the code could be used again. Then call
    /// [`second_factor_accepted`](Self::second_factor_accepted).
    ///
    /// # Errors
    /// [`AuthError::Code`], or [`AuthError::Throttled`].
    pub async fn confirm_totp(&self, session: &Session, code: &str) -> Result<TenantTx, AuthError> {
        throttle::SECOND_FACTOR
            .attempt(&self.pool, &session.user_id.to_string())
            .await?;
        let mut tx = TenantTx::begin(&self.pool, session.tenant_id).await?;
        if !self.use_totp(&mut tx, session.user_id, code).await? {
            return Err(reject(tx, session).await?);
        }
        Ok(tx)
    }

    /// Accepts a TOTP code or a recovery code, and uses it up in the returned
    /// transaction. Also returns which it was. The caller has already counted the
    /// attempt.
    async fn check_second_factor(
        &self,
        session: &Session,
        code: &str,
    ) -> Result<(TenantTx, &'static str), AuthError> {
        let mut tx = TenantTx::begin(&self.pool, session.tenant_id).await?;
        if self.use_totp(&mut tx, session.user_id, code).await? {
            return Ok((tx, "app"));
        }
        if use_recovery_code(&mut tx, session.user_id, code).await? {
            return Ok((tx, "recovery_code"));
        }
        Err(reject(tx, session).await?)
    }

    async fn use_totp(&self, tx: &mut TenantTx, user: Uuid, code: &str) -> Result<bool, AuthError> {
        // The row lock makes simultaneous uses of one code take turns.
        let (sealed, last_step): (Option<Vec<u8>>, i64) = sqlx::query_as(
            "SELECT totp_secret, totp_last_step FROM app.users WHERE id = $1 FOR NO KEY UPDATE",
        )
        .bind(user)
        .fetch_one(&mut **tx)
        .await?;
        let sealed = sealed.ok_or(AuthError::Conflict)?;
        let secret = keystore::open(tx, &self.ring, Purpose::Totp(user), &sealed).await?;
        let Some(step) = totp::matching_step(&secret, code.trim(), last_step) else {
            return Ok(false);
        };
        sqlx::query("UPDATE app.users SET totp_last_step = $1 WHERE id = $2")
            .bind(step)
            .bind(user)
            .execute(&mut **tx)
            .await?;
        Ok(true)
    }

    /// Forgets earlier wrong codes.
    ///
    /// # Errors
    /// If the database is unavailable.
    pub async fn second_factor_accepted(&self, session: &Session) -> Result<(), AuthError> {
        throttle::SECOND_FACTOR
            .clear(&self.pool, &session.user_id.to_string())
            .await
    }
}

/// Puts a wrong code on record. `tx` must not have changed anything yet.
async fn reject(mut tx: TenantTx, session: &Session) -> Result<AuthError, AuthError> {
    audit::record(
        &mut tx,
        "second_factor.rejected",
        session.actor(),
        json!({}),
    )
    .await?;
    tx.commit().await?;
    Ok(AuthError::Code)
}

async fn use_recovery_code(tx: &mut TenantTx, user: Uuid, code: &str) -> Result<bool, AuthError> {
    let code: String = code
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect();
    let Ok(bytes) = BASE32_NOPAD_NOCASE.decode(code.as_bytes()) else {
        return Ok(false);
    };
    let deleted =
        sqlx::query("DELETE FROM app.recovery_codes WHERE user_id = $1 AND code_hash = $2")
            .bind(user)
            .bind(hash_credential(&BASE32_NOPAD.encode(&bytes)))
            .execute(&mut **tx)
            .await?
            .rows_affected();
    Ok(deleted == 1)
}

fn random<const N: usize>() -> Result<[u8; N], AuthError> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|error| AuthError::Internal(error.into()))?;
    Ok(bytes)
}
