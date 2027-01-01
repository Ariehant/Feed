//! Signup, email verification and password reset.
//!
//! Signup and reset requests answer the same way, and after the same time,
//! whether or not the address has an account. The difference is only in the mail.

use std::{future::Future, time::Duration};

use feed_crypto::{Token, hash_credential};
use feed_db::{TenantTx, audit, keystore};
use feed_mail::Email;
use secrecy::SecretString;
use serde_json::json;
use tokio::time::Instant;
use uuid::Uuid;

use crate::{
    Auth, AuthError, Client, normalise_email, password,
    session::{self, SignedIn},
    throttle,
};

/// Longer than the database work of any branch, so its duration tells nothing.
pub(crate) const RESPONSE_FLOOR: Duration = Duration::from_millis(400);

impl Auth {
    /// Starts an account. It becomes usable through the emailed link.
    ///
    /// # Errors
    /// [`AuthError::Invalid`] for the input itself, or [`AuthError::Throttled`].
    pub async fn sign_up(
        &self,
        email: &str,
        password: &SecretString,
        client: &Client,
    ) -> Result<(), AuthError> {
        let email = normalise_email(email)?;
        self.throttle_mail(&email, client).await?;
        password::check_policy(&self.http, &self.breaches, password).await?;
        let hash = self.hasher.hash(password).await?;
        with_floor(self.record_signup(&email, &hash, client)).await
    }

    async fn record_signup(
        &self,
        email: &str,
        hash: &str,
        client: &Client,
    ) -> Result<(), AuthError> {
        let mut is_new = false;
        let (mut tx, user, verified) = match self.tenant_for_email(email).await? {
            Some(tenant) => {
                let mut tx = TenantTx::begin(&self.pool, tenant).await?;
                let (user, verified): (Uuid, bool) = sqlx::query_as(
                    "SELECT id, verified_at IS NOT NULL FROM app.users WHERE email = $1",
                )
                .bind(email)
                .fetch_one(&mut *tx)
                .await?;
                (tx, user, verified)
            }
            None => match self.create_account(email, false).await {
                Ok((tx, user)) => {
                    is_new = true;
                    (tx, user, false)
                }
                // A simultaneous signup for this address won, and sends the mail.
                Err(AuthError::Conflict) => return Ok(()),
                Err(error) => return Err(error),
            },
        };
        let mail = if verified {
            Email {
                to: email.to_owned(),
                subject: "You already have an account".to_owned(),
                body: format!(
                    "Someone tried to sign up with this address, which already has an \
                     account.\n\nIf it was you, sign in at {}. If you forgot your password, \
                     you can reset it there. Otherwise, ignore this message.\n",
                    self.public_url
                ),
            }
        } else {
            let token = Token::generate();
            sqlx::query(
                "INSERT INTO app.auth_tokens
                     (token_hash, tenant_id, user_id, purpose, pending_argon2_hash, expires_at)
                 VALUES ($1, $2, $3, 'verify_email', $4, now() + interval '24 hours')",
            )
            .bind(token.hash())
            .bind(tx.tenant())
            .bind(user)
            .bind(hash)
            .execute(&mut *tx)
            .await?;
            Email {
                to: email.to_owned(),
                subject: "Confirm your email address".to_owned(),
                body: format!(
                    "Open this link within 24 hours, and enter the password that you chose, \
                     to finish signing up:\n\n{}\n\nIf you did not sign up, ignore this \
                     message.\n",
                    self.link("/verify-email", token.as_str())
                ),
            }
        };
        feed_mail::enqueue(&mut tx, &self.ring, &mail).await?;
        if is_new {
            let by = client.acting_as(user);
            audit::record(&mut tx, "account.created", by, json!({})).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Creates a tenant with its key and owner, in a transaction left open.
    /// [`AuthError::Conflict`] means the address was taken in the meantime.
    pub(crate) async fn create_account(
        &self,
        email: &str,
        verified: bool,
    ) -> Result<(TenantTx, Uuid), AuthError> {
        let (tenant, user) = (Uuid::new_v4(), Uuid::new_v4());
        let mut tx = TenantTx::begin(&self.pool, tenant).await?;
        // The slug is a placeholder: deriving it from the address would leak it.
        sqlx::query("INSERT INTO app.tenants (id, slug, name) VALUES ($1, $2, 'My workspace')")
            .bind(tenant)
            .bind(format!("t-{}", tenant.simple()))
            .execute(&mut *tx)
            .await?;
        keystore::create(&mut tx, &self.ring).await?;
        sqlx::query(
            "INSERT INTO app.users (id, tenant_id, email, verified_at)
             VALUES ($1, $2, $3, CASE WHEN $4 THEN now() END)",
        )
        .bind(user)
        .bind(tenant)
        .bind(email)
        .bind(verified)
        .execute(&mut *tx)
        .await
        .map_err(|error| match error.as_database_error() {
            Some(cause) if cause.is_unique_violation() => AuthError::Conflict,
            _ => error.into(),
        })?;
        Ok((tx, user))
    }

    /// Completes a signup: verifies the address, activates the password that was
    /// chosen along with this particular link, and signs in.
    ///
    /// Whoever opens the link must know that password. Otherwise, somebody could
    /// sign up with an address of somebody else, and it would be enough if that
    /// person opened the wrong one of two mails that look the same.
    ///
    /// # Errors
    /// [`AuthError::Token`] if the link is unknown, used or expired, or
    /// [`AuthError::Credentials`] for the password, which leaves it usable.
    pub async fn verify_email(
        &self,
        token: &str,
        password: &SecretString,
        client: &Client,
    ) -> Result<SignedIn, AuthError> {
        let chosen = self.check_link(token, "verify_email").await?;
        if !self.hasher.verify(password, chosen.as_deref()).await? {
            return Err(AuthError::Credentials);
        }
        let (mut tx, user, hash) = self.consume_token(token, "verify_email").await?;
        let updated = sqlx::query(
            "UPDATE app.users SET verified_at = now(), argon2_hash = $1
             WHERE id = $2 AND verified_at IS NULL",
        )
        .bind(hash)
        .bind(user)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if updated == 0 {
            return Err(AuthError::Token);
        }
        delete_tokens(&mut tx, user).await?;
        audit::record(
            &mut tx,
            "account.verified",
            client.acting_as(user),
            json!({}),
        )
        .await?;
        let mut signed_in = session::start_session(&mut tx, user, client, "password").await?;
        signed_in.device = Some(self.mark_device(&mut tx, user).await?);
        tx.commit().await?;
        Ok(signed_in)
    }

    /// Mails a reset link, if the address has a verified account.
    ///
    /// # Errors
    /// [`AuthError::Invalid`] for a malformed address, or [`AuthError::Throttled`].
    pub async fn request_password_reset(
        &self,
        email: &str,
        client: &Client,
    ) -> Result<(), AuthError> {
        let email = normalise_email(email)?;
        self.throttle_mail(&email, client).await?;
        with_floor(self.send_password_reset(&email)).await
    }

    async fn send_password_reset(&self, email: &str) -> Result<(), AuthError> {
        let Some(tenant) = self.tenant_for_email(email).await? else {
            return Ok(());
        };
        let mut tx = TenantTx::begin(&self.pool, tenant).await?;
        let token = Token::generate();
        let created = sqlx::query(
            "INSERT INTO app.auth_tokens (token_hash, tenant_id, user_id, purpose, expires_at)
             SELECT $1, tenant_id, id, 'reset_password', now() + interval '30 minutes'
             FROM app.users WHERE email = $2 AND verified_at IS NOT NULL",
        )
        .bind(token.hash())
        .bind(email)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if created == 0 {
            return Ok(());
        }
        let mail = Email {
            to: email.to_owned(),
            subject: "Reset your password".to_owned(),
            body: format!(
                "Open this link within 30 minutes to choose a new password:\n\n{}\n\nIt \
                 works once, and signs you out everywhere. If you did not ask for this, \
                 ignore this message.\n",
                self.link("/reset-password", token.as_str())
            ),
        };
        feed_mail::enqueue(&mut tx, &self.ring, &mail).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Sets a new password and ends every session. A second factor stays on.
    ///
    /// # Errors
    /// [`AuthError::Token`] if the link is unknown, used or expired, or
    /// [`AuthError::Invalid`] for the password, which leaves the link usable.
    pub async fn reset_password(
        &self,
        token: &str,
        password: &SecretString,
        client: &Client,
    ) -> Result<(), AuthError> {
        self.check_link(token, "reset_password").await?;
        password::check_policy(&self.http, &self.breaches, password).await?;
        let hash = self.hasher.hash(password).await?;

        let (mut tx, user, _) = self.consume_token(token, "reset_password").await?;
        sqlx::query("UPDATE app.users SET argon2_hash = $1 WHERE id = $2")
            .bind(hash)
            .bind(user)
            .execute(&mut *tx)
            .await?;
        delete_tokens(&mut tx, user).await?;
        session::delete_sessions(&mut tx, user, None).await?;
        let by = client.acting_as(user);
        audit::record(&mut tx, "account.password_reset", by, json!({})).await?;
        let what = "Your password was changed through a link that we sent to this address.";
        self.tell_owner(&mut tx, user, "Your password was changed", what)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Hashing is expensive, so it is not done for callers without a live link, nor
    /// again and again for the same one. Returns the pending password hash.
    async fn check_link(&self, token: &str, purpose: &str) -> Result<Option<String>, AuthError> {
        let hash = hash_credential(token);
        let tenant: Option<Uuid> = sqlx::query_scalar("SELECT app.tenant_for_token($1)")
            .bind(hash)
            .fetch_one(&self.pool)
            .await?;
        let mut tx = TenantTx::begin(&self.pool, tenant.ok_or(AuthError::Token)?).await?;
        let pending: Option<Option<String>> = sqlx::query_scalar(
            "SELECT pending_argon2_hash FROM app.auth_tokens
             WHERE token_hash = $1 AND purpose = $2 AND expires_at > now()",
        )
        .bind(hash)
        .bind(purpose)
        .fetch_optional(&mut *tx)
        .await?;
        drop(tx);
        let pending = pending.ok_or(AuthError::Token)?;
        throttle::LINK.attempt(&self.pool, token).await?;
        Ok(pending)
    }

    /// Deletes a live token, and returns the open transaction, the user and the
    /// pending password hash. Of two simultaneous uses, only one succeeds.
    async fn consume_token(
        &self,
        token: &str,
        purpose: &str,
    ) -> Result<(TenantTx, Uuid, Option<String>), AuthError> {
        let hash = hash_credential(token);
        let tenant: Option<Uuid> = sqlx::query_scalar("SELECT app.tenant_for_token($1)")
            .bind(hash)
            .fetch_one(&self.pool)
            .await?;
        let mut tx = TenantTx::begin(&self.pool, tenant.ok_or(AuthError::Token)?).await?;
        let (user, pending) = sqlx::query_as(
            "DELETE FROM app.auth_tokens
             WHERE token_hash = $1 AND purpose = $2 AND expires_at > now()
             RETURNING user_id, pending_argon2_hash",
        )
        .bind(hash)
        .bind(purpose)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(AuthError::Token)?;
        Ok((tx, user, pending))
    }

    async fn throttle_mail(&self, email: &str, client: &Client) -> Result<(), AuthError> {
        let ip = throttle::ip_subject(client.ip);
        throttle::MAIL_IP.attempt(&self.pool, &ip).await?;
        let device = self.known_device(email, client).await?;
        throttle::MAIL
            .attempt(&self.pool, email, &ip, device)
            .await?;
        Ok(())
    }
}

/// Voids every outstanding link of a user.
pub(crate) async fn delete_tokens(tx: &mut TenantTx, user: Uuid) -> Result<(), AuthError> {
    sqlx::query("DELETE FROM app.auth_tokens WHERE user_id = $1")
        .bind(user)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

pub(crate) async fn with_floor<T>(work: impl Future<Output = T>) -> T {
    let deadline = Instant::now() + RESPONSE_FLOOR;
    let result = work.await;
    tokio::time::sleep_until(deadline).await;
    result
}
