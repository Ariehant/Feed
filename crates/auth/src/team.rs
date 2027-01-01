//! Who belongs to a tenant.

use feed_crypto::{Token, hash_credential};
use feed_db::{TenantTx, audit};
use feed_mail::Email;
use secrecy::SecretString;
use serde::Serialize;
use serde_json::json;
use sqlx::FromRow;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{Auth, AuthError, Client, Role, Session, normalise_email, password, throttle};

#[derive(Debug, Serialize)]
pub struct Team {
    /// How many people the plan allows. Open invitations count.
    pub seats: i32,
    pub members: Vec<Member>,
    pub invitations: Vec<Invitation>,
}

#[derive(Debug, FromRow, Serialize)]
pub struct Member {
    pub id: Uuid,
    pub email: String,
    pub role: Role,
    pub totp_enabled: bool,
    /// See [`Session::seated`].
    pub seated: bool,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

#[derive(Debug, FromRow, Serialize)]
pub struct Invitation {
    pub id: Uuid,
    pub email: String,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}

impl Auth {
    /// # Errors
    /// If the database is unavailable.
    pub async fn team(&self, session: &Session) -> Result<Team, AuthError> {
        let mut tx = TenantTx::begin(&self.pool, session.tenant_id).await?;
        let seats = seats(&mut tx).await?;
        let members = sqlx::query_as(
            "SELECT id, email, role, totp_secret IS NOT NULL AS totp_enabled, created_at,
                    row_number() OVER (ORDER BY role = 'member', created_at, id) <= $1
                        OR role <> 'member' AS seated
             FROM app.users ORDER BY created_at, id",
        )
        .bind(seats)
        .fetch_all(&mut *tx)
        .await?;
        let invitations = sqlx::query_as(
            "SELECT id, email, expires_at FROM app.invitations
             WHERE expires_at > now() ORDER BY created_at, id",
        )
        .fetch_all(&mut *tx)
        .await?;
        Ok(Team {
            seats,
            members,
            invitations,
        })
    }

    /// Mails somebody a link to join the tenant. Says nothing about whether the
    /// address has an account elsewhere.
    ///
    /// # Errors
    /// [`AuthError::Forbidden`] for members, [`AuthError::Seats`] if the plan is
    /// full, [`AuthError::Conflict`] if the person was invited or is a member.
    pub async fn invite(&self, session: &Session, email: &str) -> Result<(), AuthError> {
        if !session.manages() {
            return Err(AuthError::Forbidden);
        }
        let email = normalise_email(email)?;
        throttle::INVITE_TENANT
            .attempt(&self.pool, &session.tenant_id.to_string())
            .await?;
        throttle::MAIL_EMAIL.attempt(&self.pool, &email).await?;
        let mut tx = TenantTx::begin(&self.pool, session.tenant_id).await?;
        // The same lock as in app.accept_invitation: one seat, one person.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('app.seats' || $1::text, 0))")
            .bind(session.tenant_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM app.invitations WHERE expires_at <= now()")
            .execute(&mut *tx)
            .await?;
        let (people, known): (i64, bool) = sqlx::query_as(
            "SELECT count(*), coalesce(bool_or(email = $1), false)
             FROM (SELECT email FROM app.users UNION ALL SELECT email FROM app.invitations) everyone",
        )
        .bind(&email)
        .fetch_one(&mut *tx)
        .await?;
        if known {
            return Err(AuthError::Conflict);
        }
        if people >= i64::from(seats(&mut tx).await?) {
            return Err(AuthError::Seats);
        }
        let token = Token::generate();
        sqlx::query(
            "INSERT INTO app.invitations (id, tenant_id, email, token_hash, expires_at)
             VALUES ($1, $2, $3, $4, now() + interval '7 days')",
        )
        .bind(Uuid::new_v4())
        .bind(session.tenant_id)
        .bind(&email)
        .bind(token.hash())
        .execute(&mut *tx)
        .await?;
        let mail = Email {
            to: email.clone(),
            subject: "You are invited to Feed".to_owned(),
            body: format!(
                "{} invites you to join their team on Feed, where security news is \
                 sorted by urgency.\n\nOpen this link within 7 days to choose a password:\
                 \n\n{}\n\nIf you do not know the sender, ignore this message.\n",
                session.email,
                self.link("/accept-invitation", token.as_str())
            ),
        };
        feed_mail::enqueue(&mut tx, &self.ring, &mail).await?;
        let details = json!({ "email": email });
        audit::record(&mut tx, "team.invited", session.actor(), details).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Creates the account of somebody who was invited.
    ///
    /// # Errors
    /// [`AuthError::Token`] if the link is unknown, used or expired,
    /// [`AuthError::Conflict`] if the address has an account already,
    /// [`AuthError::Seats`], or [`AuthError::Invalid`] for the password.
    pub async fn accept_invitation(
        &self,
        token: &str,
        password: &SecretString,
        client: &Client,
    ) -> Result<(), AuthError> {
        let hash = hash_credential(token);
        // Hashing is expensive, so it is not done for callers without a link.
        let tenant: Option<Uuid> = sqlx::query_scalar("SELECT app.tenant_for_invitation($1)")
            .bind(hash)
            .fetch_one(&self.pool)
            .await?;
        let tenant = tenant.ok_or(AuthError::Token)?;
        throttle::LINK.attempt(&self.pool, token).await?;
        password::check_policy(&self.http, &self.breaches, password).await?;
        let password = self.hasher.hash(password).await?;
        let user = Uuid::new_v4();
        let mut tx = TenantTx::begin(&self.pool, tenant).await?;
        let outcome: String = sqlx::query_scalar("SELECT app.accept_invitation($1, $2, $3)")
            .bind(hash)
            .bind(user)
            .bind(password)
            .fetch_one(&mut *tx)
            .await?;
        match outcome.as_str() {
            "joined" => {
                audit::record(&mut tx, "team.joined", client.acting_as(user), json!({})).await?;
                tx.commit().await?;
                Ok(())
            }
            "taken" => Err(AuthError::Conflict),
            "full" => Err(AuthError::Seats),
            _ => Err(AuthError::Token),
        }
    }

    /// Withdraws an invitation. Returns whether there was one.
    ///
    /// # Errors
    /// [`AuthError::Forbidden`] for members.
    pub async fn withdraw_invitation(
        &self,
        session: &Session,
        id: Uuid,
    ) -> Result<bool, AuthError> {
        let sql = "DELETE FROM app.invitations WHERE id = $1 RETURNING email";
        self.manage(session, sql, id, "team.invitation_withdrawn")
            .await
    }

    /// Deletes a member's account, and with it their sessions. The owner stays.
    /// Returns whether there was such a member.
    ///
    /// # Errors
    /// [`AuthError::Forbidden`] for members.
    pub async fn remove_member(&self, session: &Session, id: Uuid) -> Result<bool, AuthError> {
        let sql = "DELETE FROM app.users WHERE id = $1 AND role = 'member' RETURNING email";
        self.manage(session, sql, id, "team.removed").await
    }

    async fn manage(
        &self,
        session: &Session,
        sql: &'static str,
        id: Uuid,
        action: &'static str,
    ) -> Result<bool, AuthError> {
        if !session.manages() {
            return Err(AuthError::Forbidden);
        }
        let mut tx = TenantTx::begin(&self.pool, session.tenant_id).await?;
        let email: Option<String> = sqlx::query_scalar(sql)
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
        if let Some(email) = &email {
            let details = json!({ "email": email });
            audit::record(&mut tx, action, session.actor(), details).await?;
        }
        tx.commit().await?;
        Ok(email.is_some())
    }
}

async fn seats(tx: &mut TenantTx) -> Result<i32, AuthError> {
    Ok(
        sqlx::query_scalar("SELECT app.seat_limit(plan) FROM app.tenants")
            .fetch_one(&mut **tx)
            .await?,
    )
}
