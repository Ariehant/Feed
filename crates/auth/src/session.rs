//! Signing in, and what a session may do afterwards.

use std::net::IpAddr;

use feed_crypto::{Token, hash_credential};
use feed_db::{
    TenantTx,
    audit::{self, Actor},
};
use secrecy::SecretString;
use serde::Serialize;
use serde_json::json;
use time::OffsetDateTime;
use tokio::time::Instant;
use uuid::Uuid;

use crate::{Auth, AuthError, Client, account::RESPONSE_FLOOR, normalise_email, throttle};

/// A session ends this long after sign-in, however active it is.
const LIFETIME: &str = "7 days";
/// How long a password alone is good for while the second factor is awaited.
const TOTP_WINDOW: &str = "5 minutes";
const MAX_USER_AGENT: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, sqlx::Type)]
#[serde(rename_all = "lowercase")]
#[sqlx(type_name = "text", rename_all = "lowercase")]
pub enum Role {
    Owner,
    Member,
    Superadmin,
}

/// An authenticated request.
#[expect(clippy::struct_excessive_bools, reason = "independent facts")]
#[derive(Clone, Debug, sqlx::FromRow)]
pub struct Session {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub user_id: Uuid,
    pub email: String,
    pub role: Role,
    pub totp_enabled: bool,
    /// Without one, the user signs in through a provider only.
    pub has_password: bool,
    /// The password was right but the second factor is still missing.
    pub awaiting_totp: bool,
    /// The plan has a seat for this user. If it shrinks, those who came last
    /// lose theirs. The owner never does.
    pub seated: bool,
    /// A payment is overdue: nothing may be changed but that.
    pub read_only: bool,
    /// Where this request comes from. Whoever handles it has to fill it in.
    #[sqlx(skip)]
    pub ip: Option<IpAddr>,
}

impl Session {
    /// For the audit log.
    #[must_use]
    pub fn actor(&self) -> Actor {
        Actor {
            user: Some(self.user_id),
            ip: self.ip,
        }
    }

    /// Superadmins may do nothing but set up a second factor until they have one.
    #[must_use]
    pub fn must_enrol_totp(&self) -> bool {
        self.role == Role::Superadmin && !self.totp_enabled
    }

    /// Whether the user decides about sources, policies and people. Members
    /// read and triage.
    #[must_use]
    pub fn manages(&self) -> bool {
        self.role != Role::Member
    }
}

/// The result of a sign-in step.
pub struct SignedIn {
    pub token: Token,
    pub awaiting_totp: bool,
    /// For [`Client::device`] next time. After a sign-in with a password.
    pub device: Option<String>,
}

/// A row in the user's list of sessions.
#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct SessionInfo {
    pub id: Uuid,
    pub user_agent: String,
    pub ip: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub last_seen_at: OffsetDateTime,
    pub current: bool,
}

impl Auth {
    /// Checks a password. Unknown, unverified and password-less accounts are
    /// indistinguishable from a wrong password.
    ///
    /// # Errors
    /// [`AuthError::Credentials`], or [`AuthError::Throttled`].
    pub async fn login(
        &self,
        email: &str,
        password: &SecretString,
        client: &Client,
    ) -> Result<SignedIn, AuthError> {
        // An account costs a few more queries and leaves a record of the failure.
        // How long that takes must not show.
        let deadline = Instant::now() + RESPONSE_FLOOR;
        let result = self.try_login(email, password, client).await;
        if result.is_err() {
            tokio::time::sleep_until(deadline).await;
        }
        result
    }

    async fn try_login(
        &self,
        email: &str,
        password: &SecretString,
        client: &Client,
    ) -> Result<SignedIn, AuthError> {
        let email = normalise_email(email).map_err(|_| AuthError::Credentials)?;
        let ip = throttle::ip_subject(client.ip);
        throttle::LOGIN_IP.attempt(&self.pool, &ip).await?;
        let device = self.known_device(&email, client).await?;
        let counted = throttle::LOGIN
            .attempt(&self.pool, &email, &ip, device)
            .await?;

        let tenant = self.tenant_for_email(&email).await?;
        let account: Option<(Uuid, Option<String>)> = match tenant {
            Some(tenant) => {
                let mut tx = TenantTx::begin(&self.pool, tenant).await?;
                sqlx::query_as("SELECT id, argon2_hash FROM app.users WHERE email = $1")
                    .bind(&email)
                    .fetch_optional(&mut *tx)
                    .await?
            }
            None => None,
        };
        // No connection is held here: hashing is slow on purpose.
        let hash = account.as_ref().and_then(|(_, hash)| hash.as_deref());
        let matches = self.hasher.verify(password, hash).await?;
        let (Some(tenant), Some((user, _)), true) = (tenant, &account, matches) else {
            let (Some(tenant), Some(_)) = (tenant, &account) else {
                tracing::info!(target: "audit", ip = %client.ip, "sign-in without an account");
                return Err(AuthError::Credentials);
            };
            let mut tx = TenantTx::begin(&self.pool, tenant).await?;
            // Whoever this is has not shown to be the account's owner.
            let by = Actor {
                user: None,
                ip: Some(client.ip),
            };
            let details = json!({ "email": email });
            audit::record(&mut tx, "sign_in.failed", by, details).await?;
            tx.commit().await?;
            return Err(AuthError::Credentials);
        };

        let mut tx = TenantTx::begin(&self.pool, tenant).await?;
        // A reset may have replaced the password while it was being checked. The
        // lock makes a reset that starts now wait, and then revoke this session.
        let unchanged = sqlx::query(
            "SELECT 1 FROM app.users WHERE id = $1 AND argon2_hash = $2 FOR NO KEY UPDATE",
        )
        .bind(user)
        .bind(hash)
        .fetch_optional(&mut *tx)
        .await?;
        if unchanged.is_none() {
            return Err(AuthError::Credentials);
        }
        let mut signed_in = start_session(&mut tx, *user, client, "password").await?;
        signed_in.device = Some(self.mark_device(&mut tx, *user).await?);
        tx.commit().await?;
        for (limit, subject) in counted {
            limit.clear(&self.pool, &subject).await?;
        }
        throttle::LOGIN_IP.refund(&self.pool, &ip).await?;
        Ok(signed_in)
    }

    /// Resolves a session cookie, or `None` if it is unknown, expired or idle.
    /// `in_use` is whether this request says that somebody is there.
    ///
    /// # Errors
    /// If the database is unavailable.
    pub async fn authenticate(
        &self,
        token: &str,
        in_use: bool,
    ) -> Result<Option<Session>, AuthError> {
        let hash = hash_credential(token);
        let tenant: Option<Uuid> = sqlx::query_scalar("SELECT app.tenant_for_session($1)")
            .bind(hash)
            .fetch_one(&self.pool)
            .await?;
        let Some(tenant) = tenant else {
            return Ok(None);
        };
        let mut tx = TenantTx::begin(&self.pool, tenant).await?;
        let session: Option<Session> = sqlx::query_as(
            "SELECT s.id, s.tenant_id, s.user_id, u.email, u.role, s.awaiting_totp,
                    u.totp_secret IS NOT NULL AS totp_enabled,
                    u.has_password,
                    t.status IN ('read_only', 'paused') AS read_only,
                    u.role <> 'member' OR app.seat_limit(t.plan) > (
                        SELECT count(*) FROM app.users o
                        WHERE o.tenant_id = u.tenant_id
                          AND (o.role <> 'member' OR (o.created_at, o.id) < (u.created_at, u.id))
                    ) AS seated
             FROM app.sessions s JOIN app.users u ON u.id = s.user_id
             JOIN app.tenants t ON t.id = s.tenant_id
             WHERE s.token_hash = $1 AND s.expires_at > now()
               AND s.last_seen_at > now() - interval '12 hours'",
        )
        .bind(hash)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(session) = session.as_ref().filter(|_| in_use) {
            // Once a minute is precise enough, and spares a write per request.
            sqlx::query(
                "UPDATE app.sessions SET last_seen_at = now()
                 WHERE id = $1 AND last_seen_at < now() - interval '1 minute'",
            )
            .bind(session.id)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
        }
        Ok(session)
    }

    /// Counts an attempt to order something or to manage the subscription.
    ///
    /// # Errors
    /// [`AuthError::Throttled`] after too many.
    pub async fn count_order(&self, session: &Session) -> Result<(), AuthError> {
        throttle::ORDER_TENANT
            .attempt(&self.pool, &session.tenant_id.to_string())
            .await
    }

    /// Counts an export of everything.
    ///
    /// # Errors
    /// [`AuthError::Throttled`] after too many.
    pub async fn count_export(&self, session: &Session) -> Result<(), AuthError> {
        throttle::EXPORT_TENANT
            .attempt(&self.pool, &session.tenant_id.to_string())
            .await
    }

    /// The user's live sessions, most recently used first.
    ///
    /// # Errors
    /// If the database is unavailable.
    pub async fn sessions(&self, session: &Session) -> Result<Vec<SessionInfo>, AuthError> {
        let mut tx = TenantTx::begin(&self.pool, session.tenant_id).await?;
        Ok(sqlx::query_as(
            "SELECT id, user_agent, host(ip) AS ip, created_at, last_seen_at, id = $2 AS current
             FROM app.sessions
             WHERE user_id = $1 AND expires_at > now() AND NOT awaiting_totp
               AND last_seen_at > now() - interval '12 hours'
             ORDER BY last_seen_at DESC, id",
        )
        .bind(session.user_id)
        .bind(session.id)
        .fetch_all(&mut *tx)
        .await?)
    }

    /// Ends one of the user's sessions, possibly the current one. Returns whether
    /// it existed.
    ///
    /// # Errors
    /// If the database is unavailable.
    pub async fn revoke_session(&self, session: &Session, id: Uuid) -> Result<bool, AuthError> {
        let mut tx = TenantTx::begin(&self.pool, session.tenant_id).await?;
        let deleted = sqlx::query("DELETE FROM app.sessions WHERE id = $1 AND user_id = $2")
            .bind(id)
            .bind(session.user_id)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if deleted == 1 {
            audit::record(&mut tx, "account.session_ended", session.actor(), json!({})).await?;
        }
        tx.commit().await?;
        Ok(deleted == 1)
    }

    /// Ends all of the user's sessions, including the current one.
    ///
    /// # Errors
    /// If the database is unavailable.
    pub async fn revoke_all_sessions(&self, session: &Session) -> Result<(), AuthError> {
        let mut tx = TenantTx::begin(&self.pool, session.tenant_id).await?;
        delete_sessions(&mut tx, session.user_id, None).await?;
        let by = session.actor();
        audit::record(&mut tx, "account.all_sessions_ended", by, json!({})).await?;
        tx.commit().await?;
        Ok(())
    }

    pub(crate) async fn tenant_for_email(&self, email: &str) -> Result<Option<Uuid>, AuthError> {
        Ok(sqlx::query_scalar("SELECT app.tenant_for_email($1)")
            .bind(email)
            .fetch_one(&self.pool)
            .await?)
    }
}

/// Creates a session for a user whose first factor, `method`, was just accepted.
pub(crate) async fn start_session(
    tx: &mut TenantTx,
    user: Uuid,
    client: &Client,
    method: &str,
) -> Result<SignedIn, AuthError> {
    // A second factor that is being turned on ends all sessions but one. Without
    // the lock, it could miss this one, which does not ask for it yet.
    sqlx::query("SELECT 1 FROM app.users WHERE id = $1 FOR NO KEY UPDATE")
        .bind(user)
        .execute(&mut **tx)
        .await?;
    let token = Token::generate();
    let user_agent: String = client.user_agent.chars().take(MAX_USER_AGENT).collect();
    let awaiting_totp: bool = sqlx::query_scalar(
        "INSERT INTO app.sessions
             (id, tenant_id, user_id, token_hash, awaiting_totp, user_agent, ip, expires_at)
         SELECT $1, tenant_id, id, $2, totp_secret IS NOT NULL, $3, $4::inet,
                now() + (CASE WHEN totp_secret IS NULL THEN $5 ELSE $6 END)::interval
         FROM app.users WHERE id = $7
         RETURNING awaiting_totp",
    )
    .bind(Uuid::new_v4())
    .bind(token.hash())
    .bind(user_agent)
    .bind(client.ip.to_canonical().to_string())
    .bind(LIFETIME)
    .bind(TOTP_WINDOW)
    .bind(user)
    .fetch_one(&mut **tx)
    .await?;
    let action = if awaiting_totp {
        "sign_in.started"
    } else {
        "sign_in.completed"
    };
    let details = json!({ "method": method });
    audit::record(tx, action, client.acting_as(user), details).await?;
    Ok(SignedIn {
        token,
        awaiting_totp,
        device: None,
    })
}

/// Gives a session a new token after its privileges changed, so that a token
/// captured earlier is worthless.
pub(crate) async fn rotate(tx: &mut TenantTx, session: Uuid) -> Result<Token, AuthError> {
    let token = Token::generate();
    let updated = sqlx::query(
        "UPDATE app.sessions
         SET token_hash = $1, awaiting_totp = false, last_seen_at = now(),
             expires_at = now() + $2::interval
         WHERE id = $3",
    )
    .bind(token.hash())
    .bind(LIFETIME)
    .bind(session)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    // Revoked by another request in the meantime.
    if updated == 0 {
        return Err(AuthError::Token);
    }
    Ok(token)
}

pub(crate) async fn delete_sessions(
    tx: &mut TenantTx,
    user: Uuid,
    keep: Option<Uuid>,
) -> Result<(), AuthError> {
    sqlx::query("DELETE FROM app.sessions WHERE user_id = $1 AND id IS DISTINCT FROM $2")
        .bind(user)
        .bind(keep)
        .execute(&mut **tx)
        .await?;
    Ok(())
}
