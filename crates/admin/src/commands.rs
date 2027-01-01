//! What can be done from the command line, where nobody is signed in.

use anyhow::{Context, bail};
use feed_crypto::KeyRing;
use feed_db::{
    TenantTx,
    audit::{self, Actor},
    keystore::{self, KeyError},
};
use serde::Serialize;
use serde_json::json;
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

/// Re-wraps all tenant keys with the first KEK in the ring, and returns how many
/// were under another one.
///
/// # Errors
/// If one is under a KEK that is not in the ring, or the database fails.
pub async fn rewrap(pool: &PgPool, ring: &KeyRing, by: Actor) -> Result<u64, KeyError> {
    let mut connection = pool.acquire().await?;
    let count = keystore::rewrap_all(&mut connection, ring).await?;
    drop(connection);
    let mut tx = TenantTx::begin(pool, Uuid::nil()).await?;
    let details = json!({ "count": count, "kek": ring.active_id() });
    audit::record_for_operator(&mut tx, "keys.rewrapped", by, details).await?;
    tx.commit().await?;
    Ok(count)
}

#[derive(Debug, FromRow, Serialize)]
pub struct Break {
    /// The nil UUID stands for the operator's own log.
    pub tenant_id: Uuid,
    /// The first entry that does not follow from the one before it.
    pub seq: i64,
}

/// Checks the whole audit log. Returns how many entries there are, and where a
/// chain is broken.
///
/// # Errors
/// If the database is unavailable.
pub async fn check_audit(pool: &PgPool) -> Result<(i64, Vec<Break>), sqlx::Error> {
    let breaks: Vec<Break> = sqlx::query_as("SELECT tenant_id, seq FROM app.audit_breaks()")
        .fetch_all(pool)
        .await?;
    for Break { tenant_id, seq } in &breaks {
        tracing::error!(target: "audit", tenant = %tenant_id, seq, "the audit log was tampered with");
    }
    let entries = sqlx::query_scalar("SELECT count(*) FROM app.audit_log")
        .fetch_one(pool)
        .await?;
    Ok((entries, breaks))
}

/// Makes a verified user superadmin, or an ordinary one again. Either way they
/// have to sign in anew.
///
/// # Errors
/// If there is no such user, they have that role already, or they have no second
/// factor: then whoever has the password could set one up, and with it have the
/// console.
pub async fn set_superadmin(pool: &PgPool, email: &str, on: bool) -> anyhow::Result<()> {
    let found: Option<(Uuid, Uuid)> = sqlx::query_as(
        "SELECT id, tenant_id FROM app.users
         WHERE email = lower($1) AND verified_at IS NOT NULL AND (role = 'superadmin') <> $2
           AND (totp_secret IS NOT NULL OR NOT $2)",
    )
    .bind(email)
    .bind(on)
    .fetch_optional(pool)
    .await?;
    let (user, tenant) = found.context(if on {
        "no verified user with this address and a second factor is not a superadmin yet"
    } else {
        "no superadmin has this address"
    })?;
    let mut tx = TenantTx::begin(pool, tenant).await?;
    sqlx::query(
        "UPDATE app.users u SET role = CASE
             WHEN $2 THEN 'superadmin'
             -- A workspace has one owner.
             WHEN EXISTS (SELECT FROM app.users o WHERE o.tenant_id = $3 AND o.role = 'owner') THEN 'member'
             ELSE 'owner' END
         WHERE u.id = $1",
    )
    .bind(user)
    .bind(on)
    .bind(tenant)
    .execute(&mut *tx)
    .await?;
    // Privileges changed, so existing sessions end.
    sqlx::query("DELETE FROM app.sessions WHERE user_id = $1")
        .bind(user)
        .execute(&mut *tx)
        .await?;
    let action = if on {
        "superadmin.granted"
    } else {
        "superadmin.revoked"
    };
    let details = json!({ "user": user });
    audit::record(&mut tx, action, Actor::default(), details.clone()).await?;
    audit::record_for_operator(&mut tx, action, Actor::default(), details).await?;
    tx.commit().await?;
    Ok(())
}

/// Turns the second factor off for somebody who lost it, and their recovery codes
/// with it. They have to sign in anew. Whoever runs this has to know that it is
/// them who ask.
///
/// # Errors
/// If nobody with this address has one, or for a superadmin: whoever knows the
/// password could set up the next one, and then open the console.
pub async fn reset_second_factor(pool: &PgPool, email: &str) -> anyhow::Result<()> {
    let found: Option<(Uuid, Uuid, bool)> = sqlx::query_as(
        "SELECT id, tenant_id, role = 'superadmin' FROM app.users
         WHERE email = lower($1) AND (totp_secret IS NOT NULL OR totp_pending IS NOT NULL)",
    )
    .bind(email)
    .fetch_optional(pool)
    .await?;
    let (user, tenant, superadmin) =
        found.context("nobody with this address has a second factor")?;
    if superadmin {
        bail!("this is a superadmin; use revoke-superadmin first");
    }
    let mut tx = TenantTx::begin(pool, tenant).await?;
    for sql in [
        "UPDATE app.users SET totp_secret = NULL, totp_pending = NULL WHERE id = $1",
        "DELETE FROM app.recovery_codes WHERE user_id = $1",
        "DELETE FROM app.sessions WHERE user_id = $1",
    ] {
        sqlx::query(sql).bind(user).execute(&mut *tx).await?;
    }
    let details = json!({ "user": user });
    let action = "second_factor.reset";
    audit::record(&mut tx, action, Actor::default(), details.clone()).await?;
    audit::record_for_operator(&mut tx, action, Actor::default(), details).await?;
    tx.commit().await?;
    Ok(())
}
