//! Writes to the audit log, which only the database can append to.

use std::net::IpAddr;

use serde_json::Value;
use sqlx::types::Json;
use uuid::Uuid;

use crate::TenantTx;

/// Who did something, as far as it is known.
#[derive(Clone, Copy, Debug, Default)]
pub struct Actor {
    pub user: Option<Uuid>,
    pub ip: Option<IpAddr>,
}

/// An entry that exists once its transaction commits.
pub(crate) struct Entry {
    chain: Uuid,
    action: &'static str,
    actor: Option<Uuid>,
    seq: i64,
    hash: String,
}

/// Adds an entry to the log of the transaction's tenant, as `<subject>.<what>`.
/// It exists only if the change that it describes does. Call this last: entries
/// of one tenant take turns until the transaction ends.
///
/// `details` must not hold secrets, nor addresses with a path, which may be one.
///
/// # Errors
/// If the database is unavailable.
pub async fn record(
    tx: &mut TenantTx,
    action: &'static str,
    by: Actor,
    details: Value,
) -> Result<(), sqlx::Error> {
    let chain = tx.tenant();
    append(tx, chain, action, by, details).await
}

/// Adds an entry to the operator's own log, whoever the transaction is about.
/// Needs the `feed_superadmin` role. Comes after [`record`], if there is both, so
/// that nobody waits for each other.
///
/// # Errors
/// If the database is unavailable.
pub async fn record_for_operator(
    tx: &mut TenantTx,
    action: &'static str,
    by: Actor,
    details: Value,
) -> Result<(), sqlx::Error> {
    let tenant = tx.tenant();
    tx.look_at(Uuid::nil()).await?;
    append(tx, Uuid::nil(), action, by, details).await?;
    tx.look_at(tenant).await
}

async fn append(
    tx: &mut TenantTx,
    chain: Uuid,
    action: &'static str,
    by: Actor,
    details: Value,
) -> Result<(), sqlx::Error> {
    let ip = by.ip.map(|ip| ip.to_canonical().to_string());
    let (seq, hash) =
        sqlx::query_as("SELECT seq, encode(hash, 'hex') FROM app.audit($1, $2, $3::inet, $4)")
            .bind(action)
            .bind(by.user)
            .bind(ip)
            .bind(Json(details))
            .fetch_one(&mut **tx)
            .await?;
    tx.entries.push(Entry {
        chain,
        action,
        actor: by.user,
        seq,
        hash,
    });
    Ok(())
}

impl Entry {
    /// A copy of what matters outside the database. Whoever could write a whole
    /// chain anew there would still contradict this.
    pub(crate) fn log(&self) {
        let Self {
            chain,
            action,
            actor,
            seq,
            hash,
        } = self;
        tracing::info!(target: "audit", tenant = %chain, user = ?actor, seq, hash, action);
    }
}
