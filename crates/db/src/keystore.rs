//! Stores wrapped DEKs, and seals and opens values with them.

use std::collections::HashMap;

use feed_crypto::{CryptoError, Dek, KeyRing, Purpose, WrappedDek};
use sqlx::{AssertSqlSafe, PgConnection};
use uuid::Uuid;

use crate::TenantTx;

#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    /// It was deleted along with the tenant, or never existed.
    #[error("the tenant has no such key")]
    Missing,
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

/// Creates the current tenant's first DEK.
///
/// # Errors
/// If the tenant already has one, or the database fails.
pub async fn create(tx: &mut TenantTx, ring: &KeyRing) -> Result<(), KeyError> {
    insert(tx, ring.generate_dek(tx.tenant(), 1).1).await
}

async fn insert(tx: &mut TenantTx, wrapped: WrappedDek) -> Result<(), KeyError> {
    sqlx::query(
        "INSERT INTO keystore.tenant_keys (tenant_id, version, kek_id, wrapped_dek)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(tx.tenant())
    .bind(wrapped.version)
    .bind(wrapped.kek_id)
    .bind(wrapped.bytes)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Seals `plaintext` with the current tenant's newest DEK.
///
/// # Errors
/// If the key is missing or cannot be unwrapped.
pub async fn seal(
    tx: &mut TenantTx,
    ring: &KeyRing,
    purpose: Purpose,
    plaintext: &[u8],
) -> Result<Vec<u8>, KeyError> {
    // Lets a rotation wait for whatever is sealed here, and the other way round.
    sqlx::query("SELECT pg_advisory_xact_lock_shared(hashtextextended('app.keys' || $1::text, 0))")
        .bind(tx.tenant())
        .execute(&mut **tx)
        .await?;
    Ok(load(tx, ring, None).await?.seal(purpose, plaintext))
}

/// Opens a value produced by [`seal`] for the same tenant and purpose.
///
/// # Errors
/// If the key is missing, or the value does not authenticate.
pub async fn open(
    tx: &mut TenantTx,
    ring: &KeyRing,
    purpose: Purpose,
    sealed: &[u8],
) -> Result<impl std::ops::Deref<Target = Vec<u8>> + use<>, KeyError> {
    let version = Dek::version_of(sealed)?;
    Ok(load(tx, ring, Some(version)).await?.open(purpose, sealed)?)
}

async fn load(tx: &mut TenantTx, ring: &KeyRing, version: Option<i32>) -> Result<Dek, KeyError> {
    let row: Option<(i32, String, Vec<u8>)> = sqlx::query_as(
        "SELECT version, kek_id, wrapped_dek FROM keystore.tenant_keys
         WHERE tenant_id = $1 AND ($2::int IS NULL OR version = $2)
         ORDER BY version DESC LIMIT 1",
    )
    // Row level security says the same, but does not apply to an operator.
    .bind(tx.tenant())
    .bind(version)
    .fetch_optional(&mut **tx)
    .await?;
    let (version, kek_id, bytes) = row.ok_or(KeyError::Missing)?;
    let wrapped = WrappedDek {
        version,
        kek_id,
        bytes,
    };
    Ok(ring.unwrap(tx.tenant(), &wrapped)?)
}

type PurposeOf = fn(&str) -> Option<Purpose>;
/// Where sealed values are kept: the table, what tells its rows apart within a
/// tenant, the column, and what the value is for.
const SEALED: [(&str, &str, &str, PurposeOf); 5] = [
    ("app.users", "id", "totp_secret", user_purpose),
    ("app.users", "id", "totp_pending", user_purpose),
    ("app.webhooks", "feed_id", "secret", |feed| {
        feed.parse().ok().map(Purpose::WebhookSecret)
    }),
    ("app.model_settings", "tenant_id", "api_key", |_| {
        Some(Purpose::ModelKey)
    }),
    ("app.push_channels", "kind", "address", |kind| match kind {
        "ntfy" => Some(Purpose::PushTopic),
        "webhook" => Some(Purpose::PushWebhook),
        _ => None,
    }),
];

fn user_purpose(user: &str) -> Option<Purpose> {
    user.parse().ok().map(Purpose::Totp)
}

/// Gives the transaction's tenant a new DEK and seals everything stored with it
/// anew. Earlier keys still open what is queued and what backups have, until they are
/// deleted 16 days later. Returns the version of the new key. Needs the `feed_superadmin` role.
///
/// # Errors
/// If a value cannot be opened, or the database fails. Then nothing changed.
pub async fn rotate(tx: &mut TenantTx, ring: &KeyRing) -> Result<i32, KeyError> {
    let tenant = tx.tenant();
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('app.keys' || $1::text, 0))")
        .bind(tenant)
        .execute(&mut **tx)
        .await?;
    let old = load(tx, ring, None).await?;
    let (new, wrapped) = ring.generate_dek(tenant, old.version() + 1);
    insert(tx, wrapped).await?;
    sqlx::query(
        "UPDATE keystore.tenant_keys SET retired_at = now()
         WHERE tenant_id = $1 AND version < $2 AND retired_at IS NULL",
    )
    .bind(tenant)
    .bind(new.version())
    .execute(&mut **tx)
    .await?;
    for (table, key, column, purpose) in SEALED {
        let select = format!(
            "SELECT {key}::text, {column} FROM {table}
             WHERE tenant_id = $1 AND {column} IS NOT NULL FOR NO KEY UPDATE"
        );
        let update =
            format!("UPDATE {table} SET {column} = $3 WHERE tenant_id = $1 AND {key}::text = $2");
        let rows: Vec<(String, Vec<u8>)> = sqlx::query_as(AssertSqlSafe(select))
            .bind(tenant)
            .fetch_all(&mut **tx)
            .await?;
        for (row, sealed) in rows {
            let purpose = purpose(&row).ok_or(CryptoError::Format)?;
            let value = open(tx, ring, purpose, &sealed).await?;
            sqlx::query(AssertSqlSafe(update.clone()))
                .bind(tenant)
                .bind(row)
                .bind(new.seal(purpose, &value))
                .execute(&mut **tx)
                .await?;
        }
    }
    Ok(new.version())
}

/// Opens everything stored that is sealed, and returns how many values that were. For
/// trying out a restored database. Needs a role that may read all tenants.
///
/// # Errors
/// If a value cannot be opened, or the database fails.
pub async fn check_all(connection: &mut PgConnection, ring: &KeyRing) -> Result<usize, KeyError> {
    let mut deks = HashMap::new();
    let wrapped: Vec<(Uuid, i32, String, Vec<u8>)> =
        sqlx::query_as("SELECT tenant_id, version, kek_id, wrapped_dek FROM keystore.tenant_keys")
            .fetch_all(&mut *connection)
            .await?;
    for (tenant, version, kek_id, bytes) in wrapped {
        let wrapped = WrappedDek {
            version,
            kek_id,
            bytes,
        };
        deks.insert((tenant, version), ring.unwrap(tenant, &wrapped)?);
    }
    let mut opened = 0;
    for (table, key, column, purpose) in SEALED {
        let select = format!(
            "SELECT tenant_id, {key}::text, {column} FROM {table} WHERE {column} IS NOT NULL"
        );
        let rows: Vec<(Uuid, String, Vec<u8>)> = sqlx::query_as(AssertSqlSafe(select))
            .fetch_all(&mut *connection)
            .await?;
        opened += rows.len();
        for (tenant, row, sealed) in rows {
            let dek = deks.get(&(tenant, Dek::version_of(&sealed)?));
            let purpose = purpose(&row).ok_or(CryptoError::Format)?;
            dek.ok_or(KeyError::Missing)?.open(purpose, &sealed)?;
        }
    }
    Ok(opened)
}

/// Re-wraps every DEK that is not under the active KEK, and returns how many
/// were changed. Data is not touched. Needs the `feed_superadmin` role. Safe to
/// interrupt and repeat: each key is updated on its own.
///
/// # Errors
/// If a DEK's KEK is not in the ring, or the database fails.
pub async fn rewrap_all(connection: &mut PgConnection, ring: &KeyRing) -> Result<u64, KeyError> {
    let stale: Vec<(Uuid, i32, String, Vec<u8>)> = sqlx::query_as(
        "SELECT tenant_id, version, kek_id, wrapped_dek FROM keystore.tenant_keys
         WHERE kek_id <> $1",
    )
    .bind(ring.active_id())
    .fetch_all(&mut *connection)
    .await?;
    let mut changed = 0;
    for (tenant, version, kek_id, bytes) in stale {
        let old = WrappedDek {
            version,
            kek_id,
            bytes,
        };
        let new = ring.wrap(&ring.unwrap(tenant, &old)?);
        changed += sqlx::query(
            "UPDATE keystore.tenant_keys SET kek_id = $1, wrapped_dek = $2
             WHERE tenant_id = $3 AND version = $4 AND kek_id = $5",
        )
        .bind(new.kek_id)
        .bind(new.bytes)
        .bind(tenant)
        .bind(version)
        .bind(old.kek_id)
        .execute(&mut *connection)
        .await?
        .rows_affected();
    }
    Ok(changed)
}
