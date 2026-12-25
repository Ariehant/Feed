//! Stores wrapped DEKs, and seals and opens values with them.

use feed_crypto::{CryptoError, Dek, KeyRing, Purpose, WrappedDek};
use sqlx::PgConnection;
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
    let (_, wrapped) = ring.generate_dek(tx.tenant());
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
         WHERE $1::int IS NULL OR version = $1
         ORDER BY version DESC LIMIT 1",
    )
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
