//! Encrypted backups, and bringing them back.
//!
//! The bucket holds, all of it sealed with a random backup key:
//!
//! - `key`: that key itself, wrapped by the KEK
//! - `keystore`: the tenants' wrapped DEKs, always only as they are now
//! - `dumps/<time>/`: the schema, the rows, and last a manifest. Without one, a dump
//!   is not complete and counts for nothing.
//! - `objects/<owner>/`: originals from the object storage
//! - `gone`: since when objects are no longer needed
//!
//! What belongs to one tenant is sealed with the tenant's own DEK as well. Once the
//! tenant is deleted, that key is gone here, too, and nobody can read or restore it from
//! any dump, however old.

mod catalog;
pub mod drill;
mod dump;
mod objects;
mod postgres;
mod restore;
mod vault;

use std::time::Duration;

use anyhow::Context;
use feed_crypto::KeyRing;
use feed_db::DbConfig;
use feed_store::Store;
use sqlx::ConnectOptions;
use time::{OffsetDateTime, PrimitiveDateTime, macros::format_description};

pub use dump::save_keys;
pub use objects::bring_back;
pub use restore::{Restored, restore, take_over};
pub use vault::Vault;

/// How long dumps, and objects that are no longer needed, are kept. Migration 0010 keeps
/// replaced DEKs a little longer.
pub const KEPT: Duration = Duration::from_hours(14 * 24);
/// A dump without a manifest that is older than this was given up.
const ABANDONED: Duration = Duration::from_hours(24);

/// Backs up everything and then removes what is too old. Returns the name of the dump.
///
/// # Errors
/// If anything fails. Then nothing older was removed.
pub async fn back_up(
    db: &DbConfig,
    originals: &Store,
    vault: &Vault,
    ring: &KeyRing,
) -> anyhow::Result<String> {
    let started = OffsetDateTime::now_utc();
    let name = name_of(started)?;
    let mut connection = db.connect_options().connect().await?;
    let (deks, needed) = dump::dump(&mut connection, db, vault, ring, &name).await?;
    drop(connection);
    objects::sync(originals, vault, &deks, needed, started).await?;
    prune(vault, started).await?;
    Ok(name)
}

/// The complete dumps, oldest first, and when they were made.
///
/// # Errors
/// If the bucket cannot be read.
pub async fn dumps(vault: &Vault) -> anyhow::Result<Vec<(String, OffsetDateTime)>> {
    let names = vault.list("dumps/").await?;
    let complete = names.iter().filter_map(|name| {
        let id = name.strip_prefix("dumps/")?.strip_suffix("/manifest")?;
        Some((id.to_owned(), time_of(id)?))
    });
    Ok(complete.collect())
}

async fn prune(vault: &Vault, now: OffsetDateTime) -> anyhow::Result<()> {
    let complete = dumps(vault).await?;
    for name in vault.list("dumps/").await? {
        let Some((id, _)) = name["dumps/".len()..].split_once('/') else {
            continue;
        };
        let Some(at) = time_of(id) else { continue };
        let limit = if complete.iter().any(|(known, _)| known == id) {
            KEPT
        } else {
            ABANDONED
        };
        // The manifest comes before the parts in the alphabet, so what an
        // interruption leaves is a dump without one.
        if now - at > limit {
            vault.delete(&name).await?;
        }
    }
    Ok(())
}

fn name_of(at: OffsetDateTime) -> anyhow::Result<String> {
    let format = format_description!("[year]-[month]-[day]T[hour]-[minute]-[second]Z");
    at.format(format).context("naming the dump")
}

fn time_of(name: &str) -> Option<OffsetDateTime> {
    let format = format_description!("[year]-[month]-[day]T[hour]-[minute]-[second]Z");
    PrimitiveDateTime::parse(name, format)
        .ok()
        .map(PrimitiveDateTime::assume_utc)
}

#[cfg(test)]
mod tests {
    use feed_testing::key_ring;
    use time::macros::datetime;

    use super::*;

    #[tokio::test]
    async fn only_old_and_abandoned_dumps_are_removed() {
        let vault = Vault::create(Store::in_memory(), &key_ring())
            .await
            .unwrap();
        let now = datetime!(2027-01-20 03:00 UTC);
        for (age, parts) in [
            (time::Duration::ZERO, &["manifest", "rows-00000"][..]),
            (time::Duration::days(13), &["manifest", "rows-00000"]),
            (time::Duration::days(15), &["manifest", "rows-00000"]),
            (time::Duration::hours(2), &["rows-00000"]),
            (time::Duration::hours(30), &["rows-00000"]),
        ] {
            let id = name_of(now - age).unwrap();
            for part in parts {
                let name = format!("dumps/{id}/{part}");
                vault.put(&name, b"x").await.unwrap();
            }
        }
        prune(&vault, now).await.unwrap();
        assert_eq!(
            vault.list("dumps/").await.unwrap(),
            [
                "dumps/2027-01-07T03-00-00Z/manifest",
                "dumps/2027-01-07T03-00-00Z/rows-00000",
                "dumps/2027-01-20T01-00-00Z/rows-00000",
                "dumps/2027-01-20T03-00-00Z/manifest",
                "dumps/2027-01-20T03-00-00Z/rows-00000",
            ]
        );
    }
}
