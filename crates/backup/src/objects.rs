//! Copies originals from the object storage, and back.

use std::collections::{BTreeMap, HashSet};

use anyhow::ensure;
use feed_crypto::KeyRing;
use feed_store::{Store, is_intact};
use futures_util::{StreamExt, TryStreamExt, stream};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{
    KEPT,
    dump::Originals,
    vault::{Deks, Keystore, Vault},
};

const AT_ONCE: usize = 8;
const GONE: &str = "gone";

/// Copies what is new, and deletes what no dump of the last 14 days needs any more.
pub(crate) async fn sync(
    originals: &Store,
    vault: &Vault,
    deks: &Deks,
    needed: Originals,
    now: OffsetDateTime,
) -> anyhow::Result<()> {
    // What was sealed for one tenant is of no use to another, hence the owner in the name.
    let needed: BTreeMap<String, (String, Option<Uuid>)> = needed
        .into_iter()
        .map(|(key, owner)| {
            let whose = owner.map_or("shared".to_owned(), |tenant| tenant.to_string());
            (format!("objects/{whose}/{key}"), (key, owner))
        })
        .collect();
    let saved: HashSet<String> = vault.list("objects/").await?.into_iter().collect();

    let new = needed.iter().filter(|(name, _)| !saved.contains(*name));
    let copied: Vec<bool> = stream::iter(new)
        .map(async |(name, (key, owner))| -> anyhow::Result<bool> {
            let content = match originals.get(key).await {
                Err(error) if error.is_missing() => {
                    tracing::error!(%key, "an original is missing from the object storage");
                    return Ok(false);
                }
                content => content?,
            };
            if let Some(sealed) = deks.seal(*owner, &content) {
                vault.put(name, &sealed).await?;
            }
            Ok(true)
        })
        .buffer_unordered(AT_ONCE)
        .try_collect()
        .await?;
    let missing = copied.iter().filter(|found| !**found).count();

    let mut gone: BTreeMap<String, i64> = match vault.find(GONE).await? {
        Some(gone) => serde_json::from_slice(&gone)?,
        None => BTreeMap::new(),
    };
    gone.retain(|name, _| saved.contains(name) && !needed.contains_key(name));
    for name in saved.iter().filter(|name| !needed.contains_key(*name)) {
        gone.entry(name.clone()).or_insert(now.unix_timestamp());
    }
    let mut deleted = 0;
    for (name, since) in &gone {
        if now - OffsetDateTime::from_unix_timestamp(*since)? > KEPT {
            vault.delete(name).await?;
            deleted += 1;
        }
    }
    vault.put(GONE, &serde_json::to_vec(&gone)?).await?;
    tracing::info!(
        copied = copied.len() - missing,
        missing,
        deleted,
        "originals backed up"
    );
    Ok(())
}

/// Puts back what the object storage does not have. Returns how many objects it were.
///
/// # Errors
/// If either side is unavailable, or an object is not what it was.
pub async fn bring_back(originals: &Store, vault: &Vault, ring: &KeyRing) -> anyhow::Result<usize> {
    let (_, deks) = Keystore::keys(vault, ring).await?;
    let mut present: HashSet<String> = HashSet::new();
    for prefix in ["raw/", "warc/"] {
        present.extend(originals.list(prefix).await?);
    }
    let saved = vault.list("objects/").await?;
    let absent = saved
        .iter()
        .filter(|name| key_of(name).is_some_and(|key| !present.contains(key)));
    let restored: Vec<bool> = stream::iter(absent)
        .map(async |name| -> anyhow::Result<bool> {
            let (Some(key), Some(content)) = (key_of(name), read(vault, &deks, name).await?) else {
                return Ok(false);
            };
            originals.put(key, content.into()).await?;
            Ok(true)
        })
        .buffer_unordered(AT_ONCE)
        .try_collect()
        .await?;
    Ok(restored.iter().filter(|restored| **restored).count())
}

/// An original from the backup. `None` if its tenant was deleted.
pub(crate) async fn read(
    vault: &Vault,
    deks: &Deks,
    name: &str,
) -> anyhow::Result<Option<Vec<u8>>> {
    let Some(content) = deks.open(&vault.get(name).await?)? else {
        return Ok(None);
    };
    let key = key_of(name).unwrap_or_default();
    ensure!(is_intact(key, &content), "{name} is not what it was");
    Ok(Some(content.to_vec()))
}

/// The name in the object storage.
fn key_of(name: &str) -> Option<&str> {
    Some(name.strip_prefix("objects/")?.split_once('/')?.1)
}

#[cfg(test)]
mod tests {
    use feed_store::raw_key;
    use feed_testing::key_ring;
    use serde_json::value::RawValue;
    use time::{Duration, macros::datetime};

    use super::*;

    fn keystore(tenants: &[Uuid]) -> Keystore {
        let rows: Vec<String> = tenants
            .iter()
            .map(|tenant| {
                let wrapped = key_ring().generate_dek(*tenant, 1).1;
                let hex = data_encoding::HEXLOWER.encode(&wrapped.bytes);
                format!(
                    r#"{{"tenant_id":"{tenant}","version":1,"kek_id":"{}","wrapped_dek":"\\x{hex}"}}"#,
                    wrapped.kek_id
                )
            })
            .collect();
        Keystore {
            installation: Uuid::nil(),
            rows: RawValue::from_string(format!("[{}]", rows.join(","))).unwrap(),
        }
    }

    #[tokio::test]
    async fn originals_come_back_unless_they_were_a_deleted_tenants() {
        let (originals, ring) = (Store::in_memory(), key_ring());
        let vault = Vault::create(Store::in_memory(), &ring).await.unwrap();
        let (kept, deleted) = (Uuid::new_v4(), Uuid::new_v4());
        let keys: Vec<String> = [&b"public"[..], b"kept", b"deleted"]
            .iter()
            .map(|content| raw_key(&blake3::hash(content)))
            .collect();
        for (key, content) in keys.iter().zip([&b"public"[..], b"kept", b"deleted"]) {
            originals.put(key, content.into()).await.unwrap();
        }
        let needed: Originals = vec![
            (keys[0].clone(), None),
            (keys[1].clone(), Some(kept)),
            (keys[2].clone(), Some(deleted)),
        ];
        let now = datetime!(2027-01-02 03:00 UTC);
        let before = keystore(&[kept, deleted]);
        before.save(&vault).await.unwrap();
        let deks = before.open(&ring).unwrap();
        sync(&originals, &vault, &deks, needed, now).await.unwrap();
        assert_eq!(bring_back(&originals, &vault, &ring).await.unwrap(), 0);

        // Only the key goes. Everything sealed with it is still there.
        let rows: serde_json::Value = serde_json::from_str(before.rows.get()).unwrap();
        let after = Keystore {
            installation: Uuid::nil(),
            rows: RawValue::from_string(format!("[{}]", rows[0])).unwrap(),
        };
        after.save(&vault).await.unwrap();
        for key in &keys {
            originals.delete(key).await.unwrap();
        }
        assert_eq!(bring_back(&originals, &vault, &ring).await.unwrap(), 2);
        assert_eq!(originals.get(&keys[1]).await.unwrap(), &b"kept"[..]);
        assert!(originals.get(&keys[2]).await.unwrap_err().is_missing());
    }

    #[tokio::test]
    async fn what_is_no_longer_needed_stays_for_two_weeks() {
        let (originals, ring) = (Store::in_memory(), key_ring());
        let vault = Vault::create(Store::in_memory(), &ring).await.unwrap();
        let deks = keystore(&[]).open(&ring).unwrap();
        let key = raw_key(&blake3::hash(b"x"));
        originals.put(&key, b"x"[..].into()).await.unwrap();
        let start = datetime!(2027-01-02 03:00 UTC);
        for (days, needed, expected) in [
            (0, true, 1),
            (1, false, 1),
            // Somebody has it again, so the two weeks start anew.
            (10, true, 1),
            (11, false, 1),
            (24, false, 1),
            (26, false, 0),
        ] {
            let needed = if needed {
                vec![(key.clone(), None)]
            } else {
                vec![]
            };
            let now = start + Duration::days(days);
            sync(&originals, &vault, &deks, needed, now).await.unwrap();
            let saved = vault.list("objects/").await.unwrap();
            assert_eq!(saved.len(), expected, "day {days}");
        }
    }
}
