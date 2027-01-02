//! The bucket that holds the backups, and the keys that seal them.

use std::collections::HashMap;

use anyhow::{Context, ensure};
use data_encoding::HEXLOWER_PERMISSIVE;
use feed_crypto::{BackupKey, Dek, KeyRing, Purpose, WrappedDek};
use feed_store::{Store, StoreError};
use serde::{Deserialize, Serialize};
use serde_json::{Value, value::RawValue};
use uuid::Uuid;
use zeroize::Zeroizing;

const KEY: &str = "key";
const KEYSTORE: &str = "keystore";

/// The bucket, opened with the KEK.
pub struct Vault {
    bucket: Store,
    key: BackupKey,
}

impl Vault {
    /// Opens the bucket, and wraps its key with the active KEK if that changed.
    ///
    /// # Errors
    /// If the bucket cannot be read, has no backups, or needs another KEK.
    pub async fn open(bucket: Store, ring: &KeyRing) -> anyhow::Result<Self> {
        let wrapped = bucket.get(KEY).await.context("reading the backup key")?;
        let wrapped = std::str::from_utf8(&wrapped).context("the backup key")?;
        let key = ring
            .unwrap_backup_key(wrapped)
            .context("the KEK does not open these backups")?;
        if wrapped.split_once(':').map(|(id, _)| id) != Some(ring.active_id()) {
            let wrapped = ring.wrap_backup_key(&key);
            bucket.put(KEY, wrapped.into()).await?;
            tracing::info!("the backup key is wrapped with the new KEK");
        }
        Ok(Self { bucket, key })
    }

    /// Opens the bucket, or sets it up if it is empty.
    ///
    /// # Errors
    /// Like [`open`](Self::open). Also if the key is gone and there are backups, which a
    /// new key would leave unreadable.
    pub async fn create(bucket: Store, ring: &KeyRing) -> anyhow::Result<Self> {
        match bucket.get(KEY).await {
            Err(error) if error.is_missing() => {
                let found = bucket.list("").await?;
                ensure!(
                    found.is_empty(),
                    "the bucket has no backup key, but is not empty"
                );
                let key = ring.wrap_backup_key(&BackupKey::generate());
                bucket.put(KEY, key.into()).await?;
                tracing::info!("the bucket was empty, and has a new backup key");
            }
            Err(error) => return Err(error).context("reading the backup key"),
            Ok(_) => {}
        }
        Self::open(bucket, ring).await
    }

    /// # Errors
    /// If the bucket cannot be written.
    pub async fn put(&self, name: &str, content: &[u8]) -> Result<(), StoreError> {
        let sealed = self.key.seal(name, content);
        self.bucket.put(name, sealed.into()).await
    }

    /// # Errors
    /// If there is no such object, or it was altered.
    pub async fn get(&self, name: &str) -> anyhow::Result<Zeroizing<Vec<u8>>> {
        self.find(name)
            .await?
            .with_context(|| format!("{name} is missing"))
    }

    pub(crate) async fn find(&self, name: &str) -> anyhow::Result<Option<Zeroizing<Vec<u8>>>> {
        match self.bucket.get(name).await {
            Ok(sealed) => {
                let opened = self.key.open(name, &sealed);
                opened.map(Some).with_context(|| name.to_owned())
            }
            Err(error) if error.is_missing() => Ok(None),
            Err(error) => Err(error).with_context(|| name.to_owned()),
        }
    }

    /// # Errors
    /// If the bucket cannot be read.
    pub async fn list(&self, prefix: &str) -> Result<Vec<String>, StoreError> {
        self.bucket.list(prefix).await
    }

    /// # Errors
    /// If the bucket cannot be written.
    pub async fn delete(&self, name: &str) -> Result<(), StoreError> {
        self.bucket.delete(name).await
    }
}

/// The key store as it was backed up last.
#[derive(Serialize, Deserialize)]
pub(crate) struct Keystore {
    /// Which database it is from.
    pub installation: Uuid,
    /// The table's rows, as Postgres writes them.
    pub rows: Box<RawValue>,
}

#[derive(Deserialize)]
struct Row {
    tenant_id: Uuid,
    version: i32,
    kek_id: String,
    wrapped_dek: String,
}

impl Keystore {
    /// Replaces the backup of the key store, unless nothing changed.
    pub async fn save(&self, vault: &Vault) -> anyhow::Result<()> {
        if let Some(saved) = Self::load(vault).await? {
            // A new database has no tenants. In place of the real one's, its keys would
            // leave every dump unreadable.
            ensure!(
                saved.installation == self.installation,
                "the backups are of another database: restore it, or use an empty bucket"
            );
            let same = |rows| serde_json::from_str::<Value>(rows);
            if same(saved.rows.get())? == same(self.rows.get())? {
                return Ok(());
            }
        }
        vault.put(KEYSTORE, &serde_json::to_vec(self)?).await?;
        Ok(())
    }

    pub async fn load(vault: &Vault) -> anyhow::Result<Option<Self>> {
        let Some(saved) = vault.find(KEYSTORE).await? else {
            return Ok(None);
        };
        Ok(Some(serde_json::from_slice(&saved)?))
    }

    /// The tenants' keys as they were backed up last.
    pub async fn keys(vault: &Vault, ring: &KeyRing) -> anyhow::Result<(Self, Deks)> {
        let saved = Self::load(vault).await?;
        let saved = saved.context("there is no backup of the key store")?;
        let deks = saved.open(ring)?;
        Ok((saved, deks))
    }

    /// Unwraps every DEK, which also shows that the KEK is the right one.
    pub fn open(&self, ring: &KeyRing) -> anyhow::Result<Deks> {
        let mut deks = HashMap::new();
        for row in serde_json::from_str::<Vec<Row>>(self.rows.get())? {
            let hex = row.wrapped_dek.trim_start_matches("\\x");
            let wrapped = WrappedDek {
                version: row.version,
                kek_id: row.kek_id,
                bytes: HEXLOWER_PERMISSIVE.decode(hex.as_bytes())?,
            };
            let dek = ring.unwrap(row.tenant_id, &wrapped)?;
            let versions: &mut Vec<Dek> = deks.entry(row.tenant_id).or_default();
            versions.push(dek);
        }
        for versions in deks.values_mut() {
            versions.sort_unstable_by_key(Dek::version);
        }
        Ok(Deks(deks))
    }
}

/// Every tenant's keys, the newest last.
pub(crate) struct Deks(HashMap<Uuid, Vec<Dek>>);

const SHARED: u8 = 0;
const OWNED: u8 = 1;

impl Deks {
    pub fn knows(&self, tenant: Uuid) -> bool {
        self.0.contains_key(&tenant)
    }

    /// Seals with the owner's key what has an owner. `None` if that has no key, because
    /// the tenant was deleted.
    pub fn seal(&self, owner: Option<Uuid>, content: &[u8]) -> Option<Vec<u8>> {
        let Some(tenant) = owner else {
            return Some([&[SHARED], content].concat());
        };
        let sealed = self.0.get(&tenant)?.last()?.seal(Purpose::Backup, content);
        Some([&[OWNED], tenant.as_bytes().as_slice(), &sealed].concat())
    }

    /// Undoes [`seal`](Self::seal). `None` if the tenant has been deleted since.
    pub fn open(&self, sealed: &[u8]) -> anyhow::Result<Option<Zeroizing<Vec<u8>>>> {
        let (kind, rest) = sealed.split_first().context("empty")?;
        if *kind == SHARED {
            return Ok(Some(Zeroizing::new(rest.to_vec())));
        }
        ensure!(*kind == OWNED, "unknown format");
        let (tenant, rest) = rest.split_first_chunk().context("cut off")?;
        let Some(versions) = self.0.get(&Uuid::from_bytes(*tenant)) else {
            return Ok(None);
        };
        let version = Dek::version_of(rest)?;
        let dek = versions.iter().find(|dek| dek.version() == version);
        let dek = dek.context("the key it was sealed with is gone")?;
        Ok(Some(dek.open(Purpose::Backup, rest)?))
    }
}

#[cfg(test)]
mod tests {
    use feed_testing::key_ring;
    use secrecy::SecretString;

    use super::*;

    fn ring(text: &str) -> KeyRing {
        KeyRing::parse(&SecretString::from(text)).unwrap()
    }

    const OLD: &str = "old:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
    const NEW: &str = "new:AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";

    #[tokio::test]
    async fn a_new_kek_takes_over_and_the_old_one_can_go() {
        let bucket = Store::in_memory();
        let vault = Vault::create(bucket.clone(), &ring(OLD)).await.unwrap();
        vault.put("a", b"content").await.unwrap();
        assert!(Vault::open(bucket.clone(), &ring(NEW)).await.is_err());

        let both = ring(&format!("{NEW}\n{OLD}"));
        Vault::open(bucket.clone(), &both).await.unwrap();
        let vault = Vault::open(bucket, &ring(NEW)).await.unwrap();
        assert_eq!(vault.get("a").await.unwrap().as_slice(), b"content");
    }

    #[tokio::test]
    async fn a_lost_key_is_not_replaced() {
        let bucket = Store::in_memory();
        let vault = Vault::create(bucket.clone(), &key_ring()).await.unwrap();
        vault.put("dumps/x/manifest", b"{}").await.unwrap();
        bucket.delete(KEY).await.unwrap();
        assert!(Vault::create(bucket.clone(), &key_ring()).await.is_err());
        assert!(bucket.get(KEY).await.unwrap_err().is_missing());
    }

    #[tokio::test]
    async fn objects_cannot_be_read_altered_or_swapped() {
        let bucket = Store::in_memory();
        let vault = Vault::create(bucket.clone(), &key_ring()).await.unwrap();
        vault.put("a", b"content").await.unwrap();
        let sealed = bucket.get("a").await.unwrap();
        assert!(!sealed.windows(7).any(|window| window == b"content"));

        bucket.put("b", sealed.clone()).await.unwrap();
        assert!(vault.get("b").await.is_err());
        let mut altered = sealed.to_vec();
        altered[30] ^= 1;
        bucket.put("a", altered.into()).await.unwrap();
        assert!(vault.get("a").await.is_err());
    }

    #[tokio::test]
    async fn the_keys_of_another_database_do_not_replace_these() {
        let vault = Vault::create(Store::in_memory(), &key_ring())
            .await
            .unwrap();
        let keystore = |installation| Keystore {
            installation,
            rows: RawValue::from_string("[]".to_owned()).unwrap(),
        };
        let ours = Uuid::new_v4();
        keystore(ours).save(&vault).await.unwrap();
        keystore(ours).save(&vault).await.unwrap();
        assert!(keystore(Uuid::new_v4()).save(&vault).await.is_err());
        let saved = Keystore::load(&vault).await.unwrap().unwrap();
        assert_eq!(saved.installation, ours);
    }
}
