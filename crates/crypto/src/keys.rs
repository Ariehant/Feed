use std::fmt;

use data_encoding::BASE64;
use feed_ffi::sodium::{self, KEY_LEN, NONCE_LEN, TAG_LEN};
use secrecy::{ExposeSecret, SecretString};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::random_bytes;

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("key ring line {line}: {reason}")]
    KeyRing { line: usize, reason: &'static str },
    #[error("the key ring is empty")]
    EmptyKeyRing,
    #[error("the key ring has no key named {0}")]
    UnknownKek(String),
    #[error("sealed value has an unknown format")]
    Format,
    #[error("sealed value is corrupt, or belongs to another tenant or purpose")]
    Rejected,
}

struct Key(Zeroizing<[u8; KEY_LEN]>);

impl Key {
    fn seal(&self, aad: &str, plaintext: &[u8]) -> Vec<u8> {
        let nonce = random_bytes::<NONCE_LEN>();
        let mut out = nonce.to_vec();
        out.extend(sodium::seal(&self.0, &nonce, aad.as_bytes(), plaintext));
        out
    }

    fn open(&self, aad: &str, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let (nonce, body) = sealed
            .split_first_chunk::<NONCE_LEN>()
            .ok_or(CryptoError::Format)?;
        sodium::open(&self.0, nonce, aad.as_bytes(), body).ok_or(CryptoError::Rejected)
    }
}

/// The KEKs this deployment knows. The first one is active; the others exist
/// only to unwrap DEKs that have not been re-wrapped yet.
pub struct KeyRing(Vec<(String, Key)>);

/// A DEK as stored in the database.
pub struct WrappedDek {
    pub version: i32,
    pub kek_id: String,
    pub bytes: Vec<u8>,
}

impl KeyRing {
    /// Parses one `<id>:<base64 of 32 bytes>` per line. Blank lines and lines
    /// starting with `#` are skipped.
    ///
    /// # Errors
    /// If a line is malformed, an id repeats, or there are no keys. Errors name
    /// the line but never quote it.
    pub fn parse(text: &SecretString) -> Result<Self, CryptoError> {
        let mut keys: Vec<(String, Key)> = Vec::new();
        for (index, line) in text.expose_secret().lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let fail = |reason| CryptoError::KeyRing {
                line: index + 1,
                reason,
            };
            let (id, encoded) = line
                .split_once(':')
                .ok_or_else(|| fail("expected id:key"))?;
            if id.is_empty() || keys.iter().any(|(known, _)| known == id) {
                return Err(fail("id is empty or repeated"));
            }
            let decoded = BASE64
                .decode(encoded.as_bytes())
                .map(Zeroizing::new)
                .map_err(|_| fail("key is not base64"))?;
            let bytes: [u8; KEY_LEN] = decoded
                .as_slice()
                .try_into()
                .map_err(|_| fail("key is not 32 bytes"))?;
            keys.push((id.to_owned(), Key(Zeroizing::new(bytes))));
        }
        if keys.is_empty() {
            return Err(CryptoError::EmptyKeyRing);
        }
        Ok(Self(keys))
    }

    #[must_use]
    pub fn active_id(&self) -> &str {
        &self.0[0].0
    }

    /// Creates a DEK for a tenant. Each new one has the next version.
    #[must_use]
    pub fn generate_dek(&self, tenant: Uuid, version: i32) -> (Dek, WrappedDek) {
        let dek = Dek {
            tenant,
            version,
            key: Key(Zeroizing::new(random_bytes())),
        };
        let wrapped = self.wrap(&dek);
        (dek, wrapped)
    }

    /// Wraps `dek` with the active KEK.
    #[must_use]
    pub fn wrap(&self, dek: &Dek) -> WrappedDek {
        let (id, kek) = &self.0[0];
        WrappedDek {
            version: dek.version,
            kek_id: id.clone(),
            bytes: kek.seal(&wrap_aad(dek.tenant, dek.version), dek.key.0.as_slice()),
        }
    }

    /// # Errors
    /// If the KEK is not in the ring, or the wrapped key was altered or belongs
    /// to another tenant or version.
    pub fn unwrap(&self, tenant: Uuid, wrapped: &WrappedDek) -> Result<Dek, CryptoError> {
        let (_, kek) = self
            .0
            .iter()
            .find(|(id, _)| *id == wrapped.kek_id)
            .ok_or_else(|| CryptoError::UnknownKek(wrapped.kek_id.clone()))?;
        let plain = kek.open(&wrap_aad(tenant, wrapped.version), &wrapped.bytes)?;
        let bytes: [u8; KEY_LEN] = plain
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::Format)?;
        Ok(Dek {
            tenant,
            version: wrapped.version,
            key: Key(Zeroizing::new(bytes)),
        })
    }
}

/// Seals everything that goes into a backup.
pub struct BackupKey(Key);

const BACKUP_KEY: &str = "feed:backup-key";

impl BackupKey {
    #[must_use]
    pub fn generate() -> Self {
        Self(Key(Zeroizing::new(random_bytes())))
    }

    /// Binds the sealed bytes to `name`, so that none can take another's place.
    #[must_use]
    pub fn seal(&self, name: &str, plaintext: &[u8]) -> Vec<u8> {
        self.0.seal(&format!("feed:backup:{name}"), plaintext)
    }

    /// # Errors
    /// If the bytes were altered or have another name.
    pub fn open(&self, name: &str, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        self.0.open(&format!("feed:backup:{name}"), sealed)
    }
}

impl KeyRing {
    /// Wraps `key` with the active KEK, as `<id>:<base64>`.
    #[must_use]
    pub fn wrap_backup_key(&self, key: &BackupKey) -> String {
        let (id, kek) = &self.0[0];
        let wrapped = kek.seal(BACKUP_KEY, key.0.0.as_slice());
        format!("{id}:{}", BASE64.encode(&wrapped))
    }

    /// # Errors
    /// If the KEK is not in the ring, or the wrapped key was altered.
    pub fn unwrap_backup_key(&self, wrapped: &str) -> Result<BackupKey, CryptoError> {
        let (id, encoded) = wrapped.split_once(':').ok_or(CryptoError::Format)?;
        let kek = self.0.iter().find(|(known, _)| known == id);
        let (_, kek) = kek.ok_or_else(|| CryptoError::UnknownKek(id.to_owned()))?;
        let bytes = BASE64.decode(encoded.as_bytes());
        let plain = kek.open(BACKUP_KEY, &bytes.map_err(|_| CryptoError::Format)?)?;
        let bytes = plain.as_slice().try_into();
        let bytes: [u8; KEY_LEN] = bytes.map_err(|_| CryptoError::Format)?;
        Ok(BackupKey(Key(Zeroizing::new(bytes))))
    }
}

impl fmt::Debug for KeyRing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ids: Vec<&str> = self.0.iter().map(|(id, _)| id.as_str()).collect();
        f.debug_tuple("KeyRing").field(&ids).finish()
    }
}

fn wrap_aad(tenant: Uuid, version: i32) -> String {
    format!("feed:dek:{tenant}:{version}")
}

/// What a sealed value is for. It is authenticated along with the value, so a
/// ciphertext copied into another row, column or tenant does not open.
#[derive(Clone, Copy, Debug)]
pub enum Purpose {
    /// A user's TOTP secret.
    Totp(Uuid),
    /// A queued outgoing message.
    Email,
    /// The key a webhook sender signs with.
    WebhookSecret(Uuid),
    /// A pushed document waiting to be processed.
    WebhookBody,
    /// The key for a tenant's own model.
    ModelKey,
    /// The name of the ntfy topic that a tenant reads.
    PushTopic,
    /// Where a tenant wants notifications, and the key they are signed with.
    PushWebhook,
    /// Shows that a user signed in with a browser before.
    Device(Uuid),
    /// What a backup has of a tenant. It is sealed with a [`BackupKey`] on top,
    /// which also binds it to its place.
    Backup,
}

impl fmt::Display for Purpose {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Totp(user) => write!(f, "totp:{user}"),
            Self::Email => f.write_str("email"),
            Self::WebhookSecret(feed) => write!(f, "webhook-secret:{feed}"),
            Self::WebhookBody => f.write_str("webhook-body"),
            Self::ModelKey => f.write_str("model-key"),
            Self::PushTopic => f.write_str("push-topic"),
            Self::PushWebhook => f.write_str("push-webhook"),
            Self::Device(user) => write!(f, "device:{user}"),
            Self::Backup => f.write_str("backup"),
        }
    }
}

/// A tenant's data encryption key.
pub struct Dek {
    tenant: Uuid,
    version: i32,
    key: Key,
}

const FORMAT: u8 = 1;
/// Format byte and DEK version.
const HEADER_LEN: usize = 5;

impl Dek {
    #[must_use]
    pub fn version(&self) -> i32 {
        self.version
    }

    /// Layout: format byte, DEK version (big endian), nonce, ciphertext, tag.
    #[must_use]
    pub fn seal(&self, purpose: Purpose, plaintext: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN + NONCE_LEN + plaintext.len() + TAG_LEN);
        out.push(FORMAT);
        out.extend(self.version.to_be_bytes());
        out.extend(self.key.seal(&self.aad(purpose), plaintext));
        out
    }

    /// # Errors
    /// If the value was altered or was sealed for another tenant, purpose or
    /// DEK version.
    pub fn open(&self, purpose: Purpose, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        if Self::version_of(sealed)? != self.version {
            return Err(CryptoError::Rejected);
        }
        self.key.open(&self.aad(purpose), &sealed[HEADER_LEN..])
    }

    /// Which version of the tenant's DEK opens `sealed`.
    ///
    /// # Errors
    /// If `sealed` is not in a known format.
    pub fn version_of(sealed: &[u8]) -> Result<i32, CryptoError> {
        match sealed.split_first_chunk::<HEADER_LEN>() {
            Some((&[FORMAT, a, b, c, d], _)) => Ok(i32::from_be_bytes([a, b, c, d])),
            _ => Err(CryptoError::Format),
        }
    }

    fn aad(&self, purpose: Purpose) -> String {
        format!("feed:data:{}:{}:{purpose}", self.tenant, self.version)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ring(ids: &[(&str, u8)]) -> KeyRing {
        let text: Vec<String> = ids
            .iter()
            .map(|(id, byte)| format!("{id}:{}", BASE64.encode(&[*byte; KEY_LEN])))
            .collect();
        KeyRing::parse(&SecretString::from(text.join("\n"))).unwrap()
    }

    #[test]
    fn sealed_values_are_bound_to_tenant_and_purpose() {
        let ring = ring(&[("k1", 1)]);
        let (tenant, user) = (Uuid::new_v4(), Uuid::new_v4());
        let (dek, _) = ring.generate_dek(tenant, 1);
        let sealed = dek.seal(Purpose::Totp(user), b"secret");

        let opened = dek.open(Purpose::Totp(user), &sealed).unwrap();
        assert_eq!(opened.as_slice(), b"secret");
        assert!(!sealed.windows(6).any(|window| window == b"secret"));
        assert_ne!(sealed, dek.seal(Purpose::Totp(user), b"secret"));

        assert!(dek.open(Purpose::Totp(tenant), &sealed).is_err());
        assert!(dek.open(Purpose::Email, &sealed).is_err());
        let (other, _) = ring.generate_dek(Uuid::new_v4(), 1);
        assert!(other.open(Purpose::Totp(user), &sealed).is_err());
        assert!(matches!(
            dek.open(Purpose::Email, b""),
            Err(CryptoError::Format)
        ));
    }

    #[test]
    fn kek_rotation_rewraps_without_touching_data() {
        let tenant = Uuid::new_v4();
        let (dek, wrapped) = ring(&[("old", 1)]).generate_dek(tenant, 1);
        let sealed = dek.seal(Purpose::Email, b"mail");

        let both = ring(&[("new", 2), ("old", 1)]);
        let rewrapped = both.wrap(&both.unwrap(tenant, &wrapped).unwrap());
        assert_eq!(rewrapped.kek_id, "new");

        let only_new = ring(&[("new", 2)]);
        let dek = only_new.unwrap(tenant, &rewrapped).unwrap();
        assert_eq!(
            dek.open(Purpose::Email, &sealed).unwrap().as_slice(),
            b"mail"
        );
        assert!(matches!(
            only_new.unwrap(tenant, &wrapped),
            Err(CryptoError::UnknownKek(_))
        ));
    }

    #[test]
    fn a_backup_opens_with_any_known_kek_and_only_under_its_name() {
        let key = BackupKey::generate();
        let sealed = key.seal("a", b"rows");
        let old = ring(&[("old", 1)]).wrap_backup_key(&key);
        let both = ring(&[("new", 2), ("old", 1)]);
        let new = both.wrap_backup_key(&both.unwrap_backup_key(&old).unwrap());

        let only_new = ring(&[("new", 2)]);
        let opened = only_new.unwrap_backup_key(&new).unwrap();
        assert_eq!(opened.open("a", &sealed).unwrap().as_slice(), b"rows");
        assert!(opened.open("b", &sealed).is_err());
        assert!(only_new.unwrap_backup_key(&old).is_err());
        let wrong = ring(&[("new", 3)]);
        assert!(wrong.unwrap_backup_key(&new).is_err());
    }

    #[test]
    fn a_wrapped_dek_cannot_be_moved_to_another_tenant() {
        let ring = ring(&[("k1", 1)]);
        let (_, wrapped) = ring.generate_dek(Uuid::new_v4(), 1);
        assert!(ring.unwrap(Uuid::new_v4(), &wrapped).is_err());
    }

    #[test]
    fn malformed_key_rings_are_rejected_without_quoting_them() {
        let short = BASE64.encode(&[1; 16]);
        let good = BASE64.encode(&[1; KEY_LEN]);
        for text in [
            String::new(),
            "# only a comment".to_owned(),
            good.clone(),
            format!("k:{short}"),
            format!("k:{good}\nk:{good}"),
            "k:not base64!".to_owned(),
        ] {
            let error = KeyRing::parse(&SecretString::from(text.clone())).unwrap_err();
            assert!(!error.to_string().contains(&good), "{text}");
        }
        let ring = ring(&[("k1", 1)]);
        assert_eq!(format!("{ring:?}"), r#"KeyRing(["k1"])"#);
    }
}
