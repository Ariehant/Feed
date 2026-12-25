use data_encoding::BASE64URL_NOPAD;
use sha2::{Digest, Sha256};

use crate::random_bytes;

/// A random bearer credential: a session id, an emailed link, an OAuth state.
/// Give the text to the client and store only the hash.
pub struct Token(String);

impl Token {
    #[must_use]
    pub fn generate() -> Self {
        Self(BASE64URL_NOPAD.encode(&random_bytes::<32>()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn hash(&self) -> [u8; 32] {
        hash_credential(&self.0)
    }
}

/// Hash under which a random credential is stored and looked up. A fast hash is
/// enough because the input is unguessable; never use this for passwords.
#[must_use]
pub fn hash_credential(credential: &str) -> [u8; 32] {
    Sha256::digest(credential.as_bytes()).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_long_and_distinct() {
        let (a, b) = (Token::generate(), Token::generate());
        assert_eq!(a.as_str().len(), 43);
        assert_ne!(a.as_str(), b.as_str());
        assert_eq!(a.hash(), hash_credential(a.as_str()));
    }
}
